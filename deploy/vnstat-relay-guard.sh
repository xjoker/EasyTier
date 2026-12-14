#!/usr/bin/env bash
# EasyTier monthly traffic circuit breaker backed by vnstat.
# Soft threshold (default 80%): send one-time monthly webhook alert (Telegram / Feishu / Bark).
# Hard threshold (default 95%): atomically set `disable_relay_data = true` under `[flags]`
#   in config.toml (idempotent) and reload EasyTier service.
# Optional --auto-restore: re-enable relay data when a new billing month resets traffic.

set -euo pipefail

IFACE=""
LIMIT_GB=""
WARN_PCT=80
CUTOFF_PCT=95
DIRECTION="total" # total (tx+rx) | tx
CONFIG_FILE="/etc/easytier/config.toml"
STATE_FILE="/var/lib/easytier/vnstat-relay-guard.state"
SERVICE_NAME="easytier"
AUTO_RESTORE=0
MOCK_JSON=""
NO_RELOAD=0
DRY_RUN=0
TARGET_MONTH="" # optional YYYY-MM override

log() {
    printf '[vnstat-guard] %s\n' "$*"
}

warn() {
    printf '[vnstat-guard] WARN: %s\n' "$*" >&2
}

die() {
    printf '[vnstat-guard] ERROR: %s\n' "$*" >&2
    exit 1
}

usage() {
    cat <<'USAGE'
Usage: vnstat-relay-guard.sh --limit-gb GB [OPTIONS]

Monitor host monthly traffic via vnstat and protect low-bandwidth nodes from
exhausting their monthly quota due to EasyTier relay forwarding.

Options:
  -i, --iface IFACE          Network interface name passed to vnstat (default: vnstat default)
  --limit-gb GB              Monthly traffic quota in GiB (required, positive integer)
  --direction total|tx       Count TX+RX ('total', default) or TX only ('tx')
  --warn-pct PCT             Soft alert threshold percentage (default: 80)
  --cutoff-pct PCT           Hard circuit-breaker threshold percentage (default: 95)
  --config FILE              Path to EasyTier TOML config (default: /etc/easytier/config.toml)
  --state-file FILE          Anti-spam state file path (default: /var/lib/easytier/vnstat-relay-guard.state)
  --service NAME             Service name for systemd / init.d (default: easytier)
  --auto-restore             Restore disable_relay_data = false after monthly traffic resets
  --month YYYY-MM            Evaluate a specific month from vnstat JSON (default: current or latest)
  --mock-vnstat-json FILE    Read vnstat JSON from FILE instead of calling vnstat (for offline tests)
  --no-reload                Do not reload/restart EasyTier service after editing config
  --dry-run                  Evaluate and log actions without modifying config or sending webhooks
  -h, --help                 Show this help message

Optional Alert Environment Variables (use placeholders in docs, set real values in root-only env):
  TG_BOT_TOKEN               Telegram bot token (requires TG_CHAT_ID)
  TG_CHAT_ID                 Telegram target chat ID
  TG_API_BASE                Telegram API base URL (default: https://api.telegram.org)
  FEISHU_WEBHOOK_URL         Feishu/Lark custom bot webhook URL
  BARK_URL                   Bark push base URL (e.g. https://api.day.app/YOUR_BARK_KEY)
USAGE
}

while (( $# > 0 )); do
    case "$1" in
        -i|--iface|--limit-gb|--direction|--warn-pct|--cutoff-pct|--config|--state-file|--service|--month|--mock-vnstat-json)
            [[ $# -ge 2 && -n "$2" ]] || die "$1 requires a value."
            case "$1" in
                -i|--iface) IFACE="$2" ;;
                --limit-gb) LIMIT_GB="$2" ;;
                --direction) DIRECTION="$2" ;;
                --warn-pct) WARN_PCT="$2" ;;
                --cutoff-pct) CUTOFF_PCT="$2" ;;
                --config) CONFIG_FILE="$2" ;;
                --state-file) STATE_FILE="$2" ;;
                --service) SERVICE_NAME="$2" ;;
                --month) TARGET_MONTH="$2" ;;
                --mock-vnstat-json) MOCK_JSON="$2" ;;
            esac
            shift 2
            ;;
        --auto-restore) AUTO_RESTORE=1; shift ;;
        --no-reload) NO_RELOAD=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) die "Unknown argument: $1 (use --help for usage)" ;;
    esac
done

[[ -n "$LIMIT_GB" ]] || die "--limit-gb is required."
[[ "$LIMIT_GB" =~ ^[0-9]+$ && "$LIMIT_GB" -gt 0 ]] || die "--limit-gb must be a positive integer."
[[ "$WARN_PCT" =~ ^[0-9]+$ && "$WARN_PCT" -ge 1 && "$WARN_PCT" -le 100 ]] || die "--warn-pct must be 1..100."
[[ "$CUTOFF_PCT" =~ ^[0-9]+$ && "$CUTOFF_PCT" -ge 1 && "$CUTOFF_PCT" -le 100 ]] || die "--cutoff-pct must be 1..100."
(( WARN_PCT <= CUTOFF_PCT )) || die "--warn-pct ($WARN_PCT) must be <= --cutoff-pct ($CUTOFF_PCT)."
[[ "$DIRECTION" == "total" || "$DIRECTION" == "tx" ]] || die "--direction must be 'total' or 'tx'."
if [[ -n "$MOCK_JSON" ]]; then
    [[ -f "$MOCK_JSON" ]] || die "--mock-vnstat-json file not found: $MOCK_JSON"
fi

# Fetch vnstat JSON
get_vnstat_json() {
    if [[ -n "$MOCK_JSON" ]]; then
        cat -- "$MOCK_JSON"
    else
        command -v vnstat >/dev/null 2>&1 || die "vnstat is not installed."
        if [[ -n "$IFACE" ]]; then
            vnstat --json -i "$IFACE"
        else
            vnstat --json
        fi
    fi
}

# Parse monthly rx/tx bytes and YYYY-MM from vnstat JSON (supports jsonversion 1 & 2).
# Outputs: "<month_key> <rx_bytes> <tx_bytes> <iface_name>"
parse_vnstat_month() {
    local json_input="$1"
    local req_iface="$2"
    local req_month="$3"
    local now_ym
    now_ym="$(date +%Y-%m)"

    if command -v jq >/dev/null 2>&1; then
        printf '%s' "$json_input" | jq -r \
            --arg iface "$req_iface" \
            --arg req_m "$req_month" \
            --arg now_m "$now_ym" '
            def fmt_ym(d): "\(.year)-\((.month | tostring) | if length == 1 then "0" + . else . end)";
            (.jsonversion // "2" | tostring) as $jver |
            (if $jver == "1" then 1024 else 1 end) as $mult |
            (
              if ($iface | length) > 0 then
                (.interfaces | map(select((.name // .id) == $iface)) | first)
              else
                (.interfaces | first)
              end
            ) as $if |
            if $if == null then error("interface not found in vnstat JSON") else . end |
            ($if.traffic.month // $if.traffic.months // []) as $months |
            if ($months | length) == 0 then error("no monthly traffic data in vnstat JSON") else . end |
            (
              if ($req_m | length) > 0 then
                ($months | map(select((.date | fmt_ym(.)) == $req_m)) | last)
              else
                (($months | map(select((.date | fmt_ym(.)) == $now_m)) | last) // ($months | last))
              end
            ) as $m |
            if $m == null then error("requested month not found in vnstat JSON") else . end |
            "\($m.date | fmt_ym(.)) \((($m.rx // 0) * $mult) | floor) \((($m.tx // 0) * $mult) | floor) \($if.name // $if.id // "unknown")"
        '
    elif command -v python3 >/dev/null 2>&1; then
        python3 - "$req_iface" "$req_month" "$now_ym" <<'PY' <<<"$json_input"
import json, sys

req_iface, req_m, now_m = sys.argv[1], sys.argv[2], sys.argv[3]
data = json.load(sys.stdin)
jver = str(data.get("jsonversion", "2"))
mult = 1024 if jver == "1" else 1
ifaces = data.get("interfaces") or []
iface_obj = None
if req_iface:
    for item in ifaces:
        if item.get("name") == req_iface or item.get("id") == req_iface:
            iface_obj = item
            break
elif ifaces:
    iface_obj = ifaces[0]
if not iface_obj:
    sys.exit("interface not found in vnstat JSON")
traffic = iface_obj.get("traffic") or {}
months = traffic.get("month") or traffic.get("months") or []
if not months:
    sys.exit("no monthly traffic data in vnstat JSON")

def fmt_ym(entry):
    d = entry.get("date") or {}
    return f"{int(d.get('year', 0)):04d}-{int(d.get('month', 0)):02d}"

chosen = None
if req_m:
    for m in months:
        if fmt_ym(m) == req_m:
            chosen = m
else:
    for m in months:
        if fmt_ym(m) == now_m:
            chosen = m
    if chosen is None:
        chosen = months[-1]

if not chosen:
    sys.exit("requested month not found in vnstat JSON")

rx = int(chosen.get("rx", 0)) * mult
tx = int(chosen.get("tx", 0)) * mult
name = iface_obj.get("name") or iface_obj.get("id") or "unknown"
print(f"{fmt_ym(chosen)} {rx} {tx} {name}")
PY
    else
        die "Either jq or python3 is required to parse vnstat JSON."
    fi
}

# Load anti-spam state file
WARN_SENT_MONTH=""
CUTOFF_SENT_MONTH=""
GUARD_TRIPPED=0

load_state() {
    if [[ -f "$STATE_FILE" ]]; then
        while IFS='=' read -r k v; do
            case "$k" in
                WARN_SENT_MONTH) WARN_SENT_MONTH="$v" ;;
                CUTOFF_SENT_MONTH) CUTOFF_SENT_MONTH="$v" ;;
                GUARD_TRIPPED) GUARD_TRIPPED="$v" ;;
            esac
        done < "$STATE_FILE"
    fi
}

save_state() {
    if (( DRY_RUN == 1 )); then
        return 0
    fi
    local dir tmp
    dir="$(dirname -- "$STATE_FILE")"
    mkdir -p -- "$dir"
    tmp="$(mktemp "${dir}/.vnstat-guard-state.XXXXXX")"
    {
        printf 'WARN_SENT_MONTH=%s\n' "$WARN_SENT_MONTH"
        printf 'CUTOFF_SENT_MONTH=%s\n' "$CUTOFF_SENT_MONTH"
        printf 'GUARD_TRIPPED=%s\n' "$GUARD_TRIPPED"
    } > "$tmp"
    chmod 0600 "$tmp"
    mv -f "$tmp" "$STATE_FILE"
}

json_escape() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\n'/\\n}"
    printf '%s' "$s"
}

send_webhooks() {
    local title="$1"
    local body="$2"
    local full_msg="${title}: ${body}"

    log "ALERT -> ${full_msg}"
    if (( DRY_RUN == 1 )); then
        log "[dry-run] Skipping webhook HTTP delivery."
        return 0
    fi

    if ! command -v curl >/dev/null 2>&1; then
        if [[ -n "${TG_BOT_TOKEN:-}" || -n "${FEISHU_WEBHOOK_URL:-}" || -n "${BARK_URL:-}" ]]; then
            warn "curl is not available; cannot deliver webhook alerts."
        fi
        return 0
    fi

    if [[ -n "${TG_BOT_TOKEN:-}" && -n "${TG_CHAT_ID:-}" ]]; then
        local tg_base="${TG_API_BASE:-https://api.telegram.org}"
        local tg_url="${tg_base%/}/bot${TG_BOT_TOKEN}/sendMessage"
        printf 'url = "%s"\n' "${tg_url//\"/\\\"}" | curl --fail --silent --show-error --max-time 15 \
            -K - \
            -X POST \
            --data-urlencode "chat_id=${TG_CHAT_ID}" \
            --data-urlencode "text=${full_msg}" >/dev/null || \
            warn "Telegram webhook delivery failed."
    fi

    if [[ -n "${FEISHU_WEBHOOK_URL:-}" ]]; then
        local escaped
        escaped="$(json_escape "$full_msg")"
        printf 'url = "%s"\n' "${FEISHU_WEBHOOK_URL//\"/\\\"}" | curl --fail --silent --show-error --max-time 15 \
            -K - \
            -H 'Content-Type: application/json' \
            -X POST \
            -d "{\"msg_type\":\"text\",\"content\":{\"text\":\"${escaped}\"}}" >/dev/null || \
            warn "Feishu webhook delivery failed."
    fi

    if [[ -n "${BARK_URL:-}" ]]; then
        local bark_url="${BARK_URL%/}"
        printf 'url = "%s"\n' "${bark_url//\"/\\\"}" | curl --fail --silent --show-error --max-time 15 \
            -K - \
            -G \
            --data-urlencode "title=${title}" \
            --data-urlencode "body=${body}" >/dev/null || \
            warn "Bark webhook delivery failed."
    fi
}

# Atomically and idempotently set `disable_relay_data = true|false` under `[flags]` in TOML.
# Prints "changed" or "unchanged".
set_disable_relay_data() {
    local cfg="$1"
    local desired="$2" # true or false
    [[ -f "$cfg" ]] || die "Config file not found: $cfg"

    local dir tmp
    dir="$(dirname -- "$cfg")"
    tmp="$(mktemp "${dir}/.easytier-toml.XXXXXX")"

    awk -v desired="$desired" '
    BEGIN {
        in_flags = 0
        seen_flags = 0
        updated_key = 0
    }
    /^[[:space:]]*\[flags\][[:space:]]*(#.*)?$/ {
        in_flags = 1
        seen_flags = 1
        print
        next
    }
    /^[[:space:]]*\[[^]]+\][[:space:]]*(#.*)?$/ {
        if (in_flags && !updated_key) {
            print "disable_relay_data = " desired
            updated_key = 1
        }
        in_flags = 0
        print
        next
    }
    {
        if (in_flags && $0 ~ /^[[:space:]]*disable_relay_data[[:space:]]*=/) {
            # Preserve any inline comment after the value
            comment = ""
            if (match($0, /[[:space:]]*#.*$/)) {
                comment = substr($0, RSTART, RLENGTH)
            }
            print "disable_relay_data = " desired comment
            updated_key = 1
            next
        }
        print
    }
    END {
        if (in_flags && !updated_key) {
            print "disable_relay_data = " desired
        } else if (!seen_flags) {
            if (NR > 0) print ""
            print "[flags]"
            print "disable_relay_data = " desired
        }
    }
    ' "$cfg" > "$tmp"

    if cmp -s -- "$cfg" "$tmp"; then
        rm -f -- "$tmp"
        printf 'unchanged\n'
        return 0
    fi

    if (( DRY_RUN == 1 )); then
        rm -f -- "$tmp"
        printf 'changed\n'
        return 0
    fi

    # Preserve permissions of original config file (default 0600 if stat unavailable)
    local mode=""
    if mode="$(stat -c '%a' "$cfg" 2>/dev/null)"; then
        chmod "$mode" "$tmp"
    elif mode="$(stat -f '%Lp' "$cfg" 2>/dev/null)"; then
        chmod "$mode" "$tmp"
    else
        chmod 0600 "$tmp"
    fi

    mv -f "$tmp" "$cfg"
    printf 'changed\n'
}

reload_service() {
    if (( NO_RELOAD == 1 || DRY_RUN == 1 )); then
        log "Skipping service reload (--no-reload or --dry-run)."
        return 0
    fi
    if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
        log "Reloading/restarting systemd service '${SERVICE_NAME}.service'..."
        systemctl reload-or-restart "${SERVICE_NAME}.service"
    elif [[ -x "/etc/init.d/${SERVICE_NAME}" ]]; then
        log "Restarting OpenWrt procd service '${SERVICE_NAME}'..."
        "/etc/init.d/${SERVICE_NAME}" restart
    else
        warn "No systemd or /etc/init.d/${SERVICE_NAME} found; please reload EasyTier manually."
    fi
}

# --- Main ---

VNSTAT_RAW="$(get_vnstat_json)"
PARSED="$(parse_vnstat_month "$VNSTAT_RAW" "$IFACE" "$TARGET_MONTH")"
read -r MONTH_KEY RX_BYTES TX_BYTES RESOLVED_IFACE <<<"$PARSED"

if [[ "$DIRECTION" == "tx" ]]; then
    USED_BYTES="$TX_BYTES"
else
    USED_BYTES=$(( RX_BYTES + TX_BYTES ))
fi

LIMIT_BYTES=$(( LIMIT_GB * 1024 * 1024 * 1024 ))
# Integer percentage and formatted GiB using awk for portable 64-bit floating-point display
PCT_INT="$(awk -v u="$USED_BYTES" -v l="$LIMIT_BYTES" 'BEGIN { printf "%d", int((u * 100) / l) }')"
PCT_DEC="$(awk -v u="$USED_BYTES" -v l="$LIMIT_BYTES" 'BEGIN { printf "%.1f", (u * 100.0) / l }')"
USED_GIB="$(awk -v u="$USED_BYTES" 'BEGIN { printf "%.2f", u / 1073741824.0 }')"
HOST_LABEL="$(hostname 2>/dev/null || printf 'node')"

log "Host=${HOST_LABEL} Iface=${RESOLVED_IFACE} Month=${MONTH_KEY} Direction=${DIRECTION} Used=${USED_GIB}GiB/${LIMIT_GB}GiB (${PCT_DEC}%) Warn=${WARN_PCT}% Cutoff=${CUTOFF_PCT}%"

load_state

if (( PCT_INT >= CUTOFF_PCT )); then
    log "Hard threshold reached (${PCT_DEC}% >= ${CUTOFF_PCT}%): enforcing disable_relay_data = true."
    CHANGE_STATUS="$(set_disable_relay_data "$CONFIG_FILE" "true")"
    if [[ "$CHANGE_STATUS" == "changed" ]]; then
        log "Updated ${CONFIG_FILE}: [flags] disable_relay_data = true"
        reload_service
    else
        log "${CONFIG_FILE} already has disable_relay_data = true (idempotent no-op)."
    fi
    GUARD_TRIPPED=1
    if [[ "$CUTOFF_SENT_MONTH" != "$MONTH_KEY" ]]; then
        send_webhooks \
            "EasyTier Relay Cutoff [${HOST_LABEL}]" \
            "iface=${RESOLVED_IFACE} month=${MONTH_KEY} usage=${USED_GIB}/${LIMIT_GB}GiB (${PCT_DEC}% >= ${CUTOFF_PCT}%). disable_relay_data=true applied (${CHANGE_STATUS})."
        CUTOFF_SENT_MONTH="$MONTH_KEY"
        WARN_SENT_MONTH="$MONTH_KEY"
    else
        log "Cutoff alert already sent for ${MONTH_KEY}; suppressing duplicate."
    fi
    save_state
elif (( PCT_INT >= WARN_PCT )); then
    log "Soft threshold reached (${PCT_DEC}% >= ${WARN_PCT}%)."
    if [[ "$WARN_SENT_MONTH" != "$MONTH_KEY" ]]; then
        send_webhooks \
            "EasyTier Traffic Warning [${HOST_LABEL}]" \
            "iface=${RESOLVED_IFACE} month=${MONTH_KEY} usage=${USED_GIB}/${LIMIT_GB}GiB (${PCT_DEC}% >= ${WARN_PCT}%). Hard cutoff at ${CUTOFF_PCT}%."
        WARN_SENT_MONTH="$MONTH_KEY"
        save_state
    else
        log "Warning alert already sent for ${MONTH_KEY}; suppressing duplicate."
    fi
else
    if (( AUTO_RESTORE == 1 && GUARD_TRIPPED == 1 )); then
        log "Traffic below warning threshold (${PCT_DEC}% < ${WARN_PCT}%) and --auto-restore enabled: restoring disable_relay_data = false."
        CHANGE_STATUS="$(set_disable_relay_data "$CONFIG_FILE" "false")"
        if [[ "$CHANGE_STATUS" == "changed" ]]; then
            log "Updated ${CONFIG_FILE}: [flags] disable_relay_data = false"
            reload_service
        else
            log "${CONFIG_FILE} already has disable_relay_data = false."
        fi
        GUARD_TRIPPED=0
        send_webhooks \
            "EasyTier Relay Restored [${HOST_LABEL}]" \
            "iface=${RESOLVED_IFACE} month=${MONTH_KEY} usage=${USED_GIB}/${LIMIT_GB}GiB (${PCT_DEC}%). disable_relay_data=false restored."
        save_state
    else
        log "Traffic within normal bounds (${PCT_DEC}% < ${WARN_PCT}%); no action required."
    fi
fi
