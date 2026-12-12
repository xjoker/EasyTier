#!/usr/bin/env bash
# Stage 1 Tailscale <-> EasyTier True-L3 Zero-NAT Bridge Setup Kit (Linux)
#
# Bridges an EasyTier mesh subnet (e.g. 10.126.126.0/24) and a Tailscale Tailnet
# (100.64.0.0/10) on a single Linux gateway node with:
#   - True L3 routing (zero double-NAT via `tailscale up --snat-subnet-routes=false`)
#   - EasyTier subnet proxy (`--proxy-networks 100.64.0.0/10`)
#   - Split-horizon MagicDNS (`ET_MAGIC_DNS_IP` + `ET_MAGIC_DNS_FORWARDS="ts.net=100.100.100.100:53"`)
#   - Optional DERP/Control over EasyTier local SOCKS5 (`ALL_PROXY=socks5h://127.0.0.1:1080`)
#   - Policy routing + fwmark anti-loop isolation so underlay/DERP never loops into TUNs
#
# Usage:
#   sudo ./setup-tailscale-bridge.sh up [--dry-run]
#   sudo ./setup-tailscale-bridge.sh down [--dry-run]
#   sudo ./setup-tailscale-bridge.sh status

set -euo pipefail

# --- Configurable parameters (override via environment) ---
ET_CIDR="${ET_CIDR:-10.126.126.0/24}"
TS_CGNAT_CIDR="${TS_CGNAT_CIDR:-100.64.0.0/10}"
ET_IFACE="${ET_IFACE:-tun0}"
TS_IFACE="${TS_IFACE:-tailscale0}"
WAN_IFACE="${WAN_IFACE:-$(ip route show default 2>/dev/null | awk '/default/ {print $5; exit}')}"
WAN_GW="${WAN_GW:-$(ip route show default 2>/dev/null | awk '/default/ {print $3; exit}')}"

# MagicDNS split-horizon parameters
ET_MAGIC_DNS_IP="${ET_MAGIC_DNS_IP:-100.100.100.253}"
TS_MAGIC_DNS_ADDR="${TS_MAGIC_DNS_ADDR:-100.100.100.100:53}"
ET_MAGIC_DNS_FORWARDS="${ET_MAGIC_DNS_FORWARDS:-ts.net=${TS_MAGIC_DNS_ADDR}}"

# Optional DERP/Control over EasyTier SOCKS5 (set ENABLE_DERP_SOCKS5=1 to install systemd drop-in)
ENABLE_DERP_SOCKS5="${ENABLE_DERP_SOCKS5:-0}"
ET_SOCKS5_PROXY="${ET_SOCKS5_PROXY:-socks5h://127.0.0.1:1080}"

# Policy routing / fwmark anti-loop constants
# Tailscale uses fwmark 0x80000 by default; we reserve 0x40000 for EasyTier underlay bypass.
FWMARK_ET_UNDERLAY="${FWMARK_ET_UNDERLAY:-0x40000}"
RT_TABLE_UNDERLAY="${RT_TABLE_UNDERLAY:-520}"
IP_RULE_PRIO="${IP_RULE_PRIO:-5200}"
ET_UDP_PORT="${ET_UDP_PORT:-11010}"
TS_UDP_PORT="${TS_UDP_PORT:-41641}"

DRY_RUN=0
ACTION="${1:-}"
shift || true

for arg in "$@"; do
    case "$arg" in
        --dry-run) DRY_RUN=1 ;;
        -h|--help)
            sed -n '2,20p' "$0"
            exit 0
            ;;
        *)
            echo "Unknown argument: $arg" >&2
            exit 1
            ;;
    esac
done

run_cmd() {
    if [[ "$DRY_RUN" -eq 1 ]]; then
        echo "[dry-run] $*"
    else
        "$@"
    fi
}

require_root() {
    if [[ "$DRY_RUN" -eq 0 && "${EUID:-$(id -u)}" -ne 0 ]]; then
        echo "ERROR: must run as root (or pass --dry-run)." >&2
        exit 1
    fi
}

enable_forwarding() {
    echo "==> Enabling kernel IPv4/IPv6 forwarding"
    run_cmd sysctl -w net.ipv4.ip_forward=1
    run_cmd sysctl -w net.ipv6.conf.all.forwarding=1
    # Relax reverse-path filtering on tunnel interfaces so asymmetric L3 paths are not dropped.
    if [[ -d "/proc/sys/net/ipv4/conf/${ET_IFACE}" ]]; then
        run_cmd sysctl -w "net.ipv4.conf.${ET_IFACE}.rp_filter=2"
    fi
    if [[ -d "/proc/sys/net/ipv4/conf/${TS_IFACE}" ]]; then
        run_cmd sysctl -w "net.ipv4.conf.${TS_IFACE}.rp_filter=2"
    fi
}

configure_anti_loop_routing() {
    echo "==> Configuring fwmark / ip rule anti-loop isolation"
    if [[ -z "${WAN_IFACE}" || -z "${WAN_GW}" ]]; then
        echo "WARN: default WAN gateway not detected; skipping underlay table ${RT_TABLE_UNDERLAY}" >&2
        return 0
    fi

    # Dedicated routing table for marked underlay packets -> always exit via physical WAN.
    run_cmd ip route replace default via "${WAN_GW}" dev "${WAN_IFACE}" table "${RT_TABLE_UNDERLAY}"
    if ! ip rule show | grep -q "fwmark ${FWMARK_ET_UNDERLAY} lookup ${RT_TABLE_UNDERLAY}"; then
        run_cmd ip rule add prio "${IP_RULE_PRIO}" fwmark "${FWMARK_ET_UNDERLAY}" lookup "${RT_TABLE_UNDERLAY}"
    fi

    # Mark EasyTier & Tailscale encrypted UDP underlay sockets so they bypass overlay routes.
    if command -v iptables >/dev/null 2>&1; then
        run_cmd iptables -t mangle -C OUTPUT -p udp --sport "${ET_UDP_PORT}" -j MARK --set-mark "${FWMARK_ET_UNDERLAY}" 2>/dev/null \
            || run_cmd iptables -t mangle -A OUTPUT -p udp --sport "${ET_UDP_PORT}" -j MARK --set-mark "${FWMARK_ET_UNDERLAY}"
        run_cmd iptables -t mangle -C OUTPUT -p udp --sport "${TS_UDP_PORT}" -j MARK --set-mark "${FWMARK_ET_UNDERLAY}" 2>/dev/null \
            || run_cmd iptables -t mangle -A OUTPUT -p udp --sport "${TS_UDP_PORT}" -j MARK --set-mark "${FWMARK_ET_UNDERLAY}"

        # Permit pure-L3 forwarding between EasyTier TUN and Tailscale TUN without MASQUERADE.
        run_cmd iptables -C FORWARD -i "${ET_IFACE}" -o "${TS_IFACE}" -j ACCEPT 2>/dev/null \
            || run_cmd iptables -I FORWARD 1 -i "${ET_IFACE}" -o "${TS_IFACE}" -j ACCEPT
        run_cmd iptables -C FORWARD -i "${TS_IFACE}" -o "${ET_IFACE}" -j ACCEPT 2>/dev/null \
            || run_cmd iptables -I FORWARD 1 -i "${TS_IFACE}" -o "${ET_IFACE}" -j ACCEPT
    fi
}

teardown_anti_loop_routing() {
    echo "==> Removing fwmark / ip rule anti-loop rules"
    run_cmd ip rule del prio "${IP_RULE_PRIO}" fwmark "${FWMARK_ET_UNDERLAY}" lookup "${RT_TABLE_UNDERLAY}" 2>/dev/null || true
    run_cmd ip route flush table "${RT_TABLE_UNDERLAY}" 2>/dev/null || true
    if command -v iptables >/dev/null 2>&1; then
        run_cmd iptables -t mangle -D OUTPUT -p udp --sport "${ET_UDP_PORT}" -j MARK --set-mark "${FWMARK_ET_UNDERLAY}" 2>/dev/null || true
        run_cmd iptables -t mangle -D OUTPUT -p udp --sport "${TS_UDP_PORT}" -j MARK --set-mark "${FWMARK_ET_UNDERLAY}" 2>/dev/null || true
        run_cmd iptables -D FORWARD -i "${ET_IFACE}" -o "${TS_IFACE}" -j ACCEPT 2>/dev/null || true
        run_cmd iptables -D FORWARD -i "${TS_IFACE}" -o "${ET_IFACE}" -j ACCEPT 2>/dev/null || true
    fi
}

configure_tailscale_derp_proxy() {
    if [[ "${ENABLE_DERP_SOCKS5}" != "1" ]]; then
        return 0
    fi
    echo "==> Installing tailscaled systemd drop-in for DERP/Control over EasyTier SOCKS5 (${ET_SOCKS5_PROXY})"
    local dropin_dir="/etc/systemd/system/tailscaled.service.d"
    local dropin_file="${dropin_dir}/easytier-socks5.conf"
    run_cmd mkdir -p "${dropin_dir}"
    if [[ "$DRY_RUN" -eq 1 ]]; then
        echo "[dry-run] write ${dropin_file} with ALL_PROXY=${ET_SOCKS5_PROXY} HTTPS_PROXY=${ET_SOCKS5_PROXY}"
    else
        cat >"${dropin_file}" <<EOF
[Service]
Environment="ALL_PROXY=${ET_SOCKS5_PROXY}"
Environment="HTTPS_PROXY=${ET_SOCKS5_PROXY}"
Environment="NO_PROXY=127.0.0.1,localhost,${ET_CIDR},${TS_CGNAT_CIDR}"
EOF
    fi
    run_cmd systemctl daemon-reload
    run_cmd systemctl restart tailscaled
}

configure_tailscale_subnet_router() {
    echo "==> Advertising EasyTier CIDR (${ET_CIDR}) to Tailscale with zero-NAT (--snat-subnet-routes=false)"
    if command -v tailscale >/dev/null 2>&1; then
        run_cmd tailscale set --snat-subnet-routes=false --advertise-routes="${ET_CIDR}"
    else
        echo "WARN: tailscale CLI not found; run manually on bridge node:" >&2
        echo "  tailscale up --snat-subnet-routes=false --advertise-routes=${ET_CIDR}" >&2
    fi
}

print_easytier_launch_hint() {
    cat <<EOF

==> EasyTier bridge node environment & flags (Stage 1 Fusion):
    export ET_MAGIC_DNS_IP="${ET_MAGIC_DNS_IP}"
    export ET_MAGIC_DNS_FORWARDS="${ET_MAGIC_DNS_FORWARDS}"
    easytier-core \\
      --ipv4 "${ET_CIDR%/*}" \\
      --proxy-networks "${TS_CGNAT_CIDR}" \\
      --socks5-portal socks5://127.0.0.1:1080 \\
      --accept-dns true

    Remember to approve the advertised subnet route (${ET_CIDR}) in the Tailscale Admin Console.
EOF
}

show_status() {
    echo "=== IP Forwarding ==="
    sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding 2>/dev/null || true
    echo "=== Policy Rules (table ${RT_TABLE_UNDERLAY}) ==="
    ip rule show | grep -E "lookup ${RT_TABLE_UNDERLAY}|${FWMARK_ET_UNDERLAY}" || echo "(none)"
    ip route show table "${RT_TABLE_UNDERLAY}" 2>/dev/null || echo "(empty)"
    echo "=== Tailscale Status ==="
    if command -v tailscale >/dev/null 2>&1; then
        tailscale status --peers=false 2>/dev/null || true
    else
        echo "(tailscale not installed)"
    fi
}

case "${ACTION}" in
    up)
        require_root
        enable_forwarding
        configure_anti_loop_routing
        configure_tailscale_derp_proxy
        configure_tailscale_subnet_router
        print_easytier_launch_hint
        ;;
    down)
        require_root
        teardown_anti_loop_routing
        if [[ -f /etc/systemd/system/tailscaled.service.d/easytier-socks5.conf ]]; then
            run_cmd rm -f /etc/systemd/system/tailscaled.service.d/easytier-socks5.conf
            run_cmd systemctl daemon-reload || true
        fi
        ;;
    status)
        show_status
        ;;
    *)
        echo "Usage: $0 {up|down|status} [--dry-run]" >&2
        exit 1
        ;;
esac
