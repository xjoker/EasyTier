#!/bin/sh
# Universal EasyTier self-upgrade script for Linux (systemd) and OpenWrt (procd).
# Supports SHA256 verification, --dry-run, --rollback, and automatic rollback on probe failure.

set -eu

REPO_DEFAULT="xjoker/EasyTier"
REPO="$REPO_DEFAULT"
VERSION="latest"
DRY_RUN=0
DO_ROLLBACK=0
BIN_DIR=""
SERVICE_NAME="easytier"
BACKUP_DIR="/etc/easytier/.backup"
HEALTH_TIMEOUT=10
FORCE_PLATFORM=""
FORCE_ARCH=""
FORCE_LIBC=""

log() {
    printf '[upgrade] %s\n' "$*"
}

warn() {
    printf '[upgrade] WARN: %s\n' "$*" >&2
}

die() {
    printf '[upgrade] ERROR: %s\n' "$*" >&2
    exit 1
}

usage() {
    cat <<'USAGE'
Usage: upgrade.sh [OPTIONS]

Universal EasyTier self-upgrade script for Linux (systemd) and OpenWrt (procd).

Options:
  --version TAG          Release tag (e.g. 20261213.2, v20261213.2) or 'latest' (default: latest)
  --repo OWNER/REPO      GitHub repository (default: xjoker/EasyTier)
  --bin-dir DIR          Override binary install directory (default: /usr/local/bin on Linux, /usr/bin on OpenWrt)
  --service NAME         Service name for systemd / init.d (default: easytier)
  --backup-dir DIR       Backup directory for rollback (default: /etc/easytier/.backup)
  --health-timeout SEC   Seconds to wait for service liveness probe (default: 10)
  --platform TYPE        Force platform: linux or openwrt (default: auto-detect)
  --arch ARCH            Force arch: x86_64, aarch64, armv7, mipsel (default: auto-detect)
  --libc LIBC            Force libc on Linux: gnu or musl (default: auto-detect)
  --dry-run              Show detected target and upgrade plan without modifying files
  --rollback             Restore previous binaries from backup and restart service
  -h, --help             Show this help message
USAGE
}

while [ $# -gt 0 ]; do
    case "$1" in
        --version|--repo|--bin-dir|--service|--backup-dir|--health-timeout|--platform|--arch|--libc)
            [ $# -ge 2 ] && [ -n "$2" ] || die "$1 requires a value."
            case "$1" in
                --version) VERSION="$2" ;;
                --repo) REPO="$2" ;;
                --bin-dir) BIN_DIR="$2" ;;
                --service) SERVICE_NAME="$2" ;;
                --backup-dir) BACKUP_DIR="$2" ;;
                --health-timeout) HEALTH_TIMEOUT="$2" ;;
                --platform) FORCE_PLATFORM="$2" ;;
                --arch) FORCE_ARCH="$2" ;;
                --libc) FORCE_LIBC="$2" ;;
            esac
            shift 2
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --rollback)
            DO_ROLLBACK=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "Unknown argument: $1 (use --help for usage)"
            ;;
    esac
done

# Validate numeric timeout
case "$HEALTH_TIMEOUT" in
    ''|*[!0-9]*) die "--health-timeout must be a positive integer." ;;
esac
[ "$HEALTH_TIMEOUT" -gt 0 ] || die "--health-timeout must be greater than 0."

# Validate repo format (OWNER/REPO)
validate_repo() {
    case "$1" in
        */*)
            _owner="${1%%/*}"
            _name="${1#*/}"
            [ -n "$_owner" ] && [ -n "$_name" ] || return 1
            case "$_name" in
                */*) return 1 ;;
            esac
            ;;
        *) return 1 ;;
    esac
}

validate_repo "$REPO" || die "Invalid --repo format '$REPO' (expected OWNER/REPO)."

detect_platform() {
    if [ -n "$FORCE_PLATFORM" ]; then
        case "$FORCE_PLATFORM" in
            linux|openwrt) printf '%s\n' "$FORCE_PLATFORM" ;;
            *) die "Unsupported --platform '$FORCE_PLATFORM' (expected linux or openwrt)." ;;
        esac
        return
    fi
    if [ -f /etc/openwrt_release ]; then
        printf 'openwrt\n'
    elif [ -d /run/systemd/system ]; then
        printf 'linux\n'
    elif [ -x "/etc/init.d/$SERVICE_NAME" ]; then
        printf 'openwrt\n'
    else
        printf 'linux\n'
    fi
}

detect_init() {
    if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
        printf 'systemd\n'
    elif [ -x "/etc/init.d/$SERVICE_NAME" ]; then
        printf 'procd\n'
    else
        printf 'none\n'
    fi
}

detect_arch() {
    _raw="$FORCE_ARCH"
    if [ -z "$_raw" ]; then
        _raw="$(uname -m)"
    fi
    case "$_raw" in
        x86_64|amd64) printf 'x86_64\n' ;;
        aarch64|arm64) printf 'aarch64\n' ;;
        armv7|armv7l|armv7*) printf 'armv7\n' ;;
        mipsel|mips*el) printf 'mipsel\n' ;;
        *) die "Unsupported architecture '$_raw' (supported: x86_64, aarch64, armv7, mipsel)." ;;
    esac
}

detect_libc() {
    if [ -n "$FORCE_LIBC" ]; then
        case "$FORCE_LIBC" in
            gnu|musl) printf '%s\n' "$FORCE_LIBC" ;;
            *) die "Unsupported --libc '$FORCE_LIBC' (expected gnu or musl)." ;;
        esac
        return
    fi
    if [ "$PLATFORM" = "openwrt" ]; then
        printf 'musl\n'
        return
    fi
    if command -v getconf >/dev/null 2>&1 && getconf GNU_LIBC_VERSION >/dev/null 2>&1; then
        printf 'gnu\n'
    elif command -v ldd >/dev/null 2>&1 && ldd --version 2>&1 | grep -qi 'glibc\|gnu libc'; then
        printf 'gnu\n'
    else
        printf 'musl\n'
    fi
}

resolve_target_and_asset() {
    _ver="$1"
    _plat="$2"
    _arch="$3"
    _libc="$4"

    case "$_arch" in
        x86_64)
            if [ "$_plat" = "openwrt" ]; then
                TARGET="x86_64-unknown-linux-musl"
                ASSET_PLATFORM="openwrt"
            else
                TARGET="x86_64-unknown-linux-${_libc}"
                ASSET_PLATFORM="linux"
            fi
            ;;
        aarch64)
            if [ "$_plat" = "openwrt" ]; then
                TARGET="aarch64-unknown-linux-musl"
                ASSET_PLATFORM="openwrt"
            else
                TARGET="aarch64-unknown-linux-${_libc}"
                ASSET_PLATFORM="linux"
            fi
            ;;
        armv7)
            TARGET="armv7-unknown-linux-musleabihf"
            ASSET_PLATFORM="openwrt"
            ;;
        mipsel)
            TARGET="mipsel-unknown-linux-musl"
            ASSET_PLATFORM="openwrt"
            ;;
        *)
            die "Cannot map arch '$_arch' to a release target."
            ;;
    esac
    ARCHIVE="easytier-${_ver}-${ASSET_PLATFORM}-${TARGET}.tar.gz"
}

http_download() {
    _url="$1"
    _out="$2"
    case "$_url" in
        https://*) ;;
        *) die "Refusing non-HTTPS download URL: $_url" ;;
    esac
    if command -v curl >/dev/null 2>&1; then
        curl --fail --silent --show-error --location \
            --proto '=https' --proto-redir '=https' \
            --retry 3 --connect-timeout 15 --max-time 300 \
            -o "$_out" "$_url"
    elif command -v wget >/dev/null 2>&1; then
        if wget --help 2>&1 | grep -q -- '--https-only'; then
            wget --https-only -q -O "$_out" "$_url"
        else
            wget -q -O "$_out" "$_url"
        fi
    else
        die "Neither curl nor wget is available."
    fi
}

resolve_latest_version() {
    _latest_url="https://github.com/${REPO}/releases/latest"
    _resolved=""
    if command -v curl >/dev/null 2>&1; then
        _effective="$(curl --fail --silent --show-error --location \
            --proto '=https' --proto-redir '=https' \
            --connect-timeout 15 --max-time 30 \
            -o /dev/null -w '%{url_effective}' "$_latest_url")" || die "Failed to resolve latest release from $_latest_url"
        _resolved="${_effective##*/}"
    elif command -v wget >/dev/null 2>&1; then
        if wget --help 2>&1 | grep -q -- '--https-only'; then
            _headers="$(wget --https-only --server-response --spider --max-redirect=5 "$_latest_url" 2>&1 || true)"
        else
            _headers="$(wget --server-response --spider --max-redirect=5 "$_latest_url" 2>&1 || true)"
        fi
        _loc="$(printf '%s\n' "$_headers" | awk '/^[[:space:]]*[Ll]ocation:/ { url=$2 } END { gsub(/\r/, "", url); print url }')"
        case "$_loc" in
            https://*) ;;
            *) die "Refusing non-HTTPS redirect target while resolving latest release." ;;
        esac
        _resolved="${_loc##*/}"
    else
        die "Neither curl nor wget is available."
    fi
    [ -n "$_resolved" ] && [ "$_resolved" != "latest" ] || die "Could not parse latest release tag from $_latest_url"
    printf '%s\n' "$_resolved"
}

compute_sha256() {
    _file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$_file" | awk '{ print $1 }'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$_file" | awk '{ print $1 }'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$_file" | awk '{ print $NF }'
    else
        die "No SHA256 tool found (need sha256sum, shasum, or openssl)."
    fi
}

service_restart() {
    case "$INIT_SYS" in
        systemd)
            systemctl restart "${SERVICE_NAME}.service"
            ;;
        procd)
            "/etc/init.d/${SERVICE_NAME}" restart
            ;;
        none)
            warn "No systemd or /etc/init.d/${SERVICE_NAME} detected; skipping service restart."
            ;;
    esac
}

service_is_alive() {
    case "$INIT_SYS" in
        systemd)
            systemctl is-active --quiet "${SERVICE_NAME}.service"
            ;;
        procd)
            if "/etc/init.d/${SERVICE_NAME}" running >/dev/null 2>&1; then
                return 0
            fi
            if command -v pidof >/dev/null 2>&1 && pidof easytier-core >/dev/null 2>&1; then
                return 0
            fi
            if command -v pgrep >/dev/null 2>&1 && pgrep -x easytier-core >/dev/null 2>&1; then
                return 0
            fi
            return 1
            ;;
        none)
            return 0
            ;;
    esac
}

health_check() {
    _cli="$BIN_DIR/easytier-cli"
    _core="$BIN_DIR/easytier-core"

    if [ ! -x "$_cli" ] || [ ! -x "$_core" ]; then
        warn "Binaries missing or not executable in $BIN_DIR."
        return 1
    fi

    _ver_out="$("$_cli" --version 2>&1)" || {
        warn "easytier-cli --version failed."
        return 1
    }
    log "Health probe CLI version: $_ver_out"

    if [ "$INIT_SYS" = "none" ]; then
        return 0
    fi

    _elapsed=0
    while [ "$_elapsed" -lt "$HEALTH_TIMEOUT" ]; do
        if service_is_alive; then
            log "Service '${SERVICE_NAME}' is active (${INIT_SYS})."
            return 0
        fi
        sleep 1
        _elapsed=$(( _elapsed + 1 ))
    done
    warn "Service '${SERVICE_NAME}' failed liveness probe after ${HEALTH_TIMEOUT}s."
    return 1
}

install_binary_atomic() {
    _src="$1"
    _dst="$2"
    _tmp="${_dst}.new.$$"
    cp "$_src" "$_tmp"
    chmod 0755 "$_tmp"
    mv -f "$_tmp" "$_dst"
}

perform_rollback() {
    [ -f "$BACKUP_DIR/easytier-core" ] && [ -f "$BACKUP_DIR/easytier-cli" ] || \
        die "Backup binaries not found in $BACKUP_DIR; cannot rollback."

    if [ "$DRY_RUN" -eq 1 ]; then
        log "[dry-run] Would restore easytier-core and easytier-cli from $BACKUP_DIR to $BIN_DIR"
        log "[dry-run] Would restart service '$SERVICE_NAME' ($INIT_SYS) and run health probe"
        return 0
    fi

    log "Restoring binaries from $BACKUP_DIR to $BIN_DIR..."
    install_binary_atomic "$BACKUP_DIR/easytier-core" "$BIN_DIR/easytier-core"
    install_binary_atomic "$BACKUP_DIR/easytier-cli" "$BIN_DIR/easytier-cli"

    log "Restarting service '$SERVICE_NAME' after rollback..."
    service_restart || die "Service restart failed during rollback."
    health_check || die "Health probe failed after rollback."
    log "Rollback completed and verified."
}

PLATFORM="$(detect_platform)"
INIT_SYS="$(detect_init)"
ARCH="$(detect_arch)"
LIBC="$(detect_libc)"

if [ -z "$BIN_DIR" ]; then
    if [ "$PLATFORM" = "openwrt" ]; then
        BIN_DIR="/usr/bin"
    else
        BIN_DIR="/usr/local/bin"
    fi
fi

if [ "$DRY_RUN" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
    die "Please run as root (or pass --dry-run to preview)."
fi

if [ "$DO_ROLLBACK" -eq 1 ]; then
    perform_rollback
    exit 0
fi

if [ "$VERSION" = "latest" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
        log "Resolving latest version for $REPO..."
    fi
    VERSION="$(resolve_latest_version)"
fi

resolve_target_and_asset "$VERSION" "$PLATFORM" "$ARCH" "$LIBC"
RELEASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
ARCHIVE_URL="${RELEASE_URL}/${ARCHIVE}"
SUMS_URL="${RELEASE_URL}/SHA256SUMS"

log "Platform: $PLATFORM | Init: $INIT_SYS | Arch: $ARCH | Libc: $LIBC"
log "Version:  $VERSION | Target: $TARGET"
log "Archive:  $ARCHIVE_URL"
log "Bin dir:  $BIN_DIR | Backup dir: $BACKUP_DIR | Service: $SERVICE_NAME"

if [ "$DRY_RUN" -eq 1 ]; then
    log "[dry-run] Would download archive and SHA256SUMS, verify checksum, backup current binaries, replace atomically, restart service, and auto-rollback on probe failure."
    exit 0
fi

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/easytier-upgrade.XXXXXX")"
cleanup() {
    rm -rf -- "$TMP_DIR"
}
trap cleanup EXIT INT TERM

log "Downloading $ARCHIVE..."
http_download "$ARCHIVE_URL" "$TMP_DIR/$ARCHIVE"
log "Downloading SHA256SUMS..."
http_download "$SUMS_URL" "$TMP_DIR/SHA256SUMS"

EXPECTED_SHA="$(awk -v name="$ARCHIVE" '$2 == name || $2 == "*" name { print $1; exit }' "$TMP_DIR/SHA256SUMS")"
[ -n "$EXPECTED_SHA" ] || die "Archive '$ARCHIVE' not found in SHA256SUMS."
ACTUAL_SHA="$(compute_sha256 "$TMP_DIR/$ARCHIVE")"
if [ "$EXPECTED_SHA" != "$ACTUAL_SHA" ]; then
    die "SHA256 mismatch for $ARCHIVE: expected $EXPECTED_SHA, got $ACTUAL_SHA"
fi
log "SHA256 verified: $ACTUAL_SHA"

tar -xzf "$TMP_DIR/$ARCHIVE" -C "$TMP_DIR" easytier-core easytier-cli || \
    die "Failed to extract easytier-core and easytier-cli from $ARCHIVE."

[ -s "$TMP_DIR/easytier-core" ] && [ -s "$TMP_DIR/easytier-cli" ] || \
    die "Extracted binaries are missing or empty."

# Backup existing binaries before touching BIN_DIR
HAS_BACKUP=0
mkdir -p "$BACKUP_DIR"
chmod 0700 "$BACKUP_DIR"
if [ -f "$BIN_DIR/easytier-core" ] && [ -f "$BIN_DIR/easytier-cli" ]; then
    cp -p "$BIN_DIR/easytier-core" "$BACKUP_DIR/easytier-core"
    cp -p "$BIN_DIR/easytier-cli" "$BACKUP_DIR/easytier-cli"
    ("$BIN_DIR/easytier-cli" --version 2>/dev/null || printf 'unknown\n') > "$BACKUP_DIR/version.txt"
    HAS_BACKUP=1
    log "Backed up previous binaries to $BACKUP_DIR"
else
    warn "No existing binaries found in $BIN_DIR; fresh install mode (auto-rollback unavailable)."
fi

mkdir -p "$BIN_DIR"
log "Installing new binaries to $BIN_DIR..."
install_binary_atomic "$TMP_DIR/easytier-core" "$BIN_DIR/easytier-core"
install_binary_atomic "$TMP_DIR/easytier-cli" "$BIN_DIR/easytier-cli"

log "Restarting service '$SERVICE_NAME'..."
UPGRADE_OK=0
if service_restart && health_check; then
    UPGRADE_OK=1
fi

if [ "$UPGRADE_OK" -ne 1 ]; then
    warn "Upgrade verification failed!"
    if [ "$HAS_BACKUP" -eq 1 ]; then
        warn "Triggering automatic rollback to previous binaries..."
        install_binary_atomic "$BACKUP_DIR/easytier-core" "$BIN_DIR/easytier-core"
        install_binary_atomic "$BACKUP_DIR/easytier-cli" "$BIN_DIR/easytier-cli"
        if service_restart && health_check; then
            die "Upgrade to $VERSION failed health check; automatically rolled back to previous version."
        else
            die "Upgrade to $VERSION failed AND rollback health check also failed! Manual intervention required."
        fi
    else
        die "Upgrade to $VERSION failed health check (no backup available for rollback)."
    fi
fi

log "Successfully upgraded EasyTier to $VERSION."
