#!/bin/sh
# Build genuine OpenWrt 25 APKv3 packages using `apk mkpkg` (apk-tools v3).
# Produces:
#   1. luci-app-easytier-<version>-noarch.apk        (standalone LuCI frontend + rpcd + scripts)
#   2. easytier-openwrt-<version>-<arch>.apk         (all-in-one static binaries + LuCI + rpcd + scripts)

set -eu

VERSION=""
DIST_DIR=""
REPO_ROOT=""
FRONTEND_ONLY=0

while [ $# -gt 0 ]; do
    case "$1" in
        --version) VERSION="$2"; shift 2 ;;
        --dist-dir) DIST_DIR="$2"; shift 2 ;;
        --repo-root) REPO_ROOT="$2"; shift 2 ;;
        --frontend-only) FRONTEND_ONLY=1; shift ;;
        *) echo "Unknown argument: $1" >&2; exit 1 ;;
    esac
done

[ -n "$VERSION" ] || { echo "Missing --version" >&2; exit 1; }
[ -n "$DIST_DIR" ] || { echo "Missing --dist-dir" >&2; exit 1; }
[ -n "$REPO_ROOT" ] || REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

CLEAN_VER="${VERSION#v}"
APK_VER="${CLEAN_VER}-r0"
LUCI_ROOT="$REPO_ROOT/deploy/openwrt/luci-app-easytier/root"

command -v apk >/dev/null 2>&1 || { echo "apk (v3) is required" >&2; exit 1; }
if ! apk --help 2>&1 | grep -Eq '^[[:space:]]*mkpkg[[:space:]]'; then
    echo "apk mkpkg is unavailable; apk-tools v3 (e.g. alpine:3.23+) is required" >&2
    exit 1
fi

FAKEROOT=""
if command -v fakeroot >/dev/null 2>&1 && [ "$(id -u)" -ne 0 ]; then
    FAKEROOT="fakeroot"
fi

WORK_DIR="$(mktemp -d /tmp/easytier-apk-build.XXXXXX)"
trap 'rm -rf "$WORK_DIR"' EXIT

POST_INSTALL="$WORK_DIR/post-install"
cat > "$POST_INSTALL" <<'EOF'
#!/bin/sh
umask 077
mkdir -p /etc/easytier /etc/easytier/cat-proxy /etc/easytier/cat-proxy/rules
chmod 0700 /etc/easytier /etc/easytier/cat-proxy /etc/easytier/cat-proxy/rules 2>/dev/null || true
rm -f /tmp/luci-indexcache* /tmp/luci-modulecache/* 2>/dev/null || true
if [ -x /etc/init.d/rpcd ]; then
    /etc/init.d/rpcd reload >/dev/null 2>&1 || /etc/init.d/rpcd restart >/dev/null 2>&1 || true
fi
exit 0
EOF
chmod 0755 "$POST_INSTALL"

stage_frontend() {
    _stage="$1"
    mkdir -p "$_stage/etc/init.d" \
             "$_stage/usr/bin" \
             "$_stage/usr/libexec/rpcd" \
             "$_stage/usr/share/luci/menu.d" \
             "$_stage/usr/share/rpcd/acl.d" \
             "$_stage/usr/share/easytier/examples/cat-proxy" \
             "$_stage/www/luci-static/resources/easytier" \
             "$_stage/www/luci-static/resources/view/easytier"

    install -m 0755 "$REPO_ROOT/deploy/openwrt/easytier.init" "$_stage/etc/init.d/easytier"
    install -m 0755 "$REPO_ROOT/deploy/upgrade.sh" "$_stage/usr/bin/easytier-upgrade"
    install -m 0755 "$REPO_ROOT/deploy/vnstat-relay-guard.sh" "$_stage/usr/bin/easytier-vnstat-guard"
    install -m 0755 "$LUCI_ROOT/usr/libexec/rpcd/luci.easytier" "$_stage/usr/libexec/rpcd/luci.easytier"
    install -m 0644 "$LUCI_ROOT/usr/share/luci/menu.d/luci-app-easytier.json" "$_stage/usr/share/luci/menu.d/luci-app-easytier.json"
    install -m 0644 "$LUCI_ROOT/usr/share/rpcd/acl.d/luci-app-easytier.json" "$_stage/usr/share/rpcd/acl.d/luci-app-easytier.json"
    install -m 0644 "$LUCI_ROOT/www/luci-static/resources/easytier/api.js" "$_stage/www/luci-static/resources/easytier/api.js"
    install -m 0644 "$LUCI_ROOT/www/luci-static/resources/easytier/workbench.css" "$_stage/www/luci-static/resources/easytier/workbench.css"
    for _view in overview catproxy mesh logs; do
        install -m 0644 "$LUCI_ROOT/www/luci-static/resources/view/easytier/${_view}.js" \
            "$_stage/www/luci-static/resources/view/easytier/${_view}.js"
    done
    if [ -f "$REPO_ROOT/deploy/cat-proxy/config.yaml.example" ]; then
        install -m 0644 "$REPO_ROOT/deploy/cat-proxy/config.yaml.example" \
            "$_stage/usr/share/easytier/examples/cat-proxy/config.yaml.example"
    fi
    if [ -f "$REPO_ROOT/deploy/cat-proxy/rules/10-custom.list.example" ]; then
        install -m 0644 "$REPO_ROOT/deploy/cat-proxy/rules/10-custom.list.example" \
            "$_stage/usr/share/easytier/examples/cat-proxy/10-custom.list.example"
    fi
}

verify_apk() {
    _apk="$1"
    _expect_bins="$2"
    _dump="$(apk adbdump "$_apk" 2>&1)"
    printf '%s\n' "$_dump" | grep -Fq 'luci.easytier' || { echo "Missing rpcd script in $_apk" >&2; exit 1; }
    printf '%s\n' "$_dump" | grep -Fq 'overview.js' || { echo "Missing LuCI views in $_apk" >&2; exit 1; }
    printf '%s\n' "$_dump" | grep -Fq 'easytier-upgrade' || { echo "Missing upgrade script in $_apk" >&2; exit 1; }
    if [ "$_expect_bins" = "1" ]; then
        printf '%s\n' "$_dump" | grep -Fq 'easytier-core' || { echo "Missing easytier-core in $_apk" >&2; exit 1; }
        printf '%s\n' "$_dump" | grep -Fq 'easytier-cli' || { echo "Missing easytier-cli in $_apk" >&2; exit 1; }
    fi
    echo "[apk] Verified APKv3: $(basename "$_apk") ($(wc -c < "$_apk" | tr -d ' ') bytes)"
}

# 1. Standalone frontend package (noarch)
FRONTEND_STAGE="$WORK_DIR/frontend"
stage_frontend "$FRONTEND_STAGE"
FRONTEND_APK="$DIST_DIR/luci-app-easytier-${CLEAN_VER}-noarch.apk"
$FAKEROOT apk mkpkg \
    --info "name:luci-app-easytier" \
    --info "version:${APK_VER}" \
    --info "description:EasyTier OpenWrt 25 LuCI workbench (CatProxy, Link Monitor, GitHub Updater)" \
    --info "arch:noarch" \
    --info "license:LGPL-3.0-or-later" \
    --info "url:https://github.com/xjoker/EasyTier" \
    --info "depends:luci-base rpcd" \
    --info "replaces:easytier-openwrt" \
    --script "post-install:${POST_INSTALL}" \
    --files "$FRONTEND_STAGE" \
    --output "$FRONTEND_APK"
verify_apk "$FRONTEND_APK" 0

if [ "$FRONTEND_ONLY" -eq 1 ]; then
    exit 0
fi

# 2. All-in-one binary + LuCI bundle per OpenWrt architecture
build_bundle() {
    _target="$1"
    _arch="$2"
    _tarball="$DIST_DIR/easytier-${VERSION}-openwrt-${_target}.tar.gz"
    if [ ! -f "$_tarball" ]; then
        echo "[apk] Skipping missing tarball: $_tarball"
        return 0
    fi

    _extract="$WORK_DIR/extract-${_arch}"
    _stage="$WORK_DIR/bundle-${_arch}"
    mkdir -p "$_extract"
    tar -xzf "$_tarball" -C "$_extract"
    stage_frontend "$_stage"
    install -m 0755 "$_extract/easytier-core" "$_stage/usr/bin/easytier-core"
    install -m 0755 "$_extract/easytier-cli" "$_stage/usr/bin/easytier-cli"

    _out_apk="$DIST_DIR/easytier-openwrt-${CLEAN_VER}-${_arch}.apk"
    $FAKEROOT apk mkpkg \
        --info "name:easytier-openwrt" \
        --info "version:${APK_VER}" \
        --info "description:EasyTier all-in-one static binaries + OpenWrt 25 LuCI workbench (${_arch})" \
        --info "arch:noarch" \
        --info "license:LGPL-3.0-or-later" \
        --info "url:https://github.com/xjoker/EasyTier" \
        --info "depends:luci-base rpcd" \
        --info "provides:easytier=${APK_VER}" \
        --info "replaces:easytier luci-app-easytier" \
        --script "post-install:${POST_INSTALL}" \
        --files "$_stage" \
        --output "$_out_apk"
    verify_apk "$_out_apk" 1
}

build_bundle "aarch64-unknown-linux-musl" "aarch64"
build_bundle "x86_64-unknown-linux-musl" "x86_64"
build_bundle "armv7-unknown-linux-musleabihf" "armv7"
build_bundle "mipsel-unknown-linux-musl" "mipsel"
