#!/usr/bin/env bash
set -euo pipefail
umask 077

die() {
    printf '%s\n' "$*" >&2
    exit 1
}

usage() {
    cat <<'USAGE'
Usage: install-linux.sh --repo OWNER/REPO --version TAG [--config FILE]
       install-linux.sh --local DIRECTORY [--config FILE]

TAG is YYYYMMDD.V, with an optional v prefix. Supply the exact GitHub release tag.
--local expects easytier-core and easytier-cli in DIRECTORY.
--config installs a TOML file on the first run. Existing configuration is preserved.
USAGE
}

repo=
version=
local_dir=
config_source=
while (( $# )); do
    case "$1" in
        --repo|--version|--local|--config)
            [[ $# -ge 2 && -n "$2" ]] || die "$1 requires a value."
            case "$1" in
                --repo) repo=$2 ;;
                --version) version=$2 ;;
                --local) local_dir=$2 ;;
                --config) config_source=$2 ;;
            esac
            shift 2
            ;;
        -h|--help) usage; exit 0 ;;
        *) die "Unknown argument $1. Run with --help for usage." ;;
    esac
done

if [[ -n "$local_dir" ]]; then
    [[ -z "$repo" && -z "$version" ]] || die "Choose --local or --repo with --version."
else
    [[ "$repo" =~ ^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+$ ]] ||
        die "Specify the public GitHub repository with --repo OWNER/REPO."
    [[ "$version" =~ ^v?[0-9]{8}\.[0-9]+$ ]] ||
        die "Specify the release with --version YYYYMMDD.V or vYYYYMMDD.V."
fi
[[ "$(uname -s)" == Linux && -d /run/systemd/system ]] || die "Run on Linux with systemd."
(( EUID == 0 )) || die "Run the installer as root."
[[ -z "$config_source" || -f "$config_source" ]] || die "The --config file does not exist."

config_dir=/etc/easytier
config="$config_dir/easytier.toml"
env_file="$config_dir/easytier.env"
bin_dir=/usr/local/bin
unit=/etc/systemd/system/easytier.service
[[ -z "$config_source" || ( ! -e "$config" && ! -L "$config" ) ]] ||
    die "$config already exists. Update it separately."

tmp="$(mktemp -d)"
staged_bin=
trap 'rm -rf -- "$tmp"; if [[ -n "$staged_bin" ]]; then rm -rf -- "$staged_bin"; fi' EXIT

if [[ -z "$local_dir" ]]; then
    arch="$(uname -m)"
    case "$arch" in
        x86_64|aarch64) ;;
        *) die "No Linux release archive for $arch." ;;
    esac
    if getconf GNU_LIBC_VERSION >/dev/null 2>&1; then
        libc=gnu
    else
        libc=musl
    fi
    archive="easytier-${version}-linux-${arch}-unknown-linux-${libc}.tar.gz"
    release_url="https://github.com/${repo}/releases/download/${version}"
    curl_args=(--disable --fail --silent --show-error --location --proto '=https'
        --proto-redir '=https' --retry 3)
    curl "${curl_args[@]}" -o "$tmp/$archive" "$release_url/$archive"
    curl "${curl_args[@]}" -o "$tmp/SHA256SUMS" "$release_url/SHA256SUMS"
    hash="$(awk -v name="$archive" '$2 == name { print $1 }' "$tmp/SHA256SUMS")"
    [[ "$hash" =~ ^[[:xdigit:]]{64}$ ]] || die "Expected one checksum for $archive."
    (
        cd "$tmp"
        printf '%s  %s\n' "$hash" "$archive" | sha256sum --check --strict -
        tar --extract --gzip --file "$archive" --no-same-owner --no-same-permissions \
            -- easytier-core easytier-cli
    )
    local_dir="$tmp"
fi
for bin in easytier-core easytier-cli; do
    source_bin="$local_dir/$bin"
    [[ -f "$source_bin" && -s "$source_bin" && ! -L "$source_bin" ]] ||
        die "Expected a regular, nonempty binary at $source_bin."
done

[[ ! -L "$config_dir" ]] || die "$config_dir must be a directory owned by root."
install -d -o root -g root -m 0700 -- "$config_dir"
for secret in "$config" "$env_file" "$config_dir/credentials.toml" "$config_dir/"*.key; do
    if [[ -e "$secret" || -L "$secret" ]]; then
        [[ -f "$secret" && ! -L "$secret" && "$(stat -c %u -- "$secret")" == 0 ]] ||
            die "$secret must be a regular file owned by root."
        chmod 0600 -- "$secret"
    fi
done
if [[ -n "$config_source" ]]; then
    install -T -o root -g root -m 0600 -- "$config_source" "$config"
fi
if [[ ! -e "$env_file" ]]; then
    cat > "$tmp/easytier.env" <<'ENV'
# ET_NODE_ZONE=
# ET_REQUIRE_PQC=true
# ET_ALLOW_BORDER_P2P=true
ENV
    install -T -o root -g root -m 0600 -- "$tmp/easytier.env" "$env_file"
fi

install -d -- "$bin_dir"
staged_bin="$(mktemp -d "$bin_dir/.easytier-install.XXXXXX")"
for bin in easytier-core easytier-cli; do
    install -T -o root -g root -m 0755 -- "$local_dir/$bin" "$staged_bin/$bin"
done
for bin in easytier-core easytier-cli; do
    mv -Tf -- "$staged_bin/$bin" "$bin_dir/$bin"
done

cat > "$tmp/easytier.service" <<'UNIT'
[Unit]
Description=EasyTier VPN
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
WorkingDirectory=/etc/easytier
EnvironmentFile=/etc/easytier/easytier.env
UMask=0077
LimitNOFILE=65535
ExecStartPre=/usr/local/bin/easytier-core --check-config --config-file /etc/easytier/easytier.toml
ExecStart=/usr/local/bin/easytier-core --config-file /etc/easytier/easytier.toml
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
UNIT
install -T -o root -g root -m 0644 -- "$tmp/easytier.service" "$unit"
systemctl daemon-reload

printf 'Installed EasyTier to %s. Configure %s and %s before starting the service.\n' \
    "$bin_dir" "$config" "$env_file"
