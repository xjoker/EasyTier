#!/usr/bin/env bash
set -euo pipefail

usage() {
    cat <<'USAGE'
Usage: dns-txt-publish.sh PROVIDER ZONE NETWORK KIND EXPIRY KEY SIGNING_KEY INPUT.toml

PROVIDER is stdout, cloudflare, aliyun, or dnspod. KIND is seeds or proxies.
Cloudflare, Aliyun DNS, and DNSPod require a provider API adapter executable.
Set CLOUDFLARE_TXT_UPSERT, ALIYUN_TXT_UPSERT, or DNSPOD_TXT_UPSERT to its path.
The adapter reads one zone-file record on stdin and upserts one TXT record.
USAGE
}

if [[ "${1:-}" == --help || "${1:-}" == -h ]]; then
    usage
    exit 0
fi
if (( $# != 8 )); then
    usage >&2
    exit 2
fi

provider=$1
zone=$2
network=$3
kind=$4
expiry=$5
key=$6
signing_key=$7
input=$8
case "$provider" in
    stdout) adapter= ;;
    cloudflare) adapter="${CLOUDFLARE_TXT_UPSERT:?Set the Cloudflare DNS API adapter path.}" ;;
    aliyun) adapter="${ALIYUN_TXT_UPSERT:?Set the Aliyun DNS API adapter path.}" ;;
    dnspod) adapter="${DNSPOD_TXT_UPSERT:?Set the DNSPod API adapter path.}" ;;
    *) printf 'Unknown DNS provider %s. Run with --help for usage.\n' "$provider" >&2; exit 2 ;;
esac
if [[ -n "$adapter" && ( "$adapter" != */* || ! -f "$adapter" || ! -x "$adapter" ) ]]; then
    printf 'The DNS API adapter must be an executable file path.\n' >&2
    exit 2
fi

record="$(easytier-cli disc publish --sk "$signing_key" --key "$key" --kind "$kind" \
    --exp "$expiry" --zone "$zone" --network "$network" -- "$input")"
printf '%s\n' "$record"
if [[ -n "$adapter" ]]; then
    printf '%s\n' "$record" | "$adapter" >&2
fi
