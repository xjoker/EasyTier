#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TLA2TOOLS_JAR="${TLA2TOOLS_JAR:-$HOME/.cache/tla2tools/tla2tools.jar}"
WORKERS="${TLC_WORKERS:-auto}"

if ! command -v java >/dev/null 2>&1; then
    echo "ERROR: java not found in PATH" >&2
    exit 1
fi

if [[ ! -f "$TLA2TOOLS_JAR" ]]; then
    echo "ERROR: tla2tools.jar not found at $TLA2TOOLS_JAR (set TLA2TOOLS_JAR to override)" >&2
    exit 1
fi

TMP_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/easytier-tlc.XXXXXX")"
trap 'rm -rf "$TMP_ROOT"' EXIT

# Format: "Module:Config:Expected"
#   Expected is either "pass" or "fail:<ExactViolatedInvariantName>"
CASES=(
    "SlotsHead:SlotsHead_pass.cfg:pass"
    "SlotsHead:SlotsHead_neg_eager.cfg:fail:Conservation"
    "SlotsHead:SlotsHead_neg_noraii.cfg:fail:Conservation"
    "SlotsHead:SlotsHead_neg_resurrect.cfg:fail:Conservation"
    "PublicationHead:PublicationHead_pass.cfg:pass"
    "PublicationHead:PublicationHead_neg_livefirst.cfg:fail:NoOrphanLiveConn"
    "PublicationHead:PublicationHead_neg_unserialized_evict.cfg:fail:EventsAgree"
    "HandshakePolicy:HandshakePolicy_pass.cfg:pass"
    "HandshakePolicy:HandshakePolicy_neg_downgrade.cfg:fail:NoClassicalOverUntrustedProxy"
    "HandshakePolicy:HandshakePolicy_neg_missing_query.cfg:fail:NoClassicalOverUntrustedProxy"
    "HandshakePolicy:HandshakePolicy_neg_protected_downgrade.cfg:fail:NoProtectedSessionDowngrade"
    "CrossConnector:CrossConnector_pass.cfg:pass"
    "CrossConnector:CrossConnector_neg_independent.cfg:fail:BoundedPerProtocol"
    "CrossConnector:CrossConnector_neg_cross_proto_kill.cfg:fail:NoCrossProtocolSelfKill"
    "CatProxyReload:CatProxyReload_pass.cfg:pass"
    "CatProxyReload:CatProxyReload_neg_stale_dns.cfg:fail:NoStaleDnsOverride"
    "CatProxyReload:CatProxyReload_neg_unusable_fallback.cfg:fail:PriorityNeverPicksUnusable"
    "ZoneProxyPool:ZoneProxyPool_pass.cfg:pass"
    "ZoneProxyPool:ZoneProxyPool_neg_permit_leak.cfg:fail:NoPermitLeak"
    "Ss2022Replay:Ss2022Replay_pass.cfg:pass"
    "Ss2022Replay:Ss2022Replay_neg_replay.cfg:fail:NoReplayAccepted"
    "Ss2022Replay:Ss2022Replay_neg_nonce_reuse.cfg:fail:NoNonceReuse"
    "ObfsFraming:ObfsFraming_pass.cfg:pass"
    "ObfsFraming:ObfsFraming_neg_http_cap.cfg:fail:HttpHeaderCap"
    "ObfsFraming:ObfsFraming_neg_tls_oversize.cfg:fail:TlsRecordCap"
    "ListenerPlan:ListenerPlan_pass.cfg:pass"
    "ListenerPlan:ListenerPlan_neg_dup_shadow.cfg:fail:NoDuplicateListeners"
    "ListenerPlan:ListenerPlan_neg_no_backoff.cfg:fail:BackoffBounded"
    "InProcessBridge:InProcessBridge_pass.cfg:pass"
    "InProcessBridge:InProcessBridge_neg_no_ttl.cfg:fail:TtlBoundedNoLoop"
    "InProcessBridge:InProcessBridge_neg_reverse_acl.cfg:fail:NoUnsolicitedReverseFlow"
    "FastFailover:FastFailover_pass.cfg:pass"
    "FastFailover:FastFailover_neg_spurious_flap.cfg:fail:NoSpuriousFlapOnSingleMiss"
    "FastFailover:FastFailover_neg_no_switch.cfg:fail:ActiveRouteValid"
    "MultiRelayEcmp:MultiRelayEcmp_pass.cfg:pass"
    "MultiRelayEcmp:MultiRelayEcmp_neg_unusable.cfg:fail:NeverSelectsUnusable"
    "MultiRelayEcmp:MultiRelayEcmp_neg_slow_band.cfg:fail:RespectsLatencyBand"
)

PASS_COUNT=0
FAIL_COUNT=0
ROWS=()

for entry in "${CASES[@]}"; do
    IFS=':' read -r module cfg expected <<< "$entry"
    run_dir="$TMP_ROOT/${cfg%.cfg}"
    mkdir -p "$run_dir/meta"
    cp "$SCRIPT_DIR/${module}.tla" "$SCRIPT_DIR/${cfg}" "$run_dir/"

    log_file="$run_dir/tlc.log"
    set +e
    (
        cd "$run_dir"
        java -XX:+UseParallelGC -cp "$TLA2TOOLS_JAR" tlc2.TLC \
            -workers "$WORKERS" \
            -metadir "$run_dir/meta" \
            -cleanup \
            -config "$cfg" \
            "${module}.tla"
    ) >"$log_file" 2>&1
    rc=$?
    set -e

    distinct_states="$(sed -n 's/.* \([0-9][0-9]*\) distinct states found.*/\1/p' "$log_file" | tail -n 1)"
    distinct_states="${distinct_states:-n/a}"

    violated_inv="$(sed -n 's/^Error: Invariant \([^ ]*\) is violated.*/\1/p' "$log_file" | head -n 1)"
    temporal_err="$(sed -n 's/^Error: Temporal properties were violated.*/TemporalProperty/p' "$log_file" | head -n 1)"

    if [[ "$expected" == "pass" ]]; then
        if [[ "$rc" -eq 0 ]]; then
            verdict="OK (PASS)"
            detail="all invariants & properties hold"
            PASS_COUNT=$((PASS_COUNT + 1))
        else
            verdict="UNEXPECTED FAIL"
            if [[ -n "$violated_inv" ]]; then
                detail="violated $violated_inv"
            elif [[ -n "$temporal_err" ]]; then
                detail="temporal property violated"
            else
                detail="exit=$rc"
            fi
            FAIL_COUNT=$((FAIL_COUNT + 1))
            echo "=== FAILURE LOG: $cfg ===" >&2
            cat "$log_file" >&2
        fi
    elif [[ "$expected" == fail:* ]]; then
        expected_inv="${expected#fail:}"
        if [[ -z "$expected_inv" ]]; then
            verdict="BAD MANIFEST"
            detail="missing invariant name in $expected"
            FAIL_COUNT=$((FAIL_COUNT + 1))
        elif [[ "$rc" -ne 0 && "$violated_inv" == "$expected_inv" ]]; then
            verdict="OK (NEG FAIL)"
            detail="violated $violated_inv (exact match)"
            PASS_COUNT=$((PASS_COUNT + 1))
        elif [[ "$rc" -ne 0 && -n "$violated_inv" ]]; then
            verdict="WRONG INVARIANT"
            detail="expected $expected_inv, got $violated_inv"
            FAIL_COUNT=$((FAIL_COUNT + 1))
            echo "=== WRONG INVARIANT LOG (expected $expected_inv, got $violated_inv): $cfg ===" >&2
            cat "$log_file" >&2
        elif [[ "$rc" -ne 0 ]]; then
            verdict="BAD NEG ERROR"
            detail="exit=$rc (no invariant violation; expected $expected_inv)"
            FAIL_COUNT=$((FAIL_COUNT + 1))
            echo "=== UNEXPECTED ERROR LOG (expected $expected_inv): $cfg ===" >&2
            cat "$log_file" >&2
        else
            verdict="UNEXPECTED PASS"
            detail="negative control did not fail (expected $expected_inv)"
            FAIL_COUNT=$((FAIL_COUNT + 1))
        fi
    else
        verdict="BAD MANIFEST"
        detail="invalid expectation '$expected'"
        FAIL_COUNT=$((FAIL_COUNT + 1))
    fi

    ROWS+=("$(printf '%-42s | %-36s | %-15s | %10s | %s' "$cfg" "$expected" "$verdict" "$distinct_states" "$detail")")
done

echo ""
echo "EasyTier TLA+ Formal Verification Suite (TLC)"
printf '%-42s | %-36s | %-15s | %10s | %s\n' "Config" "Expected" "Result" "States" "Details"
printf '%s\n' "-------------------------------------------+--------------------------------------+-----------------+------------+----------------------------------------------"
for row in "${ROWS[@]}"; do
    printf '%s\n' "$row"
done
printf '%s\n' "-------------------------------------------+--------------------------------------+-----------------+------------+----------------------------------------------"
echo "Summary: $PASS_COUNT/${#CASES[@]} checks matched expectations ($FAIL_COUNT unexpected)."

if [[ "$FAIL_COUNT" -ne 0 ]]; then
    exit 1
fi
