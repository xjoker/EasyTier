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

# Format: "Module:Config:Expected(pass|fail)"
CASES=(
    "SlotsHead:SlotsHead_pass.cfg:pass"
    "SlotsHead:SlotsHead_neg_eager.cfg:fail"
    "SlotsHead:SlotsHead_neg_noraii.cfg:fail"
    "PublicationHead:PublicationHead_pass.cfg:pass"
    "PublicationHead:PublicationHead_neg_livefirst.cfg:fail"
    "HandshakePolicy:HandshakePolicy_pass.cfg:pass"
    "HandshakePolicy:HandshakePolicy_neg_downgrade.cfg:fail"
    "CrossConnector:CrossConnector_pass.cfg:pass"
    "CrossConnector:CrossConnector_neg_independent.cfg:fail"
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

    if [[ "$expected" == "pass" ]]; then
        if [[ "$rc" -eq 0 ]]; then
            verdict="OK (PASS)"
            detail="all invariants hold"
            PASS_COUNT=$((PASS_COUNT + 1))
        else
            verdict="UNEXPECTED FAIL"
            detail="${violated_inv:+violated $violated_inv}"
            detail="${detail:-exit=$rc}"
            FAIL_COUNT=$((FAIL_COUNT + 1))
            echo "=== FAILURE LOG: $cfg ===" >&2
            cat "$log_file" >&2
        fi
    else
        if [[ "$rc" -ne 0 && -n "$violated_inv" ]]; then
            verdict="OK (NEG FAIL)"
            detail="violated $violated_inv"
            PASS_COUNT=$((PASS_COUNT + 1))
        elif [[ "$rc" -ne 0 ]]; then
            verdict="BAD NEG ERROR"
            detail="exit=$rc (no invariant violation)"
            FAIL_COUNT=$((FAIL_COUNT + 1))
            echo "=== UNEXPECTED ERROR LOG (expected invariant violation): $cfg ===" >&2
            cat "$log_file" >&2
        else
            verdict="UNEXPECTED PASS"
            detail="negative control did not fail!"
            FAIL_COUNT=$((FAIL_COUNT + 1))
        fi
    fi

    ROWS+=("$(printf '%-36s | %-8s | %-15s | %10s | %s' "$cfg" "$expected" "$verdict" "$distinct_states" "$detail")")
done

echo ""
echo "EasyTier TLA+ Formal Verification Suite (TLC)"
printf '%-36s | %-8s | %-15s | %10s | %s\n' "Config" "Expected" "Result" "States" "Details"
printf '%s\n' "-------------------------------------+----------+-----------------+------------+----------------------------------------"
for row in "${ROWS[@]}"; do
    printf '%s\n' "$row"
done
printf '%s\n' "-------------------------------------+----------+-----------------+------------+----------------------------------------"
echo "Summary: $PASS_COUNT/${#CASES[@]} checks matched expectations ($FAIL_COUNT unexpected)."

if [[ "$FAIL_COUNT" -ne 0 ]]; then
    exit 1
fi
