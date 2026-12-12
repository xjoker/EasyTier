#!/usr/bin/env bash
set -euo pipefail

BASE_REF="${1:-main}"
REPO_ROOT="$(git rev-parse --show-toplevel)"
cd "$REPO_ROOT"

if ! git rev-parse --verify "${BASE_REF}^{commit}" >/dev/null 2>&1; then
  echo "ERROR: base ref '${BASE_REF}' does not exist." >&2
  exit 1
fi

echo "============================================================"
echo " EasyTier Fork Upstream-Sync Audit (${BASE_REF}..HEAD)"
echo "============================================================"
echo

FORK_ONLY_FILES=()
UPSTREAM_MOD_FILES=()

while IFS=$'\t' read -r status path1 path2; do
  [[ -z "${status:-}" ]] && continue
  case "$status" in
    A)
      FORK_ONLY_FILES+=("$path1")
      ;;
    R*)
      UPSTREAM_MOD_FILES+=("$path2")
      ;;
    *)
      UPSTREAM_MOD_FILES+=("$path1")
      ;;
  esac
done < <(git diff --name-status "${BASE_REF}..HEAD")

echo "1) Fork-only added files (${#FORK_ONLY_FILES[@]}):"
if [[ ${#FORK_ONLY_FILES[@]} -eq 0 ]]; then
  echo "   (none)"
else
  for f in "${FORK_ONLY_FILES[@]}"; do
    echo "   + $f"
  done
fi
echo

echo "2) Modified upstream files (${#UPSTREAM_MOD_FILES[@]}):"
if [[ ${#UPSTREAM_MOD_FILES[@]} -eq 0 ]]; then
  echo "   (none)"
  echo "   Total upstream line delta: +0 / -0 (0 net)"
else
  git diff --stat "${BASE_REF}..HEAD" -- "${UPSTREAM_MOD_FILES[@]}"
  read -r ADDED DELETED < <(
    git diff --numstat "${BASE_REF}..HEAD" -- "${UPSTREAM_MOD_FILES[@]}" | awk '
      $1 ~ /^[0-9]+$/ { a += $1 }
      $2 ~ /^[0-9]+$/ { d += $2 }
      END { printf "%d %d\n", a+0, d+0 }
    '
  )
  echo "   Total upstream line delta: +${ADDED} / -${DELETED} ($((ADDED + DELETED)) total changed lines)"
fi
echo

FAILURES=0

echo "3) Checking Proto3 field numbers in easytier-proto/proto/ (must be >= 100)..."
PROTO_VIOLATIONS="$(
  python3 - "$BASE_REF" <<'PY'
import re
import subprocess
import sys

base_ref = sys.argv[1]
diff = subprocess.check_output(
    ["git", "diff", "-U0", f"{base_ref}..HEAD", "--", "easytier-proto/proto/"],
    text=True,
)

# Match added proto field declarations: [optional|repeated] <type> <name> = <number>
field_re = re.compile(
    r"^\+\s*(?:(?:optional|repeated)\s+)?"
    r"(?:map<[^>]+>|[A-Za-z_][A-Za-z0-9_.]*)\s+"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\d+)\b"
)

cur_file = "<unknown>"
in_enum = False
violations = []

for line in diff.splitlines():
    if line.startswith("+++ b/"):
        cur_file = line[6:]
        in_enum = False
        continue
    if line.startswith("@@"):
        # Check hunk context header for enum vs message
        in_enum = "enum " in line and "message " not in line
        continue
    if not line.startswith("+") or line.startswith("+++"):
        continue
    stripped = line[1:].strip()
    if not stripped or stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*"):
        continue
    if stripped.startswith("enum "):
        in_enum = True
        continue
    if stripped.startswith("message "):
        in_enum = False
        continue
    if in_enum:
        continue
    m = field_re.match(line)
    if m:
        name, num = m.group(1), int(m.group(2))
        if num < 100:
            violations.append(f"{cur_file}: added field '{name} = {num}' (< 100)")

for v in violations:
    print(v)
PY
)"
if [[ -n "$PROTO_VIOLATIONS" ]]; then
  echo "   FAIL: Proto3 field number violations detected:" >&2
  echo "$PROTO_VIOLATIONS" | sed 's/^/     - /' >&2
  FAILURES=$((FAILURES + 1))
else
  echo "   PASS: All added Proto3 field numbers are >= 100."
fi
echo

echo "4) Checking PacketType enum variants in easytier-core/src/packet/mod.rs (must be < 64)..."
PACKET_VIOLATIONS="$(
  python3 - "$BASE_REF" <<'PY'
import re
import subprocess
import sys

base_ref = sys.argv[1]
diff = subprocess.check_output(
    ["git", "diff", "-U3", f"{base_ref}..HEAD", "--", "easytier-core/src/packet/mod.rs"],
    text=True,
)

# Parse HEAD file to locate exact line range of `pub enum PacketType { ... }`
with open("easytier-core/src/packet/mod.rs", "r", encoding="utf-8") as fh:
    lines = fh.readlines()

enum_start = None
enum_end = None
brace_depth = 0
for idx, line in enumerate(lines, start=1):
    if enum_start is None:
        if re.search(r"\bpub\s+enum\s+PacketType\b", line):
            enum_start = idx
            brace_depth = line.count("{") - line.count("}")
    else:
        brace_depth += line.count("{") - line.count("}")
        if brace_depth <= 0:
            enum_end = idx
            break

if enum_start is None or enum_end is None:
    print("Could not locate `pub enum PacketType` in easytier-core/src/packet/mod.rs")
    sys.exit(0)

# Collect added line numbers in HEAD from unified diff
hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
variant_re = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\d+)\s*,?")

new_lineno = 0
violations = []
for raw in diff.splitlines():
    hm = hunk_re.match(raw)
    if hm:
        new_lineno = int(hm.group(1))
        continue
    if raw.startswith("+++") or raw.startswith("---"):
        continue
    if raw.startswith("+"):
        if enum_start <= new_lineno <= enum_end:
            body = raw[1:]
            stripped = body.strip()
            if stripped and not stripped.startswith("//"):
                vm = variant_re.match(body)
                if vm:
                    vname, vnum = vm.group(1), int(vm.group(2))
                    if vnum >= 64:
                        violations.append(
                            f"easytier-core/src/packet/mod.rs:{new_lineno}: "
                            f"PacketType::{vname} = {vnum} (>= 64)"
                        )
        new_lineno += 1
    elif raw.startswith(" "):
        new_lineno += 1

for v in violations:
    print(v)
PY
)"
if [[ -n "$PACKET_VIOLATIONS" ]]; then
  echo "   FAIL: PacketType enum variant violations detected:" >&2
  echo "$PACKET_VIOLATIONS" | sed 's/^/     - /' >&2
  FAILURES=$((FAILURES + 1))
else
  echo "   PASS: All added PacketType enum variants are < 64."
fi
echo

echo "5) Checking ml-kem in easytier-core/Cargo.toml (must have default-features = false)..."
MLKEM_VIOLATIONS="$(
  python3 - <<'PY'
import re

with open("easytier-core/Cargo.toml", "r", encoding="utf-8") as fh:
    content = fh.read()

matches = [
    line.strip()
    for line in content.splitlines()
    if re.match(r"^\s*ml-kem\s*=", line)
]

if not matches:
    print("ml-kem dependency not found in easytier-core/Cargo.toml")
else:
    for line in matches:
        if not re.search(r"default-features\s*=\s*false", line):
            print(f"ml-kem missing 'default-features = false': {line}")
PY
)"
if [[ -n "$MLKEM_VIOLATIONS" ]]; then
  echo "   FAIL: ml-kem Cargo.toml invariant violated:" >&2
  echo "$MLKEM_VIOLATIONS" | sed 's/^/     - /' >&2
  FAILURES=$((FAILURES + 1))
else
  echo "   PASS: ml-kem has default-features = false (no getrandom 0.4)."
fi
echo

if [[ $FAILURES -gt 0 ]]; then
  echo "RESULT: FAILED (${FAILURES} invariant violation(s))." >&2
  exit 1
fi

echo "RESULT: ALL UPSTREAM-SYNC INVARIANTS PASSED."
