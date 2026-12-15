#!/usr/bin/env bash
# Traceability gate (NFR-01, D-19, D-32): every spec ID in the SRS has a test whose name starts with it, or is
# listed in the deferred file with a reason and target stage.
#
#   scripts/trace.sh --srs FILE --tests FILE --deferred FILE [--ignored FILE] [--sol-tests FILE] [--report-only]
#
# See crates/archtest/tests/nfr_01_trace_script.rs for the exact input and output format.
set -euo pipefail

srs="" tests="" deferred="" ignored="" sol="" report_only=0
while [ $# -gt 0 ]; do
  case "$1" in
    --srs) srs="${2:?--srs needs a file}"; shift 2 ;;
    --tests) tests="${2:?--tests needs a file}"; shift 2 ;;
    --deferred) deferred="${2:?--deferred needs a file}"; shift 2 ;;
    --ignored) ignored="${2:?--ignored needs a file}"; shift 2 ;;
    --sol-tests) sol="${2:?--sol-tests needs a file}"; shift 2 ;;
    --report-only) report_only=1; shift ;;
    *) echo "trace.sh: unknown argument: $1" >&2; exit 2 ;;
  esac
done
for f in "$srs" "$tests" "$deferred"; do
  [ -n "$f" ] && [ -r "$f" ] && [ ! -d "$f" ] || { echo "trace.sh: --srs, --tests and --deferred must name existing files" >&2; exit 2; }
done
if [ -n "$ignored" ] && { [ ! -r "$ignored" ] || [ -d "$ignored" ]; }; then
  echo "trace.sh: --ignored file not found: $ignored" >&2
  exit 2
fi

if [ -n "$sol" ] && { [ ! -r "$sol" ] || [ -d "$sol" ]; }; then
  echo "trace.sh: --sol-tests file not found: $sol" >&2
  exit 2
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# SRS IDs in document order, defining positions only.
awk '
  /^#/ { in_golden = ($0 ~ /^### 9\.4 Golden scenarios/) ; next }
  match($0, /^\| *(FR-[A-Z]+-[0-9]+|NFR-[0-9]+) *\|/) {
    s = substr($0, RSTART, RLENGTH); gsub(/[| ]/, "", s); print s; next
  }
  match($0, /^- I[0-9]+\./) { s = substr($0, RSTART + 2, RLENGTH - 3); print s; next }
  in_golden && match($0, /^[0-9]+\. /) {
    n = substr($0, RSTART, RLENGTH - 2) + 0; printf "S%02d\n", n
  }
' "$srs" > "$work/ids"

# Test names: last `::` segment, without the trailing ": test".
norm() { sed -e 's/[[:space:]]*$//' -e 's/: test$//' -e 's/.*:://' -e '/^$/d' "$1" | sort -u; }
norm "$tests" > "$work/tests"
# Solidity names (FR-ANC-*, D-50): one per line, optionally indented, with `()`, or qualified as `C.name`, `C:name`
# or `path:C:name` (also `forge test --list` output). Only test_, testFuzz_ and testFail_ names count; the prefix is
# stripped before matching, the name is reported as written.
if [ -n "$sol" ]; then
  sed -e 's/[[:space:]]*$//' -e 's/^[[:space:]]*//' -e 's/(.*$//' -e 's/.*[:.]//' "$sol" |
    grep -E '^(test_|testFuzz_|testFail_)' | sort -u > "$work/sol" || true
fi
: >> "$work/sol"
if [ -n "$ignored" ]; then norm "$ignored" > "$work/ignored"; else : > "$work/ignored"; fi

# Deferred entries: id<TAB>reason-present<TAB>stage-present
awk '
  function flush() { if (id != "") print id "\t" (has_reason ? 1 : 0) "\t" (has_stage ? 1 : 0); id = ""; has_reason = 0; has_stage = 0 }
  /^[[:space:]]*-[[:space:]]*id:/ { flush(); v = $0; sub(/^[^:]*:[[:space:]]*/, "", v); gsub(/["'\''[:space:]]/, "", v); id = v; next }
  /^[[:space:]]*reason:/ { v = $0; sub(/^[^:]*:[[:space:]]*/, "", v); gsub(/^["'\'']|["'\'']$/, "", v); if (v != "") has_reason = 1; next }
  /^[[:space:]]*target_stage:/ { v = $0; sub(/^[^:]*:[[:space:]]*/, "", v); gsub(/["'\''[:space:]]/, "", v); if (v != "") { has_stage = 1; print "STAGE\t" id "\t" v } ; next }
  END { flush() }
' "$deferred" > "$work/deferred_raw"
grep -v '^STAGE' "$work/deferred_raw" > "$work/deferred" || true
grep '^STAGE' "$work/deferred_raw" | cut -f2,3 > "$work/stages" || true

prefix() { printf '%s_' "$1" | tr 'A-Z' 'a-z' | tr '-' '_'; }

covered=0 deferred_n=0 missing=0 ignored_unlisted=0 bad=0
out="$work/out"; : > "$out"

while IFS= read -r id; do
  p="$(prefix "$id")"
  first="$(awk -v p="$p" 'index($0, p) == 1 { print; exit }' "$work/tests")"
  if [ -z "$first" ]; then
    first="$(awk -v p="$p" '{ n = $0; sub(/^(testFuzz_|testFail_|test_)/, "", n); if (index(n, p) == 1) { print; exit } }' "$work/sol")"
  fi
  if [ -n "$first" ]; then
    echo "COVERED $id $first" >> "$out"; covered=$((covered + 1)); continue
  fi
  if awk -F'\t' -v id="$id" '$1 == id && $2 == 1 && $3 == 1 { f = 1 } END { exit !f }' "$work/deferred"; then
    stage="$(awk -F'\t' -v id="$id" '$1 == id { print $2; exit }' "$work/stages")"
    echo "DEFERRED $id target_stage=$stage" >> "$out"; deferred_n=$((deferred_n + 1)); continue
  fi
  echo "MISSING $id" >> "$out"; missing=$((missing + 1))
done < "$work/ids"

# Ignored tests must lead with a deferred ID.
while IFS= read -r t; do
  listed=0
  while IFS=$'\t' read -r did _ _; do
    case "$t" in "$(prefix "$did")"*) listed=1 ;; esac
  done < "$work/deferred"
  if [ "$listed" -eq 0 ]; then
    echo "IGNORED-UNLISTED $t" >> "$out"; ignored_unlisted=$((ignored_unlisted + 1))
  fi
done < "$work/ignored"

# Deferred entries: unknown IDs and missing fields.
while IFS=$'\t' read -r did has_reason has_stage; do
  if ! grep -qxF "$did" "$work/ids"; then
    echo "UNKNOWN-DEFERRED $did" >> "$out"; bad=1
  fi
  if [ "$has_reason" != 1 ]; then echo "MALFORMED-DEFERRED $did reason" >> "$out"; bad=1; fi
  if [ "$has_stage" != 1 ]; then echo "MALFORMED-DEFERRED $did target_stage" >> "$out"; bad=1; fi
done < "$work/deferred"

cat "$out"
echo "SUMMARY covered=$covered deferred=$deferred_n missing=$missing ignored_unlisted=$ignored_unlisted"

if [ "$bad" -ne 0 ] || [ "$ignored_unlisted" -ne 0 ]; then exit 1; fi
if [ "$missing" -ne 0 ] && [ "$report_only" -eq 0 ]; then exit 1; fi
exit 0
