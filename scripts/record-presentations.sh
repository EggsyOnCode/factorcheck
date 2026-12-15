#!/usr/bin/env bash
# Regenerates testdata/presentations (D-s4-l4wire-3).
#
# Every presentation the scenario replay needs is recorded ONCE with the real prover, the real notary and the
# mock portal while the process clock reads the instant of the scenario entry that uses it, so the session time
# inside the proof equals the scenario time and the real PresentationVerifier checks it against the replay's
# injected clock. Only this script needs libfaketime; replay does not.
#
# Usage: scripts/record-presentations.sh [outdir]   (default testdata/presentations)
# Needs: /usr/bin/faketime, cargo (toolchain 1.95.0).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="${1:-$root/testdata/presentations}"
faketime_bin="${FAKETIME_BIN:-/usr/bin/faketime}"
[ -x "$faketime_bin" ] || { echo "record-presentations: $faketime_bin not found" >&2; exit 1; }

export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-1.95.0}"
cargo build --quiet -p factorcheck-harness --bin record-presentations --manifest-path "$root/Cargo.toml"
target="${CARGO_TARGET_DIR:-$root/target}"
rec="$target/debug/record-presentations"

mkdir -p "$out"
if [ ! -f "$out/ca.pem" ]; then
  "$rec" init "$out"
fi

plan="$("$rec" plan "$root"/crates/harness/tests/scenarios/*.yaml)"

# Stale files of an earlier plan are removed so the directory holds exactly what replay needs.
find "$out" -maxdepth 1 -name 'page-*.json' -delete

while IFS=$'\t' read -r at ref po status amount paid; do
  [ -n "$at" ] || continue
  when="$(date -u -d "@$at" '+%Y-%m-%d %H:%M:%S')"
  # Frozen wall clock, real monotonic clock: the TLS stack keeps its timers while its certificate and
  # session-time checks read the scenario instant.
  TZ=UTC FAKETIME_DONT_FAKE_MONOTONIC=1 "$faketime_bin" -f "$when" \
    "$rec" record "$out" "$at" "$ref" "$po" "$status" "$amount" "$paid"
done <<<"$plan"
rm -rf "$out/normalization"
echo "recorded $(find "$out" -maxdepth 1 -name 'page-*.json' | wc -l) presentations in $out"
