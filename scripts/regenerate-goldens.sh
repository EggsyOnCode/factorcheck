#!/usr/bin/env bash
# Regenerates the golden reports of SRS 9.4 (testdata/scenarios/golden/*.report.json) from the real replay.
#
# Goldens are the reviewed expectation of the scenarios, never a by-product of a test run, so this script does
# nothing unless it is called with --confirm. After running it, review `git diff testdata/scenarios/golden` and
# record every changed value with its spec reason in docs/golden-review.md.
#
# Usage: scripts/regenerate-goldens.sh --confirm
# Needs: cargo (toolchain 1.95.0). New presentations for changed scenarios: scripts/record-presentations.sh.
set -euo pipefail

if [ "${1:-}" != "--confirm" ]; then
  echo "regenerate-goldens: refusing to rewrite the goldens without --confirm" >&2
  exit 2
fi

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export RUSTUP_TOOLCHAIN="${RUSTUP_TOOLCHAIN:-1.95.0}"
export FACTORCHECK_UPDATE_GOLDEN=1
cd "$root"
cargo test -p factorcheck-harness --test harness -- golden_and_two_runs_byte_identical s11_enumeration_attempt_golden_matches
echo "regenerate-goldens: rewrote testdata/scenarios/golden; review the diff before committing"
