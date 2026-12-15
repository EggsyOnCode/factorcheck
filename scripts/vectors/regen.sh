#!/bin/sh
# Regenerate testdata/vectors/*.json. Requires python3 and curl (or RFC9497_TXT=<path>).
# The RFC text is untrusted input: fetched into a fresh temp dir, never committed.
set -eu
root=$(cd "$(dirname "$0")/../.." && pwd)
out="$root/testdata/vectors"
mkdir -p "$out"
dl=$(mktemp -d)
trap 'rm -rf "$dl"' EXIT
if [ -n "${RFC9497_TXT:-}" ]; then cp "$RFC9497_TXT" "$dl/rfc9497.txt"
else curl -fsS -m 60 -o "$dl/rfc9497.txt" https://www.rfc-editor.org/rfc/rfc9497.txt; fi
echo "rfc9497.txt sha256: $(sha256sum "$dl/rfc9497.txt" | cut -d' ' -f1)"
python3 -I "$root/scripts/vectors/voprf_extract.py" "$dl/rfc9497.txt" "$out/voprf_ristretto255_sha512.json"
python3 -I "$root/scripts/vectors/merkle_gen.py" "$out/merkle_rfc9162.json"
python3 -I "$root/scripts/vectors/key_leaf_gen.py" "$out/invoice_key.json" "$out/leaf_signature.json"
