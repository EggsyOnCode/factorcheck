#!/usr/bin/env bash
# make certs (D-15): local test CA plus a server certificate valid for the mock portal names, written to a
# git-ignored directory. Nothing outside CERTS_DIR is touched; hostnames work through client-side SNI.
# Env: GEN_CERTS_BIN (generator program; default: build and run the gen-certs binary), CERTS_DIR (default target/certs).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="${CERTS_DIR:-$root/target/certs}"

if [ -n "${GEN_CERTS_BIN:-}" ]; then
  "$GEN_CERTS_BIN" --out "$out"
else
  (cd "$root" && cargo run -q -p factorcheck-mock-portal --bin gen-certs -- --out "$out")
fi

for f in ca.pem server.pem server.key; do
  [ -s "$out/$f" ] || { echo "certs: $out/$f was not written" >&2; exit 1; }
done
echo "certs: wrote ca.pem, server.pem, server.key to $out"
