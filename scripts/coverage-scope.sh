#!/usr/bin/env bash
# Coverage scope (NFR-15, D-39): which files the 90 percent gate measures while crates are still being built.
#
#   coverage-scope.sh mode     --scope FILE
#   coverage-scope.sh packages --scope FILE
#   coverage-scope.sh check    --scope FILE [--json FILE] [--root DIR] [--threshold N]
#
# The scope file (docs/coverage-scope.yaml) has `mode: lanes|whole_crate` and `files:` (`[]` or a list of
# `- path:` / `lane:` entries). Anything else is exit 2. `check` passes when the AGGREGATE over all listed files
# reaches the threshold (sum covered * 100 >= threshold * sum total); a listed file that is missing from disk or
# from the llvm-cov JSON always fails. Exit codes: 0 pass, 1 coverage failure, 2 malformed scope or arguments.
# See crates/archtest/tests/nfr_15_coverage_scope.rs for the exact output format.
set -euo pipefail

die() { echo "coverage-scope: $*" >&2; exit 2; }

[ $# -ge 1 ] || die "usage: coverage-scope.sh mode|packages|check --scope FILE [...]"
cmd="$1"; shift
scope="" json="" root="" threshold=90
while [ $# -gt 0 ]; do
  case "$1" in
    --scope) [ $# -ge 2 ] || die "--scope needs a value"; scope="$2"; shift 2 ;;
    --json) [ $# -ge 2 ] || die "--json needs a value"; json="$2"; shift 2 ;;
    --root) [ $# -ge 2 ] || die "--root needs a value"; root="$2"; shift 2 ;;
    --threshold) [ $# -ge 2 ] || die "--threshold needs a value"; threshold="$2"; shift 2 ;;
    *) die "unknown argument: $1" ;;
  esac
done
[ -n "$scope" ] || die "--scope is required"
[ -r "$scope" ] && [ ! -d "$scope" ] || die "cannot read scope file: $scope"
case "$threshold" in ''|*[!0-9]*) die "--threshold must be a non-negative integer, got: $threshold" ;; esac

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Validate and normalise the scope: first line `MODE<TAB>m`, then `FILE<TAB>path<TAB>lane` per entry.
awk '
  function fail(msg) { print "coverage-scope: " FILENAME ": line " NR ": " msg > "/dev/stderr"; bad = 1; exit 2 }
  function clean(v) { sub(/[[:space:]]+#.*$/, "", v); sub(/^[[:space:]]+/, "", v); sub(/[[:space:]]+$/, "", v); gsub(/^["\047]|["\047]$/, "", v); return v }
  function close_entry() {
    if (in_entry) {
      if (path == "") fail("files entry lacks required key: path")
      if (lane == "") fail("files entry lacks required key: lane (" path ")")
      print "FILE\t" path "\t" lane
    }
    in_entry = 0; path = ""; lane = ""
  }
  function entry_key(k, v) {
    if (k == "path") { if (path != "") fail("duplicate key: path"); path = v }
    else if (k == "lane") { if (lane != "") fail("duplicate key: lane"); lane = v }
    else fail("unknown key in files entry: " k)
  }
  /^[[:space:]]*(#.*)?$/ { next }
  /^[^[:space:]-]/ {
    close_entry(); in_files = 0
    line = $0; k = line; sub(/:.*$/, "", k)
    if (index(line, ":") == 0) fail("malformed line: " line)
    v = line; sub(/^[^:]*:/, "", v); v = clean(v)
    if (k == "mode") {
      if (seen_mode) fail("duplicate key: mode"); seen_mode = 1
      if (v != "lanes" && v != "whole_crate") fail("unknown mode: " v)
      mode = v
    } else if (k == "files") {
      if (seen_files) fail("duplicate key: files"); seen_files = 1
      if (v == "[]" || v == "") in_files = (v == "")
      else fail("files must be [] or a list of entries, got: " v)
    } else fail("unknown top-level key: " k)
    next
  }
  in_files && /^[[:space:]]*-[[:space:]]+/ {
    close_entry(); in_entry = 1
    line = $0; sub(/^[[:space:]]*-[[:space:]]+/, "", line)
    if (index(line, ":") == 0) fail("malformed files entry: " $0)
    k = line; sub(/:.*$/, "", k); v = line; sub(/^[^:]*:/, "", v)
    entry_key(k, clean(v)); next
  }
  in_entry && /^[[:space:]]+[A-Za-z_]+:/ {
    line = $0; sub(/^[[:space:]]+/, "", line)
    k = line; sub(/:.*$/, "", k); v = line; sub(/^[^:]*:/, "", v)
    entry_key(k, clean(v)); next
  }
  { fail("malformed line: " $0) }
  END {
    if (bad) exit 2
    close_entry()
    if (!seen_mode) { print "coverage-scope: " FILENAME ": missing required key: mode" > "/dev/stderr"; exit 2 }
    if (!seen_files) { print "coverage-scope: " FILENAME ": missing required key: files" > "/dev/stderr"; exit 2 }
  }
' "$scope" > "$work/parsed.tmp" || exit 2
# MODE line first, then entries (awk prints entries as it goes; add the mode line in front).
mode_val="$(awk '/^[^[:space:]#-]/ && /^mode:/ { v = $0; sub(/^mode:[[:space:]]*/, "", v); sub(/[[:space:]]+#.*$/, "", v); gsub(/^["\047]|["\047]$/, "", v); sub(/[[:space:]]+$/, "", v); print v; exit }' "$scope")"
{ printf 'MODE\t%s\n' "$mode_val"; cat "$work/parsed.tmp"; } > "$work/parsed"

case "$cmd" in
  mode)
    cut -f2 "$work/parsed" | head -n 1
    ;;
  packages)
    {
      echo factorcheck-app
      echo factorcheck-domain
      while IFS=$'\t' read -r tag path _lane; do
        [ "$tag" = FILE ] || continue
        case "$path" in */src/*) ;; *) die "cannot determine the owning crate of $path (no /src/ component)" ;; esac
        d="${path%%/src/*}"; d="${d##*/}"
        if [ "$d" = factorcheck ]; then echo factorcheck; else echo "factorcheck-$d"; fi
      done < "$work/parsed"
    } | sort -u | sed 's/^/-p /' | paste -sd' ' -
    ;;
  check)
    [ "$(head -n 1 "$work/parsed" | cut -f2)" = lanes ] || die "check applies to mode: lanes only"
    if ! grep -q '^FILE' "$work/parsed"; then
      echo "coverage scope: no implemented files yet (D-39)"
      exit 0
    fi
    [ -n "$json" ] || die "--json is required when files is non-empty"
    [ -r "$json" ] || die "cannot read llvm-cov json: $json"
    [ -n "$root" ] || root="$(pwd -P)"
    root="${root%/}"
    # (filename, lines.count, lines.covered) per file entry: each "filename" is followed by its summary lines.
    grep -oE '"filename":"[^"]*"|"lines":\{"count":[0-9]+,"covered":[0-9]+' "$json" | awk -v root="$root/" '
      /^"filename"/ { f = $0; sub(/^"filename":"/, "", f); sub(/"$/, "", f); if (index(f, root) == 1) f = substr(f, length(root) + 1); cur = f; next }
      /^"lines"/ && cur != "" {
        c = $0; sub(/^.*"count":/, "", c); t = c; sub(/,.*$/, "", t)
        cv = $0; sub(/^.*"covered":/, "", cv)
        print cur "\t" t "\t" cv; cur = ""
      }
    ' > "$work/report"
    awk -F'\t' -v root="$root" -v thr="$threshold" -v reportf="$work/report" '
      BEGIN { while ((getline line < reportf) > 0) { split(line, a, "\t"); tot[a[1]] = a[2]; cov[a[1]] = a[3] } }
      $1 == "FILE" {
        n++; p = $2
        full = (p ~ /^\//) ? p : root "/" p
        if (system("test -e \"" full "\"") != 0) { print "NO-SUCH-FILE " p; bad = 1; next }
        key = (p ~ /^\//) ? p : p
        if (!(key in tot)) { print "MISSING-FROM-REPORT " p; bad = 1; next }
        t = tot[key] + 0; c = cov[key] + 0
        pct = (t == 0) ? 100 : c * 100 / t
        printf "COVERAGE %s %.1f%% (%d/%d)\n", p, pct, c, t
        st += t; sc += c
      }
      END {
        if (sc * 100 < thr * st) bad = 1
        printf "SUMMARY files=%d threshold=%d result=%s\n", n, thr, bad ? "FAIL" : "PASS"
        exit bad ? 1 : 0
      }
    ' "$work/parsed"
    ;;
  *) die "unknown subcommand: $cmd" ;;
esac
