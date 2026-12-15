//! NFR-15 (D-23) quality gates and the plan's Make targets; NFR-02 determinism gate wiring.
//!
//! Expected deliverables: `Makefile` with targets ci, trace, trace-strict, determinism, bench, certs, anvil
//! (all must at least resolve under `make -n`). `make ci` recipe runs, in order: cargo fmt --check, cargo clippy
//! with -D warnings, cargo deny check, cargo test (workspace; no skipped tests), cargo llvm-cov with a 90 line
//! threshold on the domain and app packages only, forge test (in contracts/), the archtest package, and the
//! trace check. `.github/workflows/ci.yml` calls `make ci`. `deny.toml` has [licenses] allow list (D-23),
//! [advisories] and [bans]. `contracts/foundry.toml` pins an exact solc version (D-15).
//! `make determinism` runs `cargo test -p factorcheck-testkit --test nfr_02_determinism_gate`.
mod common;
use common::*;
use std::fs;

fn read(rel: &str) -> String {
    fs::read_to_string(workspace_root().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn dry(target: &str) -> String {
    let (ok, out) = run("make", &["-n", target]);
    assert!(ok, "make -n {target} failed:\n{out}");
    out
}

#[test]
fn nfr_15_all_plan_make_targets_exist() {
    for t in [
        "ci",
        "trace",
        "trace-strict",
        "determinism",
        "bench",
        "certs",
        "anvil",
    ] {
        dry(t);
    }
}

#[test]
fn nfr_15_make_ci_runs_fmt_clippy_deny_tests_coverage_forge_archtest() {
    let out = dry("ci");
    for needle in [
        "cargo fmt",
        "--check",
        "cargo clippy",
        "-D warnings",
        "cargo deny",
        "cargo test",
        "llvm-cov",
        "forge test",
        "factorcheck-archtest",
    ] {
        assert!(
            out.contains(needle),
            "make ci does not run `{needle}`:\n{out}"
        );
    }
}

#[test]
fn nfr_15_make_ci_whole_crate_coverage_gate_is_90_percent_on_domain_and_app_only() {
    let out = dry("ci");
    let line = out
        .lines()
        .find(|l| l.contains("llvm-cov") && l.contains("--fail-under-lines"))
        .expect("llvm-cov --fail-under-lines line (whole_crate mode, D-39)");
    assert!(line.contains("90"), "{line}");
    assert!(
        line.contains("factorcheck-domain") && line.contains("factorcheck-app"),
        "{line}"
    );
    for other in [
        "factorcheck-clock",
        "factorcheck-config",
        "factorcheck-ports",
        "--workspace",
    ] {
        assert!(
            !line.contains(other),
            "coverage gate must cover domain and app only, found {other}: {line}"
        );
    }
}

#[test]
fn nfr_15_make_ci_does_not_skip_or_filter_tests() {
    let out = dry("ci");
    for bad in ["--skip", "--ignored", "-- --ignored", "|| true"] {
        assert!(
            !out.contains(bad),
            "make ci must not contain `{bad}`:\n{out}"
        );
    }
}

#[test]
fn nfr_15_deny_toml_defines_licenses_advisories_and_bans() {
    let d = read("deny.toml");
    for section in ["[licenses]", "[advisories]", "[bans]"] {
        assert!(d.contains(section), "deny.toml lacks {section}");
    }
    let lic = d.split("[licenses]").nth(1).unwrap();
    assert!(lic.contains("allow"), "licence allow list missing");
    assert!(lic.contains("MIT") && lic.contains("Apache-2.0"), "{lic}");
}

#[test]
fn nfr_15_ci_workflow_runs_make_ci() {
    let w = read(".github/workflows/ci.yml");
    assert!(w.contains("make ci"), "{w}");
}

#[test]
fn nfr_15_foundry_project_pins_solc() {
    let f = read("contracts/foundry.toml");
    let line = f
        .lines()
        .find(|l| l.trim_start().starts_with("solc"))
        .expect("solc key");
    let v = line.split('=').nth(1).unwrap().trim().trim_matches('"');
    assert!(
        v.starts_with("0.8.") && v.split('.').count() == 3,
        "solc must be pinned exactly, got {v:?}"
    );
    assert!(!f.contains("auto_detect_solc = true"));
}

#[test]
fn nfr_15_stage0_docs_exist() {
    assert!(read("docs/trust-assumptions.md").trim().len() > 20);
    assert!(read("docs/trace-deferred.yaml").contains("deferred:"));
}

// ---- NFR-02: the determinism gate exists and is explicit about being empty at Stage 0 -------------

#[test]
fn nfr_02_make_determinism_runs_the_determinism_gate_test() {
    let out = dry("determinism");
    assert!(out.contains("nfr_02_determinism_gate"), "{out}");
}

// ---- NFR-15 / D-23: the coverage step must never be skipped silently (pipefail + `grep -q` SIGPIPE bug) ----
//
// The real Makefile is copied into a sandbox with fixture domain/app sources and a fake `cargo` first on PATH.
// The fake records its arguments in `cargo.log`, exits 1 for `llvm-cov` and 0 for everything else. `make ci`
// is run to completion in the sandbox; only the recorded calls and the printed messages are asserted, so the
// test does not depend on how the later steps (forge, archtest, trace) behave in the sandbox.

struct Sandbox {
    dir: std::path::PathBuf,
}

const WHOLE_CRATE: &str = "mode: whole_crate\nfiles: []\n";

impl Sandbox {
    /// `scope` is the content of docs/coverage-scope.yaml (D-39); `llvm_json`, when given, is what the fake
    /// `cargo llvm-cov ... --output-path P` writes to P (it may refer to the sandbox as `@ROOT@`).
    fn new(tag: &str, domain_src: &str, scope: &str, llvm_json: Option<&str>) -> Sandbox {
        let dir = scratch_dir(&format!("covgate-{tag}"))
            .canonicalize()
            .unwrap();
        fs::copy(workspace_root().join("Makefile"), dir.join("Makefile")).unwrap();
        for d in [
            "crates/domain/src",
            "crates/app/src",
            "contracts/test",
            "bin",
            "scripts",
            "docs",
        ] {
            fs::create_dir_all(dir.join(d)).unwrap();
        }
        // the scope script is the thing under test's collaborator: copy it when it exists
        let script = workspace_root().join("scripts/coverage-scope.sh");
        if script.exists() {
            fs::copy(&script, dir.join("scripts/coverage-scope.sh")).unwrap();
        }
        fs::write(dir.join("docs/coverage-scope.yaml"), scope).unwrap();
        fs::write(dir.join("crates/domain/src/lib.rs"), domain_src).unwrap();
        fs::write(dir.join("crates/app/src/lib.rs"), "").unwrap();
        if let Some(j) = llvm_json {
            fs::write(
                dir.join("llvm.json"),
                j.replace("@ROOT@", dir.to_str().unwrap()),
            )
            .unwrap();
        }
        fs::create_dir_all(dir.join("fakebin")).unwrap();
        let fake = dir.join("fakebin/cargo");
        // fake cargo: records args; `llvm-cov ... --output-path P` writes the fixture JSON to P and succeeds;
        // `llvm-cov ... --fail-under-lines` fails (stands for coverage under threshold); anything else succeeds.
        fs::write(
            &fake,
            r#"#!/bin/sh
echo "$@" >> "$FAKE_CARGO_LOG"
case "$*" in
  *llvm-cov*--output-path*)
    prev=""
    for a in "$@"; do
      if [ "$prev" = "--output-path" ]; then mkdir -p "$(dirname "$a")"; cp "$FAKE_LLVM_JSON" "$a"; fi
      prev="$a"
    done
    exit 0 ;;
  *llvm-cov*--fail-under-lines*) exit 1 ;;
esac
exit 0
"#,
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).unwrap();
        Sandbox { dir }
    }

    /// Runs `make ci`; returns (exit_ok, make output, recorded cargo invocations).
    fn make_ci(&self) -> (bool, String, String) {
        let log = self.dir.join("cargo.log");
        let path = format!(
            "{}:{}",
            self.dir.join("fakebin").display(),
            std::env::var("PATH").unwrap()
        );
        let out = std::process::Command::new("make")
            .arg("ci")
            .current_dir(&self.dir)
            .env("PATH", path)
            .env("FAKE_CARGO_LOG", &log)
            .env("FAKE_LLVM_JSON", self.dir.join("llvm.json"))
            .output()
            .expect("run make");
        let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&out.stderr));
        (
            out.status.success(),
            text,
            fs::read_to_string(&log).unwrap_or_default(),
        )
    }
}

#[test]
fn nfr_15_whole_crate_coverage_gate_runs_llvm_cov_when_domain_contains_code() {
    // ~250 KB of real code lines: far above the pipe buffer, so an early-exiting `grep -q` is guaranteed to
    // make `cat` die of SIGPIPE under `set -o pipefail`.
    let mut src = String::from("// fixture domain crate\n");
    for i in 0..10_000 {
        src.push_str(&format!("pub const FIXTURE_{i:05}: u32 = {i};\n"));
    }
    let sb = Sandbox::new("code", &src, WHOLE_CRATE, None);
    let (ok, out, log) = sb.make_ci();
    assert!(
        log.lines().any(|l| l.contains("llvm-cov") && l.contains("--fail-under-lines 90")),
        "coverage gate was skipped although crates/domain holds code (cargo calls: {log:?}); make output:\n{out}"
    );
    assert!(
        !ok,
        "fake llvm-cov exits 1, so `make ci` must fail, but it exited 0:\n{out}"
    );
    assert!(
        !out.contains("no code yet"),
        "must not claim the crates are empty:\n{out}"
    );
}

#[test]
fn nfr_15_whole_crate_coverage_gate_says_so_and_passes_when_domain_and_app_hold_only_comments() {
    let sb = Sandbox::new(
        "empty",
        "// only comments\n\n   // and blank lines\n\n",
        WHOLE_CRATE,
        None,
    );
    let (_ok, out, log) = sb.make_ci();
    assert!(
        out.contains("no code yet"),
        "explicit no-code message missing:\n{out}"
    );
    assert!(
        !log.contains("llvm-cov"),
        "llvm-cov must not run on code-free crates: {log:?}"
    );
}

// ---- D-39: coverage scope mechanism wired into `make ci` --------------------------------------------------
//
// docs/coverage-scope.yaml: `mode: lanes | whole_crate`, `files: [{path, lane}]`. `make ci` reads it through
// scripts/coverage-scope.sh (CLI in nfr_15_coverage_scope.rs). Observable contract in the sandbox:
//   * lanes, no files: prints "coverage scope: no implemented files yet (D-39)"; no llvm-cov call; ci continues
//   * lanes, files: `cargo llvm-cov -p factorcheck-domain -p factorcheck-app [-p <crate of each listed file>]
//     ... --json --output-path <P>` (no --fail-under-lines), then scripts/coverage-scope.sh check on that JSON;
//     a failing check stops `make ci` before the next step
//   * whole_crate: the old `--fail-under-lines 90` command (tests above)
// "ci continued" is detected by the forge step's message, which the next recipe line prints in the sandbox.

const CONTINUED: &str = "forge test: contracts/test has no Solidity tests yet";

fn lanes(files: &[&str]) -> String {
    if files.is_empty() {
        return "mode: lanes\nfiles: []\n".to_string();
    }
    let mut s = String::from("mode: lanes\nfiles:\n");
    for f in files {
        s.push_str(&format!("  - path: {f}\n    lane: L1a\n"));
    }
    s
}

fn sandbox_with_files(
    tag: &str,
    scope: &str,
    report: &[(&str, u32, u32)],
    existing: &[&str],
) -> Sandbox {
    let sb = Sandbox::new(tag, "pub const X: u32 = 1;\n", scope, Some("@placeholder@"));
    for f in existing {
        let p = sb.dir.join(f);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, "pub const Y: u32 = 1;\n").unwrap();
    }
    fs::write(
        sb.dir.join("llvm.json"),
        llvm_json(sb.dir.to_str().unwrap(), report),
    )
    .unwrap();
    sb
}

#[test]
fn nfr_15_make_ci_reads_the_coverage_scope_file_through_the_scope_script() {
    let out = dry("ci");
    assert!(out.contains("scripts/coverage-scope.sh"), "{out}");
    assert!(out.contains("docs/coverage-scope.yaml"), "{out}");
}

#[test]
fn nfr_15_committed_coverage_scope_file_is_valid_and_lists_existing_files() {
    let root = workspace_root();
    let (ok, out) = run(
        "bash",
        &[
            "scripts/coverage-scope.sh",
            "mode",
            "--scope",
            "docs/coverage-scope.yaml",
        ],
    );
    assert!(ok, "{out}");
    assert!(matches!(out.trim(), "lanes" | "whole_crate"), "{out}");
    let text = fs::read_to_string(root.join("docs/coverage-scope.yaml")).unwrap();
    for l in text.lines() {
        if let Some(p) = l.trim().strip_prefix("- path:") {
            assert!(root.join(p.trim()).exists(), "listed file missing: {p}");
        }
    }
}

#[test]
fn nfr_15_lanes_mode_with_no_files_says_so_skips_llvm_cov_and_continues() {
    let sb = Sandbox::new("lanes-empty", "pub const X: u32 = 1;\n", &lanes(&[]), None);
    let (_ok, out, log) = sb.make_ci();
    assert!(
        out.contains("coverage scope: no implemented files yet (D-39)"),
        "{out}"
    );
    assert!(!log.contains("llvm-cov"), "{log:?}");
    assert!(out.contains(CONTINUED), "ci must continue:\n{out}");
}

#[test]
fn nfr_15_lanes_mode_with_files_measures_exactly_those_files_and_passes_at_or_above_90() {
    let f = "crates/domain/src/money.rs";
    let sb = sandbox_with_files("lanes-pass", &lanes(&[f]), &[(f, 95, 100)], &[f]);
    let (_ok, out, log) = sb.make_ci();
    let l = log
        .lines()
        .find(|l| l.contains("llvm-cov"))
        .unwrap_or_else(|| panic!("llvm-cov not run: {log:?}\n{out}"));
    assert!(l.contains("--json") && l.contains("--output-path"), "{l}");
    assert!(
        l.contains("-p factorcheck-domain") && l.contains("-p factorcheck-app"),
        "{l}"
    );
    assert!(
        !l.contains("--fail-under-lines"),
        "lanes mode computes the figure itself: {l}"
    );
    assert!(
        out.contains("crates/domain/src/money.rs") && out.contains("95.0%"),
        "{out}"
    );
    assert!(
        out.contains(CONTINUED),
        "passing scope must let ci continue:\n{out}"
    );
}

#[test]
fn nfr_15_lanes_mode_measures_the_crate_that_owns_a_listed_file() {
    let f = "crates/adapters/clock/src/lib.rs";
    let sb = sandbox_with_files("lanes-owner", &lanes(&[f]), &[(f, 10, 10)], &[f]);
    let (_ok, out, log) = sb.make_ci();
    let l = log
        .lines()
        .find(|l| l.contains("llvm-cov"))
        .unwrap_or_else(|| panic!("{log:?}\n{out}"));
    assert!(l.contains("-p factorcheck-clock"), "{l}");
    assert!(
        l.contains("-p factorcheck-domain") && l.contains("-p factorcheck-app"),
        "{l}"
    );
}

#[test]
fn nfr_15_lanes_mode_fails_ci_when_a_listed_file_is_under_90() {
    let f = "crates/domain/src/money.rs";
    let sb = sandbox_with_files("lanes-fail", &lanes(&[f]), &[(f, 89, 100)], &[f]);
    let (ok, out, log) = sb.make_ci();
    assert!(log.contains("llvm-cov"), "{log:?}");
    assert!(!ok, "{out}");
    assert!(
        out.contains("89.0%"),
        "per-file figure must be printed:\n{out}"
    );
    assert!(
        !out.contains(CONTINUED),
        "ci must stop at the coverage step:\n{out}"
    );
}

#[test]
fn nfr_15_lanes_mode_fails_ci_when_a_listed_path_does_not_exist() {
    let f = "crates/domain/src/ghost.rs";
    let sb = sandbox_with_files("lanes-ghost", &lanes(&[f]), &[(f, 10, 10)], &[]);
    let (ok, out, _log) = sb.make_ci();
    assert!(!ok, "{out}");
    assert!(out.contains("ghost.rs"), "{out}");
    assert!(!out.contains(CONTINUED), "{out}");
}

#[test]
fn nfr_15_unknown_scope_mode_or_key_fails_ci_before_anything_is_measured() {
    for (tag, scope) in [
        ("badmode", "mode: sometimes\nfiles: []\n"),
        ("badkey", "mode: lanes\nfiles: []\nthreshold: 10\n"),
    ] {
        let sb = Sandbox::new(tag, "pub const X: u32 = 1;\n", scope, None);
        let (ok, out, log) = sb.make_ci();
        assert!(!ok, "{tag}:\n{out}");
        assert!(!log.contains("llvm-cov"), "{tag}: {log:?}");
        assert!(!out.contains(CONTINUED), "{tag}:\n{out}");
    }
}
