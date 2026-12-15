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
