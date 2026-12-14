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
fn nfr_15_make_ci_coverage_gate_is_90_percent_on_domain_and_app_only() {
    let out = dry("ci");
    let line = out
        .lines()
        .find(|l| l.contains("llvm-cov"))
        .expect("llvm-cov line");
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
