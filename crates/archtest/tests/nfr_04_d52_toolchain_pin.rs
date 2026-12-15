//! NFR-04 / NFR-15 (D-52, amends D-35): the toolchain is pinned to exact stable 1.95.x, the workspace MSRV
//! agrees, CI uses the same version, and the D-50 guard still holds (stable only, nightly rejected).
mod common;
use common::*;
use std::fs;

fn read(rel: &str) -> String {
    fs::read_to_string(workspace_root().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn toml_str(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let rest = l
            .trim()
            .strip_prefix(key)?
            .trim_start()
            .strip_prefix('=')?
            .trim();
        Some(rest.trim_matches('"').to_string())
    })
}

fn channel() -> String {
    toml_str(&read("rust-toolchain.toml"), "channel").expect("channel key")
}

#[test]
fn nfr_04_d52_toolchain_is_exact_stable_1_95_x() {
    let ch = channel();
    let parts: Vec<&str> = ch.split('.').collect();
    assert_eq!(parts.len(), 3, "channel must be exact 1.95.P, got {ch:?}");
    assert!(
        parts
            .iter()
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())),
        "channel must be numeric, got {ch:?}"
    );
    assert_eq!(
        (parts[0], parts[1]),
        ("1", "95"),
        "D-52 pins stable 1.95.x, got {ch:?}"
    );
}

#[test]
fn nfr_04_d52_workspace_rust_version_agrees_with_the_toolchain() {
    let ch = channel();
    let msrv = toml_str(&read("Cargo.toml"), "rust-version").expect("workspace rust-version");
    assert_eq!(msrv, "1.95", "D-52 MSRV is 1.95, got {msrv:?}");
    let major_minor = ch.split('.').take(2).collect::<Vec<_>>().join(".");
    assert_eq!(
        msrv, major_minor,
        "rust-version {msrv} must equal channel {ch} major.minor"
    );
}

#[test]
fn nfr_04_d52_ci_workflow_uses_the_pinned_toolchain() {
    let ci = read(".github/workflows/ci.yml");
    let ch = channel();
    assert!(
        ci.contains(&ch),
        "ci.yml must name the pinned toolchain {ch}"
    );
    assert!(!ci.contains("1.90"), "ci.yml still mentions 1.90");
    let low = ci.to_lowercase();
    assert!(
        !low.contains("nightly"),
        "ci.yml must not select nightly (D-50)"
    );
}

#[test]
fn nfr_04_d52_no_stale_1_90_pin_in_build_files() {
    for f in [
        "rust-toolchain.toml",
        "Cargo.toml",
        "Makefile",
        ".github/workflows/ci.yml",
    ] {
        let t = read(f);
        assert!(!t.contains("1.90"), "{f} still references 1.90");
    }
}

#[test]
fn nfr_04_d52_decision_recorded_and_d35_amended() {
    let log = read("docs/decisions.md");
    let ch = channel();
    let d52 = log
        .split("\n### D-52")
        .nth(1)
        .or_else(|| log.split("\n## D-52").nth(1))
        .expect("D-52 entry in docs/decisions.md");
    let d52 = d52.split("\n## D-").next().unwrap();
    assert!(d52.contains("CONFIRMED"), "D-52 must be CONFIRMED");
    assert!(d52.contains(&ch), "D-52 must state {ch}");
    assert!(
        d52.contains("D-35") && d52.contains("D-50"),
        "D-52 must reference D-35 and D-50"
    );
    let d35 = log
        .split("## D-35")
        .nth(1)
        .expect("D-35 entry")
        .split("\n## D-")
        .next()
        .unwrap();
    assert!(
        d35.contains("[AMENDED D-52]"),
        "D-35 needs an [AMENDED D-52] note"
    );
}

#[test]
fn nfr_04_d52_pin_is_stable_so_the_d50_guard_premise_holds() {
    // The d50 guard itself (passes on the real workspace, rejects nightly/unpinned channels) lives in
    // nfr_04_d50_dalek_backend.rs; here we only pin that the real channel is an exact stable version.
    let ch = channel();
    assert!(
        !ch.contains("nightly") && !ch.contains("beta") && ch != "stable",
        "{ch}"
    );
    assert!(ch.starts_with("1.95."), "{ch}");
}
