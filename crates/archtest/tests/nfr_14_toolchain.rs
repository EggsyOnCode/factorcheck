//! NFR-14 (D-15): stable toolchain pinned, MSRV recorded, Linux x86_64.
//!
//! Expected deliverables: `rust-toolchain.toml` with `channel = "1.NN.P"` (exact stable, never nightly/beta/
//! bare "stable") and components rustfmt + clippy (+ llvm-tools-preview for coverage); workspace
//! `[workspace.package] rust-version = "1.NN"` inherited by every member (`rust-version.workspace = true`);
//! rust-version <= channel; a decision entry added after D-31 whose heading contains "Toolchain" or "MSRV"
//! and whose body states the pinned channel version (M0 exit: "MSRV and toolchain choice recorded").
mod common;
use common::*;
use std::fs;

fn read(rel: &str) -> String {
    fs::read_to_string(workspace_root().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn toml_str(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let l = l.trim();
        let rest = l.strip_prefix(key)?.trim_start().strip_prefix('=')?.trim();
        Some(rest.trim_matches('"').to_string())
    })
}

fn is_exact_version(v: &str) -> bool {
    let p: Vec<&str> = v.split('.').collect();
    p.len() == 3
        && p.iter()
            .all(|x| !x.is_empty() && x.chars().all(|c| c.is_ascii_digit()))
}

fn minor(v: &str) -> u32 {
    v.split('.').nth(1).unwrap().parse().unwrap()
}

#[test]
fn nfr_14_rust_toolchain_pins_an_exact_stable_version() {
    let t = read("rust-toolchain.toml");
    let ch = toml_str(&t, "channel").expect("channel key");
    assert!(
        is_exact_version(&ch),
        "channel must be an exact stable version like 1.95.0, got {ch:?}"
    );
    assert!(ch.starts_with("1."), "{ch}");
    for c in ["rustfmt", "clippy"] {
        assert!(t.contains(c), "component {c} missing");
    }
}

#[test]
fn nfr_14_workspace_records_msrv_not_above_the_toolchain() {
    let ws = read("Cargo.toml");
    let msrv = toml_str(&ws, "rust-version").expect("[workspace.package] rust-version");
    assert!(
        msrv.starts_with("1.") && msrv.split('.').count() >= 2,
        "{msrv}"
    );
    let ch = toml_str(&read("rust-toolchain.toml"), "channel").expect("channel");
    assert!(
        minor(&msrv) <= minor(&ch),
        "rust-version {msrv} above pinned toolchain {ch}"
    );
}

#[test]
fn nfr_14_every_member_inherits_the_workspace_msrv() {
    let g = archtest::Graph::load(&workspace_root().join("Cargo.toml")).expect("metadata");
    for d in g.workspace_dirs() {
        let m = read(&format!("{d}/Cargo.toml"));
        assert!(
            m.contains("rust-version.workspace = true")
                || m.contains("rust-version = { workspace = true }"),
            "{d} does not inherit rust-version"
        );
    }
}

#[test]
fn nfr_14_toolchain_and_msrv_choice_is_recorded_as_a_decision() {
    let ch = toml_str(&read("rust-toolchain.toml"), "channel").expect("channel");
    let log = read("docs/decisions.md");
    let mut found = false;
    for section in log.split("\n## D-").skip(1) {
        let heading = section.lines().next().unwrap_or("");
        let num: u32 = heading
            .split(':')
            .next()
            .unwrap_or("0")
            .trim()
            .parse()
            .unwrap_or(0);
        if num > 31
            && (heading.contains("Toolchain") || heading.contains("MSRV"))
            && section.contains(&ch)
        {
            found = true;
        }
    }
    assert!(
        found,
        "no decision after D-31 titled Toolchain/MSRV mentioning {ch}"
    );
}

#[test]
fn nfr_14_linux_x86_64_only_no_other_target_pinned() {
    let t = read("rust-toolchain.toml");
    for bad in ["aarch64", "windows", "darwin", "wasm"] {
        assert!(
            !t.contains(bad),
            "unexpected target {bad} in rust-toolchain.toml"
        );
    }
}
