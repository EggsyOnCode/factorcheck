//! FR-API-02: the `factorcheck` executable (composition root, D-31). Black-box tests of the built binary:
//! exit codes, streams, and determinism. `log audit --leaves` must work with no state at all (public log
//! alone). `bench run` is wired to the NFR-11 suite by lane L6c (D-s4-l4c-1);
//! `scenario run` and `prove` are wired by lane s4-l4wire (see `fr_scn_01_binary.rs`); when a lane lands, its test here is a `red-fix:` by the test author.

use factorcheck_domain::registry::audit;
use factorcheck_domain::shared::{Ed25519Signature, KeyEpoch, Leaf, Tag};
use serde_json::Value;
use std::process::{Command, Output};

fn factorcheck(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_factorcheck"))
        .args(args)
        .output()
        .expect("factorcheck runs")
}

fn scratch(name: &str, contents: &str) -> String {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("l4c-bin");
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join(name);
    std::fs::write(&path, contents).expect("write");
    path.to_str().expect("utf-8").to_string()
}

fn leaf_hex(leaf: &Leaf) -> String {
    leaf.to_wire_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn register(n: u8) -> Leaf {
    Leaf::register(
        Tag::new([n; 32], KeyEpoch::new(1)),
        Ed25519Signature::from_bytes([n; 64]),
    )
}

#[test]
fn fr_api_02_binary_help_exits_zero_and_lists_the_commands() {
    let out = factorcheck(&["--help"]);
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8(out.stdout).expect("utf-8");
    for command in [
        "prove",
        "log audit",
        "enclave verify",
        "scenario run",
        "bench run",
    ] {
        assert!(text.contains(command), "help names `{command}`:\n{text}");
    }
}

#[test]
fn fr_api_02_binary_without_arguments_exits_2() {
    let out = factorcheck(&[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let body: Value = serde_json::from_slice(&out.stderr).expect("error body on stderr");
    assert_eq!(body["error"]["code"], "cli.usage");
}

#[test]
fn fr_api_02_binary_log_audit_recomputes_from_the_public_log_alone() {
    let leaves = vec![register(1), register(2), register(3)];
    let hexes: Vec<String> = leaves.iter().map(leaf_hex).collect();
    let file = scratch("clean.json", &serde_json::to_string(&hexes).expect("json"));
    let out = factorcheck(&["log", "audit", "--leaves", &file]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: Value = serde_json::from_slice(&out.stdout).expect("stdout JSON");
    assert_eq!(
        json,
        serde_json::to_value(audit(&leaves).expect("audit")).expect("json")
    );
}

#[test]
fn fr_api_02_binary_log_audit_exits_3_on_a_duplicate_active_tag() {
    let leaves = [register(1), register(1)];
    let hexes: Vec<String> = leaves.iter().map(leaf_hex).collect();
    let file = scratch("dup.json", &serde_json::to_string(&hexes).expect("json"));
    let out = factorcheck(&["log", "audit", "--leaves", &file]);
    assert_eq!(out.status.code(), Some(3));
}

#[test]
fn fr_api_02_binary_output_is_byte_identical_across_runs() {
    let hexes = vec![leaf_hex(&register(4)), leaf_hex(&register(5))];
    let file = scratch("det.json", &serde_json::to_string(&hexes).expect("json"));
    let a = factorcheck(&["log", "audit", "--leaves", &file]);
    let b = factorcheck(&["log", "audit", "--leaves", &file]);
    assert_eq!(a.status.code(), Some(0));
    assert!(!a.stdout.is_empty(), "the audit prints its findings");
    assert_eq!(a.stdout, b.stdout);
    assert_eq!(a.stderr, b.stderr);
    assert_eq!(a.status.code(), b.status.code());
}

#[test]
fn fr_api_02_binary_bench_run_is_wired_and_prints_the_report() {
    // NFR-11 lane L6c: `bench run` is wired to the benchmark suite. The tiny scale keeps the test fast; the
    // report must carry result, budget and limit exactly as `make bench` does.
    let out = Command::new(env!("CARGO_BIN_EXE_factorcheck"))
        .args(["bench", "run", "--suite", "log_append"])
        .env("FACTORCHECK_BENCH_SCALE", "tiny")
        .output()
        .expect("factorcheck runs");
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    let err = String::from_utf8_lossy(&out.stderr).to_string();
    match out.status.code() {
        Some(0) => {
            for needle in ["log_append", "budget", "limit", "result:"] {
                assert!(text.contains(needle), "missing `{needle}`:\n{text}");
            }
        }
        Some(1) => {
            assert!(text.is_empty(), "{text}");
            let body: Value = serde_json::from_str(&err).expect("error body");
            assert_eq!(body["error"]["code"], "bench.limit_exceeded", "{err}");
        }
        other => panic!("exit {other:?}: {text} {err}"),
    }
    assert!(
        !err.contains("cli.not_implemented"),
        "bench run is wired: {err}"
    );
}

#[test]
fn fr_api_02_binary_bench_run_rejects_an_unknown_suite() {
    let out = Command::new(env!("CARGO_BIN_EXE_factorcheck"))
        .args(["bench", "run", "--suite", "nope"])
        .env("FACTORCHECK_BENCH_SCALE", "tiny")
        .output()
        .expect("factorcheck runs");
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let body: Value = serde_json::from_slice(&out.stderr).expect("error body");
    assert_eq!(body["error"]["code"], "cli.unknown_suite");
}

#[test]
fn fr_api_02_binary_enclave_verify_without_flags_is_a_usage_error() {
    let out = factorcheck(&["enclave", "verify"]);
    assert_eq!(out.status.code(), Some(2));
}
