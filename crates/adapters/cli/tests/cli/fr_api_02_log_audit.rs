//! FR-API-02, FR-REG-10, I4: `factorcheck log audit --leaves <file>` recomputes the root, the active
//! registration count and the duplicate active tags from the public leaf sequence alone, reusing the domain
//! audit (L2b). The file is a JSON array of 109-byte leaf wire forms as lowercase hex strings
//! (`docs/wire/leaf.md`). Output is `serde_json` of `AuditFindings` (sorted keys). Exit codes: 0 clean, 3 when
//! a tag has more than one active registration, 1 for an unparsable file or an inconsistent log.

use super::common::*;
use factorcheck_domain::registry::audit;
use factorcheck_domain::shared::{Ed25519Signature, KeyEpoch, Leaf, LeafIndex, Tag};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm};
use serde_json::Value;

fn tag(n: u8) -> Tag {
    Tag::new([n; 32], KeyEpoch::new(1))
}

fn sig(n: u8) -> Ed25519Signature {
    Ed25519Signature::from_bytes([n; 64])
}

fn register(n: u8) -> Leaf {
    Leaf::register(tag(n), sig(n))
}

fn release(n: u8, index: u64) -> Leaf {
    Leaf::release(tag(n), LeafIndex::new(index), sig(n))
}

fn leaves_file(name: &str, leaves: &[Leaf]) -> String {
    let hexes: Vec<String> = leaves
        .iter()
        .map(|l| {
            l.to_wire_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect()
        })
        .collect();
    tmp_file(name, &serde_json::to_string(&hexes).expect("json"))
}

/// A registry stub that must never be called: the audit is from the public log alone.
fn audit_from_file(file: &str) -> (factorcheck_cli::Outcome, Stub) {
    let stub = Stub::new();
    let out = stub.run(&["log", "audit", "--leaves", file]);
    (out, stub)
}

#[test]
fn fr_api_02_log_audit_of_a_clean_log_matches_the_domain_audit() {
    let leaves = vec![
        register(1),
        register(2),
        release(1, 0),
        register(1),
        register(3),
    ];
    let file = leaves_file("audit_clean.json", &leaves);
    let (out, stub) = audit_from_file(&file);
    assert_eq!(out.code, 0, "{out:?}");
    let expected = serde_json::to_value(audit(&leaves).expect("domain audit")).expect("json");
    assert_eq!(json_stdout(&out), expected);
    assert_eq!(expected["active_registrations"], 3);
    assert_eq!(expected["size"], 5);
    assert_eq!(
        stub.calls(),
        Vec::new(),
        "no use case, store or network is consulted (public log alone)"
    );
}

#[test]
fn fr_reg_10_log_audit_finds_duplicate_active_tags_and_exits_3() {
    // A faulty log: tag 7 is registered twice and never released (D-04 says this is never written).
    let leaves = vec![register(7), register(8), register(7)];
    let file = leaves_file("audit_dup.json", &leaves);
    let (out, stub) = audit_from_file(&file);
    assert_eq!(out.code, 3, "{out:?}");
    let json = json_stdout(&out);
    assert_eq!(
        json["duplicate_active_tags"],
        serde_json::to_value(vec![tag(7)]).expect("tags"),
        "the duplicate tag is reported"
    );
    assert_eq!(json["active_registrations"], 3);
    assert_eq!(
        out.stderr, "",
        "findings go to stdout, the exit code carries the verdict"
    );
    assert_eq!(stub.calls(), Vec::new());
}

#[test]
fn fr_reg_10_a_released_duplicate_is_not_active() {
    let leaves = vec![register(7), release(7, 0), register(7)];
    let file = leaves_file("audit_released.json", &leaves);
    let (out, _) = audit_from_file(&file);
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!(
        json_stdout(&out)["duplicate_active_tags"],
        Value::Array(Vec::new())
    );
}

#[test]
fn fr_api_02_log_audit_of_an_empty_log() {
    let file = tmp_file("audit_empty.json", "[]");
    let (out, _) = audit_from_file(&file);
    assert_eq!(out.code, 0, "{out:?}");
    let json = json_stdout(&out);
    assert_eq!(json["size"], 0);
    assert_eq!(json["active_registrations"], 0);
    assert_eq!(
        json["root"], "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "the root of an empty tree is SHA-256 of the empty string (RFC 9162)"
    );
}

#[test]
fn fr_api_02_log_audit_reports_an_inconsistent_log_with_the_registry_error_code() {
    // A release that references a leaf that is not a registration.
    let leaves = vec![register(1), release(1, 5)];
    let file = leaves_file("audit_bad_ref.json", &leaves);
    let (out, _) = audit_from_file(&file);
    assert_eq!(out.code, 1, "{out:?}");
    assert_eq!(out.stdout, "");
    assert_eq!(error_code(&out), "registry.unknown_registration");

    let leaves = vec![register(1), release(1, 0), release(1, 0)];
    let file = leaves_file("audit_double_release.json", &leaves);
    let (out, _) = audit_from_file(&file);
    assert_eq!(out.code, 1, "{out:?}");
    assert_eq!(error_code(&out), "registry.already_released");
}

#[test]
fn fr_api_02_log_audit_rejects_a_malformed_leaf_file() {
    let good = register(1).to_wire_bytes();
    let short: String = good[..108].iter().map(|b| format!("{b:02x}")).collect();
    for (name, contents) in [
        ("audit_not_json.json", "not json".to_string()),
        ("audit_not_array.json", "{}".to_string()),
        ("audit_not_hex.json", "[\"zz\"]".to_string()),
        ("audit_short_leaf.json", format!("[\"{short}\"]")),
    ] {
        let file = tmp_file(name, &contents);
        let (out, stub) = audit_from_file(&file);
        assert_eq!(out.code, 1, "{name}: {out:?}");
        assert_eq!(out.stdout, "", "{name}");
        assert_eq!(error_code(&out), "app.invalid_request", "{name}");
        assert_eq!(stub.calls(), Vec::new(), "{name}");
    }
}

#[test]
fn fr_api_02_log_audit_missing_file_is_an_io_error() {
    let stub = Stub::new();
    let out = stub.run(&[
        "log",
        "audit",
        "--leaves",
        "/nonexistent/factorcheck/leaves.json",
    ]);
    assert_eq!(out.code, 1);
    assert_eq!(error_code(&out), "cli.io");
}

#[test]
fn fr_api_02_log_audit_needs_exactly_one_source() {
    let file = tmp_file("audit_src.json", "[]");
    let program = hex_of([1u8; 32]);
    let stub = Stub::new();
    for args in [
        vec!["log", "audit"],
        vec![
            "log",
            "audit",
            "--leaves",
            &file,
            "--program",
            &program,
            "--size",
            "1",
        ],
        vec!["log", "audit", "--program", &program],
    ] {
        let out = stub.run(&args);
        assert_eq!(out.code, 2, "{args:?}: {out:?}");
        assert_eq!(error_code(&out), "cli.usage", "{args:?}");
    }
    assert_eq!(stub.calls(), Vec::new());
}

#[test]
fn fr_api_02_log_audit_vector_leaf_root_is_the_rfc_9162_leaf_hash() {
    // testdata/vectors/leaf_signature.json: the register leaf `register_a` has leaf hash SHA-256(0x00 || leaf).
    let vectors: Value = serde_json::from_str(include_str!(
        "../../../../../testdata/vectors/leaf_signature.json"
    ))
    .expect("vectors");
    let entry = vectors["leaves"]
        .as_array()
        .expect("leaves")
        .iter()
        .find(|l| l["name"] == "register_a")
        .expect("register_a");
    let file = tmp_file(
        "audit_vector.json",
        &serde_json::to_string(&vec![entry["leaf"].clone()]).expect("json"),
    );
    let (out, _) = audit_from_file(&file);
    assert_eq!(out.code, 0, "{out:?}");
    let json = json_stdout(&out);
    assert_eq!(json["size"], 1);
    assert_eq!(
        json["root"], entry["leaf_hash"],
        "a one-leaf tree's root is the leaf hash"
    );
}

#[test]
fn fr_api_02_log_audit_is_deterministic() {
    let file = leaves_file("audit_det.json", &[register(1), register(2), release(2, 1)]);
    assert_eq!(audit_from_file(&file).0, audit_from_file(&file).0);
}

fn config() -> ProptestConfig {
    ProptestConfig {
        cases: 48,
        failure_persistence: None,
        rng_algorithm: RngAlgorithm::ChaCha,
        ..ProptestConfig::default()
    }
}

/// Builds a valid leaf sequence from ops: `(release, tag)`; a release targets the latest active register of
/// that tag when there is one, otherwise the op registers (duplicates are allowed, to exercise exit code 3).
fn build(ops: &[(bool, u8)]) -> Vec<Leaf> {
    let mut leaves: Vec<Leaf> = Vec::new();
    let mut active: std::collections::BTreeMap<u8, Vec<u64>> = std::collections::BTreeMap::new();
    for (want_release, t) in ops {
        let slot = active.entry(*t).or_default();
        if *want_release && !slot.is_empty() {
            let index = slot.remove(0);
            leaves.push(release(*t, index));
        } else {
            slot.push(leaves.len() as u64);
            leaves.push(register(*t));
        }
    }
    leaves
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn fr_reg_10_log_audit_agrees_with_the_domain_audit_and_flags_duplicates(
        ops in proptest::collection::vec((any::<bool>(), 0u8..4), 0..24)
    ) {
        let leaves = build(&ops);
        let expected = audit(&leaves).expect("constructed log is consistent");
        let file = leaves_file("audit_prop.json", &leaves);
        let (out, _) = audit_from_file(&file);
        let want_code = if expected.duplicate_active_tags.is_empty() { 0 } else { 3 };
        prop_assert_eq!(out.code, want_code);
        prop_assert_eq!(json_stdout(&out), serde_json::to_value(&expected).expect("json"));
    }
}
