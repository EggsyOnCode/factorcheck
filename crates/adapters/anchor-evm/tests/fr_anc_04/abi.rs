//! FR-ANC-04: alloy bindings are generated from the contract ABI, and the checked-in ABI is tied to the
//! Solidity source. PROVISIONAL D-s5-l5a-6: the ABI is `crates/adapters/anchor-evm/abi/LogAnchor.json` (the
//! `forge inspect LogAnchor abi --json` output of `contracts/src/LogAnchor.sol`); the Rust source generates
//! bindings with `alloy` `sol!` reading that file.

use super::common::*;
use std::path::PathBuf;

use serde_json::Value;

fn abi_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("abi/LogAnchor.json")
}

/// Entries as canonical strings (keys sorted by serde_json's BTreeMap), sorted, so order is irrelevant.
fn canonical(v: &Value) -> Vec<String> {
    let mut out: Vec<String> = v
        .as_array()
        .expect("abi array")
        .iter()
        .map(|e| e.to_string())
        .collect();
    out.sort();
    out
}

#[test]
fn fr_anc_04_checked_in_abi_equals_the_abi_forge_builds_from_the_solidity_source() {
    let fresh: Value = serde_json::from_str(&forge(
        &["inspect", "LogAnchor", "abi", "--json"],
        "forge-abi",
    ))
    .expect("forge abi");
    let checked: Value = serde_json::from_str(
        &std::fs::read_to_string(abi_path())
            .expect("checked-in ABI crates/adapters/anchor-evm/abi/LogAnchor.json"),
    )
    .expect("json");
    assert_eq!(
        canonical(&checked),
        canonical(&fresh),
        "ABI is stale: regenerate it from contracts/src/LogAnchor.sol"
    );
}

#[test]
fn fr_anc_04_abi_carries_the_frozen_publish_signature_event_and_errors() {
    let abi: Value =
        serde_json::from_str(&std::fs::read_to_string(abi_path()).expect("abi")).expect("json");
    let entries = abi.as_array().expect("array");
    let find = |kind: &str, name: &str| {
        entries
            .iter()
            .find(|e| e["type"] == kind && e["name"] == name)
            .unwrap_or_else(|| panic!("{kind} {name} missing"))
    };
    let types = |e: &Value| -> Vec<String> {
        e["inputs"]
            .as_array()
            .expect("inputs")
            .iter()
            .map(|i| i["type"].as_str().expect("t").to_string())
            .collect()
    };
    assert_eq!(
        types(find("function", "publish")),
        ["bytes32", "uint32", "uint64", "bytes32", "uint64", "bytes[]"]
    );
    assert_eq!(
        types(find("event", "AnchorPublished")),
        ["bytes32", "uint32", "uint64", "bytes32", "uint64", "uint64"]
    );
    for err in [
        "SizeNotIncreasing",
        "BadNonce",
        "TooFewSignatures",
        "UnknownSigner",
        "SignersNotAscending",
        "BadSignature",
    ] {
        find("error", err);
    }
    for f in [
        "latest",
        "nextNonce",
        "operators",
        "threshold",
        "anchorDigest",
        "domainSeparator",
        "ANCHOR_TYPEHASH",
    ] {
        find("function", f);
    }
}

#[test]
fn fr_anc_04_adapter_generates_its_bindings_from_the_abi_file_with_alloy() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let cargo = std::fs::read_to_string(manifest.join("Cargo.toml")).expect("Cargo.toml");
    assert!(cargo.contains("alloy"), "alloy is a dependency");
    assert!(
        cargo.contains("default-features = false"),
        "alloy feature set is kept minimal"
    );
    let mut text = String::new();
    let mut dirs = vec![manifest.join("src")];
    while let Some(p) = dirs.pop() {
        if p.is_dir() {
            dirs.extend(
                std::fs::read_dir(&p)
                    .expect("dir")
                    .map(|e| e.expect("e").path()),
            );
        } else {
            text.push_str(&std::fs::read_to_string(&p).expect("read"));
        }
    }
    assert!(
        text.contains("sol!"),
        "bindings come from the alloy sol! macro"
    );
    assert!(
        text.contains("abi/LogAnchor.json"),
        "sol! reads the checked-in ABI file"
    );
}
