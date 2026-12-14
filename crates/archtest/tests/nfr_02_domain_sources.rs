//! NFR-02: no HashMap/HashSet in the domain (iteration-order nondeterminism); BTreeMap/BTreeSet only.
//!
//! Expected API (see nfr_04_dependency_rules.rs header): archtest::check_sources, archtest::scan_domain,
//! archtest::Rule::NoHashCollections. `check_sources` takes (workspace-relative path, text) pairs and only
//! inspects files under crates/domain/src/. Violation.package = file path, Violation.dependency = offending token.
mod common;
use archtest::Rule;
use common::workspace_root;

fn hits(src: &str) -> Vec<archtest::Violation> {
    archtest::check_sources(&[("crates/domain/src/shared/x.rs", src)])
        .into_iter()
        .filter(|v| v.rule == Rule::NoHashCollections)
        .collect()
}

#[test]
fn nfr_02_detects_hashmap_and_hashset_uses() {
    assert!(!hits("use std::collections::HashMap;\n").is_empty());
    assert!(!hits("use std::collections::HashSet;\n").is_empty());
    assert!(!hits("use std::collections::{BTreeMap, HashMap};\n").is_empty());
    assert!(!hits("let m: std::collections::HashMap<u8, u8> = Default::default();\n").is_empty());
    assert!(!hits("use std::collections::hash_map::Entry;\n").is_empty());
}

#[test]
fn nfr_02_accepts_btreemap_and_btreeset() {
    assert!(hits(
        "use std::collections::{BTreeMap, BTreeSet};\nfn f(_: BTreeMap<u8, BTreeSet<u8>>) {}\n"
    )
    .is_empty());
}

#[test]
fn nfr_02_only_domain_sources_are_checked() {
    let v = archtest::check_sources(&[(
        "crates/adapters/memstore/src/lib.rs",
        "use std::collections::HashMap;\n",
    )]);
    assert!(
        !v.iter().any(|x| x.rule == Rule::NoHashCollections),
        "{v:?}"
    );
}

#[test]
fn nfr_02_real_domain_sources_have_no_hash_collections() {
    let v = archtest::scan_domain(&workspace_root()).expect("scan");
    assert!(
        !v.iter().any(|x| x.rule == Rule::NoHashCollections),
        "{v:?}"
    );
}
