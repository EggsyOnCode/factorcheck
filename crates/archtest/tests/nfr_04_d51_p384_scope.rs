//! NFR-04 / D-51: RustCrypto `p384` (with its `ecdsa` feature) is approved ONLY for
//! `crates/adapters/enclave-host` (attestation verification) and for `crates/testkit` (fake Nitro document
//! generator, test support). Everywhere else it stays rejected by the crypto registry (`Rule::CryptoAllowlist`).
//!
//! Expected change in `crates/archtest/src/lib.rs` (lane L3d): a per-crate exception list, not a global
//! approval. `p384` must stay in `KNOWN_CRYPTO` and out of `APPROVED_CRYPTO`; the check is "unapproved crypto
//! dependency unless (package directory, crate) is in the scoped list", where the list holds
//! (`crates/adapters/enclave-host`, `p384`) and (`crates/testkit`, `p384`) for every dependency kind.
//! No new public API; `check_all` and `Rule::CryptoAllowlist` are reused.
//!
//! The manifest tests read the real Cargo.toml files, so they fail until the lane adds the dependency to
//! enclave-host and records D-51.
mod common;
mod fake;
use archtest::{check_all, Rule, Violation};
use common::workspace_root;
use fake::*;
use std::fs;
use std::path::Path;

fn with(name: &str, dir: &str, deps: Vec<(String, Kind)>) -> Ws {
    healthy().member(name, dir, deps).without_earlier(name)
}

fn crypto(v: &[Violation], dep: &str) -> bool {
    v.iter()
        .any(|x| x.rule == Rule::CryptoAllowlist && x.dependency == dep)
}

// ---- the two approved places ------------------------------------------------------------------

#[test]
fn nfr_04_d51_enclave_host_may_depend_on_p384() {
    let ws = with(
        "factorcheck-enclave-host",
        "crates/adapters/enclave-host",
        vec![n("factorcheck-ports"), n("factorcheck-domain"), n("p384")],
    );
    let v = check_all(&ws.graph());
    assert!(!crypto(&v, "p384"), "{v:?}");
    assert!(v.is_empty(), "{v:?}");
}

#[test]
fn nfr_04_d51_enclave_host_may_use_p384_as_a_dev_dependency_too() {
    let ws = with(
        "factorcheck-enclave-host",
        "crates/adapters/enclave-host",
        vec![n("factorcheck-ports"), dev("p384")],
    );
    let v = check_all(&ws.graph());
    assert!(!crypto(&v, "p384"), "{v:?}");
}

#[test]
fn nfr_04_d51_testkit_may_depend_on_p384() {
    // The generator lives in testkit's src, so Cargo needs a normal edge; testkit itself is dev-only for
    // every consumer (TestkitDevOnly), so p384 never reaches a shipped artifact through it.
    for dep in [n("p384"), dev("p384")] {
        let ws = with(
            "factorcheck-testkit",
            "crates/testkit",
            vec![n("factorcheck-domain"), dep],
        );
        let v = check_all(&ws.graph());
        assert!(!crypto(&v, "p384"), "{v:?}");
    }
}

#[test]
fn nfr_04_d51_the_other_crypto_the_attestation_adapter_needs_stays_unregistered_noise() {
    // coset, ciborium and x509-cert are parsing crates, not crypto primitives (D-51): not in the registry.
    for ok in ["ciborium", "coset", "x509-cert", "der", "const-oid"] {
        let ws = with(
            "factorcheck-enclave-host",
            "crates/adapters/enclave-host",
            vec![n("factorcheck-ports"), n("p384"), n(ok)],
        );
        let v = check_all(&ws.graph());
        assert!(v.is_empty(), "{ok}: {v:?}");
    }
}

// ---- everywhere else it is still rejected -------------------------------------------------------

#[test]
fn nfr_04_d51_p384_is_still_rejected_in_every_other_workspace_crate() {
    let places: &[(&str, &str)] = &[
        ("factorcheck-domain", "crates/domain"),
        ("factorcheck-ports", "crates/ports"),
        ("factorcheck-app", "crates/app"),
        ("factorcheck-config", "crates/config"),
        ("factorcheck-enclave", "crates/enclave"),
        ("factorcheck-voprf-threshold", "crates/voprf-threshold"),
        ("factorcheck-archtest", "crates/archtest"),
        ("factorcheck-harness", "crates/harness"),
        ("factorcheck-zktls", "crates/adapters/zktls"),
        ("factorcheck-taglog", "crates/adapters/taglog"),
        ("factorcheck-anchor-evm", "crates/adapters/anchor-evm"),
        ("factorcheck-http", "crates/adapters/http"),
        ("factorcheck-cli", "crates/adapters/cli"),
        ("factorcheck-voprf-client", "crates/adapters/voprf-client"),
        ("factorcheck-memstore", "crates/adapters/memstore"),
        ("factorcheck-operator", "services/operator"),
        ("factorcheck-notary", "services/notary"),
        ("factorcheck", "bin/factorcheck"),
    ];
    for (name, dir) in places {
        for kind in [n("p384"), dev("p384")] {
            let ws = with(name, dir, vec![kind]);
            let v = check_all(&ws.graph());
            assert!(crypto(&v, "p384"), "{name} must still reject p384: {v:?}");
        }
    }
}

#[test]
fn nfr_04_d51_the_exception_is_per_directory_not_per_package_name() {
    // a package that is NAMED like the approved crate but lives elsewhere gets no exemption
    let ws = with(
        "factorcheck-enclave-host",
        "crates/adapters/not-enclave-host",
        vec![n("p384")],
    );
    let v = check_all(&ws.graph());
    assert!(crypto(&v, "p384"), "{v:?}");
    let ws = with("factorcheck-testkit", "crates/other", vec![n("p384")]);
    let v = check_all(&ws.graph());
    assert!(crypto(&v, "p384"), "{v:?}");
}

#[test]
fn nfr_04_d51_the_exception_covers_p384_only() {
    for bad in [
        "p256",
        "rsa",
        "ring",
        "openssl",
        "secp256k1",
        "x25519-dalek",
    ] {
        for (name, dir) in [
            ("factorcheck-enclave-host", "crates/adapters/enclave-host"),
            ("factorcheck-testkit", "crates/testkit"),
        ] {
            let ws = with(name, dir, vec![n("p384"), n(bad)]);
            let v = check_all(&ws.graph());
            assert!(crypto(&v, bad), "{name} + {bad}: {v:?}");
            assert!(!crypto(&v, "p384"), "{name}: {v:?}");
        }
    }
}

#[test]
fn nfr_04_d51_the_restricted_layers_do_not_reach_p384_transitively() {
    // domain and enclave must not get p384 through an external crate either
    let ws = healthy()
        .member(
            "factorcheck-domain",
            "crates/domain",
            vec![n("sha2"), n("thiserror"), n("some-helper")],
        )
        .without_earlier("factorcheck-domain")
        .ext("some-helper", vec![n("p384")]);
    let v = check_all(&ws.graph());
    assert!(
        v.iter().any(|x| x.rule == Rule::DomainAllowlist),
        "domain reaching p384 through a helper must be flagged: {v:?}"
    );
    let ws = healthy()
        .member(
            "factorcheck-enclave",
            "crates/enclave",
            vec![n("factorcheck-domain"), n("some-helper")],
        )
        .without_earlier("factorcheck-enclave")
        .ext("some-helper", vec![n("p384")]);
    let v = check_all(&ws.graph());
    assert!(
        v.iter().any(|x| x.rule == Rule::EnclaveIsolation),
        "enclave reaching p384 through a helper must be flagged: {v:?}"
    );
}

#[test]
fn nfr_04_d51_a_testkit_normal_dependency_is_still_dev_only_for_consumers() {
    // the exception must not weaken TestkitDevOnly: enclave-host may use testkit only as a dev-dependency
    let ws = with(
        "factorcheck-enclave-host",
        "crates/adapters/enclave-host",
        vec![n("factorcheck-ports"), n("p384"), n("factorcheck-testkit")],
    );
    let v = check_all(&ws.graph());
    assert!(
        v.iter()
            .any(|x| x.rule == Rule::TestkitDevOnly && x.package == "factorcheck-enclave-host"),
        "{v:?}"
    );
}

// ---- the real workspace --------------------------------------------------------------------------

fn manifests(root: &Path) -> Vec<(String, String)> {
    fn walk(dir: &Path, root: &Path, out: &mut Vec<(String, String)>) {
        let Ok(rd) = fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if p.is_dir() {
                if !matches!(name.as_str(), "target" | ".git" | "node_modules" | "lib") {
                    walk(&p, root, out);
                }
            } else if name == "Cargo.toml" {
                let rel = p.strip_prefix(root).unwrap().to_string_lossy().into_owned();
                out.push((rel, fs::read_to_string(&p).unwrap_or_default()));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

fn declares(text: &str, dep: &str) -> bool {
    text.lines().any(|l| {
        let l = l.trim_start();
        l.strip_prefix(dep)
            .is_some_and(|rest| rest.trim_start().starts_with('='))
    })
}

#[test]
fn nfr_04_d51_only_enclave_host_and_testkit_manifests_declare_p384() {
    let ms = manifests(&workspace_root());
    assert!(ms.len() > 20, "manifest scan found only {}", ms.len());
    let users: Vec<&str> = ms
        .iter()
        .filter(|(_, t)| declares(t, "p384"))
        .map(|(p, _)| p.as_str())
        .collect();
    assert_eq!(
        users,
        vec![
            "crates/adapters/enclave-host/Cargo.toml",
            "crates/testkit/Cargo.toml"
        ],
        "D-51 scope"
    );
}

#[test]
fn nfr_04_d51_enclave_host_declares_p384_with_the_ecdsa_feature() {
    let text = fs::read_to_string(workspace_root().join("crates/adapters/enclave-host/Cargo.toml"))
        .unwrap();
    let line = text
        .lines()
        .find(|l| l.trim_start().starts_with("p384") && l.contains('='))
        .unwrap_or_else(|| panic!("enclave-host does not declare p384:\n{text}"));
    assert!(line.contains("ecdsa"), "{line}");
}

#[test]
fn nfr_04_d51_the_real_workspace_has_no_crypto_violations() {
    let g = archtest::Graph::load(&workspace_root().join("Cargo.toml")).expect("cargo metadata");
    let v = check_all(&g);
    assert!(v.iter().all(|x| x.rule != Rule::CryptoAllowlist), "{v:?}");
}

#[test]
fn nfr_04_d51_decision_is_recorded_as_confirmed() {
    let text = fs::read_to_string(workspace_root().join("docs/decisions.md")).unwrap();
    let at = text.find("## D-51").expect("D-51 entry");
    let entry = &text[at..];
    let head = entry.lines().next().unwrap();
    assert!(head.contains("CONFIRMED"), "{head}");
    let body: String = entry
        .lines()
        .skip(1)
        .take_while(|l| !l.starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    for needle in ["p384", "enclave-host", "testkit", "ecdsa"] {
        assert!(body.contains(needle), "D-51 must mention {needle}");
    }
}
