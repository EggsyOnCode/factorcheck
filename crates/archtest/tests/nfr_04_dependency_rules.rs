//! NFR-04 / SRS 6.3 rules 1-5 (+ D-24 testkit dev-only, D-27 voprf-threshold exception).
//!
//! Expected API of crate `archtest` (package `factorcheck-archtest`, lib `archtest`):
//!   archtest::Graph::from_metadata_json(&str) -> Result<Graph, archtest::Error>
//!   archtest::Graph::load(manifest_path: &Path) -> Result<Graph, archtest::Error>  // runs `cargo metadata --format-version 1`
//!   Graph::workspace_dirs(&self) -> Vec<String>   // workspace-relative member dirs, e.g. "crates/adapters/clock", sorted
//!   archtest::check_all(&Graph) -> Vec<archtest::Violation>
//!   archtest::check_sources(files: &[(&str, &str)]) -> Vec<Violation>   // (workspace-relative path, file text), domain sources only
//!   archtest::scan_domain(workspace_root: &Path) -> Result<Vec<Violation>, Error> // reads crates/domain/src/**/*.rs, calls check_sources
//!   struct Violation { pub rule: Rule, pub package: String, pub dependency: String }  // Debug + Clone
//!   enum Rule { DomainAllowlist, PortsAllowlist, AppAllowlist, ContextIsolation, NoHashCollections,
//!               AppNoAdapters, EnclaveIsolation, ThresholdMinimal, TestkitDevOnly, CryptoAllowlist }
//!               (PortsAllowlist and AppAllowlist are new in round 2, D-41)
//! Layers are identified by workspace-relative directory, never by package name.
//!
//! Round 2 (D-40, D-41, D-44, D-46): strict FULL direct-dependency allowlists for the restricted layers, so an
//! unknown crate cannot slip through. Direct normal dependencies, by crate name (workspace members by layer):
//!   domain (Rule::DomainAllowlist):   sha2, thiserror, regex, serde, hmac; no workspace crate. Dev: proptest,
//!                                     testkit.
//!   ports (Rule::PortsAllowlist):     workspace {domain}, serde, thiserror.
//!   app (Rule::AppAllowlist):         workspace {domain, ports, config}, serde, thiserror. (Dev deps are not
//!                                     restricted by the allowlist; rule 3 still bans adapters of any kind.)
//!   enclave (Rule::EnclaveIsolation): workspace {domain, voprf-threshold}, sha2, serde, thiserror, ed25519-dalek,
//!                                     tlsn-core, curve25519-dalek, zeroize, rand_core, getrandom,
//!                                     aws-nitro-enclaves-nsm-api, and the vsock transport crates `vsock` and
//!                                     `tokio-vsock` (SRS 6.3 rule 4). tokio reached through tokio-vsock is fine.
//!   voprf-threshold (Rule::ThresholdMinimal): curve25519-dalek, sha2, voprf, subtle, zeroize, thiserror.
//! Adapters, services and bin (Rule::CryptoAllowlist): a curated registry of KNOWN crypto crates; a direct
//! dependency that is in the registry must be approved: tlsn and tlsn-*, voprf, curve25519-dalek, sha2,
//! ed25519-dalek, aws-nitro-enclaves-nsm-api, hmac, alloy and alloy-*, k256, sha3, rand_core, getrandom,
//! zeroize, subtle. The registry must contain at least openssl, ring, rsa, md5, hpke, hpke-rs,
//! chacha20poly1305, x25519-dalek, hkdf. Crates absent from the registry (e.g. serde_json) are not restricted.
//! Transitive check (domain, enclave, voprf-threshold; normal edges): a reachable package that is a known
//! networking crate, or a known crypto crate that is not approved, is a violation of the layer's own rule,
//! with Violation.dependency = the offending transitive crate.
mod common;
mod fake;
use archtest::{check_all, Rule};
use common::workspace_root;
use fake::*;

fn rules(v: &[archtest::Violation]) -> Vec<Rule> {
    v.iter().map(|x| x.rule).collect()
}

// ---- the real workspace ----------------------------------------------------------------------

const LAYOUT_DIRS: &[&str] = &[
    "bin/factorcheck",
    "crates/app",
    "crates/archtest",
    "crates/domain",
    "crates/enclave",
    "crates/harness",
    "crates/ports",
    "crates/testkit",
    "crates/voprf-threshold",
    "crates/adapters/alertsink",
    "crates/adapters/anchor-evm",
    "crates/adapters/clock",
    "crates/adapters/cli",
    "crates/adapters/enclave-host",
    "crates/adapters/http",
    "crates/adapters/membus",
    "crates/adapters/memstore",
    "crates/adapters/src-bank",
    "crates/adapters/src-cxml",
    "crates/adapters/src-factorbook",
    "crates/adapters/src-portal",
    "crates/adapters/src-ubl",
    "crates/adapters/taglog",
    "crates/adapters/voprf-client",
    "crates/adapters/zktls",
    "services/mock-bank",
    "services/mock-cxml-network",
    "services/mock-portal",
    "services/mock-ubl-ap",
    "services/notary",
    "services/operator",
];

#[test]
fn nfr_04_archtest_loads_real_workspace_with_every_layout_crate() {
    let g = archtest::Graph::load(&workspace_root().join("Cargo.toml")).expect("cargo metadata");
    let dirs = g.workspace_dirs();
    for d in LAYOUT_DIRS {
        assert!(
            dirs.iter().any(|x| x == d),
            "SRS 6.2 / D-24 / D-27 crate missing from workspace: {d}"
        );
    }
}

#[test]
fn nfr_04_archtest_real_workspace_has_no_violations() {
    let g = archtest::Graph::load(&workspace_root().join("Cargo.toml")).expect("cargo metadata");
    let v = check_all(&g);
    assert!(v.is_empty(), "dependency rule violations: {v:?}");
}

// ---- self-test: the healthy fixture passes, so negatives below are meaningful -----------------

#[test]
fn nfr_04_archtest_healthy_fixture_passes() {
    let v = check_all(&healthy().graph());
    assert!(
        v.is_empty(),
        "healthy fixture must have no violations: {v:?}"
    );
}

// ---- rule 1: domain --------------------------------------------------------------------------

#[test]
fn nfr_04_rule1_domain_rejects_unknown_external_crate() {
    let ws = replace_domain(vec![n("sha2"), n("thiserror"), n("itoa")]);
    let v = check_all(&ws.graph());
    assert!(
        v.iter().any(|x| x.rule == Rule::DomainAllowlist
            && x.package.contains("domain")
            && x.dependency == "itoa"),
        "{v:?}"
    );
}

#[test]
fn nfr_04_rule1_domain_rejects_workspace_dependency() {
    let ws = replace_domain(vec![n("sha2"), n("thiserror"), n("factorcheck-ports")]);
    let v = check_all(&ws.graph());
    assert!(
        v.iter()
            .any(|x| x.rule == Rule::DomainAllowlist && x.dependency == "factorcheck-ports"),
        "{v:?}"
    );
}

#[test]
fn nfr_04_rule1_domain_dev_dependencies_limited_to_proptest_and_testkit() {
    let ws = replace_domain(vec![n("sha2"), n("thiserror"), dev("tokio")]);
    let v = check_all(&ws.graph());
    assert!(
        v.iter()
            .any(|x| x.rule == Rule::DomainAllowlist && x.dependency == "tokio"),
        "{v:?}"
    );
}

// Helper: rebuild the healthy workspace with a different domain dependency list.
fn replace_domain(deps: Vec<(String, Kind)>) -> Ws {
    Ws::new()
        .member("factorcheck-domain", "crates/domain", deps)
        .member(
            "factorcheck-ports",
            "crates/ports",
            vec![n("factorcheck-domain")],
        )
}

// ---- rule 1 (second sentence) and rule 2: context modules never use each other ----------------

#[test]
fn nfr_04_rule1_context_modules_may_use_shared_and_events_and_themselves() {
    let files = [(
        "crates/domain/src/financing/offer.rs",
        "use crate::shared::Money;\nuse crate::events::OfferMade;\nuse crate::financing::Purchase;\n",
    )];
    assert!(archtest::check_sources(&files).is_empty());
}

#[test]
fn nfr_04_rule2_context_module_using_another_context_is_rejected() {
    let files = [(
        "crates/domain/src/financing/offer.rs",
        "use crate::registry::TagLog;\n",
    )];
    let v = archtest::check_sources(&files);
    assert!(
        v.iter()
            .any(|x| x.rule == Rule::ContextIsolation && x.dependency == "registry"),
        "{v:?}"
    );
}

#[test]
fn nfr_04_rule2_real_domain_sources_have_no_cross_context_use() {
    let v = archtest::scan_domain(&workspace_root()).expect("scan");
    assert!(!v.iter().any(|x| x.rule == Rule::ContextIsolation), "{v:?}");
}

// ---- rule 3: app never depends on adapters ------------------------------------------------------

#[test]
fn nfr_04_rule3_app_may_depend_on_domain_ports_config_and_dev_testkit() {
    assert!(check_all(&healthy().graph()).is_empty());
}

#[test]
fn nfr_04_rule3_app_rejects_direct_adapter_dependency() {
    let ws = healthy().member(
        "factorcheck-app",
        "crates/app",
        vec![n("factorcheck-domain"), n("factorcheck-clock")],
    );
    let v = check_all(&dedupe(ws, "factorcheck-app").graph());
    assert!(
        v.iter()
            .any(|x| x.rule == Rule::AppNoAdapters && x.dependency == "factorcheck-clock"),
        "{v:?}"
    );
}

#[test]
fn nfr_04_rule3_app_rejects_adapter_as_dev_dependency() {
    let ws = dedupe(
        healthy().member(
            "factorcheck-app",
            "crates/app",
            vec![n("factorcheck-domain"), dev("factorcheck-memstore")],
        ),
        "factorcheck-app",
    );
    let v = check_all(&ws.graph());
    assert!(
        v.iter()
            .any(|x| x.rule == Rule::AppNoAdapters && x.dependency == "factorcheck-memstore"),
        "{v:?}"
    );
}

#[test]
fn nfr_04_rule3_app_rejects_transitive_adapter_dependency_over_normal_edges() {
    // app -> ports -> clock (adapter)
    let ws = Ws::new()
        .member(
            "factorcheck-app",
            "crates/app",
            vec![n("factorcheck-ports")],
        )
        .member(
            "factorcheck-ports",
            "crates/ports",
            vec![n("factorcheck-clock")],
        )
        .member("factorcheck-clock", "crates/adapters/clock", vec![]);
    let v = check_all(&ws.graph());
    assert!(rules(&v).contains(&Rule::AppNoAdapters), "{v:?}");
}

/// The builder appends; keep only the last declaration of `name`.
fn dedupe(ws: Ws, name: &str) -> Ws {
    ws.without_earlier(name)
}

// ---- rule 4 + D-27: enclave isolation -----------------------------------------------------------

#[test]
fn nfr_04_rule4_enclave_may_depend_on_domain_and_voprf_threshold() {
    let v = check_all(&healthy().graph());
    assert!(!rules(&v).contains(&Rule::EnclaveIsolation), "{v:?}");
}

#[test]
fn nfr_04_rule4_enclave_rejects_app_and_any_adapter() {
    for bad in [
        "factorcheck-app",
        "factorcheck-clock",
        "factorcheck-memstore",
        "factorcheck-ports",
    ] {
        let ws = healthy().member(
            "factorcheck-enclave",
            "crates/enclave",
            vec![
                n("factorcheck-domain"),
                n("factorcheck-voprf-threshold"),
                n(bad),
            ],
        );
        let v = check_all(&ws.without_earlier("factorcheck-enclave").graph());
        assert!(
            v.iter()
                .any(|x| x.rule == Rule::EnclaveIsolation && x.dependency == bad),
            "{bad}: {v:?}"
        );
    }
}

#[test]
fn nfr_04_rule4_enclave_rejects_voprf_client_adapter_but_allows_voprf_threshold_only() {
    let ws = healthy()
        .member(
            "factorcheck-voprf-client",
            "crates/adapters/voprf-client",
            vec![n("factorcheck-voprf-threshold")],
        )
        .member(
            "factorcheck-enclave",
            "crates/enclave",
            vec![n("factorcheck-domain"), n("factorcheck-voprf-client")],
        );
    let v = check_all(&ws.without_earlier("factorcheck-enclave").graph());
    assert!(v.iter().any(|x| x.rule == Rule::EnclaveIsolation && x.dependency == "factorcheck-voprf-client"), "{v:?}");
}

#[test]
fn nfr_04_rule4_enclave_rejects_networking_crate_directly_and_transitively() {
    for net in [
        "reqwest",
        "hyper",
        "axum",
        "rustls",
        "openssl",
        "native-tls",
        "tonic",
        "ureq",
    ] {
        let ws = healthy().member(
            "factorcheck-enclave",
            "crates/enclave",
            vec![n("factorcheck-domain"), n(net)],
        );
        let v = check_all(&ws.without_earlier("factorcheck-enclave").graph());
        assert!(
            v.iter()
                .any(|x| x.rule == Rule::EnclaveIsolation && x.dependency == net),
            "{net}: {v:?}"
        );
    }
    // transitive: enclave -> somecrate -> reqwest
    let ws = healthy().ext("somecrate", vec![n("reqwest")]).member(
        "factorcheck-enclave",
        "crates/enclave",
        vec![n("factorcheck-domain"), n("somecrate")],
    );
    let v = check_all(&ws.without_earlier("factorcheck-enclave").graph());
    assert!(
        v.iter()
            .any(|x| x.rule == Rule::EnclaveIsolation && x.dependency == "reqwest"),
        "{v:?}"
    );
}

#[test]
fn nfr_04_rule4_dev_dependencies_of_enclave_may_include_testkit_but_no_adapter() {
    let ok = healthy().member(
        "factorcheck-enclave",
        "crates/enclave",
        vec![
            n("factorcheck-domain"),
            n("factorcheck-voprf-threshold"),
            dev("factorcheck-testkit"),
        ],
    );
    assert!(!rules(&check_all(
        &ok.without_earlier("factorcheck-enclave").graph()
    ))
    .contains(&Rule::EnclaveIsolation));
    let bad = healthy().member(
        "factorcheck-enclave",
        "crates/enclave",
        vec![n("factorcheck-domain"), dev("factorcheck-clock")],
    );
    let v = check_all(&bad.without_earlier("factorcheck-enclave").graph());
    assert!(
        v.iter()
            .any(|x| x.rule == Rule::EnclaveIsolation && x.dependency == "factorcheck-clock"),
        "{v:?}"
    );
}

#[test]
fn nfr_04_rule4_voprf_threshold_depends_only_on_voprf_curve25519_dalek_sha2() {
    let ws = healthy().member(
        "factorcheck-voprf-threshold",
        "crates/voprf-threshold",
        vec![
            n("voprf"),
            n("curve25519-dalek"),
            n("sha2"),
            n("serde_json"),
        ],
    );
    let v = check_all(&ws.without_earlier("factorcheck-voprf-threshold").graph());
    assert!(
        v.iter()
            .any(|x| x.rule == Rule::ThresholdMinimal && x.dependency == "serde_json"),
        "{v:?}"
    );
    let ws = healthy().member(
        "factorcheck-voprf-threshold",
        "crates/voprf-threshold",
        vec![
            n("voprf"),
            n("curve25519-dalek"),
            n("sha2"),
            n("factorcheck-domain"),
        ],
    );
    let v = check_all(&ws.without_earlier("factorcheck-voprf-threshold").graph());
    assert!(
        v.iter()
            .any(|x| x.rule == Rule::ThresholdMinimal && x.dependency == "factorcheck-domain"),
        "{v:?}"
    );
}

// ---- D-24: testkit is dev-dependency only ------------------------------------------------------

#[test]
fn nfr_04_testkit_as_normal_dependency_is_rejected_dev_is_accepted() {
    let bad = healthy().member(
        "factorcheck-clock",
        "crates/adapters/clock",
        vec![n("factorcheck-testkit")],
    );
    let v = check_all(&bad.without_earlier("factorcheck-clock").graph());
    assert!(
        v.iter()
            .any(|x| x.rule == Rule::TestkitDevOnly && x.package == "factorcheck-clock"),
        "{v:?}"
    );
    let ok = healthy().member(
        "factorcheck-clock",
        "crates/adapters/clock",
        vec![dev("factorcheck-testkit")],
    );
    assert!(
        !rules(&check_all(&ok.without_earlier("factorcheck-clock").graph()))
            .contains(&Rule::TestkitDevOnly)
    );
}

// ---- NFR-04: crypto crate allowlist ------------------------------------------------------------

#[test]
fn nfr_04_crypto_allowlist_rejects_unlisted_crypto_crates() {
    for bad in ["openssl", "ring", "rsa", "md5"] {
        let ws = healthy().member(
            "factorcheck-operator",
            "services/operator",
            vec![n("factorcheck-voprf-threshold"), n(bad)],
        );
        let v = check_all(&ws.without_earlier("factorcheck-operator").graph());
        assert!(
            v.iter()
                .any(|x| x.rule == Rule::CryptoAllowlist && x.dependency == bad),
            "{bad}: {v:?}"
        );
    }
}

#[test]
fn nfr_04_crypto_allowlist_accepts_the_named_crates() {
    let ws = healthy().member(
        "factorcheck-operator",
        "services/operator",
        vec![
            n("voprf"),
            n("curve25519-dalek"),
            n("sha2"),
            n("ed25519-dalek"),
            n("aws-nitro-enclaves-nsm-api"),
            n("zeroize"),
            n("subtle"),
            // D-41 approved set
            n("hmac"),
            n("k256"),
            n("sha3"),
            n("alloy"),
            n("alloy-primitives"),
            n("tlsn-core"),
            n("tlsn"),
            n("rand_core"),
            n("getrandom"),
        ],
    );
    let v = check_all(&ws.without_earlier("factorcheck-operator").graph());
    assert!(!rules(&v).contains(&Rule::CryptoAllowlist), "{v:?}");
}
