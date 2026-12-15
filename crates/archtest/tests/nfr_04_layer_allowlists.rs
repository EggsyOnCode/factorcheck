//! NFR-04 round 2 (D-40, D-41, D-44, D-46): strict direct-dependency allowlists for domain, enclave and
//! voprf-threshold, a curated crypto registry with an approved subset for adapters/services/bin, and a
//! transitive check for the restricted layers. API and per-layer lists: see the header of
//! `nfr_04_dependency_rules.rs` (no new API beyond `Rule::PortsAllowlist` and `Rule::AppAllowlist`, which are
//! used only by `nfr_04_ports_app_allowlists.rs`).
//!
//! Transitive fixtures: ordinary dependencies of allowed crates (regex's own deps, digest, ...) are plain
//! unregistered names and must stay accepted. Only names in the crypto/networking registries can trip the
//! transitive check, so no per-crate exception list is needed.
mod common;
mod fake;
use archtest::{check_all, Rule, Violation};
use fake::*;

fn with(name: &str, dir: &str, deps: Vec<(String, Kind)>) -> Ws {
    healthy().member(name, dir, deps).without_earlier(name)
}

fn domain(deps: Vec<(String, Kind)>) -> Ws {
    with("factorcheck-domain", "crates/domain", deps)
}

fn enclave(deps: Vec<(String, Kind)>) -> Ws {
    with("factorcheck-enclave", "crates/enclave", deps)
}

fn threshold(deps: Vec<(String, Kind)>) -> Ws {
    with(
        "factorcheck-voprf-threshold",
        "crates/voprf-threshold",
        deps,
    )
}

fn has(v: &[Violation], rule: Rule, dep: &str) -> bool {
    v.iter().any(|x| x.rule == rule && x.dependency == dep)
}

fn none_of(v: &[Violation], rule: Rule) -> bool {
    !v.iter().any(|x| x.rule == rule)
}

// ---- domain ----------------------------------------------------------------------------------------

#[test]
fn nfr_04_domain_accepts_sha2_thiserror_regex_serde_hmac() {
    let ws = domain(vec![
        n("sha2"),
        n("thiserror"),
        n("regex"),
        n("serde"),
        n("hmac"),
        dev("proptest"),
    ]);
    let v = check_all(&ws.graph());
    assert!(none_of(&v, Rule::DomainAllowlist), "{v:?}");
    assert!(v.is_empty(), "{v:?}");
}

#[test]
fn nfr_04_domain_rejects_every_unlisted_direct_dependency() {
    // unknown crates, registered crypto crates, networking crates, runtimes: all outside the strict list
    for bad in [
        "itoa",
        "left-pad",
        "serde_json",
        "tokio",
        "rand",
        "once_cell",
        "ed25519-dalek",
        "k256",
        "voprf",
        "curve25519-dalek",
        "reqwest",
    ] {
        let v = check_all(&domain(vec![n("sha2"), n(bad)]).graph());
        assert!(has(&v, Rule::DomainAllowlist, bad), "{bad}: {v:?}");
    }
}

#[test]
fn nfr_04_domain_unknown_crate_is_rejected_even_when_added_next_to_all_allowed_ones() {
    let v = check_all(
        &domain(vec![
            n("sha2"),
            n("thiserror"),
            n("regex"),
            n("serde"),
            n("hmac"),
            n("brand-new-crate"),
        ])
        .graph(),
    );
    assert!(has(&v, Rule::DomainAllowlist, "brand-new-crate"), "{v:?}");
}

#[test]
fn nfr_04_domain_transitive_deps_of_allowed_crates_are_accepted_when_unregistered() {
    // regex -> regex-syntax, aho-corasick -> memchr; hmac -> digest -> (sha2 is approved crypto)
    let ws = domain(vec![n("regex"), n("hmac"), n("serde")])
        .ext(
            "regex",
            vec![n("regex-syntax"), n("aho-corasick"), n("regex-automata")],
        )
        .ext("aho-corasick", vec![n("memchr")])
        .ext("hmac", vec![n("digest")])
        .ext("digest", vec![n("sha2"), n("subtle")]);
    let v = check_all(&ws.graph());
    assert!(v.is_empty(), "{v:?}");
}

#[test]
fn nfr_04_domain_transitive_networking_or_unapproved_crypto_is_rejected() {
    for bad in [
        "reqwest",
        "hyper",
        "ring",
        "openssl",
        "x25519-dalek",
        "hpke",
    ] {
        let ws = domain(vec![n("serde")]).ext("serde", vec![n(bad)]);
        let v = check_all(&ws.graph());
        assert!(has(&v, Rule::DomainAllowlist, bad), "{bad}: {v:?}");
    }
}

// ---- enclave (D-44) --------------------------------------------------------------------------------

#[test]
fn nfr_04_enclave_accepts_its_full_allowlist_including_tlsn_core_and_ed25519_dalek() {
    let v = check_all(
        &enclave(vec![
            n("factorcheck-domain"),
            n("factorcheck-voprf-threshold"),
            n("sha2"),
            n("serde"),
            n("thiserror"),
            n("ed25519-dalek"),
            n("tlsn-core"),
            n("curve25519-dalek"),
            n("zeroize"),
            n("rand_core"),
            n("getrandom"),
            n("aws-nitro-enclaves-nsm-api"),
            n("vsock"),
            n("tokio-vsock"),
        ])
        .graph(),
    );
    assert!(none_of(&v, Rule::EnclaveIsolation), "{v:?}");
}

// SRS 6.3 rule 4 explicitly allows the vsock transport; tokio-vsock pulls tokio, which is therefore
// acceptable when reached through it (but tokio as a direct enclave dependency is still unlisted).
#[test]
fn nfr_04_enclave_may_use_the_vsock_transport_and_tokio_reached_through_it() {
    let ws = enclave(vec![n("factorcheck-domain"), n("vsock"), n("tokio-vsock")])
        .ext("tokio-vsock", vec![n("tokio"), n("vsock"), n("libc")])
        .ext("tokio", vec![n("mio"), n("bytes")]);
    let v = check_all(&ws.graph());
    assert!(v.is_empty(), "{v:?}");
}

#[test]
fn nfr_04_enclave_networking_crates_are_rejected_even_when_reached_through_tokio_vsock() {
    for bad in ["hyper", "reqwest", "ureq", "rustls"] {
        let ws = enclave(vec![n("factorcheck-domain"), n("tokio-vsock")])
            .ext("tokio-vsock", vec![n("tokio"), n("sneaky")])
            .ext("sneaky", vec![n(bad)]);
        let v = check_all(&ws.graph());
        assert!(has(&v, Rule::EnclaveIsolation, bad), "{bad}: {v:?}");
    }
}

#[test]
fn nfr_04_enclave_rejects_reqwest_hyper_and_an_adapter_crate() {
    for bad in [
        "reqwest",
        "hyper",
        "factorcheck-clock",
        "factorcheck-memstore",
    ] {
        let v = check_all(
            &enclave(vec![
                n("factorcheck-domain"),
                n("factorcheck-voprf-threshold"),
                n(bad),
            ])
            .graph(),
        );
        assert!(has(&v, Rule::EnclaveIsolation, bad), "{bad}: {v:?}");
    }
}

#[test]
fn nfr_04_enclave_rejects_every_unlisted_direct_dependency() {
    // hmac and k256 are approved for adapters but NOT for the enclave; the rest are unknown or runtimes
    // (the vsock transport, SRS 6.3 rule 4, is allowed and therefore not listed here)
    for bad in [
        "hmac",
        "k256",
        "sha3",
        "voprf",
        "serde_json",
        "tokio",
        "rand",
        "brand-new-crate",
    ] {
        let v = check_all(
            &enclave(vec![
                n("factorcheck-domain"),
                n("factorcheck-voprf-threshold"),
                n(bad),
            ])
            .graph(),
        );
        assert!(has(&v, Rule::EnclaveIsolation, bad), "{bad}: {v:?}");
    }
}

#[test]
fn nfr_04_enclave_transitive_networking_through_an_allowed_crate_is_rejected() {
    for bad in ["reqwest", "hyper", "rustls", "h2", "ring"] {
        let ws = enclave(vec![
            n("factorcheck-domain"),
            n("tlsn-core"),
            n("ed25519-dalek"),
        ])
        .ext("tlsn-core", vec![n("some-helper")])
        .ext("some-helper", vec![n(bad)]);
        let v = check_all(&ws.graph());
        assert!(has(&v, Rule::EnclaveIsolation, bad), "{bad}: {v:?}");
    }
}

#[test]
fn nfr_04_enclave_transitive_approved_crypto_of_allowed_crates_is_accepted() {
    let ws = enclave(vec![n("factorcheck-domain"), n("ed25519-dalek"), n("sha2")]).ext(
        "ed25519-dalek",
        vec![n("curve25519-dalek"), n("sha2"), n("zeroize"), n("subtle")],
    );
    let v = check_all(&ws.graph());
    assert!(none_of(&v, Rule::EnclaveIsolation), "{v:?}");
}

// ---- voprf-threshold (D-41) ------------------------------------------------------------------------

#[test]
fn nfr_04_voprf_threshold_accepts_its_allowlist() {
    let v = check_all(
        &threshold(vec![
            n("curve25519-dalek"),
            n("sha2"),
            n("voprf"),
            n("subtle"),
            n("zeroize"),
            n("thiserror"),
        ])
        .graph(),
    );
    assert!(none_of(&v, Rule::ThresholdMinimal), "{v:?}");
}

#[test]
fn nfr_04_voprf_threshold_rejects_every_unlisted_direct_dependency() {
    for bad in [
        "rand_core",
        "hmac",
        "serde",
        "getrandom",
        "ed25519-dalek",
        "brand-new-crate",
    ] {
        let v = check_all(&threshold(vec![n("voprf"), n("sha2"), n(bad)]).graph());
        assert!(has(&v, Rule::ThresholdMinimal, bad), "{bad}: {v:?}");
    }
}

#[test]
fn nfr_04_voprf_threshold_transitive_networking_or_unapproved_crypto_is_rejected() {
    for bad in ["reqwest", "hyper", "ring", "chacha20poly1305"] {
        let ws = threshold(vec![n("voprf"), n("sha2"), n("curve25519-dalek")])
            .ext("voprf", vec![n(bad)]);
        let v = check_all(&ws.graph());
        assert!(has(&v, Rule::ThresholdMinimal, bad), "{bad}: {v:?}");
    }
}

// ---- adapters, services, bin: curated crypto registry with an approved subset (D-41) ----------------

#[test]
fn nfr_04_adapter_using_hpke_or_x25519_dalek_is_rejected_until_a_decision_approves_one() {
    for bad in [
        "hpke",
        "hpke-rs",
        "chacha20poly1305",
        "x25519-dalek",
        "hkdf",
    ] {
        for (name, dir) in [
            ("factorcheck-zktls", "crates/adapters/zktls"),
            ("factorcheck-operator", "services/operator"),
            ("factorcheck", "bin/factorcheck"),
        ] {
            let ws = with(name, dir, vec![n(bad)]);
            let v = check_all(&ws.graph());
            assert!(has(&v, Rule::CryptoAllowlist, bad), "{name} + {bad}: {v:?}");
        }
    }
}

#[test]
fn nfr_04_adapter_using_k256_or_alloy_is_accepted() {
    for ok in [
        "k256",
        "alloy",
        "alloy-primitives",
        "alloy-sol-types",
        "tlsn-core",
        "tlsn-prover",
    ] {
        let ws = with(
            "factorcheck-anchor-evm",
            "crates/adapters/anchor-evm",
            vec![n(ok), n("factorcheck-ports")],
        );
        let v = check_all(&ws.graph());
        assert!(none_of(&v, Rule::CryptoAllowlist), "{ok}: {v:?}");
    }
}

#[test]
fn nfr_04_adapter_unregistered_non_crypto_crates_are_not_restricted() {
    // the registry is a curated list of known crypto crates, not an allowlist of everything
    let ws = with(
        "factorcheck-http",
        "crates/adapters/http",
        vec![
            n("serde_json"),
            n("axum"),
            n("tokio"),
            n("factorcheck-ports"),
        ],
    );
    let v = check_all(&ws.graph());
    assert!(none_of(&v, Rule::CryptoAllowlist), "{v:?}");
}

#[test]
fn nfr_04_adapter_unapproved_known_crypto_is_rejected_by_name_for_the_whole_registry_core() {
    for bad in [
        "openssl",
        "ring",
        "rsa",
        "md5",
        "hkdf",
        "chacha20poly1305",
        "x25519-dalek",
        "hpke-rs",
    ] {
        let ws = with("factorcheck-taglog", "crates/adapters/taglog", vec![n(bad)]);
        let v = check_all(&ws.graph());
        assert!(has(&v, Rule::CryptoAllowlist, bad), "{bad}: {v:?}");
    }
}

// ---- enclave HPKE (D-41 CONFIRMED, lane s3-l3chpke) ------------------------------------------------------

#[test]
fn nfr_04_enclave_accepts_hpke_as_a_direct_dependency() {
    let ws = enclave(vec![
        n("factorcheck-domain"),
        n("factorcheck-voprf-threshold"),
        n("hpke"),
        n("rand_core"),
    ]);
    let v = check_all(&ws.graph());
    assert!(none_of(&v, Rule::EnclaveIsolation), "{v:?}");
    assert!(none_of(&v, Rule::CryptoAllowlist), "{v:?}");
}

#[test]
fn nfr_04_enclave_accepts_hpkes_own_dependency_set_when_reached_through_hpke() {
    let ws = enclave(vec![n("factorcheck-domain"), n("hpke")]).ext(
        "hpke",
        vec![
            n("x25519-dalek"),
            n("chacha20poly1305"),
            n("hkdf"),
            n("sha2"),
            n("zeroize"),
            n("subtle"),
            n("rand_core"),
        ],
    );
    let v = check_all(&ws.graph());
    assert!(v.is_empty(), "{v:?}");
}

#[test]
fn nfr_04_enclave_still_rejects_networking_reached_through_hpke() {
    for bad in ["reqwest", "hyper", "rustls", "ring"] {
        let ws = enclave(vec![n("factorcheck-domain"), n("hpke")])
            .ext("hpke", vec![n("sneaky")])
            .ext("sneaky", vec![n(bad)]);
        let v = check_all(&ws.graph());
        assert!(has(&v, Rule::EnclaveIsolation, bad), "{bad}: {v:?}");
    }
}

#[test]
fn nfr_04_enclave_rejects_the_hpke_suite_crates_as_direct_dependencies() {
    for bad in [
        "x25519-dalek",
        "chacha20poly1305",
        "hkdf",
        "hpke-rs",
        "hpke-ng",
    ] {
        let v = check_all(
            &enclave(vec![
                n("factorcheck-domain"),
                n("factorcheck-voprf-threshold"),
                n("hpke"),
                n(bad),
            ])
            .graph(),
        );
        assert!(has(&v, Rule::EnclaveIsolation, bad), "{bad}: {v:?}");
    }
}

#[test]
fn nfr_04_enclave_suite_crates_reached_through_a_non_hpke_crate_are_rejected() {
    for bad in ["x25519-dalek", "chacha20poly1305", "hkdf"] {
        let ws = enclave(vec![n("factorcheck-domain"), n("hpke"), n("tlsn-core")])
            .ext("tlsn-core", vec![n("some-helper")])
            .ext("some-helper", vec![n(bad)]);
        let v = check_all(&ws.graph());
        assert!(has(&v, Rule::EnclaveIsolation, bad), "{bad}: {v:?}");
    }
}

#[test]
fn nfr_04_domain_ports_and_app_still_reject_hpke() {
    for (name, dir) in [
        ("factorcheck-domain", "crates/domain"),
        ("factorcheck-ports", "crates/ports"),
        ("factorcheck-app", "crates/app"),
    ] {
        let v = check_all(&with(name, dir, vec![n("hpke")]).graph());
        assert!(!v.is_empty(), "{name}: hpke must be rejected");
    }
}

#[test]
fn nfr_04_threshold_still_rejects_hpke() {
    let v = check_all(&threshold(vec![n("hpke")]).graph());
    assert!(!v.is_empty(), "{v:?}");
}
