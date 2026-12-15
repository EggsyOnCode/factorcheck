//! NFR-04 round 2 (D-46, D-41): strict direct normal-dependency allowlists for `crates/ports` and `crates/app`.
//! Expected API: `archtest::Rule::PortsAllowlist` and `archtest::Rule::AppAllowlist` (new variants; see the
//! header of `nfr_04_dependency_rules.rs`).
//!   ports: workspace {domain}, serde, thiserror.   app: workspace {domain, ports, config}, serde, thiserror.
mod common;
mod fake;
use archtest::{check_all, Rule, Violation};
use fake::*;

fn with(name: &str, dir: &str, deps: Vec<(String, Kind)>) -> Ws {
    healthy().member(name, dir, deps).without_earlier(name)
}

fn has(v: &[Violation], rule: Rule, dep: &str) -> bool {
    v.iter().any(|x| x.rule == rule && x.dependency == dep)
}

#[test]
fn nfr_04_ports_accepts_domain_serde_thiserror() {
    let ws = with(
        "factorcheck-ports",
        "crates/ports",
        vec![n("factorcheck-domain"), n("serde"), n("thiserror")],
    );
    let v = check_all(&ws.graph());
    assert!(v.is_empty(), "{v:?}");
}

#[test]
fn nfr_04_ports_rejects_unlisted_direct_dependencies() {
    for bad in [
        "tokio",
        "serde_json",
        "ring",
        "brand-new-crate",
        "factorcheck-app",
        "factorcheck-clock",
        "factorcheck-config",
    ] {
        let ws = with(
            "factorcheck-ports",
            "crates/ports",
            vec![n("factorcheck-domain"), n(bad)],
        );
        let v = check_all(&ws.graph());
        assert!(has(&v, Rule::PortsAllowlist, bad), "{bad}: {v:?}");
    }
}

#[test]
fn nfr_04_app_accepts_domain_ports_config_serde_thiserror() {
    let ws = with(
        "factorcheck-app",
        "crates/app",
        vec![
            n("factorcheck-domain"),
            n("factorcheck-ports"),
            n("factorcheck-config"),
            n("serde"),
            n("thiserror"),
            dev("factorcheck-testkit"),
        ],
    );
    let v = check_all(&ws.graph());
    assert!(v.is_empty(), "{v:?}");
}

#[test]
fn nfr_04_app_rejects_unlisted_direct_dependencies() {
    for bad in [
        "tokio",
        "serde_json",
        "hmac",
        "ring",
        "brand-new-crate",
        "factorcheck-enclave",
    ] {
        let ws = with(
            "factorcheck-app",
            "crates/app",
            vec![n("factorcheck-domain"), n("factorcheck-ports"), n(bad)],
        );
        let v = check_all(&ws.graph());
        assert!(has(&v, Rule::AppAllowlist, bad), "{bad}: {v:?}");
    }
}

#[test]
fn nfr_04_app_adapter_dependency_is_reported_by_both_rule_3_and_the_allowlist() {
    let ws = with(
        "factorcheck-app",
        "crates/app",
        vec![n("factorcheck-domain"), n("factorcheck-clock")],
    );
    let v = check_all(&ws.graph());
    assert!(has(&v, Rule::AppNoAdapters, "factorcheck-clock"), "{v:?}");
    assert!(has(&v, Rule::AppAllowlist, "factorcheck-clock"), "{v:?}");
}
