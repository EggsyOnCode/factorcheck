//! FR-ZK-01: the prover notarizes a TLS 1.2 session with the configured notary, using the pinned TLSNotary
//! release (D-15, D-s3-l3b-1).

use super::common::*;
use factorcheck_ports::error::SourceError;
use factorcheck_zktls::{inspect, Prover, ProverConfig, TLSN_RELEASE};

fn read(path: &str) -> String {
    let p = format!("{}/{path}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("read {p}: {e}"))
}

#[test]
fn fr_zk_01_tlsn_release_constant_is_the_pinned_tag() {
    assert_eq!(TLSN_RELEASE, "v0.1.0-beta.1");
}

#[test]
fn fr_zk_01_manifest_pins_tlsn_by_exact_tag_or_exact_version() {
    let manifest = read("Cargo.toml");
    let tlsn_lines: Vec<&str> = manifest
        .lines()
        .filter(|l| l.trim_start().starts_with("tlsn"))
        .collect();
    assert!(
        !tlsn_lines.is_empty(),
        "crates/adapters/zktls/Cargo.toml must depend on a tlsn crate"
    );
    for line in tlsn_lines {
        let git_tag = line.contains("tag = \"v0.1.0-beta.1\"");
        let exact = line.contains("\"=0.1.0-beta.1\"");
        assert!(
            git_tag || exact,
            "tlsn dependency not pinned exactly: {line}"
        );
    }
}

#[test]
fn fr_zk_01_decision_records_tag_and_msrv_result() {
    let log = read("../../../docs/decisions.md");
    let start = log
        .find("### D-s3-l3b-1")
        .expect("docs/decisions.md must contain D-s3-l3b-1");
    let section = &log[start..];
    let end = section[4..].find("\n### ").map_or(section.len(), |i| i + 4);
    let section = &section[..end];
    assert!(
        section.contains("PROVISIONAL"),
        "D-s3-l3b-1 must be PROVISIONAL"
    );
    assert!(
        section.contains("v0.1.0-beta.1"),
        "D-s3-l3b-1 must name the tag"
    );
    assert!(
        section.contains("1.95"),
        "D-s3-l3b-1 must record the MSRV result"
    );
}

#[test]
fn fr_zk_01_notarizes_a_tls12_session_with_the_configured_notary() {
    let p = p1();
    assert!(!p.bytes.is_empty());
    let info = inspect(&p.bytes, &env().notary_key).expect("notary signature verifies");
    assert_eq!(info.server_name, HOST);
    assert_eq!(info.tls_version, "1.2");
    let secs = |ms: i64| ms.div_euclid(1000) * 1000;
    let t = info.session_time.millis();
    assert!(
        t >= secs(p.started_ms) - 2_000 && t <= p.finished_ms + 2_000,
        "session time {t} outside [{}, {}]",
        p.started_ms,
        p.finished_ms
    );
}

#[test]
fn fr_zk_01_presentation_is_signed_by_the_configured_notary_only() {
    let other = ed25519_dalek::SigningKey::from_bytes(&OTHER_SEED).verifying_key();
    let other = factorcheck_domain::shared::Ed25519PublicKey::from_bytes(other.to_bytes());
    assert!(inspect(&p1().bytes, &other).is_err());
}

#[test]
fn fr_zk_01_unreachable_notary_is_unavailable() {
    let e = env();
    let prover = Prover::new(ProverConfig {
        notary_addr: closed_port_addr(),
        trusted_root_pem: e.ca_pem.clone(),
    });
    let err = prover
        .prove(&request(e.portal12, HOST, "INV-1001", core_fields(), TOKEN))
        .expect_err("no notary");
    assert_eq!(err, SourceError::Unavailable);
}

#[test]
fn fr_zk_01_unreachable_portal_is_unavailable() {
    let err = prover()
        .prove(&request(
            closed_port_addr(),
            HOST,
            "INV-1001",
            core_fields(),
            TOKEN,
        ))
        .expect_err("no portal");
    assert_eq!(err, SourceError::Unavailable);
}

#[test]
fn fr_zk_01_certificate_from_an_untrusted_root_is_unavailable() {
    let e = env();
    let stranger = factorcheck_mock_portal::certs::Ca::generate().expect("ca");
    let prover = Prover::new(ProverConfig {
        notary_addr: e.notary_addr,
        trusted_root_pem: stranger.cert_pem(),
    });
    let err = prover
        .prove(&request(e.portal12, HOST, "INV-1001", core_fields(), TOKEN))
        .expect_err("untrusted root");
    assert_eq!(err, SourceError::Unavailable);
}

#[test]
fn fr_zk_01_server_name_not_in_the_certificate_is_unavailable() {
    let e = env();
    let err = prover()
        .prove(&request(
            e.portal12,
            "not-a-portal.example",
            "INV-1001",
            core_fields(),
            TOKEN,
        ))
        .expect_err("name mismatch");
    assert_eq!(err, SourceError::Unavailable);
}
