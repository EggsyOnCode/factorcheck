//! FR-ZK-03: verification checks the notary signature against the configured notary key, the server name
//! against the adapter's expected host, the session time against freshness, and the disclosed fields against the
//! field map. Errors are the frozen `VerifyError` variants (docs/api.md).

use super::common::*;
use factorcheck_domain::shared::{Ed25519PublicKey, EvidenceMethod, Instant};
use factorcheck_ports::error::VerifyError;
use factorcheck_ports::verify::{EvidenceVerifier, Expectation, ProofBlob, VerifiedFacts};
use factorcheck_zktls::PresentationVerifier;

fn blob(bytes: &[u8]) -> ProofBlob {
    ProofBlob {
        method: EvidenceMethod::ZkTlsPresentation,
        bytes: bytes.to_vec(),
    }
}

fn verify_with(bytes: &[u8], expect: &Expectation) -> Result<VerifiedFacts, VerifyError> {
    verifier(core_mapping()).verify(&blob(bytes), expect)
}

fn ok_expectation() -> Expectation {
    expectation(Instant::from_millis(now_ms()), &CORE_NAMES)
}

fn captured() -> Instant {
    verify_with(&p1().bytes, &ok_expectation())
        .expect("baseline verifies")
        .captured_at
}

#[test]
fn fr_zk_03_valid_presentation_yields_facts_session_time_and_method() {
    let p = p1();
    let out = verify_with(&p.bytes, &ok_expectation()).expect("verifies");
    assert_eq!(out.facts, inv_1001_facts());
    assert_eq!(out.method, EvidenceMethod::ZkTlsPresentation);
    let t = out.captured_at.millis();
    let floor = p.started_ms.div_euclid(1000) * 1000 - 2_000;
    assert!(t >= floor && t <= p.finished_ms + 2_000, "captured_at {t}");
}

#[test]
fn fr_zk_03_verification_is_deterministic() {
    let a = verify_with(&p1().bytes, &ok_expectation()).expect("first");
    let b = verify_with(&p1().bytes, &ok_expectation()).expect("second");
    assert_eq!(a, b);
}

#[test]
fn fr_zk_03_notary_key_must_match_the_configured_key() {
    let wrong = ed25519_dalek::SigningKey::from_bytes(&OTHER_SEED).verifying_key();
    let mut expect = ok_expectation();
    expect.notary_key = Some(Ed25519PublicKey::from_bytes(wrong.to_bytes()));
    assert_eq!(
        verify_with(&p1().bytes, &expect),
        Err(VerifyError::NotarySignatureInvalid)
    );
}

#[test]
fn fr_zk_03_no_configured_notary_key_cannot_verify_a_presentation() {
    let mut expect = ok_expectation();
    expect.notary_key = None;
    assert_eq!(
        verify_with(&p1().bytes, &expect),
        Err(VerifyError::NotarySignatureInvalid)
    );
}

#[test]
fn fr_zk_03_server_name_must_match_the_expected_host() {
    let mut expect = ok_expectation();
    expect.expected_host = Some("portal-b.test".to_string());
    assert_eq!(
        verify_with(&p1().bytes, &expect),
        Err(VerifyError::ServerNameMismatch)
    );
}

#[test]
fn fr_zk_03_a_presentation_needs_an_expected_host() {
    let mut expect = ok_expectation();
    expect.expected_host = None;
    assert_eq!(
        verify_with(&p1().bytes, &expect),
        Err(VerifyError::ServerNameMismatch)
    );
}

#[test]
fn fr_zk_03_session_age_equal_to_the_limit_is_fresh_one_millisecond_more_is_stale() {
    let captured = captured();
    let limit_ms = 86_400_000;
    let mut at_limit = ok_expectation();
    at_limit.now = Instant::from_millis(captured.millis() + limit_ms);
    assert!(verify_with(&p1().bytes, &at_limit).is_ok());

    let mut past = ok_expectation();
    past.now = Instant::from_millis(captured.millis() + limit_ms + 1);
    assert_eq!(
        verify_with(&p1().bytes, &past),
        Err(VerifyError::SessionStale)
    );
}

#[test]
fn fr_zk_03_a_shorter_freshness_limit_makes_an_older_session_stale() {
    let captured = captured();
    let mut expect = ok_expectation();
    expect.freshness = factorcheck_domain::shared::FreshnessLimit::from_secs(60).expect("limit");
    expect.now = Instant::from_millis(captured.millis() + 61_000);
    assert_eq!(
        verify_with(&p1().bytes, &expect),
        Err(VerifyError::SessionStale)
    );
}

#[test]
fn fr_zk_03_disclosed_fields_must_equal_the_expected_field_set() {
    let now = Instant::from_millis(now_ms());
    let cases: [(&str, Vec<&str>); 4] = [
        (
            "one expected field missing",
            vec!["customer_invoice_ref", "po_no", "approved_amount"],
        ),
        (
            "an extra expected field that was not disclosed",
            vec![
                "customer_invoice_ref",
                "po_no",
                "approved_amount",
                "status",
                "remit_to",
            ],
        ),
        (
            "a different field name",
            vec![
                "customer_invoice_ref",
                "po_no",
                "approved_amount",
                "paid_amount",
            ],
        ),
        ("no expected fields", vec![]),
    ];
    for (label, names) in cases {
        let expect = expectation(now, &names);
        assert_eq!(
            verify_with(&p1().bytes, &expect),
            Err(VerifyError::FieldsMismatch),
            "{label}"
        );
    }
}

#[test]
fn fr_zk_03_expected_field_order_does_not_matter() {
    let now = Instant::from_millis(now_ms());
    let expect = expectation(
        now,
        &["status", "approved_amount", "po_no", "customer_invoice_ref"],
    );
    assert!(verify_with(&p1().bytes, &expect).is_ok());
}

#[test]
fn fr_zk_03_empty_garbage_and_truncated_proofs_are_malformed() {
    let expect = ok_expectation();
    assert_eq!(verify_with(&[], &expect), Err(VerifyError::MalformedProof));
    assert_eq!(
        verify_with(b"not a presentation at all", &expect),
        Err(VerifyError::MalformedProof)
    );
    let bytes = &p1().bytes;
    assert_eq!(
        verify_with(&bytes[..bytes.len() / 2], &expect),
        Err(VerifyError::MalformedProof)
    );
    assert_eq!(
        verify_with(&bytes[..bytes.len() - 1], &expect),
        Err(VerifyError::MalformedProof)
    );
}

#[test]
fn fr_zk_03_a_proof_claiming_another_method_is_malformed() {
    let proof = ProofBlob {
        method: EvidenceMethod::SignedMessage,
        bytes: p1().bytes.clone(),
    };
    let out = verifier(core_mapping()).verify(&proof, &ok_expectation());
    assert_eq!(out, Err(VerifyError::MalformedProof));
}

#[test]
fn fr_zk_03_flipping_a_byte_anywhere_of_the_presentation_fails_verification() {
    let bytes = &p1().bytes;
    let expect = ok_expectation();
    for at in [
        0,
        bytes.len() / 4,
        bytes.len() / 2,
        bytes.len() * 3 / 4,
        bytes.len() - 1,
    ] {
        let mut tampered = bytes.clone();
        tampered[at] ^= 0x01;
        assert!(
            verify_with(&tampered, &expect).is_err(),
            "flip at byte {at} of {} verified",
            bytes.len()
        );
    }
}

fn blob_of(bytes: &[u8]) -> ProofBlob {
    blob(bytes)
}

#[test]
fn fr_zk_03_presentation_against_portal_under_a_different_ca_is_rejected() {
    // Same notary key, same host name, fresh session, valid notary signature: the only difference is the CA
    // of the portal. The verifier trusts only the test CA (D-s3-l3b-9).
    let other = p_other();
    let out = verifier(core_mapping()).verify(&blob_of(&other.bytes), &ok_expectation());
    // Chain failures are mapped to ServerNameMismatch (D-s3-l3b-10); today the identity check is the one that
    // rejects (D-s4-l4tidy-2), so pin the exact variant rather than "any error".
    assert_eq!(
        out,
        Err(VerifyError::ServerNameMismatch),
        "a portal under an untrusted CA must be rejected as a server identity failure"
    );
}

#[test]
fn fr_zk_03_wrong_ca_rejection_is_caused_by_the_chain_alone() {
    // Same bytes, same expectation (right host, right notary key, fresh time), same mapping: the only thing
    // that differs between the two verifiers is the root set. If the chain were not what rejects, the second
    // verifier could not flip the outcome. Mutations that make the verifier accept any chain, or take its
    // roots from anywhere but its own configuration (for example the prover's), break the first assertion.
    let other = p_other();
    let expect = ok_expectation();
    let own = PresentationVerifier::new(core_mapping(), &env().ca_pem);
    assert_eq!(
        own.verify(&blob_of(&other.bytes), &expect),
        Err(VerifyError::ServerNameMismatch)
    );
    let trusting = PresentationVerifier::new(core_mapping(), &other_env().ca_pem);
    let out = trusting
        .verify(&blob_of(&other.bytes), &expect)
        .expect("only the chain differed");
    assert_eq!(out.facts, inv_1001_facts());
    // The host really matches in both cases: the same expectation also verifies the shared presentation.
    assert!(own.verify(&blob_of(&p1().bytes), &expect).is_ok());
}

#[test]
fn fr_zk_03_a_verifier_never_trusts_roots_it_was_not_given() {
    // Constructing verifiers or provers with other CAs must not change what an existing verifier trusts
    // (no process-wide root state, D-s3-l3b-9).
    let other = p_other();
    let expect = ok_expectation();
    let own = PresentationVerifier::new(core_mapping(), &env().ca_pem);
    let _trusting_other = PresentationVerifier::new(core_mapping(), &other_env().ca_pem);
    let _generous_prover = factorcheck_zktls::Prover::new(factorcheck_zktls::ProverConfig {
        notary_addr: env().notary_addr,
        trusted_root_pem: format!("{}\n{}", env().ca_pem, other_env().ca_pem),
    });
    assert!(own.verify(&blob_of(&other.bytes), &expect).is_err());
    let later = PresentationVerifier::new(core_mapping(), &env().ca_pem);
    assert!(later.verify(&blob_of(&other.bytes), &expect).is_err());
}

#[test]
fn fr_zk_03_trust_comes_only_from_the_verifier_roots_not_from_the_prover() {
    // The prover trusted both CAs and said so in its own configuration; the verifier's own roots decide.
    let other = p_other();
    let trusting_other = PresentationVerifier::new(core_mapping(), &other_env().ca_pem);
    let out = trusting_other
        .verify(&blob_of(&other.bytes), &ok_expectation())
        .expect("the same bytes verify once the verifier itself trusts that CA");
    assert_eq!(out.facts, inv_1001_facts());
    let both = format!("{}\n{}", env().ca_pem, other_env().ca_pem);
    assert!(PresentationVerifier::new(core_mapping(), &both)
        .verify(&blob_of(&other.bytes), &ok_expectation())
        .is_ok());
    // And the converse: a verifier that trusts only the other CA rejects the presentation under the test CA.
    assert!(trusting_other
        .verify(&blob_of(&p1().bytes), &ok_expectation())
        .is_err());
}

#[test]
fn fr_zk_03_empty_trusted_roots_rejects_all() {
    let expect = ok_expectation();
    for roots in ["", "   \n", "not a pem at all"] {
        let v = PresentationVerifier::new(core_mapping(), roots);
        for bytes in [&p1().bytes, &p_other().bytes] {
            assert!(
                v.verify(&blob_of(bytes), &expect).is_err(),
                "verifier with roots {roots:?} accepted a presentation"
            );
        }
    }
}
