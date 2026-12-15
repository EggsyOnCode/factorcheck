//! FR-REC-02 (verification logic), I11: COSE_Sign1 parse, certificate chain to the configured root, PCR0 to
//! PCR2 comparison and user-data key binding, against locally generated fake Nitro documents (D-19).
//! The real-hardware part of FR-REC-02 stays in docs/trace-deferred.yaml.
use crate::common::*;
use factorcheck_domain::shared::Instant;
use factorcheck_enclave_host::attestation::EnclaveAttestationVerifier;
use factorcheck_ports::{AttestationKind, AttestationVerifier, VerifyError};
use factorcheck_testkit::nitro::{bound_user_data, CaBundle, FakeNitroPki, PCR_LEN};

fn flip_last(mut b: Vec<u8>) -> Vec<u8> {
    let i = b.len() - 1;
    b[i] ^= 0x01;
    b
}

/// Flips one byte inside the first occurrence of `needle` (a value that sits in the signed payload).
fn flip_inside(mut b: Vec<u8>, needle: &[u8]) -> Vec<u8> {
    let at = b
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("needle present in document");
    b[at + needle.len() / 2] ^= 0x01;
    b
}

// ---- happy path ---------------------------------------------------------------------------------

#[test]
fn fr_rec_02_valid_nitro_document_yields_the_bound_keys() {
    let pki = pki();
    let got = verify_nitro(&verifier(&pki), pki.document(&spec())).expect("valid document");
    assert_eq!(got.kind, AttestationKind::Nitro);
    assert_eq!(got.signing_key.as_bytes(), &signing_pub());
    assert_eq!(got.hpke_key.as_bytes(), &HPKE);
}

#[test]
fn fr_rec_02_tagged_and_untagged_cose_sign1_both_parse() {
    let pki = pki();
    let v = verifier(&pki);
    for tagged in [false, true] {
        let mut s = spec();
        s.tagged = tagged;
        let got = verify_nitro(&v, pki.document(&s)).expect("valid document");
        assert_eq!(
            got.signing_key.as_bytes(),
            &signing_pub(),
            "tagged={tagged}"
        );
    }
}

#[test]
fn fr_rec_02_extra_pcrs_beyond_pcr2_and_optional_fields_are_ignored() {
    let pki = pki();
    let mut s = spec();
    s.pcrs.insert(3, vec![0xee; PCR_LEN]);
    s.pcrs.insert(4, vec![0xdd; PCR_LEN]);
    s.public_key = Some(vec![1, 2, 3]);
    s.nonce = Some(vec![4, 5, 6]);
    assert!(verify_nitro(&verifier(&pki), pki.document(&s)).is_ok());
}

#[test]
fn fr_rec_02_verification_is_a_pure_function_of_document_config_and_now() {
    let pki = pki();
    let v = verifier(&pki);
    let bytes = pki.document(&spec());
    let a = verify_nitro(&v, bytes.clone());
    let b = verify_nitro(&v, bytes);
    assert_eq!(a, b);
}

// ---- COSE_Sign1 parse ---------------------------------------------------------------------------

#[test]
fn fr_rec_02_unparseable_documents_are_malformed_proof() {
    let pki = pki();
    let v = verifier(&pki);
    let good = pki.document(&spec());
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("garbage", vec![0xff, 0x00, 0x12, 0x34]),
        ("ascii", b"not cbor at all".to_vec()),
        ("truncated", good[..good.len() / 2].to_vec()),
        ("cbor text", vec![0x63, b'a', b'b', b'c']),
        ("cbor map instead of array", vec![0xa0]),
        ("array of three", vec![0x83, 0x40, 0xa0, 0x40]),
        ("empty array", vec![0x80]),
    ];
    for (name, bytes) in cases {
        assert_eq!(
            verify_nitro(&v, bytes),
            Err(VerifyError::MalformedProof),
            "{name}"
        );
    }
}

#[test]
fn fr_rec_02_non_es384_algorithm_is_malformed_proof() {
    let pki = pki();
    for alg in [-7, -36, -8, 0] {
        let mut s = spec();
        s.alg = alg;
        assert_eq!(
            verify_nitro(&verifier(&pki), pki.document(&s)),
            Err(VerifyError::MalformedProof),
            "alg {alg}"
        );
    }
}

#[test]
fn fr_rec_02_digest_other_than_sha384_is_malformed_proof() {
    let pki = pki();
    for digest in ["SHA256", "SHA512", "", "sha384"] {
        let mut s = spec();
        s.digest = digest.to_string();
        assert_eq!(
            verify_nitro(&verifier(&pki), pki.document(&s)),
            Err(VerifyError::MalformedProof),
            "digest {digest:?}"
        );
    }
}

#[test]
fn fr_rec_02_simulated_json_bytes_under_nitro_kind_are_malformed_proof() {
    let pki = pki();
    let sim = factorcheck_testkit::nitro::simulated_document(&SIGNING_SEED, &HPKE);
    assert_eq!(
        verify_nitro(&verifier(&pki), sim),
        Err(VerifyError::MalformedProof)
    );
}

// ---- certificate chain --------------------------------------------------------------------------

#[test]
fn fr_rec_02_document_from_a_foreign_pki_is_chain_invalid() {
    let trusted = pki();
    let foreign = FakeNitroPki::new(99);
    assert_eq!(
        verify_nitro(&verifier(&trusted), foreign.document(&spec())),
        Err(VerifyError::AttestationChainInvalid)
    );
}

#[test]
fn fr_rec_02_missing_intermediate_is_chain_invalid() {
    let pki = pki();
    for mode in [CaBundle::RootOnly, CaBundle::Empty] {
        let mut s = spec();
        s.cabundle = mode;
        assert_eq!(
            verify_nitro(&verifier(&pki), pki.document(&s)),
            Err(VerifyError::AttestationChainInvalid),
            "{mode:?}"
        );
    }
}

#[test]
fn fr_rec_02_a_root_carried_in_the_document_is_not_trusted() {
    // the foreign document carries its own root in cabundle; only the configured root anchors trust
    let foreign = FakeNitroPki::new(7);
    let trusted = pki();
    let got = verify_nitro(&verifier(&trusted), foreign.document(&spec()));
    assert_eq!(got, Err(VerifyError::AttestationChainInvalid));
}

#[test]
fn fr_rec_02_expired_certificates_are_chain_invalid() {
    let pki = FakeNitroPki::with_validity(42, 1_700_000_000_000, 1_710_000_000_000);
    let v = verifier(&pki);
    let bytes = pki.document(&spec());
    // now() is 2027, after not_after
    assert_eq!(
        verify_nitro(&v, bytes),
        Err(VerifyError::AttestationChainInvalid)
    );
}

#[test]
fn fr_rec_02_not_yet_valid_certificates_are_chain_invalid() {
    let pki = pki();
    let v = verifier(&pki);
    let early = Instant::from_millis(1_700_000_000_000); // 2023, before 2026
    assert_eq!(
        AttestationVerifier::verify(&v, &nitro_doc(pki.document(&spec())), early),
        Err(VerifyError::AttestationChainInvalid)
    );
}

#[test]
fn fr_rec_02_validity_is_judged_at_the_passed_in_now_not_the_wall_clock() {
    let pki = FakeNitroPki::with_validity(42, 1_700_000_000_000, 1_710_000_000_000);
    let v = verifier(&pki);
    let inside = Instant::from_millis(1_705_000_000_000);
    let got = AttestationVerifier::verify(&v, &nitro_doc(pki.document(&spec())), inside);
    assert!(got.is_ok(), "{got:?}");
}

#[test]
fn fr_rec_02_flipped_cose_signature_is_chain_invalid() {
    let pki = pki();
    let bytes = flip_last(pki.document(&spec()));
    assert_eq!(
        verify_nitro(&verifier(&pki), bytes),
        Err(VerifyError::AttestationChainInvalid)
    );
}

#[test]
fn fr_rec_02_tampered_signed_payload_is_chain_invalid_before_any_pcr_check() {
    let pki = pki();
    // change a PCR0 byte inside the signed payload: the signature no longer verifies
    let bytes = flip_inside(pki.document(&spec()), &PCR0);
    assert_eq!(
        verify_nitro(&verifier(&pki), bytes),
        Err(VerifyError::AttestationChainInvalid)
    );
}

// ---- PCR0 to PCR2 -------------------------------------------------------------------------------

#[test]
fn fr_rec_02_each_of_pcr0_pcr1_pcr2_is_compared() {
    let pki = pki();
    for i in 0u8..3 {
        let mut s = spec();
        let v = s.pcrs.get_mut(&i).expect("pcr present");
        v[0] ^= 0xff;
        assert_eq!(
            verify_nitro(&verifier(&pki), pki.document(&s)),
            Err(VerifyError::PcrMismatch),
            "pcr{i}"
        );
    }
}

#[test]
fn fr_rec_02_a_missing_pcr_is_a_mismatch() {
    let pki = pki();
    for i in 0u8..3 {
        let mut s = spec();
        s.pcrs.remove(&i);
        assert_eq!(
            verify_nitro(&verifier(&pki), pki.document(&s)),
            Err(VerifyError::PcrMismatch),
            "pcr{i} removed"
        );
    }
}

#[test]
fn fr_rec_02_pcr_values_of_the_wrong_length_are_a_mismatch() {
    let pki = pki();
    for len in [0usize, 47, 49, 96] {
        let mut s = spec();
        s.pcrs.insert(0, vec![0x10; len]);
        assert_eq!(
            verify_nitro(&verifier(&pki), pki.document(&s)),
            Err(VerifyError::PcrMismatch),
            "len {len}"
        );
    }
}

#[test]
fn fr_rec_02_all_zero_debug_pcrs_do_not_match_a_real_measurement() {
    let pki = pki();
    let mut s = spec();
    for i in 0u8..3 {
        s.pcrs.insert(i, vec![0; PCR_LEN]);
    }
    assert_eq!(
        verify_nitro(&verifier(&pki), pki.document(&s)),
        Err(VerifyError::PcrMismatch)
    );
}

// ---- user-data key binding ----------------------------------------------------------------------

#[test]
fn fr_rec_02_bad_user_data_is_a_binding_mismatch() {
    let pki = pki();
    let good = bound_user_data(&HPKE, &signing_pub());
    let mut wrong_domain = good.clone();
    wrong_domain[0] = b'X';
    let mut trailing = good.clone();
    trailing.push(0);
    let cases: Vec<(&str, Option<Vec<u8>>)> = vec![
        ("missing", None),
        ("empty", Some(vec![])),
        ("wrong domain", Some(wrong_domain)),
        ("truncated", Some(good[..good.len() - 1].to_vec())),
        ("trailing byte", Some(trailing)),
        ("keys only, no domain", Some(good[26..].to_vec())),
        ("domain only", Some(good[..26].to_vec())),
    ];
    for (name, ud) in cases {
        let mut s = spec();
        s.user_data = ud;
        assert_eq!(
            verify_nitro(&verifier(&pki), pki.document(&s)),
            Err(VerifyError::UserDataBindingMismatch),
            "{name}"
        );
    }
}

#[test]
fn fr_rec_02_the_keys_returned_are_exactly_the_ones_in_user_data() {
    let pki = pki();
    let hpke = [0x01; 32];
    let signing = [0x02; 32];
    let mut s = spec();
    s.user_data = Some(bound_user_data(&hpke, &signing));
    let got = verify_nitro(&verifier(&pki), pki.document(&s)).expect("valid");
    assert_eq!(got.hpke_key.as_bytes(), &hpke);
    assert_eq!(got.signing_key.as_bytes(), &signing);
}

// ---- check order --------------------------------------------------------------------------------

#[test]
fn fr_rec_02_check_order_is_parse_then_chain_then_pcr_then_user_data() {
    let trusted = pki();
    let foreign = FakeNitroPki::new(5);
    let v = verifier(&trusted);

    // chain beats pcr and user data
    let mut s = spec();
    s.pcrs.insert(0, vec![0; PCR_LEN]);
    s.user_data = None;
    assert_eq!(
        verify_nitro(&v, foreign.document(&s)),
        Err(VerifyError::AttestationChainInvalid)
    );

    // pcr beats user data
    assert_eq!(
        verify_nitro(&v, trusted.document(&s)),
        Err(VerifyError::PcrMismatch)
    );

    // user data last
    let mut s = spec();
    s.user_data = None;
    assert_eq!(
        verify_nitro(&v, trusted.document(&s)),
        Err(VerifyError::UserDataBindingMismatch)
    );
}

// ---- the simulated flag never loosens Nitro verification ------------------------------------------

#[test]
fn i11_accepting_simulated_mode_does_not_relax_nitro_checks() {
    let pki = pki();
    let v = EnclaveAttestationVerifier::new(config(&pki, true));
    let mut s = spec();
    s.pcrs.insert(1, vec![0; PCR_LEN]);
    assert_eq!(
        verify_nitro(&v, pki.document(&s)),
        Err(VerifyError::PcrMismatch)
    );
    assert_eq!(
        verify_nitro(&v, FakeNitroPki::new(8).document(&spec())),
        Err(VerifyError::AttestationChainInvalid)
    );
    let ok = verify_nitro(&v, pki.document(&spec())).expect("valid nitro");
    assert_eq!(ok.kind, AttestationKind::Nitro);
}
