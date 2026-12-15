//! I11, FR-REC-09: a simulated attestation is explicitly marked simulated and is rejected unless
//! `accept_simulated_enclave` is configured. Document format: docs/wire/sealed-input.md.
use crate::common::*;
use factorcheck_enclave_host::attestation::EnclaveAttestationVerifier;
use factorcheck_ports::{AttestationKind, AttestationVerifier, VerifyError};
use factorcheck_testkit::nitro::{
    ed25519_public, simulated_document, simulated_json, simulated_signature,
};

fn accepting() -> EnclaveAttestationVerifier {
    EnclaveAttestationVerifier::new(config(&pki(), true))
}

fn rejecting() -> EnclaveAttestationVerifier {
    EnclaveAttestationVerifier::new(config(&pki(), false))
}

fn good() -> Vec<u8> {
    simulated_document(&SIGNING_SEED, &HPKE)
}

fn verify_sim(
    v: &EnclaveAttestationVerifier,
    bytes: Vec<u8>,
) -> Result<factorcheck_ports::VerifiedAttestation, VerifyError> {
    v.verify(&simulated_doc(bytes), now())
}

#[test]
fn i11_simulated_attestation_is_rejected_by_default() {
    assert_eq!(
        verify_sim(&rejecting(), good()),
        Err(VerifyError::SimulatedNotAccepted)
    );
}

#[test]
fn i11_simulated_rejection_does_not_depend_on_the_document_being_valid() {
    for bytes in [
        vec![],
        b"garbage".to_vec(),
        vec![0x84, 0x40, 0xa0, 0x40, 0x40],
    ] {
        assert_eq!(
            verify_sim(&rejecting(), bytes),
            Err(VerifyError::SimulatedNotAccepted)
        );
    }
}

#[test]
fn i11_simulated_attestation_is_accepted_when_configured_and_marked_simulated() {
    let got = verify_sim(&accepting(), good()).expect("simulated accepted");
    assert_eq!(got.kind, AttestationKind::Simulated);
    assert_eq!(got.signing_key.as_bytes(), &signing_pub());
    assert_eq!(got.hpke_key.as_bytes(), &HPKE);
}

#[test]
fn fr_rec_09_the_default_configuration_does_not_accept_simulated_mode() {
    // `config(.., false)` mirrors `features.accept_simulated_enclave = false` (docs/config-keys.md)
    let v = EnclaveAttestationVerifier::new(config(&pki(), false));
    assert_eq!(
        verify_sim(&v, good()),
        Err(VerifyError::SimulatedNotAccepted)
    );
}

#[test]
fn i11_a_forged_simulated_signature_is_a_binding_mismatch() {
    let mut sig = simulated_signature(&SIGNING_SEED, &HPKE);
    sig[0] ^= 0x01;
    let doc = simulated_json(&HPKE, &signing_pub(), &sig);
    assert_eq!(
        verify_sim(&accepting(), doc),
        Err(VerifyError::UserDataBindingMismatch)
    );
}

#[test]
fn i11_swapping_the_hpke_key_under_a_valid_signature_is_a_binding_mismatch() {
    // the attacker keeps the signature over the honest HPKE key but substitutes his own
    let sig = simulated_signature(&SIGNING_SEED, &HPKE);
    let doc = simulated_json(&[0xbb; 32], &signing_pub(), &sig);
    assert_eq!(
        verify_sim(&accepting(), doc),
        Err(VerifyError::UserDataBindingMismatch)
    );
}

#[test]
fn i11_swapping_the_signing_key_is_a_binding_mismatch() {
    let sig = simulated_signature(&SIGNING_SEED, &HPKE);
    let other = ed25519_public(&[0x77; 32]);
    let doc = simulated_json(&HPKE, &other, &sig);
    assert_eq!(
        verify_sim(&accepting(), doc),
        Err(VerifyError::UserDataBindingMismatch)
    );
}

#[test]
fn i11_a_self_signature_by_another_key_is_a_binding_mismatch() {
    let other_seed = [0x66; 32];
    let sig = simulated_signature(&other_seed, &HPKE);
    let doc = simulated_json(&HPKE, &signing_pub(), &sig);
    assert_eq!(
        verify_sim(&accepting(), doc),
        Err(VerifyError::UserDataBindingMismatch)
    );
}

#[test]
fn fr_rec_09_malformed_simulated_documents_are_malformed_proof() {
    let text = String::from_utf8(good()).expect("utf8");
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("garbage", b"\xff\xfe".to_vec()),
        ("not json", b"hello".to_vec()),
        ("json array", b"[]".to_vec()),
        (
            "missing signature",
            br#"{"hpke_public_key":"00","kind":"simulated"}"#.to_vec(),
        ),
        (
            "kind is nitro",
            text.replace("\"simulated\"", "\"nitro\"").into_bytes(),
        ),
        (
            "extra member",
            text.replacen('{', "{\"extra\":\"1\",", 1).into_bytes(),
        ),
        (
            "hpke key of 31 bytes",
            text.replacen(&"aa".repeat(32), &"aa".repeat(31), 1)
                .into_bytes(),
        ),
        (
            "non-hex key",
            text.replacen(&"aa".repeat(32), &"zz".repeat(32), 1)
                .into_bytes(),
        ),
        (
            "cbor under simulated kind",
            vec![0x84, 0x40, 0xa0, 0x40, 0x40],
        ),
    ];
    for (name, bytes) in cases {
        assert_eq!(
            verify_sim(&accepting(), bytes),
            Err(VerifyError::MalformedProof),
            "{name}"
        );
    }
}
