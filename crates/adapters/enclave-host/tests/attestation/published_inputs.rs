//! FR-ENC-04: any participant can verify an attestation document against the published PCRs (hex) and the
//! AWS Nitro root certificate (PEM), without trusting the host.
use crate::common::*;
use factorcheck_domain::shared::HexBytes;
use factorcheck_enclave_host::attestation::{
    EnclaveAttestationVerifier, Pcrs, TrustedRoot, VerifierConfig,
};
use factorcheck_ports::{AttestationDoc, AttestationVerifier, VerifyError};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn fr_enc_04_root_certificate_loads_from_pem_and_from_der_identically() {
    let pki = pki();
    let from_pem = TrustedRoot::from_pem(&pki.root_pem()).expect("pem");
    let from_der = TrustedRoot::from_der(pki.root_der()).expect("der");
    assert_eq!(from_pem, from_der);
}

#[test]
fn fr_enc_04_unparseable_root_certificates_are_malformed_proof() {
    assert_eq!(
        TrustedRoot::from_der(vec![1, 2, 3]),
        Err(VerifyError::MalformedProof)
    );
    assert_eq!(
        TrustedRoot::from_der(vec![]),
        Err(VerifyError::MalformedProof)
    );
    assert_eq!(
        TrustedRoot::from_pem("not a certificate"),
        Err(VerifyError::MalformedProof)
    );
    assert_eq!(
        TrustedRoot::from_pem("-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n"),
        Err(VerifyError::MalformedProof)
    );
}

#[test]
fn fr_enc_04_published_pcrs_parse_from_96_hex_characters_each() {
    let got = Pcrs::from_hex(&hex(&PCR0), &hex(&PCR1), &hex(&PCR2)).expect("hex");
    assert_eq!(got, pcrs());
}

#[test]
fn fr_enc_04_published_pcrs_with_bad_hex_or_length_are_malformed_proof() {
    let (a, b, c) = (hex(&PCR0), hex(&PCR1), hex(&PCR2));
    for (x, y, z) in [
        (a[2..].to_string(), b.clone(), c.clone()),
        (a.clone(), format!("{b}00"), c.clone()),
        (a.clone(), b.clone(), "zz".repeat(48)),
        (String::new(), b.clone(), c.clone()),
        (a.clone(), b.clone(), format!("{c}0")),
    ] {
        assert_eq!(
            Pcrs::from_hex(&x, &y, &z),
            Err(VerifyError::MalformedProof),
            "{x} {y} {z}"
        );
    }
}

#[test]
fn fr_enc_04_a_participant_verifies_a_served_document_from_published_values_only() {
    let pki = pki();
    // what the participant has: the published root PEM, the published PCR hex strings, the served JSON
    let served = serde_json::json!({
        "kind": "nitro",
        "document": hex(&pki.document(&spec())),
    });
    let doc: AttestationDoc = serde_json::from_value(served).expect("served shape");
    let v = EnclaveAttestationVerifier::new(VerifierConfig {
        root: TrustedRoot::from_pem(&pki.root_pem()).expect("pem"),
        pcrs: Pcrs::from_hex(&hex(&PCR0), &hex(&PCR1), &hex(&PCR2)).expect("pcrs"),
        accept_simulated_enclave: false,
    });
    let got = v.verify(&doc, now()).expect("verifies");
    assert_eq!(got.signing_key.as_bytes(), &signing_pub());
    assert_eq!(got.hpke_key.as_bytes(), &HPKE);
}

#[test]
fn fr_enc_04_a_participant_with_a_different_published_measurement_rejects_the_document() {
    let pki = pki();
    let mut other = PCR2;
    other[47] ^= 1;
    let v = EnclaveAttestationVerifier::new(VerifierConfig {
        root: TrustedRoot::from_pem(&pki.root_pem()).expect("pem"),
        pcrs: Pcrs::from_hex(&hex(&PCR0), &hex(&PCR1), &hex(&other)).expect("pcrs"),
        accept_simulated_enclave: false,
    });
    let doc = AttestationDoc {
        kind: factorcheck_ports::AttestationKind::Nitro,
        document: HexBytes::new(pki.document(&spec())),
    };
    assert_eq!(v.verify(&doc, now()), Err(VerifyError::PcrMismatch));
}

#[test]
fn fr_enc_04_the_verifier_can_be_shared_across_threads() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<EnclaveAttestationVerifier>();
    assert_send_sync::<VerifierConfig>();
}

#[test]
fn fr_enc_04_the_config_is_cloneable_and_comparable() {
    let pki = pki();
    let c = config(&pki, false);
    assert_eq!(c.clone(), c);
    assert_ne!(c, config(&pki, true));
}
