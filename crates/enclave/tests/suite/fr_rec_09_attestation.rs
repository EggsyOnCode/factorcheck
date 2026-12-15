//! FR-REC-09 (D-49.12, `docs/wire/sealed-input.md`): the simulated attestation document is the canonical JSON
//! `{"hpke_public_key", "kind": "simulated", "signature", "signing_public_key"}` where `signature` is ed25519 by
//! the signing key over `"factorcheck/attestation/v1" || hpke_public_key || signing_public_key`.

use crate::common::*;
use ed25519_dalek::{Signature, VerifyingKey};
use factorcheck_domain::shared::ATTESTATION_USER_DATA_DOMAIN;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

#[test]
fn fr_rec_09_the_simulated_attestation_document_is_canonical_json_with_the_four_members() {
    let w = world();
    let doc = w.engine.attestation_document();
    let value: serde_json::Value = serde_json::from_slice(&doc).expect("json");
    let obj = value.as_object().expect("object");
    let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        vec!["hpke_public_key", "kind", "signature", "signing_public_key"]
    );
    assert_eq!(obj["kind"], "simulated");
    assert_eq!(
        canonical(&value).as_bytes(),
        doc.as_slice(),
        "bytes are canonical"
    );
}

#[test]
fn fr_rec_09_the_document_binds_the_hpke_key_and_the_signing_key() {
    let w = world();
    let doc = w.engine.attestation_document();
    let value: serde_json::Value = serde_json::from_slice(&doc).expect("json");
    let hpke = unhex(value["hpke_public_key"].as_str().expect("hpke"));
    let signing = unhex(value["signing_public_key"].as_str().expect("signing"));
    assert_eq!(hpke, ENCLAVE_HPKE.to_vec());
    assert_eq!(signing, w.engine.signing_public_key().to_vec());
    assert_eq!(w.engine.hpke_public_key(), ENCLAVE_HPKE);
}

#[test]
fn fr_rec_09_the_document_signature_verifies_under_the_signing_key() {
    let w = world();
    let doc = w.engine.attestation_document();
    let value: serde_json::Value = serde_json::from_slice(&doc).expect("json");
    let hpke = unhex(value["hpke_public_key"].as_str().expect("hpke"));
    let signing = unhex(value["signing_public_key"].as_str().expect("signing"));
    let sig: [u8; 64] = unhex(value["signature"].as_str().expect("sig"))
        .try_into()
        .expect("64");
    let mut message = ATTESTATION_USER_DATA_DOMAIN.as_bytes().to_vec();
    message.extend_from_slice(&hpke);
    message.extend_from_slice(&signing);
    let key = VerifyingKey::from_bytes(&signing.try_into().expect("32")).expect("key");
    key.verify_strict(&message, &Signature::from_bytes(&sig))
        .expect("verifies");
}

#[test]
fn fr_rec_09_the_document_is_stable_for_one_engine() {
    let w = world();
    assert_eq!(
        w.engine.attestation_document(),
        w.engine.attestation_document()
    );
}

#[test]
fn fr_rec_09_the_engine_reports_its_mode() {
    assert!(world_with(true, 1, ProxyRig::new(1)).engine.simulated());
    assert!(!world_with(false, 1, ProxyRig::new(1)).engine.simulated());
}
