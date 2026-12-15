//! FR-ENC-04, FR-REC-02: the fake Nitro generator itself produces well-formed, correctly signed, deterministic
//! documents, so the verifier tests in `crates/adapters/enclave-host` rest on a checked fixture.

use ciborium::value::Value;
use factorcheck_testkit::nitro::{
    bound_user_data, ed25519_public, simulated_document, simulated_signature, CaBundle,
    FakeNitroPki, NitroDocSpec, PCR_LEN, USER_DATA_DOMAIN,
};
use p384::ecdsa::signature::Verifier;
use p384::ecdsa::{DerSignature, Signature, VerifyingKey};
use x509_cert::der::{Decode, Encode};
use x509_cert::Certificate;

fn pcrs() -> [[u8; PCR_LEN]; 3] {
    [[0x11; PCR_LEN], [0x22; PCR_LEN], [0x33; PCR_LEN]]
}

fn spec() -> NitroDocSpec {
    NitroDocSpec::new(pcrs(), &[7; 32], &[9; 32])
}

fn decode(bytes: &[u8]) -> Value {
    ciborium::de::from_reader(bytes).expect("document is CBOR")
}

fn key_of(cert: &Certificate) -> VerifyingKey {
    let raw = cert
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes();
    VerifyingKey::from_sec1_bytes(raw).expect("P-384 public key")
}

fn cert_signed_by(cert: &Certificate, issuer: &Certificate) -> bool {
    let tbs = cert.tbs_certificate.to_der().expect("tbs");
    let sig = DerSignature::from_bytes(cert.signature.raw_bytes()).expect("der signature");
    key_of(issuer).verify(&tbs, &sig).is_ok()
}

fn as_array(v: Value) -> Vec<Value> {
    match v {
        Value::Array(a) => a,
        other => panic!("not an array: {other:?}"),
    }
}

fn as_bytes(v: &Value) -> Vec<u8> {
    match v {
        Value::Bytes(b) => b.clone(),
        other => panic!("not bytes: {other:?}"),
    }
}

#[test]
fn fr_enc_04_fake_nitro_pki_is_deterministic_per_seed() {
    let a = FakeNitroPki::new(1);
    let b = FakeNitroPki::new(1);
    let c = FakeNitroPki::new(2);
    assert_eq!(a.root_der(), b.root_der());
    assert_eq!(a.document(&spec()), b.document(&spec()));
    assert_ne!(a.root_der(), c.root_der());
}

#[test]
fn fr_enc_04_fake_nitro_chain_is_root_intermediate_leaf_over_p384() {
    let pki = FakeNitroPki::new(3);
    let root = Certificate::from_der(&pki.root_der()).expect("root");
    let inter = Certificate::from_der(&pki.intermediate_der()).expect("intermediate");
    let leaf = Certificate::from_der(&pki.leaf_der()).expect("leaf");
    assert!(cert_signed_by(&root, &root), "root is self-signed");
    assert!(cert_signed_by(&inter, &root));
    assert!(cert_signed_by(&leaf, &inter));
    assert!(!cert_signed_by(&leaf, &root), "leaf is not issued by root");
    assert!(pki.root_pem().starts_with("-----BEGIN CERTIFICATE-----"));
}

#[test]
fn fr_enc_04_fake_nitro_validity_window_is_configurable() {
    let pki = FakeNitroPki::with_validity(4, 1_700_000_000_000, 1_710_000_000_000);
    let leaf = Certificate::from_der(&pki.leaf_der()).expect("leaf");
    let v = &leaf.tbs_certificate.validity;
    assert_eq!(v.not_before.to_unix_duration().as_secs(), 1_700_000_000);
    assert_eq!(v.not_after.to_unix_duration().as_secs(), 1_710_000_000);
}

#[test]
fn fr_enc_04_fake_nitro_document_is_cose_sign1_es384_with_valid_signature() {
    let pki = FakeNitroPki::new(5);
    let bytes = pki.document(&spec());
    let parts = as_array(decode(&bytes));
    assert_eq!(parts.len(), 4);
    let protected = as_bytes(&parts[0]);
    assert_eq!(
        decode(&protected),
        Value::Map(vec![(
            Value::Integer(1.into()),
            Value::Integer((-35).into())
        )])
    );
    assert_eq!(parts[1], Value::Map(Vec::new()));
    let payload = as_bytes(&parts[2]);
    let sig = as_bytes(&parts[3]);
    assert_eq!(sig.len(), 96, "ES384 signature is r || s");

    let mut tbs = Vec::new();
    ciborium::ser::into_writer(
        &Value::Array(vec![
            Value::Text("Signature1".into()),
            Value::Bytes(protected),
            Value::Bytes(Vec::new()),
            Value::Bytes(payload),
        ]),
        &mut tbs,
    )
    .expect("encode");
    let leaf = Certificate::from_der(&pki.leaf_der()).expect("leaf");
    let sig = Signature::from_slice(&sig).expect("raw signature");
    assert!(key_of(&leaf).verify(&tbs, &sig).is_ok());
}

#[test]
fn fr_enc_04_fake_nitro_payload_has_nitro_fields() {
    let pki = FakeNitroPki::new(6);
    let parts = as_array(decode(&pki.document(&spec())));
    let Value::Map(map) = decode(&as_bytes(&parts[2])) else {
        panic!("payload is not a map")
    };
    let get = |name: &str| {
        map.iter()
            .find(|(k, _)| matches!(k, Value::Text(t) if t == name))
            .map(|(_, v)| v.clone())
    };
    assert_eq!(get("digest"), Some(Value::Text("SHA384".into())));
    assert_eq!(get("certificate"), Some(Value::Bytes(pki.leaf_der())));
    assert_eq!(
        get("cabundle"),
        Some(Value::Array(vec![
            Value::Bytes(pki.root_der()),
            Value::Bytes(pki.intermediate_der())
        ]))
    );
    let Some(Value::Map(p)) = get("pcrs") else {
        panic!("no pcrs")
    };
    assert_eq!(p.len(), 3);
    assert_eq!(
        p[1],
        (Value::Integer(1.into()), Value::Bytes(vec![0x22; PCR_LEN]))
    );
    assert_eq!(
        get("user_data"),
        Some(Value::Bytes(bound_user_data(&[7; 32], &[9; 32])))
    );
    assert_eq!(get("public_key"), None);
    assert_eq!(get("nonce"), None);
}

#[test]
fn fr_enc_04_fake_nitro_spec_variants_change_the_document() {
    let pki = FakeNitroPki::new(7);
    let mut s = spec();
    s.tagged = true;
    assert_eq!(pki.document(&s)[0], 0xd2, "tag 18");
    assert_eq!(pki.document(&spec())[0], 0x84, "untagged array of four");
    for mode in [CaBundle::RootOnly, CaBundle::Empty] {
        let mut s = spec();
        s.cabundle = mode;
        assert_ne!(pki.document(&s), pki.document(&spec()));
    }
    let mut s = spec();
    s.user_data = None;
    assert_ne!(pki.document(&s), pki.document(&spec()));
}

#[test]
fn fr_enc_04_bound_user_data_is_domain_then_hpke_then_signing_key() {
    let ud = bound_user_data(&[1; 32], &[2; 32]);
    assert_eq!(ud.len(), USER_DATA_DOMAIN.len() + 64);
    assert_eq!(&ud[..USER_DATA_DOMAIN.len()], b"factorcheck/attestation/v1");
    assert_eq!(
        &ud[USER_DATA_DOMAIN.len()..USER_DATA_DOMAIN.len() + 32],
        &[1; 32]
    );
    assert_eq!(&ud[USER_DATA_DOMAIN.len() + 32..], &[2; 32]);
}

#[test]
fn fr_rec_09_simulated_document_is_canonical_json_with_a_valid_self_signature() {
    use ed25519_dalek::Verifier as _;
    let seed = [5u8; 32];
    let hpke = [6u8; 32];
    let doc = simulated_document(&seed, &hpke);
    let text = String::from_utf8(doc).expect("utf8");
    let pk = ed25519_public(&seed);
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let sig = simulated_signature(&seed, &hpke);
    assert_eq!(
        text,
        format!(
            "{{\"hpke_public_key\":\"{}\",\"kind\":\"simulated\",\"signature\":\"{}\",\"signing_public_key\":\"{}\"}}",
            hex(&hpke),
            hex(&sig),
            hex(&pk)
        )
    );
    let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk).expect("key");
    let sig = ed25519_dalek::Signature::from_bytes(&sig);
    assert!(vk.verify(&bound_user_data(&hpke, &pk), &sig).is_ok());
}
