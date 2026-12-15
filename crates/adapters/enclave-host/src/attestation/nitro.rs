//! Nitro attestation: COSE_Sign1 (ES384) over a CBOR payload, P-384 certificate chain (FR-REC-02).
//! Check order: parse, chain and signature, PCRs, user data (D-s3-l3d-2).

use super::{VerifierConfig, PCR_LEN, USER_DATA_DOMAIN};
use ciborium::value::Value;
use factorcheck_domain::shared::{Ed25519PublicKey, HpkePublicKey, Instant};
use factorcheck_ports::{AttestationKind, VerifiedAttestation, VerifyError};
use p384::ecdsa::signature::Verifier;
use p384::ecdsa::{Signature, VerifyingKey};
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::BasicConstraints;
use x509_cert::Certificate;

const COSE_TAG_SIGN1: u64 = 18;
const COSE_ALG_ES384: i128 = -35;
const COSE_ALG_LABEL: i128 = 1;
/// ecdsa-with-SHA384, the only certificate signature algorithm accepted.
const ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";
const MAX_CHAIN: usize = 8;

type Malformed<T> = Result<T, VerifyError>;

struct Parsed {
    protected: Vec<u8>,
    payload: Vec<u8>,
    signature: Vec<u8>,
    leaf: Certificate,
    bundle: Vec<Certificate>,
    pcrs: Vec<(i128, Vec<u8>)>,
    user_data: Option<Vec<u8>>,
}

fn decode_cbor(bytes: &[u8]) -> Malformed<Value> {
    let mut reader = bytes;
    let value: Value =
        ciborium::de::from_reader(&mut reader).map_err(|_| VerifyError::MalformedProof)?;
    if !reader.is_empty() {
        return Err(VerifyError::MalformedProof);
    }
    Ok(value)
}

fn encode_cbor(value: &Value) -> Malformed<Vec<u8>> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(value, &mut out).map_err(|_| VerifyError::MalformedProof)?;
    Ok(out)
}

fn bytes_of(v: &Value) -> Malformed<Vec<u8>> {
    match v {
        Value::Bytes(b) => Ok(b.clone()),
        _ => Err(VerifyError::MalformedProof),
    }
}

fn cert_of(v: &Value) -> Malformed<Certificate> {
    Certificate::from_der(&bytes_of(v)?).map_err(|_| VerifyError::MalformedProof)
}

fn field<'a>(map: &'a [(Value, Value)], name: &str) -> Option<&'a Value> {
    map.iter()
        .find(|(k, _)| matches!(k, Value::Text(t) if t == name))
        .map(|(_, v)| v)
}

fn parse(bytes: &[u8]) -> Malformed<Parsed> {
    let mut top = decode_cbor(bytes)?;
    if let Value::Tag(tag, inner) = top {
        if tag != COSE_TAG_SIGN1 {
            return Err(VerifyError::MalformedProof);
        }
        top = *inner;
    }
    let Value::Array(items) = top else {
        return Err(VerifyError::MalformedProof);
    };
    let [protected, unprotected, payload, signature] = items.as_slice() else {
        return Err(VerifyError::MalformedProof);
    };
    if !matches!(unprotected, Value::Map(_)) {
        return Err(VerifyError::MalformedProof);
    }
    let protected = bytes_of(protected)?;
    let Value::Map(header) = decode_cbor(&protected)? else {
        return Err(VerifyError::MalformedProof);
    };
    let alg = header.iter().find_map(|(k, v)| match (k, v) {
        (Value::Integer(k), Value::Integer(v)) if i128::from(*k) == COSE_ALG_LABEL => {
            Some(i128::from(*v))
        }
        _ => None,
    });
    if alg != Some(COSE_ALG_ES384) {
        return Err(VerifyError::MalformedProof);
    }
    let payload = bytes_of(payload)?;
    let signature = bytes_of(signature)?;
    if signature.len() != 96 {
        return Err(VerifyError::MalformedProof);
    }

    let Value::Map(doc) = decode_cbor(&payload)? else {
        return Err(VerifyError::MalformedProof);
    };
    match field(&doc, "digest") {
        Some(Value::Text(d)) if d == "SHA384" => {}
        _ => return Err(VerifyError::MalformedProof),
    }
    let leaf = cert_of(field(&doc, "certificate").ok_or(VerifyError::MalformedProof)?)?;
    let Some(Value::Array(bundle)) = field(&doc, "cabundle") else {
        return Err(VerifyError::MalformedProof);
    };
    let bundle = bundle.iter().map(cert_of).collect::<Malformed<Vec<_>>>()?;
    let pcrs = match field(&doc, "pcrs") {
        Some(Value::Map(m)) => m
            .iter()
            .filter_map(|(k, v)| match (k, v) {
                (Value::Integer(k), Value::Bytes(v)) => Some((i128::from(*k), v.clone())),
                _ => None,
            })
            .collect(),
        None => Vec::new(),
        Some(_) => return Err(VerifyError::MalformedProof),
    };
    let user_data = match field(&doc, "user_data") {
        Some(Value::Bytes(b)) => Some(b.clone()),
        _ => None,
    };
    Ok(Parsed {
        protected,
        payload,
        signature,
        leaf,
        bundle,
        pcrs,
        user_data,
    })
}

fn key_of(cert: &Certificate) -> Option<VerifyingKey> {
    let bits = cert
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .as_bytes()?;
    VerifyingKey::from_sec1_bytes(bits).ok()
}

/// `now` falls inside the certificate's validity window (inclusive).
fn valid_at(cert: &Certificate, now: Instant) -> bool {
    let v = &cert.tbs_certificate.validity;
    let ms = |t: &x509_cert::time::Time| t.to_unix_duration().as_millis();
    let now = i128::from(now.millis());
    match (u128::try_from(now), ms(&v.not_before), ms(&v.not_after)) {
        (Ok(n), nb, na) => nb <= n && n <= na,
        (Err(_), _, _) => false,
    }
}

/// `cert` was signed by `issuer` with ecdsa-with-SHA384.
fn signed_by(cert: &Certificate, issuer: &Certificate) -> bool {
    if cert.signature_algorithm.oid.to_string() != ECDSA_WITH_SHA384 {
        return false;
    }
    let (Some(key), Some(sig), Ok(tbs)) = (
        key_of(issuer),
        cert.signature.as_bytes(),
        cert.tbs_certificate.to_der(),
    ) else {
        return false;
    };
    let Ok(sig) = Signature::from_der(sig) else {
        return false;
    };
    key.verify(&tbs, &sig).is_ok()
}

/// An intermediate must be a CA.
fn is_ca(cert: &Certificate) -> bool {
    cert.tbs_certificate
        .extensions
        .iter()
        .flatten()
        .filter(|e| e.extn_id.to_string() == "2.5.29.19")
        .any(|e| BasicConstraints::from_der(e.extn_value.as_bytes()).is_ok_and(|bc| bc.ca))
}

/// Builds leaf -> intermediates -> configured root; the bundle's own root is never a trust anchor.
fn chain_ok(config: &VerifierConfig, p: &Parsed, now: Instant) -> bool {
    let Ok(root) = config.root.certificate() else {
        return false;
    };
    if !valid_at(&root, now) || !valid_at(&p.leaf, now) {
        return false;
    }
    let mut current = &p.leaf;
    let mut used = vec![false; p.bundle.len()];
    for _ in 0..MAX_CHAIN {
        if signed_by(current, &root)
            && current.tbs_certificate.issuer == root.tbs_certificate.subject
        {
            return true;
        }
        let next = p.bundle.iter().enumerate().find(|(i, c)| {
            !used[*i]
                && c.tbs_certificate.subject == current.tbs_certificate.issuer
                && is_ca(c)
                && valid_at(c, now)
                && signed_by(current, c)
        });
        let Some((i, c)) = next else {
            return false;
        };
        used[i] = true;
        current = c;
    }
    false
}

fn signature_ok(p: &Parsed) -> bool {
    let Some(key) = key_of(&p.leaf) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(&p.signature) else {
        return false;
    };
    let structure = Value::Array(vec![
        Value::Text("Signature1".into()),
        Value::Bytes(p.protected.clone()),
        Value::Bytes(Vec::new()),
        Value::Bytes(p.payload.clone()),
    ]);
    let Ok(message) = encode_cbor(&structure) else {
        return false;
    };
    key.verify(&message, &sig).is_ok()
}

fn pcrs_ok(config: &VerifierConfig, p: &Parsed) -> bool {
    (0u8..3).all(|i| {
        let want = config.pcrs.get(i).map(|w| w.as_slice());
        let got = p
            .pcrs
            .iter()
            .find(|(k, _)| *k == i128::from(i))
            .map(|(_, v)| v.as_slice());
        want.is_some() && got.is_some_and(|g| g.len() == PCR_LEN) && want == got
    })
}

pub(super) fn verify(
    config: &VerifierConfig,
    bytes: &[u8],
    now: Instant,
) -> Result<VerifiedAttestation, VerifyError> {
    let parsed = parse(bytes)?;
    if !chain_ok(config, &parsed, now) || !signature_ok(&parsed) {
        return Err(VerifyError::AttestationChainInvalid);
    }
    if !pcrs_ok(config, &parsed) {
        return Err(VerifyError::PcrMismatch);
    }
    let user = parsed.user_data.as_deref().unwrap_or_default();
    let keys = user
        .strip_prefix(USER_DATA_DOMAIN)
        .filter(|rest| rest.len() == 64)
        .ok_or(VerifyError::UserDataBindingMismatch)?;
    let (hpke, signing) = keys.split_at(32);
    let hpke: [u8; 32] = hpke
        .try_into()
        .map_err(|_| VerifyError::UserDataBindingMismatch)?;
    let signing: [u8; 32] = signing
        .try_into()
        .map_err(|_| VerifyError::UserDataBindingMismatch)?;
    Ok(VerifiedAttestation {
        kind: AttestationKind::Nitro,
        signing_key: Ed25519PublicKey::from_bytes(signing),
        hpke_key: HpkePublicKey::from_bytes(hpke),
    })
}
