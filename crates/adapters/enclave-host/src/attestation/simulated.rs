//! Simulated attestation (FR-REC-09, I11, D-s3-l3d-3): canonical JSON with an ed25519 self-signature.

use super::{decode_hex, USER_DATA_DOMAIN};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use factorcheck_domain::shared::{Ed25519PublicKey, HpkePublicKey};
use factorcheck_ports::{AttestationKind, VerifiedAttestation, VerifyError};

fn member<const N: usize>(
    obj: &serde_json::Map<String, serde_json::Value>,
    name: &str,
) -> Result<[u8; N], VerifyError> {
    let text = obj
        .get(name)
        .and_then(serde_json::Value::as_str)
        .ok_or(VerifyError::MalformedProof)?;
    decode_hex(text)
        .and_then(|b| b.try_into().ok())
        .ok_or(VerifyError::MalformedProof)
}

/// Verifies a simulated document; the caller has already checked that simulated mode is accepted.
pub(super) fn verify(bytes: &[u8]) -> Result<VerifiedAttestation, VerifyError> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| VerifyError::MalformedProof)?;
    let obj = value.as_object().ok_or(VerifyError::MalformedProof)?;
    if obj.len() != 4 || obj.get("kind").and_then(serde_json::Value::as_str) != Some("simulated") {
        return Err(VerifyError::MalformedProof);
    }
    let hpke: [u8; 32] = member(obj, "hpke_public_key")?;
    let signing: [u8; 32] = member(obj, "signing_public_key")?;
    let signature: [u8; 64] = member(obj, "signature")?;

    let mut message = USER_DATA_DOMAIN.to_vec();
    message.extend_from_slice(&hpke);
    message.extend_from_slice(&signing);
    let key =
        VerifyingKey::from_bytes(&signing).map_err(|_| VerifyError::UserDataBindingMismatch)?;
    key.verify(&message, &Signature::from_bytes(&signature))
        .map_err(|_| VerifyError::UserDataBindingMismatch)?;
    Ok(VerifiedAttestation {
        kind: AttestationKind::Simulated,
        signing_key: Ed25519PublicKey::from_bytes(signing),
        hpke_key: HpkePublicKey::from_bytes(hpke),
    })
}
