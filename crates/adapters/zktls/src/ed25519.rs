//! ed25519 verification of the notary attestation signature as a custom TLSNotary algorithm (D-s3-l3b-3).

use ed25519_dalek::{Signature as DalekSignature, VerifyingKey as DalekKey};
use tlsn::attestation::signing::{
    KeyAlgId, SignatureAlgId, SignatureError, SignatureVerifier, VerifyingKey,
};

/// Signature algorithm id shared with `factorcheck-notary` (ids 128 and above are free for custom use).
pub(crate) const ED25519_SIGNATURE: SignatureAlgId = SignatureAlgId::new(128);
/// Key algorithm id shared with `factorcheck-notary`.
pub(crate) const ED25519_KEY: KeyAlgId = KeyAlgId::new(128);

pub(crate) struct Ed25519Verifier;

impl SignatureVerifier for Ed25519Verifier {
    fn alg_id(&self) -> SignatureAlgId {
        ED25519_SIGNATURE
    }

    fn verify(&self, key: &VerifyingKey, msg: &[u8], sig: &[u8]) -> Result<(), SignatureError> {
        if key.alg != ED25519_KEY {
            return Err(SignatureError::from_str("key algorithm is not ed25519"));
        }
        let key: [u8; 32] = key
            .data
            .as_slice()
            .try_into()
            .map_err(|_| SignatureError::from_str("invalid ed25519 key"))?;
        let key = DalekKey::from_bytes(&key)
            .map_err(|_| SignatureError::from_str("invalid ed25519 key"))?;
        let sig = DalekSignature::from_slice(sig)
            .map_err(|_| SignatureError::from_str("invalid ed25519 signature"))?;
        key.verify_strict(msg, &sig)
            .map_err(|_| SignatureError::from_str("ed25519 signature verification failed"))
    }
}
