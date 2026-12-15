//! A `Signer` over a pseudonym key seed (D-42): the factor's node for the dev and CLI use.

use crate::NodeError;
use ed25519_dalek::{Signer as DalekSigner, SigningKey};
use factorcheck_domain::shared::{
    Ed25519PublicKey, Ed25519Signature, FactorPseudonym, Instant, Leaf, LeafIndex, LeafType, Nonce,
    ParticipantId, ProgramId, PurchaseId, Tag, ID_DERIVATION_DOMAIN, INTENT_SIGNATURE_DOMAIN,
};
use factorcheck_ports::{IntentToken, PortError, Signer};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Holds one factor's per-program pseudonym signing key, derived from a 32-byte ed25519 seed. Signs leaves
/// (`Leaf::signing_message`) and intents (`INTENT_SIGNATURE_DOMAIN`, `docs/wire/intent.md`); the pseudonym is
/// derived per `docs/wire/encoding.md` from (program, participant).
pub struct KeyringSigner {
    participant: ParticipantId,
    key: SigningKey,
}

impl KeyringSigner {
    /// The signer of `participant` whose pseudonym key is the ed25519 key of `seed`.
    pub fn new(participant: ParticipantId, seed: [u8; 32]) -> KeyringSigner {
        KeyringSigner {
            participant,
            key: SigningKey::from_bytes(&seed),
        }
    }

    fn pseudonym(&self, program: &ProgramId) -> FactorPseudonym {
        let mut hasher = Sha256::new();
        hasher.update(ID_DERIVATION_DOMAIN.as_bytes());
        hasher.update(b"factor_pseudonym");
        hasher.update([0u8]);
        hasher.update(program.as_bytes());
        hasher.update(self.participant.as_bytes());
        let digest = hasher.finalize();
        let mut id = [0u8; 16];
        id.copy_from_slice(&digest[..16]);
        FactorPseudonym::from_bytes(id)
    }
}

impl Signer for KeyringSigner {
    fn identity(
        &self,
        program: &ProgramId,
    ) -> Result<(FactorPseudonym, Ed25519PublicKey), PortError> {
        Ok((
            self.pseudonym(program),
            Ed25519PublicKey::from_bytes(self.key.verifying_key().to_bytes()),
        ))
    }

    fn sign_leaf(
        &self,
        _program: &ProgramId,
        tag: &Tag,
        leaf_type: LeafType,
        ref_index: LeafIndex,
    ) -> Result<Ed25519Signature, PortError> {
        let message = Leaf::signing_message(tag, leaf_type, ref_index);
        Ok(Ed25519Signature::from_bytes(
            self.key.sign(&message).to_bytes(),
        ))
    }

    fn sign_intent(
        &self,
        program: &ProgramId,
        purchase_id: PurchaseId,
        expiry: Instant,
        nonce: Nonce,
    ) -> Result<IntentToken, PortError> {
        let factor = self.pseudonym(program);
        let mut message = INTENT_SIGNATURE_DOMAIN.as_bytes().to_vec();
        message.extend_from_slice(factor.as_bytes());
        message.extend_from_slice(purchase_id.as_bytes());
        message.extend_from_slice(&expiry.millis().to_be_bytes());
        message.extend_from_slice(nonce.as_bytes());
        Ok(IntentToken {
            factor,
            purchase_id,
            expiry,
            nonce,
            signature: Ed25519Signature::from_bytes(self.key.sign(&message).to_bytes()),
        })
    }
}

/// Parses a JSON object of participant id (32 hex characters) to a 32-byte seed (64 hex characters) and hands
/// each entry to `build`. A malformed entry is `NodeError::Config` naming the participant key, never the seed.
pub(crate) fn seed_entries<T>(
    text: &str,
    what: &str,
    build: impl Fn(ParticipantId, [u8; 32]) -> T,
) -> Result<BTreeMap<ParticipantId, T>, NodeError> {
    let parsed: Value =
        serde_json::from_str(text).map_err(|_| NodeError::Config(format!("{what}: not JSON")))?;
    let Value::Object(entries) = parsed else {
        return Err(NodeError::Config(format!("{what}: expected a JSON object")));
    };
    let mut out = BTreeMap::new();
    for (name, value) in entries {
        let id = ParticipantId::from_hex(&name)
            .map_err(|_| NodeError::Config(format!("{what}: bad participant id `{name}`")))?;
        let seed = value
            .as_str()
            .and_then(|s| factorcheck_domain::shared::HexBytes::from_hex(s).ok())
            .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
            .ok_or_else(|| NodeError::Config(format!("{what}: bad seed for `{name}`")))?;
        out.insert(id, build(id, seed));
    }
    Ok(out)
}

/// Parses a signers file: a JSON object `{"<participant id hex32>": "<ed25519 seed hex64>", ...}` into one
/// [`KeyringSigner`] per participant. A malformed entry is `NodeError::Config` naming the participant key.
pub fn signers_from_json(
    text: &str,
) -> Result<BTreeMap<ParticipantId, Arc<dyn Signer + Send + Sync>>, NodeError> {
    seed_entries(text, "signers file", |id, seed| {
        Arc::new(KeyringSigner::new(id, seed)) as Arc<dyn Signer + Send + Sync>
    })
}
