//! A `Signer` over a pseudonym key seed (D-42): the factor's node for the dev and CLI use.

use crate::NodeError;
use factorcheck_domain::shared::{
    Ed25519PublicKey, Ed25519Signature, FactorPseudonym, Instant, LeafIndex, LeafType, Nonce,
    ParticipantId, ProgramId, PurchaseId, Tag,
};
use factorcheck_ports::{IntentToken, PortError, Signer};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Holds one factor's per-program pseudonym signing key, derived from a 32-byte ed25519 seed. Signs leaves
/// (`Leaf::signing_message`) and intents (`INTENT_SIGNATURE_DOMAIN`, `docs/wire/intent.md`); the pseudonym is
/// derived per `docs/wire/encoding.md` from (program, participant).
pub struct KeyringSigner {
    _private: (),
}

impl KeyringSigner {
    /// The signer of `participant` whose pseudonym key is the ed25519 key of `seed`.
    pub fn new(participant: ParticipantId, seed: [u8; 32]) -> KeyringSigner {
        let _ = (participant, seed);
        todo!("L4node: KeyringSigner::new")
    }
}

impl Signer for KeyringSigner {
    fn identity(
        &self,
        program: &ProgramId,
    ) -> Result<(FactorPseudonym, Ed25519PublicKey), PortError> {
        let _ = program;
        todo!("L4node: KeyringSigner::identity")
    }

    fn sign_leaf(
        &self,
        program: &ProgramId,
        tag: &Tag,
        leaf_type: LeafType,
        ref_index: LeafIndex,
    ) -> Result<Ed25519Signature, PortError> {
        let _ = (program, tag, leaf_type, ref_index);
        todo!("L4node: KeyringSigner::sign_leaf")
    }

    fn sign_intent(
        &self,
        program: &ProgramId,
        purchase_id: PurchaseId,
        expiry: Instant,
        nonce: Nonce,
    ) -> Result<IntentToken, PortError> {
        let _ = (program, purchase_id, expiry, nonce);
        todo!("L4node: KeyringSigner::sign_intent")
    }
}

/// Parses a signers file: a JSON object `{"<participant id hex32>": "<ed25519 seed hex64>", ...}` into one
/// [`KeyringSigner`] per participant. A malformed entry is `NodeError::Config` naming the participant key.
pub fn signers_from_json(
    text: &str,
) -> Result<BTreeMap<ParticipantId, Arc<dyn Signer + Send + Sync>>, NodeError> {
    let _ = text;
    todo!("L4node: signers_from_json")
}
