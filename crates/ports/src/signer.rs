//! Signer port: the factor's node signs leaves and intents (SRS 7.2; FR-REG-05, FR-REG-07; D-42, D-49.17).

use crate::error::PortError;
use crate::oprf::IntentToken;
use factorcheck_domain::shared::{
    Ed25519PublicKey, Ed25519Signature, FactorPseudonym, Instant, LeafIndex, LeafType, Nonce,
    ProgramId, PurchaseId, Tag,
};

/// Signs with the factor's per-program pseudonym key (D-42). The key is separate from the participant's
/// request-signing key (D-49.17) and is held by the adapter in a zeroize-on-drop type; it never crosses this
/// port. Pre-signing is impossible, so the use case asks for a signature when it builds each leaf: a release
/// leaf references the leaf index of the registration, which is unknown until that registration is appended.
///
/// Used by `RegistryService::register` (register leaf), `FinancingService::close` and system-driven
/// settlement (release leaf), and `RegistryService::open_intent` (intent).
pub trait Signer {
    /// Pseudonym and public key of the factor in `program`; `PortError::NotFound` if it has no key there.
    fn identity(
        &self,
        program: &ProgramId,
    ) -> Result<(FactorPseudonym, Ed25519PublicKey), PortError>;

    /// Signs the leaf message `Leaf::signing_message(tag, leaf_type, ref_index)` (D-07, D-37). For a register
    /// leaf `ref_index` is 0; for a release leaf it is the leaf index of the registration it releases.
    fn sign_leaf(
        &self,
        program: &ProgramId,
        tag: &Tag,
        leaf_type: LeafType,
        ref_index: LeafIndex,
    ) -> Result<Ed25519Signature, PortError>;

    /// Builds and signs a registration intent (`docs/wire/intent.md`, FR-REG-05).
    fn sign_intent(
        &self,
        program: &ProgramId,
        purchase_id: PurchaseId,
        expiry: Instant,
        nonce: Nonce,
    ) -> Result<IntentToken, PortError>;
}
