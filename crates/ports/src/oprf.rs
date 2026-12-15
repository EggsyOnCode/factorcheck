//! Threshold VOPRF operator port (SRS 7.2; FR-REG-01, FR-REG-02, FR-REG-05, FR-REG-06, I5; D-07, D-08).

use crate::error::PortError;
use factorcheck_domain::shared::{
    Ed25519Signature, FactorPseudonym, Instant, KeyEpoch, PurchaseId,
};

/// One client per operator (SRS 7.2). The operator evaluates only against a signed intent (FR-REG-05);
/// it is authenticated by the intent, not a participant key (D-12).
pub trait OprfOperator {
    /// Share public key of this operator for `epoch` (FR-REG-01).
    fn share_key(&self, epoch: KeyEpoch) -> Result<SharePublicKey, PortError>;

    /// Evaluates a blinded element with the operator's key share and returns the evaluation with its DLEQ
    /// proof (RFC 9497 VOPRF, FR-REG-02). `PortError::IntentRejected` for a bad, expired or replayed
    /// intent; `PortError::RateLimited` over quota (FR-REG-06).
    fn evaluate(
        &self,
        intent: &IntentToken,
        blinded: &BlindedElement,
    ) -> Result<(EvaluatedElement, DleqProof), PortError>;
}

/// Signed registration intent (FR-REG-05, D-07). The signature is ed25519 over
/// `INTENT_SIGNATURE_DOMAIN` plus the canonical encoding in `docs/wire/intent.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntentToken {
    /// Factor's pseudonym in the program.
    pub factor: FactorPseudonym,
    /// Purchase the registration is for.
    pub purchase_id: PurchaseId,
    /// Expiry; at most 10 minutes after issue (FR-REG-05).
    pub expiry: Instant,
    /// Fresh per intent; prevents replay.
    pub nonce: [u8; 16],
    /// Factor's signature under its program pseudonym key.
    pub signature: Ed25519Signature,
}

/// Index of an operator among the three (1 to 3); the Lagrange evaluation point (FR-REG-02).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperatorIndex(pub u8);

/// An operator's share public key for an epoch: ristretto255 compressed point (FR-REG-01).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SharePublicKey {
    /// Which operator.
    pub operator: OperatorIndex,
    /// Epoch the share belongs to.
    pub epoch: KeyEpoch,
    /// 32-byte compressed ristretto255 point.
    pub key: [u8; 32],
}

/// Blinded element: 32-byte compressed ristretto255 point (RFC 9497).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlindedElement(pub [u8; 32]);

/// Evaluated element: 32-byte compressed ristretto255 point (RFC 9497).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvaluatedElement(pub [u8; 32]);

/// DLEQ proof: two 32-byte scalars `c || s` (RFC 9497 2.2.1 serialization, ristretto255-SHA512).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DleqProof(pub [u8; 64]);
