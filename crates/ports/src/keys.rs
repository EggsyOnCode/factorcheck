//! Key lookup and request-nonce cache for authentication (SRS 7.2; NFR-09; D-12, D-49.11, D-49.17).

use crate::error::PortError;
use factorcheck_domain::shared::{
    Ed25519PublicKey, FactorPseudonym, Instant, Nonce, ParticipantId, ProgramId,
};

/// Read-only lookup of the public keys that signatures verify against, so adapters (HTTP authentication,
/// operators checking intents, harness) need no repository and no transaction. Two key kinds exist and are
/// never mixed (D-49.17): the participant request-signing key and a factor's per-program pseudonym key.
pub trait ParticipantKeys {
    /// Request-signing key of a participant (NFR-09); `None` if the participant is unknown.
    fn signing_key(
        &self,
        participant: &ParticipantId,
    ) -> Result<Option<Ed25519PublicKey>, PortError>;

    /// Pseudonym public key of a factor in a program; `None` if unknown. Verifies leaf and intent signatures
    /// (FR-REG-05, FR-REG-07).
    fn pseudonym_key(
        &self,
        program: &ProgramId,
        factor: &FactorPseudonym,
    ) -> Result<Option<Ed25519PublicKey>, PortError>;
}

/// Replay protection for signed requests and intents (NFR-09, D-49.11): remembers (principal, nonce) until
/// the signed expiry.
pub trait NonceCache {
    /// Records the nonce and returns true when it was unseen; returns false for a repeat that has not
    /// expired. Entries with `expires_at <= now` are dropped lazily.
    fn insert_if_unseen(
        &self,
        principal: &[u8],
        nonce: &Nonce,
        expires_at: Instant,
        now: Instant,
    ) -> Result<bool, PortError>;
}
