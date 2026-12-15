//! Evidence verifier port (SRS 7.2; FR-ZK-03, FR-SRC-02, FR-REC-03; D-05).

use crate::error::VerifyError;
use crate::source::CanonicalFact;
use factorcheck_domain::shared::{
    Ed25519PublicKey, EvidenceMethod, FreshnessLimit, Instant, ProofRef, SourceId, SourceType,
};

/// zkTLS presentations and signed messages (SRS 7.2). Implementations: `zktls` (presentation verifier) and
/// a signed-message verifier (SRS 7.3).
pub trait EvidenceVerifier {
    /// Verifies `proof` against `expect` and returns the facts it proves.
    fn verify(&self, proof: &ProofBlob, expect: &Expectation)
        -> Result<VerifiedFacts, VerifyError>;
}

/// Opaque proof bytes: a TLSNotary presentation or a signed message (SRS 7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofBlob {
    /// Method the proof claims.
    pub method: EvidenceMethod,
    /// Raw bytes.
    pub bytes: Vec<u8>,
}

/// What the verifier must find (FR-ZK-03): notary key, expected host, freshness, disclosed field set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expectation {
    /// Source the proof is expected to come from.
    pub source_id: SourceId,
    /// Expected source type (decides the grade later, FR-SRC-02).
    pub source_type: SourceType,
    /// Expected server name (portal host); `None` for signed messages.
    pub expected_host: Option<String>,
    /// Names of the fields the adapter's field map discloses; anything else disclosed is a mismatch
    /// (FR-ZK-02, FR-ZK-03).
    pub expected_fields: Vec<String>,
    /// Configured notary public key; `None` for signed messages and interactive mode.
    pub notary_key: Option<Ed25519PublicKey>,
    /// Public key of the network that signs messages; `None` for presentations.
    pub signer_key: Option<Ed25519PublicKey>,
    /// Verification time (passed in, never read from a clock).
    pub now: Instant,
    /// Freshness limit for the session time (FR-ZK-03).
    pub freshness: FreshnessLimit,
}

/// Facts a verified proof established (SRS 7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedFacts {
    /// Canonical facts extracted from the disclosed fields.
    pub facts: Vec<CanonicalFact>,
    /// Session or message time at the source (becomes `captured_at`).
    pub captured_at: Instant,
    /// Method that was verified.
    pub method: EvidenceMethod,
    /// Content hash of the proof bytes (FR-ZK-05).
    pub proof_ref: ProofRef,
}
