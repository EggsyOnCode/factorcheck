//! Identifiers (plan Stage 0 freeze list: ProgramId, ParticipantId, PurchaseId, EvidenceId, RunId).
//!
//! All identifiers are opaque fixed-size byte strings with a lowercase hex wire form. They are never random:
//! the application derives them deterministically from the command that creates the aggregate (NFR-02,
//! NFR-07), see PROVISIONAL D-S0b-4 and `docs/wire/http-routes.md` (identifier derivation).

fixed_bytes! {
    /// Program identifier; 32 bytes so it is also the `bytes32 programId` of the LogAnchor contract
    /// (FR-ANC-01, D-09).
    #[derive(Debug)]
    ProgramId, 32
}

fixed_bytes! {
    /// Participant identifier (supplier, customer, factor or operator, SRS 3.1 Participants).
    #[derive(Debug)]
    ParticipantId, 16
}

fixed_bytes! {
    /// Purchase identifier (SRS 3.2 Purchase).
    #[derive(Debug)]
    PurchaseId, 16
}

fixed_bytes! {
    /// Evidence record identifier (SRS 3.2, FR-INV-01).
    #[derive(Debug)]
    EvidenceId, 16
}

fixed_bytes! {
    /// Reconciliation run identifier (SRS 3.2 ReconciliationRun).
    #[derive(Debug)]
    RunId, 16
}

fixed_bytes! {
    /// Alert identifier (FR-ALR-03, D-10 `ConsentToDisclose{alert_id}`).
    #[derive(Debug)]
    AlertId, 16
}

fixed_bytes! {
    /// Domain event identifier (SRS 3.4).
    #[derive(Debug)]
    EventId, 16
}

fixed_bytes! {
    /// Node hash of an RFC 9162 Merkle tree (FR-REG-08); the same width as `MerkleRoot`.
    #[derive(Debug)]
    NodeHash, 32
}

fixed_bytes! {
    /// SHA-256 content hash of a stored presentation or message: the EvidenceRecord proof reference
    /// (FR-ZK-05, FR-SRC-01).
    #[derive(Debug)]
    ProofRef, 32
}

fixed_bytes! {
    /// Ed25519 public key (participant request signing and leaf signing under the program pseudonym key,
    /// D-07, D-12; notary and enclave keys).
    #[derive(Debug)]
    Ed25519PublicKey, 32
}

fixed_bytes! {
    /// Ed25519 signature, 64 bytes (D-07, D-10, D-12).
    #[derive(Debug)]
    Ed25519Signature, 64
}

/// Non-empty external source identifier of an EvidenceRecord, for example `retailer-a-portal`
/// (FR-SRC-01); at most 64 bytes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourceId(String);

impl SourceId {
    /// Validates non-empty and at most `MAX_REFERENCE_BYTES`.
    pub fn new(_text: &str) -> Result<Self, crate::shared::DomainError> {
        todo!("L1a: FR-SRC-01")
    }

    /// The identifier text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
