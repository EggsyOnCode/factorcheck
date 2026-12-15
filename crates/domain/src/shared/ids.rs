//! Identifiers (plan Stage 0 freeze list: ProgramId, ParticipantId, PurchaseId, EvidenceId, RunId).
//!
//! All identifiers are opaque fixed-size byte strings with a lowercase hex wire form. They are never random:
//! the application derives them deterministically from the command that creates the aggregate (NFR-02,
//! NFR-07), see D-49.2 and `docs/wire/encoding.md` (identifier derivation).

use super::{DomainError, MAX_REFERENCE_BYTES};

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
    /// Ed25519 public key: a participant's request-signing key, a factor's per-program pseudonym key
    /// (distinct from the participant key, D-49.17), or a notary or enclave key (D-07, D-12).
    #[derive(Debug)]
    Ed25519PublicKey, 32
}

fixed_bytes! {
    /// Ed25519 signature, 64 bytes (D-07, D-10, D-12).
    #[derive(Debug)]
    Ed25519Signature, 64
}

/// Variable-length opaque bytes with a lowercase-hex wire form: raw proofs, ciphertexts, HPKE encapsulated
/// keys (`docs/wire/encoding.md`).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct HexBytes(Vec<u8>);

impl HexBytes {
    /// Wraps raw bytes; every byte string is valid.
    pub fn new(bytes: Vec<u8>) -> HexBytes {
        HexBytes(bytes)
    }

    /// The raw bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// Lowercase hex, twice the byte length.
    pub fn to_hex(&self) -> String {
        super::encode_hex(&self.0)
    }

    /// Parses lowercase or uppercase hex of even length.
    pub fn from_hex(text: &str) -> Result<HexBytes, DomainError> {
        if !text.len().is_multiple_of(2) {
            return Err(DomainError::InvalidLength);
        }
        Ok(HexBytes(super::decode_hex(text)?))
    }
}

/// Length only: the bytes themselves are never printed (NFR-05).
impl std::fmt::Debug for HexBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HexBytes({} bytes)", self.0.len())
    }
}

impl From<HexBytes> for String {
    fn from(value: HexBytes) -> String {
        value.to_hex()
    }
}

impl TryFrom<String> for HexBytes {
    type Error = DomainError;

    fn try_from(text: String) -> Result<HexBytes, DomainError> {
        HexBytes::from_hex(&text)
    }
}

fixed_bytes! {
    /// SHA-256 of a raw string or blob that must not be stored in clear (remit-to, counterparty; D-05).
    #[derive(Debug)]
    ContentHash, 32
}

fixed_bytes! {
    /// Fresh 16-byte nonce of an intent or request (FR-REG-05, NFR-09).
    #[derive(Debug)]
    Nonce, 16
}

fixed_bytes! {
    /// X25519 public key for HPKE (RFC 9180): the enclave's input key and a recipient's output key (D-45).
    #[derive(Debug)]
    HpkePublicKey, 32
}

/// Non-empty external source identifier of an EvidenceRecord, for example `retailer-a-portal`
/// (FR-SRC-01); at most 64 bytes.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(try_from = "String", into = "String")]
pub struct SourceId(String);

impl SourceId {
    /// Validates non-empty and at most `MAX_REFERENCE_BYTES`.
    pub fn new(text: &str) -> Result<Self, crate::shared::DomainError> {
        if text.is_empty() || text.len() > MAX_REFERENCE_BYTES {
            return Err(DomainError::InvalidReference);
        }
        Ok(SourceId(text.to_string()))
    }

    /// The identifier text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<SourceId> for String {
    fn from(value: SourceId) -> String {
        value.0
    }
}

impl TryFrom<String> for SourceId {
    type Error = DomainError;

    /// Deserialization goes through [`SourceId::new`].
    fn try_from(text: String) -> Result<SourceId, DomainError> {
        SourceId::new(&text)
    }
}
