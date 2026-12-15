//! Reconciliation enclave port and DTOs (SRS 7.2; FR-REC-01, FR-REC-02, FR-REC-06, FR-REC-09, FR-REC-10,
//! I11; D-10, D-28).

use crate::error::PortError;
use factorcheck_domain::reconciliation::{ResultDigest, RunOutput};
use factorcheck_domain::shared::{Ed25519PublicKey, Ed25519Signature, ParticipantId, RunId};

/// Real Nitro or the simulated in-process engine (FR-REC-09).
pub trait ReconciliationEnclave {
    /// Attestation document binding the enclave public key (FR-REC-02).
    fn attestation(&self) -> Result<AttestationDoc, PortError>;

    /// Submits one participant's sealed input for a run (FR-REC-01).
    fn submit(&self, run: RunId, input: SealedInput) -> Result<(), PortError>;

    /// Computes the run and returns the signed outputs (FR-REC-05, FR-REC-06).
    fn compute(&self, run: RunId) -> Result<SignedRunOutput, PortError>;
}

/// Whether an attestation or output comes from real Nitro or simulated mode (FR-REC-09, I11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestationKind {
    /// AWS Nitro attestation document (COSE_Sign1, CBOR).
    Nitro,
    /// Simulated mode signed with a development key; verifiers reject it unless configured (FR-REC-09).
    Simulated,
}

/// Attestation document as served by the enclave (FR-REC-02, D-19). Parsing and verification are lane
/// L3d's (`crates/adapters/enclave-host/src/attestation`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationDoc {
    /// Nitro or simulated.
    pub kind: AttestationKind,
    /// Raw COSE_Sign1 bytes for Nitro; the simulated format is defined by `docs/wire/sealed-input.md`.
    pub document: Vec<u8>,
}

/// What kind of plaintext a sealed input carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealedInputKind {
    /// Canonical JSON of a `FactorInput`.
    FactorBook,
    /// Canonical JSON of a `SupplierInput`.
    SupplierFacts,
}

/// HPKE-sealed input to the attested enclave key (FR-REC-01, D-10). RFC 9180 base mode,
/// X25519-HKDF-SHA256 / HKDF-SHA256 / ChaCha20-Poly1305, `info = SEALED_INPUT_INFO`; envelope layout in
/// `docs/wire/sealed-input.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedInput {
    /// Run the input belongs to.
    pub run_id: RunId,
    /// Sending participant.
    pub from: ParticipantId,
    /// Plaintext kind.
    pub kind: SealedInputKind,
    /// HPKE encapsulated key (32 bytes for X25519).
    pub enc: Vec<u8>,
    /// HPKE ciphertext of the canonical JSON.
    pub ciphertext: Vec<u8>,
}

/// One recipient's signed output (FR-REC-06, FR-REC-10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRecipientOutput {
    /// The signed unit: canonical JSON of this is hashed (D-28).
    pub output: RunOutput,
    /// SHA-256 over the canonical JSON (D-10).
    pub digest: ResultDigest,
    /// Ed25519 signature by the enclave key over `RUN_OUTPUT_SIGNATURE_DOMAIN || digest` (D-10).
    pub signature: Ed25519Signature,
}

/// All outputs of a run (SRS 7.2 `SignedRunOutput`): one signed output per recipient, so a factor never
/// sees another factor's section (I7, FR-REC-06). PROVISIONAL D-S0b-10 fixes this shape for the SRS's
/// single return value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRunOutput {
    /// Run.
    pub run_id: RunId,
    /// Enclave signing key the signatures verify against (bound in the attestation, I11).
    pub signer: Ed25519PublicKey,
    /// True for simulated mode; mirrored in every `RunOutput` (FR-REC-09).
    pub simulated: bool,
    /// One entry per recipient, ordered by ascending recipient ID (NFR-02).
    pub outputs: Vec<SignedRecipientOutput>,
}
