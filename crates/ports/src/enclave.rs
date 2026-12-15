//! Reconciliation enclave port and DTOs (SRS 7.2; FR-REC-01, FR-REC-02, FR-REC-06, FR-REC-09, FR-REC-10,
//! I11; D-10, D-28).

use crate::error::PortError;
use crate::oprf::EnclaveIntentToken;
use factorcheck_domain::reconciliation::ResultDigest;
use factorcheck_domain::shared::{
    Ed25519PublicKey, Ed25519Signature, HexBytes, HpkePublicKey, Instant, Nonce, ParticipantId,
    RunId,
};
use serde::{Deserialize, Serialize};

/// Real Nitro or the simulated in-process engine (FR-REC-09).
pub trait ReconciliationEnclave {
    /// Attestation document binding the enclave public key (FR-REC-02).
    fn attestation(&self) -> Result<AttestationDoc, PortError>;

    /// Submits one participant's sealed input for a run (FR-REC-01).
    fn submit(&self, run: RunId, input: SealedInput) -> Result<(), PortError>;

    /// The enclave's own registration-style intent for the run's tag lookups (D-43, FR-REC-04): signed inside
    /// the enclave with its attested key, bound to `run`, with `declared_invoices` as the per-run quota. The
    /// host relays it with the blinded elements to the operators over vsock.
    fn run_intent(
        &self,
        run: RunId,
        declared_invoices: u32,
        expiry: Instant,
        nonce: Nonce,
    ) -> Result<EnclaveIntentToken, PortError>;
    /// Computes the run and returns the signed, per-recipient sealed outputs (FR-REC-05, FR-REC-06, D-45).
    /// Evidence is verified inside the enclave (D-44) and each recipient's output is sealed to that
    /// recipient's HPKE key inside the enclave; the host only relays ciphertext (I7, NFR-05).
    fn compute(&self, run: RunId) -> Result<SignedRunOutput, PortError>;
}

/// Whether an attestation or output comes from real Nitro or simulated mode (FR-REC-09, I11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestationKind {
    /// AWS Nitro attestation document (COSE_Sign1, CBOR).
    Nitro,
    /// Simulated mode signed with a development key; verifiers reject it unless configured (FR-REC-09).
    Simulated,
}

/// Attestation document as served by the enclave (FR-REC-02, D-19). Parsing and verification are lane
/// L3d's (`crates/adapters/enclave-host/src/attestation`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttestationDoc {
    /// Nitro or simulated.
    pub kind: AttestationKind,
    /// Raw COSE_Sign1 bytes for Nitro; the simulated format is defined by `docs/wire/sealed-input.md`.
    pub document: HexBytes,
}

/// What kind of plaintext a sealed input carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SealedInputKind {
    /// Canonical JSON of a `FactorInput`.
    FactorBook,
    /// Canonical JSON of a `SupplierInput`.
    SupplierFacts,
}

/// HPKE-sealed input to the attested enclave key (FR-REC-01, D-10). RFC 9180 base mode,
/// X25519-HKDF-SHA256 / HKDF-SHA256 / ChaCha20-Poly1305, `info = SEALED_INPUT_INFO`; envelope layout in
/// `docs/wire/sealed-input.md`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedInput {
    /// Run the input belongs to.
    pub run_id: RunId,
    /// Sending participant.
    pub from: ParticipantId,
    /// HPKE public key the enclave seals this participant's output to (D-45). Outputs are always addressed
    /// to the sender, so a participant can only choose where its own output goes.
    pub reply_key: HpkePublicKey,
    /// Plaintext kind.
    pub kind: SealedInputKind,
    /// HPKE encapsulated key (32 bytes for X25519).
    pub enc: HexBytes,
    /// HPKE ciphertext of the canonical JSON.
    pub ciphertext: HexBytes,
}

/// HPKE-sealed output for one recipient (D-45): RFC 9180 base mode, the same suite as [`SealedInput`], sealed
/// to the recipient's `reply_key` inside the enclave. The plaintext is the canonical JSON of a
/// `RunOutput` (`docs/wire/canonical-json.md`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedOutput {
    /// HPKE encapsulated key.
    pub enc: HexBytes,
    /// HPKE ciphertext of the canonical JSON of the `RunOutput`.
    pub ciphertext: HexBytes,
}

/// One recipient's sealed and signed output (FR-REC-06, FR-REC-10, D-45). The host sees only the recipient,
/// the digest, the signature and ciphertext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRecipientOutput {
    /// Recipient participant (the sender of the input the output answers).
    pub recipient: ParticipantId,
    /// The sealed `RunOutput`; the recipient decrypts it and checks `digest` and `signature`.
    pub sealed: SealedOutput,
    /// SHA-256 over the canonical JSON of the plaintext `RunOutput` (D-10).
    pub digest: ResultDigest,
    /// Ed25519 signature by the enclave key over `RUN_OUTPUT_SIGNATURE_DOMAIN || digest` (D-10).
    pub signature: Ed25519Signature,
}

/// All outputs of a run (SRS 7.2 `SignedRunOutput`): one signed output per recipient, so a factor never
/// sees another factor's section (I7, FR-REC-06), sealed to its own key (D-45). D-49.7 fixes this shape
/// for the SRS's single return value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRunOutput {
    /// Run.
    pub run_id: RunId,
    /// Enclave signing key the signatures verify against (bound in the attestation, I11).
    pub signer: Ed25519PublicKey,
    /// True for simulated mode; mirrored in every plaintext `RunOutput` (FR-REC-09).
    pub simulated: bool,
    /// One entry per recipient, ordered by ascending recipient ID (NFR-02).
    pub outputs: Vec<SignedRecipientOutput>,
}
