//! Reconciliation enclave engine (SRS 6.1, 7.2; FR-REC-01, FR-REC-03 to FR-REC-10; D-41, D-43, D-44, D-45).
//!
//! L3c API SKELETON written by the test author so the red tests compile. Every body that carries behaviour is
//! `todo!`; the implementer replaces them and may add private items and dependencies, but keeps these public
//! signatures unless a test is changed through a `red-fix:` commit (see docs/decisions.md D-s3-l3c-1 to
//! D-s3-l3c-6).
//!
//! The crate depends on the domain and `voprf-threshold` only (SRS 6.3 rule 4): it has no `ports` types. The
//! simenclave adapter maps these types to the `ReconciliationEnclave` port.
#![forbid(unsafe_code)]

use ed25519_dalek::SigningKey;
use factorcheck_domain::reconciliation::{EvidenceVerification, ResultDigest, RunParams};
use factorcheck_domain::shared::{Instant, KeyEpoch, Nonce, ParticipantId, RunId};
use factorcheck_voprf_threshold::ShareEvaluation;
use rand_core::{CryptoRng, RngCore};

/// Output of one HPKE sealing call (D-41, D-45).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    /// HPKE encapsulated key.
    pub enc: Vec<u8>,
    /// HPKE ciphertext.
    pub ciphertext: Vec<u8>,
}

/// An HPKE operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("hpke operation failed")]
pub struct CryptoError;

/// Per-recipient sealing (D-45). The HPKE crate is pending user confirmation (D-41), so the enclave only
/// knows this trait; it is a REQUIRED field of [`Parts`] with no default, so a build without a real sealer
/// cannot construct the service. Tests use a clearly test-only identity sealer.
pub trait Sealer {
    /// Seals `plaintext` to `recipient_pk` (RFC 9180 base mode) with the given `info` and `aad`.
    fn seal(
        &self,
        recipient_pk: &[u8; 32],
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Sealed, CryptoError>;
}

/// Opening of sealed inputs with the enclave's HPKE secret key (D-41). Required field of [`Parts`].
pub trait Opener {
    /// Opens `(enc, ciphertext)` with the given `info` and `aad`.
    fn open(
        &self,
        info: &[u8],
        aad: &[u8],
        enc: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError>;
}

/// What a sealed input carries (`docs/wire/sealed-input.md`); the AAD kind byte is `0x01` and `0x02`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputKind {
    /// Canonical JSON of a `FactorInput`.
    FactorBook,
    /// Canonical JSON of a `SupplierInput`.
    SupplierFacts,
}

/// The enclave's signed run intent toward the operators (D-43, `docs/wire/intent.md`). The host adds the
/// attestation document when relaying it as an `EnclaveIntentToken`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunIntent {
    /// Run the evaluations belong to.
    pub run_id: RunId,
    /// Per-run quota: the number of invoices declared.
    pub declared_invoices: u32,
    /// Expiry.
    pub expiry: Instant,
    /// Fresh per intent.
    pub nonce: Nonce,
    /// Enclave signing public key.
    pub enclave_key: [u8; 32],
    /// ed25519 signature over `ENCLAVE_INTENT_SIGNATURE_DOMAIN` plus the canonical encoding.
    pub signature: [u8; 64],
}

/// Failure of a proxied operator call (the host relays over vsock).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyError {
    /// Operator unreachable.
    Unavailable,
    /// Quota exhausted (FR-REG-06).
    RateLimited,
    /// Intent rejected (FR-REG-05).
    IntentRejected,
    /// Unknown key epoch.
    UnknownEpoch,
}

/// Host-side proxy to the threshold operators (vsock in production). The enclave verifies DLEQ and combines
/// shares itself (D-10, D-27); the proxy only relays.
pub trait OperatorProxy {
    /// Published share public key of `operator` (1-based index) for `epoch` (FR-REG-01).
    fn share_public_key(&self, operator: u8, epoch: KeyEpoch) -> Result<[u8; 32], ProxyError>;

    /// Evaluates `blinded` at `operator` under the enclave's run intent (FR-REG-05, D-43).
    fn evaluate(
        &self,
        intent: &RunIntent,
        operator: u8,
        blinded: [u8; 32],
    ) -> Result<ShareEvaluation, ProxyError>;
}

/// Static configuration of an engine instance (program terms, mode, operators).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineConfig {
    /// Parameters of the checks (D-06, D-10, D-11).
    pub params: RunParams,
    /// Simulated mode: every output is marked `simulated: true` (FR-REC-09).
    pub simulated: bool,
    /// Key epoch the tags are derived for.
    pub key_epoch: KeyEpoch,
    /// Operator indices to ask, in order.
    pub operators: Vec<u8>,
    /// Verified shares needed (2 of 3, FR-REG-01).
    pub threshold: usize,
}

/// Why an engine call failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EnclaveError {
    /// The HPKE open failed (wrong key, AAD or info).
    #[error("input could not be opened")]
    Decrypt,
    /// The plaintext is not the canonical JSON of the declared kind.
    #[error("malformed input")]
    MalformedInput,
    /// The plaintext names another run or participant than the envelope.
    #[error("input does not match its envelope")]
    InputMismatch,
    /// This participant already submitted for the run.
    #[error("already submitted")]
    AlreadySubmitted,
    /// `compute` before the supplier submitted.
    #[error("supplier input missing")]
    MissingSupplierInput,
    /// `compute` without a prior `run_intent` for the run.
    #[error("no run intent")]
    NoRunIntent,
    /// More distinct invoice keys than the declared quota.
    #[error("declared quota too small")]
    QuotaTooSmall,
    /// An operator call failed and not enough verified shares remained.
    #[error("operator failure")]
    Operators(ProxyError),
    /// Fewer than the threshold of evaluations verified (DLEQ, I5).
    #[error("tag derivation failed")]
    TagDerivation,
    /// Sealing an output failed.
    #[error("sealing failed")]
    Seal,
    /// The reconciliation checks failed on inconsistent inputs.
    #[error("evaluation failed")]
    Evaluation,
}

/// One recipient's signed and sealed output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientOutput {
    /// Recipient participant.
    pub recipient: ParticipantId,
    /// HPKE encapsulated key.
    pub enc: Vec<u8>,
    /// HPKE ciphertext of the canonical JSON of the `RunOutput`.
    pub ciphertext: Vec<u8>,
    /// SHA-256 of the plaintext canonical JSON.
    pub digest: ResultDigest,
    /// ed25519 signature over `RUN_OUTPUT_SIGNATURE_DOMAIN || digest`.
    pub signature: [u8; 64],
}

/// Result of `compute`: one entry per recipient, ascending by recipient id (NFR-02).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComputedRun {
    /// Run.
    pub run_id: RunId,
    /// Enclave signing public key.
    pub signer: [u8; 32],
    /// Simulated mode flag.
    pub simulated: bool,
    /// Outputs.
    pub outputs: Vec<RecipientOutput>,
}

/// The collaborators of an engine. Every field is required: there is no default sealer or opener (D-41).
pub struct Parts<S, O, V, P, R> {
    /// Per-recipient output sealing (D-45).
    pub sealer: S,
    /// Input opening with the enclave HPKE secret key (D-41).
    pub opener: O,
    /// In-enclave evidence verification (D-44).
    pub verifier: V,
    /// Operator proxy (vsock, D-10).
    pub proxy: P,
    /// Blinding randomness.
    pub rng: R,
}

/// The reconciliation engine: HPKE open, tag join through the operators, evidence verification, the checks of
/// `factorcheck_domain::reconciliation::evaluate`, signing, per-recipient sealing.
pub struct Engine<S, O, V, P, R> {
    config: EngineConfig,
    signing_key: SigningKey,
    hpke_public_key: [u8; 32],
    parts: Parts<S, O, V, P, R>,
}

impl<S, O, V, P, R> Engine<S, O, V, P, R>
where
    S: Sealer,
    O: Opener,
    V: EvidenceVerification,
    P: OperatorProxy,
    R: RngCore + CryptoRng,
{
    /// Builds an engine. The sealer and opener have no defaults (D-41).
    pub fn new(
        config: EngineConfig,
        signing_key: SigningKey,
        hpke_public_key: [u8; 32],
        parts: Parts<S, O, V, P, R>,
    ) -> Self {
        Engine {
            config,
            signing_key,
            hpke_public_key,
            parts,
        }
    }

    /// Enclave signing public key (bound in the attestation, I11).
    pub fn signing_public_key(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// Enclave HPKE public key participants seal their inputs to.
    pub fn hpke_public_key(&self) -> [u8; 32] {
        self.hpke_public_key
    }

    /// Simulated mode flag.
    pub fn simulated(&self) -> bool {
        self.config.simulated
    }

    /// The simulated attestation document: canonical JSON per `docs/wire/sealed-input.md` (D-49.12).
    pub fn attestation_document(&self) -> Vec<u8> {
        todo!("L3c: FR-REC-09, D-49.12")
    }

    /// Accepts one sealed input (FR-REC-01).
    pub fn submit(
        &mut self,
        _run: RunId,
        _from: ParticipantId,
        _reply_key: [u8; 32],
        _kind: InputKind,
        _enc: &[u8],
        _ciphertext: &[u8],
    ) -> Result<(), EnclaveError> {
        let _ = (&self.parts.opener, &self.parts.verifier);
        todo!("L3c: FR-REC-01")
    }

    /// Signs the run intent and remembers it for `compute` (D-43, FR-REC-04).
    pub fn run_intent(
        &mut self,
        _run: RunId,
        _declared_invoices: u32,
        _expiry: Instant,
        _nonce: Nonce,
    ) -> Result<RunIntent, EnclaveError> {
        todo!("L3c: FR-REC-04, D-43")
    }

    /// Computes the run: tag join, evaluation, signing and per-recipient sealing (FR-REC-04 to FR-REC-10).
    pub fn compute(&mut self, _run: RunId) -> Result<ComputedRun, EnclaveError> {
        let _ = (&self.parts.sealer, &self.parts.proxy, &mut self.parts.rng);
        todo!("L3c: FR-REC-04 to FR-REC-10, D-45")
    }
}
