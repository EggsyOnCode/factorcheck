//! Reconciliation enclave engine (SRS 6.1, 7.2; FR-REC-01, FR-REC-03 to FR-REC-10; D-41, D-43, D-44, D-45).
//!
//! Public signatures are those written with the tests (docs/decisions.md D-s3-l3c-1 to D-s3-l3c-8).
//!
//! The crate depends on the domain and `voprf-threshold` only (SRS 6.3 rule 4): it has no `ports` types. The
//! simenclave adapter maps these types to the `ReconciliationEnclave` port.
#![forbid(unsafe_code)]

mod hpke_suite;
mod json;

pub use hpke_suite::{derive_keypair, generate_keypair, HpkeOpener, HpkeSealer};

use ed25519_dalek::{Signer, SigningKey};
use factorcheck_domain::reconciliation::{
    evaluate, EvidenceVerification, FactorInput, ResultDigest, RunParams, SupplierInput,
};
use factorcheck_domain::shared::{
    Instant, InvoiceKey, KeyEpoch, Nonce, ParticipantId, RunId, Tag, ATTESTATION_USER_DATA_DOMAIN,
    ENCLAVE_INTENT_SIGNATURE_DOMAIN, RUN_OUTPUT_SIGNATURE_DOMAIN, SEALED_INPUT_INFO,
    SEALED_OUTPUT_INFO,
};
use factorcheck_voprf_threshold::{
    combine_and_finalize, verify_share, Client, ShareEvaluation, VerifiedShare,
};
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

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
    runs: BTreeMap<RunId, RunState>,
}

/// Everything the engine holds for one run.
#[derive(Default)]
struct RunState {
    supplier: Option<(SupplierInput, [u8; 32])>,
    factors: BTreeMap<ParticipantId, (FactorInput, [u8; 32])>,
    intent: Option<RunIntent>,
    /// The number the host passed to `run_intent`: an upper bound on the invoice count (D-s4-l4unmatched-1).
    host_declared: u32,
    /// Tags derived so far; kept so a retry after a later failure spends no further operator quota.
    tags: Option<BTreeMap<InvoiceKey, Tag>>,
    /// The finished result; a repeated `compute` returns it unchanged (FR-REC-10).
    result: Option<ComputedRun>,
}

impl RunState {
    fn has_submitted(&self, who: &ParticipantId) -> bool {
        self.factors.contains_key(who)
            || self
                .supplier
                .as_ref()
                .is_some_and(|(input, _)| &input.participant == who)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn aad_input(run: &RunId, from: &ParticipantId, kind: InputKind) -> Vec<u8> {
    let mut aad = run.as_bytes().to_vec();
    aad.extend_from_slice(from.as_bytes());
    aad.push(match kind {
        InputKind::FactorBook => 0x01,
        InputKind::SupplierFacts => 0x02,
    });
    aad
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
            runs: BTreeMap::new(),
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
        let signing = self.signing_public_key();
        let mut message = ATTESTATION_USER_DATA_DOMAIN.as_bytes().to_vec();
        message.extend_from_slice(&self.hpke_public_key);
        message.extend_from_slice(&signing);
        let signature = self.signing_key.sign(&message).to_bytes();
        format!(
            "{{\"hpke_public_key\":\"{}\",\"kind\":\"simulated\",\"signature\":\"{}\",\"signing_public_key\":\"{}\"}}",
            hex(&self.hpke_public_key),
            hex(&signature),
            hex(&signing)
        )
        .into_bytes()
    }

    /// Accepts one sealed input (FR-REC-01). The plaintext must be the canonical JSON of `kind`, name the
    /// envelope's run and sender, and be the sender's first accepted input for the run; a rejected input
    /// leaves the sender's slot free. A run that already has a result takes no further input.
    pub fn submit(
        &mut self,
        run: RunId,
        from: ParticipantId,
        reply_key: [u8; 32],
        kind: InputKind,
        enc: &[u8],
        ciphertext: &[u8],
    ) -> Result<(), EnclaveError> {
        let state = self.runs.entry(run).or_default();
        if state.has_submitted(&from) || state.result.is_some() {
            return Err(EnclaveError::AlreadySubmitted);
        }
        let plaintext = self
            .parts
            .opener
            .open(
                SEALED_INPUT_INFO.as_bytes(),
                &aad_input(&run, &from, kind),
                enc,
                ciphertext,
            )
            .map_err(|_| EnclaveError::Decrypt)?;
        match kind {
            InputKind::FactorBook => {
                let input: FactorInput =
                    json::from_slice(&plaintext).map_err(|_| EnclaveError::MalformedInput)?;
                if input.run_id != run || input.participant != from {
                    return Err(EnclaveError::InputMismatch);
                }
                state.factors.insert(from, (input, reply_key));
            }
            InputKind::SupplierFacts => {
                let input: SupplierInput =
                    json::from_slice(&plaintext).map_err(|_| EnclaveError::MalformedInput)?;
                if input.run_id != run || input.participant != from {
                    return Err(EnclaveError::InputMismatch);
                }
                state.supplier = Some((input, reply_key));
            }
        }
        Ok(())
    }

    /// Signs the run intent and remembers it for `compute` (D-43, FR-REC-04). A later call for the same run
    /// replaces the earlier intent.
    pub fn run_intent(
        &mut self,
        run: RunId,
        declared_invoices: u32,
        expiry: Instant,
        nonce: Nonce,
    ) -> Result<RunIntent, EnclaveError> {
        let enclave_key = self.signing_public_key();
        let host_declared = declared_invoices;
        // D-s4-l4unmatched-1: with the supplier input present, the enclave signs the count it can see.
        let declared_invoices = match self.runs.get(&run).and_then(|r| r.supplier.as_ref()) {
            Some((supplier, _)) => {
                let keys: BTreeSet<InvoiceKey> = supplier
                    .customers
                    .iter()
                    .flat_map(|c| c.invoices.iter().map(|i| i.invoice_key))
                    .collect();
                u32::try_from(keys.len()).map_err(|_| EnclaveError::QuotaTooSmall)?
            }
            None => declared_invoices,
        };
        let mut message = ENCLAVE_INTENT_SIGNATURE_DOMAIN.as_bytes().to_vec();
        message.extend_from_slice(run.as_bytes());
        message.extend_from_slice(&declared_invoices.to_be_bytes());
        message.extend_from_slice(&expiry.millis().to_be_bytes());
        message.extend_from_slice(nonce.as_bytes());
        message.extend_from_slice(&enclave_key);
        let intent = RunIntent {
            run_id: run,
            declared_invoices,
            expiry,
            nonce,
            enclave_key,
            signature: self.signing_key.sign(&message).to_bytes(),
        };
        let state = self.runs.entry(run).or_default();
        state.intent = Some(intent.clone());
        state.host_declared = host_declared;
        Ok(intent)
    }

    /// Computes the run: tag join, evaluation, signing and per-recipient sealing (FR-REC-04 to FR-REC-10).
    /// The result is kept; computing again returns it without new operator calls.
    pub fn compute(&mut self, run: RunId) -> Result<ComputedRun, EnclaveError> {
        let state = self.runs.get(&run).ok_or(EnclaveError::NoRunIntent)?;
        if let Some(done) = &state.result {
            return Ok(done.clone());
        }
        let intent = state.intent.clone().ok_or(EnclaveError::NoRunIntent)?;
        let host_declared = state.host_declared;
        let (supplier, _) = state
            .supplier
            .clone()
            .ok_or(EnclaveError::MissingSupplierInput)?;
        let tags = match state.tags.clone() {
            Some(tags) => tags,
            None => {
                let tags = self.derive_tags(&supplier, &intent, host_declared)?;
                self.runs.entry(run).or_default().tags = Some(tags.clone());
                tags
            }
        };
        let signer = self.signing_public_key();
        let state = self.runs.entry(run).or_default();
        let factors: Vec<FactorInput> = state.factors.values().map(|(f, _)| f.clone()).collect();
        let outputs = evaluate(
            &self.parts.verifier,
            &self.config.params,
            &tags,
            &supplier,
            &factors,
            self.config.simulated,
        )
        .map_err(|_| EnclaveError::Evaluation)?;

        let mut sealed = Vec::with_capacity(outputs.len());
        for output in &outputs {
            let reply_key = state
                .reply_key(&output.recipient)
                .ok_or(EnclaveError::Evaluation)?;
            let plaintext = output.to_canonical_json();
            let mut aad = run.as_bytes().to_vec();
            aad.extend_from_slice(output.recipient.as_bytes());
            let envelope = self
                .parts
                .sealer
                .seal(&reply_key, SEALED_OUTPUT_INFO.as_bytes(), &aad, &plaintext)
                .map_err(|_| EnclaveError::Seal)?;
            let digest: [u8; 32] = Sha256::digest(&plaintext).into();
            let mut message = RUN_OUTPUT_SIGNATURE_DOMAIN.as_bytes().to_vec();
            message.extend_from_slice(&digest);
            sealed.push(RecipientOutput {
                recipient: output.recipient,
                enc: envelope.enc,
                ciphertext: envelope.ciphertext,
                digest: ResultDigest::from_bytes(digest),
                signature: self.signing_key.sign(&message).to_bytes(),
            });
        }
        let computed = ComputedRun {
            run_id: run,
            signer,
            simulated: self.config.simulated,
            outputs: sealed,
        };
        state.result = Some(computed.clone());
        Ok(computed)
    }

    /// Derives the tag of every distinct invoice key of the supplier through the operators (FR-REC-04): one
    /// blinding per key, operators asked in order until the threshold of DLEQ-verified shares is reached.
    fn derive_tags(
        &mut self,
        supplier: &SupplierInput,
        intent: &RunIntent,
        host_declared: u32,
    ) -> Result<BTreeMap<InvoiceKey, Tag>, EnclaveError> {
        let keys: BTreeSet<InvoiceKey> = supplier
            .customers
            .iter()
            .flat_map(|c| c.invoices.iter().map(|i| i.invoice_key))
            .collect();
        let quota = u32::try_from(keys.len()).map_err(|_| EnclaveError::QuotaTooSmall)?;
        if host_declared < quota {
            return Err(EnclaveError::QuotaTooSmall);
        }
        let mut published: BTreeMap<u8, Result<[u8; 32], ProxyError>> = BTreeMap::new();
        let mut tags = BTreeMap::new();
        for key in keys {
            let input = key.as_bytes();
            let blinded = Client::blind(input, &mut self.parts.rng)
                .map_err(|_| EnclaveError::TagDerivation)?;
            let wire: [u8; 32] = blinded
                .message
                .serialize()
                .as_slice()
                .try_into()
                .map_err(|_| EnclaveError::TagDerivation)?;
            let mut shares: Vec<VerifiedShare> = Vec::new();
            let mut discarded = false;
            let mut last_error = None;
            for &operator in &self.config.operators {
                if shares.len() >= self.config.threshold {
                    break;
                }
                let epoch = self.config.key_epoch;
                let proxy = &self.parts.proxy;
                let published_key = *published
                    .entry(operator)
                    .or_insert_with(|| proxy.share_public_key(operator, epoch));
                let evaluated = published_key
                    .and_then(|pk| proxy.evaluate(intent, operator, wire).map(|e| (pk, e)));
                match evaluated {
                    Err(error) => last_error = Some(error),
                    Ok((pk, evaluation)) => {
                        let verified = if evaluation.operator == operator {
                            verify_share(input, &blinded.state, &evaluation, &pk).ok()
                        } else {
                            None
                        };
                        match verified {
                            Some(share) => shares.push(share),
                            None => discarded = true,
                        }
                    }
                }
            }
            if shares.len() < self.config.threshold {
                return Err(match (discarded, last_error) {
                    (false, Some(error)) => EnclaveError::Operators(error),
                    _ => EnclaveError::TagDerivation,
                });
            }
            let output =
                combine_and_finalize(input, &blinded.state, &shares, self.config.threshold)
                    .map_err(|_| EnclaveError::TagDerivation)?;
            let mut value = [0u8; 32];
            value.copy_from_slice(&output[..32]);
            tags.insert(key, Tag::new(value, self.config.key_epoch));
        }
        Ok(tags)
    }
}

impl RunState {
    fn reply_key(&self, recipient: &ParticipantId) -> Option<[u8; 32]> {
        match self.factors.get(recipient) {
            Some((_, key)) => Some(*key),
            None => self
                .supplier
                .as_ref()
                .filter(|(input, _)| &input.participant == recipient)
                .map(|(_, key)| *key),
        }
    }
}
