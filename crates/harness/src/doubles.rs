//! Test doubles behind the driven ports of the replay world (FR-SCN-01, D-s4-l4d-2): the fake clock, the
//! seeded randomness, a factor node holding its pseudonym key, the zkTLS evidence verifier (a double until
//! lane L3b lands), a content-addressed proof store, the simulated enclave and the anchor and its co-signers.
//! Storage, the tag log, the bus and the alert sink are the real in-memory adapters.

use ed25519_dalek::{Signer as DalekSigner, SigningKey};
use factorcheck_app::{LogRecord, LogSink};
use factorcheck_domain::reconciliation::ResultDigest;
use factorcheck_domain::shared::{
    Ed25519PublicKey, Ed25519Signature, FactorPseudonym, HexBytes, Instant, Leaf, LeafIndex,
    LeafType, Nonce, ParticipantId, ProgramId, ProofRef, PurchaseId, RunId, Tag,
    ID_DERIVATION_DOMAIN, INTENT_SIGNATURE_DOMAIN,
};
use factorcheck_ports::{
    Anchor, AnchorCoSigner, AnchorProposal, AnchorSignature, AttestationDoc, AttestationKind,
    CanonicalFact, Clock, EnclaveIntentToken, EvidenceVerifier, Expectation, IntentToken, Metric,
    MetricsSink, PortError, ProofBlob, ProofStore, ReconciliationEnclave, SealedInput,
    SignedAnchor, SignedRunOutput, Signer, TxRef, VerifiedFacts, VerifyError,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// `SHA-256("factorcheck/id/v1" || kind || 0x00 || inputs)` truncated to `N` bytes (D-49.2), the derivation the
/// application uses for identifiers.
pub(crate) fn derive<const N: usize>(kind: &str, inputs: &[&[u8]]) -> [u8; N] {
    let mut hasher = Sha256::new();
    hasher.update(ID_DERIVATION_DOMAIN.as_bytes());
    hasher.update(kind.as_bytes());
    hasher.update([0u8]);
    for part in inputs {
        hasher.update(part);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; N];
    out.copy_from_slice(&digest[..N]);
    out
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Seeded randomness (NFR-02): SplitMix64 over a seed hashed from the scenario id. Nothing else feeds
/// the world with entropy.
pub(crate) struct SeededRng(u64);

impl SeededRng {
    pub(crate) fn for_scenario(id: &str) -> SeededRng {
        let digest = sha256(format!("factorcheck/harness/seed/v1/{id}").as_bytes());
        let mut seed = [0u8; 8];
        seed.copy_from_slice(&digest[..8]);
        SeededRng(u64::from_be_bytes(seed))
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub(crate) fn bytes32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for chunk in out.chunks_mut(8) {
            chunk.copy_from_slice(&self.next_u64().to_be_bytes());
        }
        out
    }
}

/// The only source of `now` (D-33): moved by the replay from each timeline `at`.
#[derive(Debug, Clone)]
pub(crate) struct HarnessClock(Arc<AtomicI64>);

impl HarnessClock {
    pub(crate) fn new(start_millis: i64) -> HarnessClock {
        HarnessClock(Arc::new(AtomicI64::new(start_millis)))
    }
    pub(crate) fn set(&self, instant: Instant) {
        self.0.store(instant.millis(), Ordering::SeqCst);
    }
    pub(crate) fn instant(&self) -> Instant {
        Instant::from_millis(self.0.load(Ordering::SeqCst))
    }
}

impl Clock for HarnessClock {
    fn now(&self) -> Instant {
        self.instant()
    }
}

/// Metrics are not part of a scenario report.
pub(crate) struct NullMetrics;

impl MetricsSink for NullMetrics {
    fn increment(&self, _metric: Metric, _labels: &[(&str, &str)], _by: u64) {}
    fn set_gauge(&self, _metric: Metric, _labels: &[(&str, &str)], _value: i64) {}
    fn observe_millis(&self, _metric: Metric, _labels: &[(&str, &str)], _millis: u64) {}
}

/// Logs are not part of a scenario report.
pub(crate) struct NullLogs;

impl LogSink for NullLogs {
    fn log(&self, _record: LogRecord) {}
}

type Proven = Arc<Mutex<BTreeMap<Vec<u8>, (CanonicalFact, Instant)>>>;

/// The zkTLS evidence double: it returns, for each proof the mock sources registered, exactly the fact and
/// session time that proof discloses (FR-ZK-03, D-s4-l4d-2); an unregistered proof proves no facts.
pub(crate) struct AcceptingVerifier {
    proven: Proven,
}

impl AcceptingVerifier {
    /// A verifier that proves nothing until a mock source registers what its proof discloses.
    pub(crate) fn new() -> Self {
        Self {
            proven: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// The mock source registers the fact its proof bytes disclose and the session time (FR-ZK-03).
    pub(crate) fn register(&self, raw: &[u8], fact: CanonicalFact, captured_at: Instant) {
        locked(&self.proven).insert(raw.to_vec(), (fact, captured_at));
    }
}

impl EvidenceVerifier for AcceptingVerifier {
    fn verify(
        &self,
        proof: &ProofBlob,
        expect: &Expectation,
    ) -> Result<VerifiedFacts, VerifyError> {
        let (facts, captured_at) = match locked(&self.proven).get(proof.bytes.as_slice()) {
            Some((fact, at)) => (vec![fact.clone()], *at),
            None => (Vec::new(), expect.now),
        };
        Ok(VerifiedFacts {
            facts,
            captured_at,
            method: proof.method,
            proof_ref: ProofRef::from_bytes(sha256(&proof.bytes)),
        })
    }
}

/// Content-addressed proof store (FR-ZK-05).
#[derive(Default)]
pub(crate) struct MemProofs {
    blobs: Mutex<BTreeMap<ProofRef, HexBytes>>,
}

impl ProofStore for MemProofs {
    fn put(&self, bytes: &HexBytes) -> Result<ProofRef, PortError> {
        let reference = ProofRef::from_bytes(sha256(bytes.as_slice()));
        locked(&self.blobs).insert(reference, bytes.clone());
        Ok(reference)
    }
    fn get(&self, proof_ref: &ProofRef) -> Result<Option<HexBytes>, PortError> {
        Ok(locked(&self.blobs).get(proof_ref).cloned())
    }
}

/// Simulated enclave (D-19): no real attestation, no sealed inputs are opened, a computed run has no
/// recipient outputs.
pub(crate) struct SimulatedEnclave;

impl ReconciliationEnclave for SimulatedEnclave {
    fn attestation(&self) -> Result<AttestationDoc, PortError> {
        Ok(AttestationDoc {
            kind: AttestationKind::Simulated,
            document: HexBytes::new(vec![0xa7, 0x57, 0x01]),
        })
    }
    fn submit(&self, _run: RunId, _input: SealedInput) -> Result<(), PortError> {
        Ok(())
    }
    fn run_intent(
        &self,
        _run: RunId,
        _declared_invoices: u32,
        _expiry: Instant,
        _nonce: Nonce,
    ) -> Result<EnclaveIntentToken, PortError> {
        Err(PortError::Unavailable)
    }
    fn compute(&self, run: RunId) -> Result<SignedRunOutput, PortError> {
        let _ = ResultDigest::from_bytes([0; 32]);
        Ok(SignedRunOutput {
            run_id: run,
            signer: Ed25519PublicKey::from_bytes([7; 32]),
            simulated: true,
            outputs: Vec::new(),
        })
    }
}

/// Anchor double recording what was published.
#[derive(Default)]
pub(crate) struct RecordingAnchor {
    published: Mutex<Vec<SignedAnchor>>,
}

impl Anchor for RecordingAnchor {
    fn publish(&self, a: &SignedAnchor) -> Result<TxRef, PortError> {
        let mut guard = locked(&self.published);
        guard.push(a.clone());
        Ok(TxRef(format!("0xtx{:04}", guard.len())))
    }
    fn latest(&self, program: &ProgramId) -> Result<Option<SignedAnchor>, PortError> {
        Ok(locked(&self.published)
            .iter()
            .rev()
            .find(|a| a.program_id == *program)
            .cloned())
    }
}

/// Operator co-signer double (FR-REG-09): one per operator, always agreeing.
pub(crate) struct AgreeingCoSigner {
    address: [u8; 20],
}

impl AgreeingCoSigner {
    pub(crate) fn operator(number: u8) -> AgreeingCoSigner {
        let mut address = [0u8; 20];
        address[19] = number;
        AgreeingCoSigner { address }
    }
}

impl AnchorCoSigner for AgreeingCoSigner {
    fn signer_address(&self) -> [u8; 20] {
        self.address
    }
    fn cosign(&self, _proposal: &AnchorProposal) -> Result<AnchorSignature, PortError> {
        Ok(AnchorSignature {
            signer: self.address,
            signature: [self.address[19]; 65],
        })
    }
}

/// A factor's node: the ed25519 pseudonym key behind the `Signer` port (D-42).
pub(crate) struct FactorNode {
    factor: ParticipantId,
    key: SigningKey,
}

impl FactorNode {
    pub(crate) fn new(factor: ParticipantId, secret: [u8; 32]) -> FactorNode {
        FactorNode {
            factor,
            key: SigningKey::from_bytes(&secret),
        }
    }
    pub(crate) fn public(&self) -> Ed25519PublicKey {
        Ed25519PublicKey::from_bytes(self.key.verifying_key().to_bytes())
    }
    fn pseudonym(&self, program: &ProgramId) -> FactorPseudonym {
        FactorPseudonym::from_bytes(derive::<16>(
            "factor_pseudonym",
            &[program.as_bytes(), self.factor.as_bytes()],
        ))
    }
}

impl Signer for FactorNode {
    fn identity(
        &self,
        program: &ProgramId,
    ) -> Result<(FactorPseudonym, Ed25519PublicKey), PortError> {
        Ok((self.pseudonym(program), self.public()))
    }

    fn sign_leaf(
        &self,
        _program: &ProgramId,
        tag: &Tag,
        leaf_type: LeafType,
        ref_index: LeafIndex,
    ) -> Result<Ed25519Signature, PortError> {
        let message = Leaf::signing_message(tag, leaf_type, ref_index);
        Ok(Ed25519Signature::from_bytes(
            self.key.sign(&message).to_bytes(),
        ))
    }

    fn sign_intent(
        &self,
        program: &ProgramId,
        purchase_id: PurchaseId,
        expiry: Instant,
        nonce: Nonce,
    ) -> Result<IntentToken, PortError> {
        let mut message = INTENT_SIGNATURE_DOMAIN.as_bytes().to_vec();
        message.extend_from_slice(self.pseudonym(program).as_bytes());
        message.extend_from_slice(purchase_id.as_bytes());
        message.extend_from_slice(&expiry.millis().to_be_bytes());
        message.extend_from_slice(nonce.as_bytes());
        Ok(IntentToken {
            factor: self.pseudonym(program),
            purchase_id,
            expiry,
            nonce,
            signature: Ed25519Signature::from_bytes(self.key.sign(&message).to_bytes()),
        })
    }
}
