//! Hand-written test doubles for the driven ports (SRS 9.5: Clock, AlertSink, Anchor and the recorders may be
//! fakes; storage and the tag log are the real in-memory adapters through testkit, D-s4-l4a-2).

use ed25519_dalek::{Signer as DalekSigner, SigningKey};
use factorcheck_app::{LogRecord, LogSink};
use factorcheck_domain::events::Event;
use factorcheck_domain::reconciliation::{Alert, ResultDigest};
use factorcheck_domain::shared::{
    Ed25519PublicKey, Ed25519Signature, FactorPseudonym, HexBytes, Instant, Leaf, LeafIndex,
    LeafType, Nonce, ParticipantId, ProgramId, ProofRef, PurchaseId, RunId, Tag,
};
use factorcheck_ports::{
    AlertSink, Anchor, AnchorCoSigner, AnchorProposal, AnchorSignature, AppError, AttestationDoc,
    AttestationKind, CanonicalFact, Clock, EnclaveIntentToken, EventPublisher, EvidenceVerifier,
    Expectation, IntentToken, Metric, MetricsSink, PortError, ProofBlob, ProofStore,
    ReconciliationEnclave, SealedInput, SealedOutput, SignedAnchor, SignedRecipientOutput,
    SignedRunOutput, Signer, Tx, TxRef, UnitOfWork, VerifiedFacts, VerifyError,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// `SHA-256("factorcheck/id/v1" || kind || 0x00 || inputs)` truncated to `n` bytes (D-49.2).
pub fn derive(kind: &str, inputs: &[&[u8]], n: usize) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(factorcheck_domain::shared::ID_DERIVATION_DOMAIN.as_bytes());
    hasher.update(kind.as_bytes());
    hasher.update([0u8]);
    for part in inputs {
        hasher.update(part);
    }
    hasher.finalize()[..n].to_vec()
}

/// Clock whose handle is shared with the test (the only source of `now`, D-33).
#[derive(Debug, Clone)]
pub struct TestClock(pub Arc<AtomicI64>);

impl TestClock {
    pub fn new(start: i64) -> TestClock {
        TestClock(Arc::new(AtomicI64::new(start)))
    }
    pub fn millis(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
    pub fn advance_secs(&self, secs: i64) {
        self.0.fetch_add(secs * 1000, Ordering::SeqCst);
    }
    pub fn instant(&self) -> Instant {
        Instant::from_millis(self.millis())
    }
}

impl Clock for TestClock {
    fn now(&self) -> Instant {
        self.instant()
    }
}

/// One recorded metric call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricCall {
    pub metric: Metric,
    pub labels: Vec<(String, String)>,
    pub value: i128,
    pub op: &'static str,
}

#[derive(Debug, Default)]
pub struct RecMetrics {
    calls: Mutex<Vec<MetricCall>>,
}

impl RecMetrics {
    fn push(&self, metric: Metric, labels: &[(&str, &str)], value: i128, op: &'static str) {
        let labels = labels
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        self.calls.lock().expect("lock").push(MetricCall {
            metric,
            labels,
            value,
            op,
        });
    }
    pub fn all(&self) -> Vec<MetricCall> {
        self.calls.lock().expect("lock").clone()
    }
    /// Sum of increments of a counter whose labels contain every `(k, v)` of `labels`.
    pub fn counter(&self, metric: Metric, labels: &[(&str, &str)]) -> u64 {
        self.all()
            .iter()
            .filter(|c| c.metric == metric && c.op == "increment")
            .filter(|c| {
                labels
                    .iter()
                    .all(|(k, v)| c.labels.iter().any(|(ck, cv)| ck == k && cv == v))
            })
            .map(|c| u64::try_from(c.value).expect("counter value"))
            .sum()
    }
    /// Latest value of a gauge.
    pub fn gauge(&self, metric: Metric) -> Option<i64> {
        self.all()
            .iter()
            .rev()
            .find(|c| c.metric == metric && c.op == "set_gauge")
            .map(|c| i64::try_from(c.value).expect("gauge value"))
    }
    /// Observations of a histogram.
    pub fn observations(&self, metric: Metric) -> Vec<u64> {
        self.all()
            .iter()
            .filter(|c| c.metric == metric && c.op == "observe_millis")
            .map(|c| u64::try_from(c.value).expect("millis"))
            .collect()
    }
}

impl MetricsSink for RecMetrics {
    fn increment(&self, metric: Metric, labels: &[(&str, &str)], by: u64) {
        self.push(metric, labels, i128::from(by), "increment");
    }
    fn set_gauge(&self, metric: Metric, labels: &[(&str, &str)], value: i64) {
        self.push(metric, labels, i128::from(value), "set_gauge");
    }
    fn observe_millis(&self, metric: Metric, labels: &[(&str, &str)], millis: u64) {
        self.push(metric, labels, i128::from(millis), "observe_millis");
    }
}

#[derive(Debug, Default)]
pub struct RecLogs {
    records: Mutex<Vec<LogRecord>>,
}

impl RecLogs {
    pub fn all(&self) -> Vec<LogRecord> {
        self.records.lock().expect("lock").clone()
    }
    /// Every field name and value and event name of every record, flattened to text.
    pub fn rendered(&self) -> Vec<String> {
        let mut out = Vec::new();
        for r in self.all() {
            out.push(r.event.to_string());
            for (k, v) in r.fields {
                out.push(k.to_string());
                out.push(v);
            }
        }
        out
    }
}

impl LogSink for RecLogs {
    fn log(&self, record: LogRecord) {
        self.records.lock().expect("lock").push(record);
    }
}

/// Event publisher recording what it received; can be told to fail.
#[derive(Debug, Default)]
pub struct RecPublisher {
    received: Mutex<Vec<Event>>,
    fail_calls: AtomicUsize,
    record_before_failing: Mutex<bool>,
}

impl RecPublisher {
    /// The next `n` publish calls fail with `Unavailable`; with `record` the events are recorded first
    /// (a handler that applied the event and then failed: at-least-once duplicates, D-14).
    pub fn fail_next(&self, n: usize, record: bool) {
        self.fail_calls.store(n, Ordering::SeqCst);
        *self.record_before_failing.lock().expect("lock") = record;
    }
    pub fn heal(&self) {
        self.fail_calls.store(0, Ordering::SeqCst);
    }
    pub fn received(&self) -> Vec<Event> {
        self.received.lock().expect("lock").clone()
    }
}

impl EventPublisher for RecPublisher {
    fn publish(&self, events: &[Event]) -> Result<(), PortError> {
        let failing = self
            .fail_calls
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok();
        if failing {
            if *self.record_before_failing.lock().expect("lock") {
                self.received
                    .lock()
                    .expect("lock")
                    .extend_from_slice(events);
            }
            return Err(PortError::Unavailable);
        }
        self.received
            .lock()
            .expect("lock")
            .extend_from_slice(events);
        Ok(())
    }
}

/// What the stub verifier establishes for one proof (the facts, capture time and outcome that a real verifier
/// would read out of the proof bytes, lane l4facts).
#[derive(Debug, Clone)]
pub struct Proven {
    /// Facts the proof discloses.
    pub facts: Vec<CanonicalFact>,
    /// Session time at the source.
    pub captured_at: Instant,
    /// `Some(error)` when the proof does not verify (garbage, foreign notary, stale).
    pub failure: Option<VerifyError>,
}

/// Evidence verifier with a switchable outcome. A proof registered with `prove` verifies to exactly the facts
/// and capture time registered for it (what a real verifier reads from the bytes); an unregistered proof
/// verifies to no facts at `now`.
#[derive(Debug, Default)]
pub struct StubVerifier {
    failure: Mutex<Option<VerifyError>>,
    calls: AtomicUsize,
    proven: Mutex<BTreeMap<[u8; 32], Proven>>,
}

impl StubVerifier {
    pub fn fail_with(&self, error: Option<VerifyError>) {
        *self.failure.lock().expect("lock") = error;
    }
    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
    /// Registers what the proof `raw` establishes.
    pub fn prove(&self, raw: &[u8], proven: Proven) {
        self.proven
            .lock()
            .expect("lock")
            .insert(sha256(raw), proven);
    }
}

impl EvidenceVerifier for StubVerifier {
    fn verify(
        &self,
        proof: &ProofBlob,
        expect: &Expectation,
    ) -> Result<VerifiedFacts, VerifyError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some(e) = *self.failure.lock().expect("lock") {
            return Err(e);
        }
        let known = self
            .proven
            .lock()
            .expect("lock")
            .get(&sha256(&proof.bytes))
            .cloned();
        if let Some(Proven {
            failure: Some(e), ..
        }) = known
        {
            return Err(e);
        }
        let (facts, captured_at) = match known {
            Some(p) => (p.facts, p.captured_at),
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

/// Content-addressed proof store (FR-ZK-05); can be made unavailable.
#[derive(Debug, Default)]
pub struct MemProofs {
    blobs: Mutex<BTreeMap<ProofRef, HexBytes>>,
    unavailable: Mutex<bool>,
}

impl MemProofs {
    pub fn set_unavailable(&self, v: bool) {
        *self.unavailable.lock().expect("lock") = v;
    }
    pub fn len(&self) -> usize {
        self.blobs.lock().expect("lock").len()
    }
}

impl ProofStore for MemProofs {
    fn put(&self, bytes: &HexBytes) -> Result<ProofRef, PortError> {
        if *self.unavailable.lock().expect("lock") {
            return Err(PortError::Unavailable);
        }
        let r = ProofRef::from_bytes(sha256(bytes.as_slice()));
        self.blobs.lock().expect("lock").insert(r, bytes.clone());
        Ok(r)
    }
    fn get(&self, proof_ref: &ProofRef) -> Result<Option<HexBytes>, PortError> {
        Ok(self.blobs.lock().expect("lock").get(proof_ref).cloned())
    }
}

/// Simulated enclave double: records submissions, returns configured outputs.
#[derive(Debug, Default)]
pub struct StubEnclave {
    submissions: Mutex<Vec<(RunId, SealedInput)>>,
    recipients: Mutex<Vec<ParticipantId>>,
    fail_compute: Mutex<bool>,
    computed: Mutex<Vec<RunId>>,
}

impl StubEnclave {
    pub fn set_recipients(&self, recipients: Vec<ParticipantId>) {
        *self.recipients.lock().expect("lock") = recipients;
    }
    pub fn set_fail_compute(&self, v: bool) {
        *self.fail_compute.lock().expect("lock") = v;
    }
    pub fn submissions(&self) -> Vec<(RunId, SealedInput)> {
        self.submissions.lock().expect("lock").clone()
    }
    pub fn computed(&self) -> Vec<RunId> {
        self.computed.lock().expect("lock").clone()
    }
}

pub fn attestation_doc() -> AttestationDoc {
    AttestationDoc {
        kind: AttestationKind::Simulated,
        document: HexBytes::new(vec![0xa7, 0x57, 0x01]),
    }
}

impl ReconciliationEnclave for StubEnclave {
    fn attestation(&self) -> Result<AttestationDoc, PortError> {
        Ok(attestation_doc())
    }
    fn submit(&self, run: RunId, input: SealedInput) -> Result<(), PortError> {
        self.submissions.lock().expect("lock").push((run, input));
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
        if *self.fail_compute.lock().expect("lock") {
            return Err(PortError::Unavailable);
        }
        self.computed.lock().expect("lock").push(run);
        let outputs = self
            .recipients
            .lock()
            .expect("lock")
            .iter()
            .enumerate()
            .map(|(i, r)| SignedRecipientOutput {
                recipient: *r,
                sealed: SealedOutput {
                    enc: HexBytes::new(vec![1, i as u8]),
                    ciphertext: HexBytes::new(vec![2, i as u8]),
                },
                digest: ResultDigest::from_bytes([i as u8 + 1; 32]),
                signature: Ed25519Signature::from_bytes([9; 64]),
            })
            .collect();
        Ok(SignedRunOutput {
            run_id: run,
            signer: Ed25519PublicKey::from_bytes([7; 32]),
            simulated: true,
            outputs,
        })
    }
}

/// Alert sink recording deliveries; can fail.
#[derive(Debug, Default)]
pub struct RecAlertSink {
    delivered: Mutex<Vec<(ParticipantId, Alert)>>,
    failing: Mutex<bool>,
}

impl RecAlertSink {
    pub fn set_failing(&self, v: bool) {
        *self.failing.lock().expect("lock") = v;
    }
    pub fn delivered(&self) -> Vec<(ParticipantId, Alert)> {
        self.delivered.lock().expect("lock").clone()
    }
}

impl AlertSink for RecAlertSink {
    fn deliver(&self, to: ParticipantId, alert: &Alert) -> Result<(), PortError> {
        if *self.failing.lock().expect("lock") {
            return Err(PortError::Unavailable);
        }
        self.delivered
            .lock()
            .expect("lock")
            .push((to, alert.clone()));
        Ok(())
    }
}

/// Anchor double.
#[derive(Debug, Default)]
pub struct RecAnchor {
    published: Mutex<Vec<SignedAnchor>>,
}

impl RecAnchor {
    pub fn published(&self) -> Vec<SignedAnchor> {
        self.published.lock().expect("lock").clone()
    }
}

impl Anchor for RecAnchor {
    fn publish(&self, a: &SignedAnchor) -> Result<TxRef, PortError> {
        let mut guard = self.published.lock().expect("lock");
        guard.push(a.clone());
        Ok(TxRef(format!("0xtx{:04}", guard.len())))
    }
    fn latest(&self, program: &ProgramId) -> Result<Option<SignedAnchor>, PortError> {
        Ok(self
            .published
            .lock()
            .expect("lock")
            .iter()
            .rev()
            .find(|a| a.program_id == *program)
            .cloned())
    }
}

/// Operator co-signer double (FR-REG-09).
#[derive(Debug)]
pub struct TestCoSigner {
    pub address: [u8; 20],
    pub disagrees: bool,
    pub proposals: Mutex<Vec<AnchorProposal>>,
}

impl TestCoSigner {
    pub fn new(last_byte: u8, disagrees: bool) -> TestCoSigner {
        let mut address = [0u8; 20];
        address[19] = last_byte;
        TestCoSigner {
            address,
            disagrees,
            proposals: Mutex::new(Vec::new()),
        }
    }
}

impl AnchorCoSigner for TestCoSigner {
    fn signer_address(&self) -> [u8; 20] {
        self.address
    }
    fn cosign(&self, proposal: &AnchorProposal) -> Result<AnchorSignature, PortError> {
        self.proposals.lock().expect("lock").push(proposal.clone());
        if self.disagrees {
            return Err(PortError::Integrity);
        }
        Ok(AnchorSignature {
            signer: self.address,
            signature: [self.address[19]; 65],
        })
    }
}

/// A factor's node: ed25519 pseudonym key behind the `Signer` port (D-42).
#[derive(Debug)]
pub struct RecSigner {
    pub factor: ParticipantId,
    key: SigningKey,
    pub leaf_calls: AtomicUsize,
    pub intent_calls: AtomicUsize,
}

impl RecSigner {
    pub fn new(factor: ParticipantId, seed: u8) -> RecSigner {
        RecSigner {
            factor,
            key: SigningKey::from_bytes(&[seed; 32]),
            leaf_calls: AtomicUsize::new(0),
            intent_calls: AtomicUsize::new(0),
        }
    }
    pub fn public(&self) -> Ed25519PublicKey {
        Ed25519PublicKey::from_bytes(self.key.verifying_key().to_bytes())
    }
    pub fn pseudonym(&self, program: &ProgramId) -> FactorPseudonym {
        let bytes = derive(
            "factor_pseudonym",
            &[program.as_bytes(), self.factor.as_bytes()],
            16,
        );
        FactorPseudonym::try_from_slice(&bytes).expect("pseudonym")
    }
}

impl Signer for RecSigner {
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
        self.leaf_calls.fetch_add(1, Ordering::SeqCst);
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
        self.intent_calls.fetch_add(1, Ordering::SeqCst);
        let mut message = factorcheck_domain::shared::INTENT_SIGNATURE_DOMAIN
            .as_bytes()
            .to_vec();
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

/// Unit of work wrapper that can inject optimistic-concurrency conflicts AFTER the closure ran (so that the
/// inner store rolls the attempt back), to exercise the use-case retry loop (NFR-06, D-14).
#[derive(Clone)]
pub struct FlakyUow<U: UnitOfWork> {
    inner: U,
    remaining: Arc<AtomicUsize>,
}

impl<U: UnitOfWork> FlakyUow<U> {
    pub fn new(inner: U) -> FlakyUow<U> {
        FlakyUow {
            inner,
            remaining: Arc::new(AtomicUsize::new(0)),
        }
    }
    /// The next `n` calls of `run` end in `PortError::Conflict` instead of committing.
    pub fn inject_conflicts(&self, n: usize) {
        self.remaining.store(n, Ordering::SeqCst);
    }
    pub fn injected_left(&self) -> usize {
        self.remaining.load(Ordering::SeqCst)
    }
}

impl<U: UnitOfWork> UnitOfWork for FlakyUow<U> {
    fn run<T>(&self, f: impl FnOnce(&mut dyn Tx) -> Result<T, AppError>) -> Result<T, AppError> {
        let inject = self
            .remaining
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok();
        if inject {
            return self.inner.run(|tx| {
                let _ = f(tx)?;
                Err(AppError::Port(PortError::Conflict))
            });
        }
        self.inner.run(f)
    }
}
