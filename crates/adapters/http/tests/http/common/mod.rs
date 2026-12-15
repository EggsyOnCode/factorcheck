//! Fixtures: a scripted fake of the driving ports, in-memory keys, nonce cache, clock and metrics, and a
//! signing client that builds requests exactly as `docs/api.md` section 2 describes (independently of
//! `request_signing_message`, so a bug there cannot hide behind itself).

use ed25519_dalek::{Signer, SigningKey};
use factorcheck_app::*;
use factorcheck_domain::shared::{
    ConsistencyProof, Ed25519PublicKey, EvidenceId, InclusionProof, Instant, KeyEpoch, Leaf,
    LeafIndex, MerkleRoot, ParticipantId, ProgramId, PurchaseId, RegistrationReceipt, RunId, Tag,
    TreeSize,
};
use factorcheck_domain::shared::{Ed25519Signature, FactorPseudonym, Nonce};
use factorcheck_http::{Api, HttpRequest, HttpResponse, MetricsExposition};
use factorcheck_ports::{
    AnchorSignature, AppError, AttestationDoc, Clock, IntentToken, Metric, MetricsSink, NonceCache,
    ParticipantKeys, PortError, SignedAnchor, TagLogStore,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub const NOW: i64 = 1_760_000_000_000;
pub const WINDOW_MS: i64 = 300_000;

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

pub fn program_id() -> ProgramId {
    ProgramId::from_bytes([0x11; 32])
}
pub fn evidence_id() -> EvidenceId {
    EvidenceId::from_bytes([0x22; 16])
}
pub fn purchase_id() -> PurchaseId {
    PurchaseId::from_bytes([0x33; 16])
}
pub fn run_id() -> RunId {
    RunId::from_bytes([0x44; 16])
}
pub fn tag() -> Tag {
    Tag::new([0x55; 32], KeyEpoch::new(1))
}
pub fn program_hex() -> String {
    hex(&[0x11; 32])
}
pub fn evidence_hex() -> String {
    hex(&[0x22; 16])
}
pub fn purchase_hex() -> String {
    hex(&[0x33; 16])
}
pub fn run_hex() -> String {
    hex(&[0x44; 16])
}
pub fn alert_hex() -> String {
    hex(&[0x66; 16])
}

pub fn money(minor: &str) -> Value {
    json!({"currency": "USD", "minor": minor})
}

/// `ParticipantId` derivation of `docs/wire/encoding.md`: first 16 bytes of
/// `SHA-256("factorcheck/id/v1" || "participant" || 0x00 || signing_key)`.
pub fn derive_participant(public: &[u8; 32]) -> ParticipantId {
    let mut h = Sha256::new();
    h.update(b"factorcheck/id/v1");
    h.update(b"participant");
    h.update([0u8]);
    h.update(public);
    let digest = h.finalize();
    ParticipantId::try_from_slice(&digest[..16]).expect("16 bytes")
}

/// A participant with a request-signing key.
pub struct Actor {
    pub key: SigningKey,
    pub id: ParticipantId,
}

impl Actor {
    pub fn new(seed: u8) -> Actor {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let id = derive_participant(&key.verifying_key().to_bytes());
        Actor { key, id }
    }
    pub fn public(&self) -> Ed25519PublicKey {
        Ed25519PublicKey::from_bytes(self.key.verifying_key().to_bytes())
    }
    pub fn public_hex(&self) -> String {
        hex(&self.key.verifying_key().to_bytes())
    }
    pub fn id_hex(&self) -> String {
        self.id.to_hex()
    }
}

// ---------------------------------------------------------------------------------------------------------
// Fake driving ports

#[derive(Debug, Clone, PartialEq)]
pub enum Call {
    CreateProgram(CreateProgram),
    RegisterParticipant(RegisterParticipant),
    Ingest(IngestSourceRecords),
    Evidence(EvidenceId, ParticipantId),
    Verify(EvidenceId, ParticipantId),
    SubmitOffer(SubmitOffer),
    RecordReceipt(RecordReceipt),
    Close(ClosePurchase),
    Status(PurchaseId, ParticipantId),
    OpenIntent(OpenRegistrationIntent),
    Register(Register),
    Audit(ProgramId, TreeSize),
    Inclusion(ProgramId, LeafIndex, TreeSize),
    Consistency(ProgramId, TreeSize, TreeSize),
    LatestAnchor(ProgramId),
    Schedule(ScheduleRun),
    Result(RunId, ParticipantId),
    Attestation,
    SubmitInput(SubmitSealedInput),
    Consent(ConsentToDisclose),
    Alerts(ParticipantId),
}

#[derive(Default)]
pub struct Fake {
    pub calls: Mutex<Vec<Call>>,
    /// When set, every use case fails with this error.
    pub fail: Mutex<Option<AppError>>,
    pub anchor: Mutex<Option<SignedAnchor>>,
    /// Milliseconds every use case sleeps before recording its call (0 = none); makes races observable.
    pub delay_ms: std::sync::atomic::AtomicU64,
}

impl Fake {
    pub fn calls(&self) -> Vec<Call> {
        self.calls.lock().expect("calls").clone()
    }
    pub fn call_count(&self) -> usize {
        self.calls().len()
    }
    pub fn fail_with(&self, e: AppError) {
        *self.fail.lock().expect("fail") = Some(e);
    }
    fn enter(&self, call: Call) -> Result<(), AppError> {
        let delay = self.delay_ms.load(std::sync::atomic::Ordering::SeqCst);
        if delay > 0 {
            std::thread::sleep(std::time::Duration::from_millis(delay));
        }
        self.calls.lock().expect("calls").push(call);
        match self.fail.lock().expect("fail").clone() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

pub fn from<T: serde::de::DeserializeOwned>(v: Value) -> T {
    serde_json::from_value(v).expect("canned value")
}

pub fn evidence_view() -> EvidenceView {
    from(
        json!({"id": evidence_hex(), "state": "verified", "grade": "A", "method": "signed_message",
        "source_type": "bank", "captured_at": NOW, "proof_ref": hex(&[0x77; 32])}),
    )
}
pub fn purchase_view() -> PurchaseView {
    from(
        json!({"id": purchase_hex(), "program_id": program_hex(), "factor": hex(&[0x88; 16]),
        "state": "active", "face": money("1000"), "advance": money("800"),
        "tag": {"value": hex(&[0x55; 32]), "epoch": 1}, "registration": 3}),
    )
}
pub fn run_view() -> RunView {
    from(json!({"id": run_hex(), "program_id": program_hex(),
        "period": {"start": "2025-01-01", "end": "2025-01-31"}, "state": "published", "simulated": false}))
}
pub fn alert_view() -> AlertView {
    from(
        json!({"id": alert_hex(), "program_id": program_hex(), "kind": "duplicate_detected",
        "content": {"type": "duplicate_supplier", "tag": {"value": hex(&[0x55; 32]), "epoch": 1},
                    "attempted_at": NOW},
        "raised_at": NOW}),
    )
}
pub fn audit_report() -> AuditReport {
    from(
        json!({"findings": {"size": 5, "root": hex(&[0xaa; 32]), "active_registrations": 5,
        "duplicate_active_tags": []}, "anchors_checked": 1, "anchors_consistent": true}),
    )
}
pub fn signed_anchor() -> SignedAnchor {
    SignedAnchor {
        program_id: program_id(),
        epoch: KeyEpoch::new(1),
        size: TreeSize::new(5),
        root: MerkleRoot::from_bytes([0xaa; 32]),
        nonce: 9,
        signatures: vec![AnchorSignature {
            signer: [0x01; 20],
            signature: [0x02; 65],
        }],
    }
}
pub fn receipt() -> RegistrationReceipt {
    RegistrationReceipt::from_verified(
        tag(),
        LeafIndex::new(3),
        TreeSize::new(5),
        MerkleRoot::from_bytes([0xaa; 32]),
    )
}

impl ProgramService for Fake {
    fn create_program(&self, cmd: CreateProgram) -> Result<ProgramId, AppError> {
        self.enter(Call::CreateProgram(cmd)).map(|()| program_id())
    }
    fn register_participant(&self, cmd: RegisterParticipant) -> Result<ParticipantId, AppError> {
        let id = derive_participant(cmd.signing_key.as_bytes());
        self.enter(Call::RegisterParticipant(cmd)).map(|()| id)
    }
}
impl EvidenceService for Fake {
    fn ingest(&self, cmd: IngestSourceRecords) -> Result<Vec<EvidenceId>, AppError> {
        self.enter(Call::Ingest(cmd)).map(|()| vec![evidence_id()])
    }
    fn evidence(&self, id: EvidenceId, as_party: ParticipantId) -> Result<EvidenceView, AppError> {
        self.enter(Call::Evidence(id, as_party))
            .map(|()| evidence_view())
    }
    fn verify(&self, id: EvidenceId, as_party: ParticipantId) -> Result<EvidenceView, AppError> {
        self.enter(Call::Verify(id, as_party))
            .map(|()| evidence_view())
    }
}
impl FinancingService for Fake {
    fn submit_offer(&self, cmd: SubmitOffer) -> Result<PurchaseId, AppError> {
        self.enter(Call::SubmitOffer(cmd)).map(|()| purchase_id())
    }
    fn record_receipt(&self, cmd: RecordReceipt) -> Result<(), AppError> {
        self.enter(Call::RecordReceipt(cmd))
    }
    fn close(&self, cmd: ClosePurchase) -> Result<(), AppError> {
        self.enter(Call::Close(cmd))
    }
    fn status(&self, id: PurchaseId, as_party: ParticipantId) -> Result<PurchaseView, AppError> {
        self.enter(Call::Status(id, as_party))
            .map(|()| purchase_view())
    }
}
impl RegistryService for Fake {
    fn open_intent(&self, cmd: OpenRegistrationIntent) -> Result<IntentToken, AppError> {
        self.enter(Call::OpenIntent(cmd)).map(|()| IntentToken {
            factor: FactorPseudonym::from_bytes([0x99; 16]),
            purchase_id: purchase_id(),
            expiry: Instant::from_millis(NOW + 60_000),
            nonce: Nonce::from_bytes([0x0e; 16]),
            signature: Ed25519Signature::from_bytes([0x0d; 64]),
        })
    }
    fn register(&self, cmd: Register) -> Result<RegistrationReceipt, AppError> {
        self.enter(Call::Register(cmd)).map(|()| receipt())
    }
    fn audit(&self, program: ProgramId, at: TreeSize) -> Result<AuditReport, AppError> {
        self.enter(Call::Audit(program, at))
            .map(|()| audit_report())
    }
    fn inclusion(
        &self,
        program: ProgramId,
        index: LeafIndex,
        size: TreeSize,
    ) -> Result<InclusionProof, AppError> {
        self.enter(Call::Inclusion(program, index, size)).map(|()| {
            from(json!({"leaf_index": index.get(), "tree_size": size.get(),
                "path": [hex(&[0xb1; 32]), hex(&[0xb2; 32])]}))
        })
    }
    fn consistency(
        &self,
        program: ProgramId,
        old: TreeSize,
        new: TreeSize,
    ) -> Result<ConsistencyProof, AppError> {
        self.enter(Call::Consistency(program, old, new)).map(|()| {
            from(json!({"old_size": old.get(), "new_size": new.get(),
                "path": [hex(&[0xc1; 32])]}))
        })
    }
    fn latest_anchor(&self, program: ProgramId) -> Result<Option<SignedAnchor>, AppError> {
        self.enter(Call::LatestAnchor(program))
            .map(|()| self.anchor.lock().expect("anchor").clone())
    }
}
impl ReconciliationService for Fake {
    fn schedule(&self, cmd: ScheduleRun) -> Result<RunId, AppError> {
        self.enter(Call::Schedule(cmd)).map(|()| run_id())
    }
    fn result(&self, id: RunId, as_party: ParticipantId) -> Result<RunView, AppError> {
        self.enter(Call::Result(id, as_party)).map(|()| run_view())
    }
    fn attestation(&self) -> Result<AttestationDoc, AppError> {
        self.enter(Call::Attestation)
            .map(|()| from(json!({"kind": "simulated", "document": "00ff"})))
    }
    fn submit_input(&self, cmd: SubmitSealedInput) -> Result<(), AppError> {
        self.enter(Call::SubmitInput(cmd))
    }
    fn consent(&self, cmd: ConsentToDisclose) -> Result<AlertView, AppError> {
        self.enter(Call::Consent(cmd)).map(|()| alert_view())
    }
    fn alerts(&self, as_party: ParticipantId) -> Result<Vec<AlertView>, AppError> {
        self.enter(Call::Alerts(as_party))
            .map(|()| vec![alert_view()])
    }
}

// ---------------------------------------------------------------------------------------------------------
// Other ports

#[derive(Default)]
pub struct Keys {
    pub map: Mutex<BTreeMap<[u8; 16], Ed25519PublicKey>>,
    pub fail: Mutex<bool>,
}
impl Keys {
    pub fn add(&self, a: &Actor) {
        self.map
            .lock()
            .expect("keys")
            .insert(*a.id.as_bytes(), a.public());
    }
}
impl ParticipantKeys for Keys {
    fn signing_key(&self, p: &ParticipantId) -> Result<Option<Ed25519PublicKey>, PortError> {
        if *self.fail.lock().expect("fail") {
            return Err(PortError::Unavailable);
        }
        Ok(self.map.lock().expect("keys").get(p.as_bytes()).copied())
    }
    fn pseudonym_key(
        &self,
        _program: &ProgramId,
        _factor: &FactorPseudonym,
    ) -> Result<Option<Ed25519PublicKey>, PortError> {
        Ok(None)
    }
}

#[derive(Default)]
pub struct Nonces {
    pub seen: Mutex<Vec<(Vec<u8>, Vec<u8>)>>,
}
impl NonceCache for Nonces {
    fn insert_if_unseen(
        &self,
        principal: &[u8],
        nonce: &Nonce,
        _expires_at: Instant,
        _now: Instant,
    ) -> Result<bool, PortError> {
        let entry = (principal.to_vec(), nonce.as_bytes().to_vec());
        let mut seen = self.seen.lock().expect("seen");
        if seen.contains(&entry) {
            return Ok(false);
        }
        seen.push(entry);
        Ok(true)
    }
}

pub struct FixedClock(pub Mutex<i64>);
impl Clock for FixedClock {
    fn now(&self) -> Instant {
        Instant::from_millis(*self.0.lock().expect("clock"))
    }
}

pub type Labels = Vec<(String, String)>;

#[derive(Default)]
pub struct RecMetrics {
    pub counts: Mutex<Vec<(Metric, Labels, u64)>>,
}
impl RecMetrics {
    pub fn total(&self, m: Metric) -> u64 {
        self.counts
            .lock()
            .expect("counts")
            .iter()
            .filter(|(k, _, _)| *k == m)
            .map(|(_, _, by)| *by)
            .sum()
    }
    pub fn labelled(&self, m: Metric) -> Vec<Labels> {
        self.counts
            .lock()
            .expect("counts")
            .iter()
            .filter(|(k, _, _)| *k == m)
            .map(|(_, l, _)| l.clone())
            .collect()
    }
}
impl MetricsSink for RecMetrics {
    fn increment(&self, metric: Metric, labels: &[(&str, &str)], by: u64) {
        let l = labels
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect();
        self.counts.lock().expect("counts").push((metric, l, by));
    }
    fn set_gauge(&self, _: Metric, _: &[(&str, &str)], _: i64) {}
    fn observe_millis(&self, _: Metric, _: &[(&str, &str)], _: u64) {}
}

pub struct Exposition(pub String);
impl MetricsExposition for Exposition {
    fn render(&self) -> String {
        self.0.clone()
    }
}

pub struct TagLog {
    pub calls: Mutex<Vec<String>>,
    pub fail: Mutex<Option<PortError>>,
}
impl TagLog {
    fn enter(&self, what: String) -> Result<(), PortError> {
        self.calls.lock().expect("calls").push(what);
        match *self.fail.lock().expect("fail") {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}
pub fn leaf(n: u8) -> Leaf {
    Leaf::register(
        Tag::new([n; 32], KeyEpoch::new(1)),
        Ed25519Signature::from_bytes([n; 64]),
    )
}
impl TagLogStore for TagLog {
    fn append(
        &self,
        _: &ProgramId,
        _: Leaf,
    ) -> Result<(LeafIndex, TreeSize, MerkleRoot), PortError> {
        Err(PortError::Internal)
    }
    fn inclusion(
        &self,
        _: &ProgramId,
        _: LeafIndex,
        _: TreeSize,
    ) -> Result<InclusionProof, PortError> {
        Err(PortError::Internal)
    }
    fn consistency(
        &self,
        _: &ProgramId,
        _: TreeSize,
        _: TreeSize,
    ) -> Result<ConsistencyProof, PortError> {
        Err(PortError::Internal)
    }
    fn leaves(
        &self,
        p: &ProgramId,
        from: LeafIndex,
        to: LeafIndex,
    ) -> Result<Vec<Leaf>, PortError> {
        self.enter(format!("leaves {} {} {}", p.to_hex(), from.get(), to.get()))?;
        Ok(vec![leaf(1), leaf(2)])
    }
    fn head(&self, p: &ProgramId) -> Result<(TreeSize, MerkleRoot), PortError> {
        self.enter(format!("head {}", p.to_hex()))?;
        Ok((TreeSize::new(5), MerkleRoot::from_bytes([0xaa; 32])))
    }
    fn root_at(&self, _: &ProgramId, _: TreeSize) -> Result<MerkleRoot, PortError> {
        Err(PortError::Internal)
    }
}

// ---------------------------------------------------------------------------------------------------------
// The world

pub struct World {
    pub api: Api,
    pub fake: Arc<Fake>,
    pub keys: Arc<Keys>,
    pub nonces: Arc<Nonces>,
    pub clock: Arc<FixedClock>,
    pub metrics: Arc<RecMetrics>,
    pub log: Arc<TagLog>,
    pub supplier: Actor,
    pub factor: Actor,
    pub other_factor: Actor,
    counter: AtomicU64,
}

pub const METRICS_TEXT: &str =
    "# TYPE factorcheck_tag_log_size gauge\nfactorcheck_tag_log_size 5\n";

impl World {
    pub fn new() -> World {
        let fake = Arc::new(Fake::default());
        let keys = Arc::new(Keys::default());
        let nonces = Arc::new(Nonces::default());
        let clock = Arc::new(FixedClock(Mutex::new(NOW)));
        let metrics = Arc::new(RecMetrics::default());
        let log = Arc::new(TagLog {
            calls: Mutex::new(Vec::new()),
            fail: Mutex::new(None),
        });
        let supplier = Actor::new(1);
        let factor = Actor::new(2);
        let other_factor = Actor::new(3);
        keys.add(&supplier);
        keys.add(&factor);
        keys.add(&other_factor);
        let api = Api::new(
            fake.clone(),
            keys.clone(),
            log.clone(),
            clock.clone(),
            nonces.clone(),
            metrics.clone(),
            Arc::new(Exposition(METRICS_TEXT.to_string())),
        );
        World {
            api,
            fake,
            keys,
            nonces,
            clock,
            metrics,
            log,
            supplier,
            factor,
            other_factor,
            counter: AtomicU64::new(1),
        }
    }

    pub fn fresh_nonce(&self) -> String {
        let n = self.counter.fetch_add(1, Ordering::SeqCst);
        format!("{n:032x}")
    }

    /// A correctly signed request at the fake clock's time with a fresh nonce.
    pub fn signed(
        &self,
        who: &Actor,
        method: &str,
        target: &str,
        body: Option<&Value>,
        idempotency_key: Option<&str>,
    ) -> HttpRequest {
        let body_bytes = body
            .map(|b| serde_json::to_vec(b).expect("json"))
            .unwrap_or_default();
        let ts = (*self.clock.0.lock().expect("clock")).to_string();
        let nonce = self.fresh_nonce();
        sign_with(
            &who.key,
            &who.id_hex(),
            method,
            target,
            body_bytes,
            (&ts, &nonce),
            idempotency_key,
        )
    }

    pub fn call(
        &self,
        who: &Actor,
        method: &str,
        target: &str,
        body: Option<&Value>,
        idempotency_key: Option<&str>,
    ) -> HttpResponse {
        self.api
            .handle(self.signed(who, method, target, body, idempotency_key))
    }

    pub fn post(&self, who: &Actor, target: &str, body: &Value, key: &str) -> HttpResponse {
        self.call(who, "POST", target, Some(body), Some(key))
    }

    pub fn get(&self, who: &Actor, target: &str) -> HttpResponse {
        self.call(who, "GET", target, None, None)
    }

    pub fn public_get(&self, target: &str) -> HttpResponse {
        self.api.handle(HttpRequest {
            method: "GET".into(),
            target: target.into(),
            headers: vec![],
            body: vec![],
        })
    }
}

/// The bytes of `docs/api.md` section 2, built here without the code under test.
pub fn message(
    method: &str,
    target: &str,
    body: &[u8],
    ts: &str,
    nonce: &str,
    key: Option<&str>,
) -> Vec<u8> {
    format!(
        "factorcheck/request/v1\n{method}\n{target}\n{}\n{ts}\n{nonce}\n{}",
        sha256_hex(body),
        key.unwrap_or("")
    )
    .into_bytes()
}

pub fn sign_with(
    key: &SigningKey,
    participant_hex: &str,
    method: &str,
    target: &str,
    body: Vec<u8>,
    (ts, nonce): (&str, &str),
    idempotency_key: Option<&str>,
) -> HttpRequest {
    let sig = key.sign(&message(method, target, &body, ts, nonce, idempotency_key));
    let mut headers = vec![
        (
            "X-FactorCheck-Participant".to_string(),
            participant_hex.to_string(),
        ),
        ("X-FactorCheck-Timestamp".to_string(), ts.to_string()),
        ("X-FactorCheck-Nonce".to_string(), nonce.to_string()),
        ("X-FactorCheck-Signature".to_string(), hex(&sig.to_bytes())),
    ];
    if let Some(k) = idempotency_key {
        headers.push(("Idempotency-Key".to_string(), k.to_string()));
    }
    if !body.is_empty() {
        headers.push(("Content-Type".to_string(), "application/json".to_string()));
    }
    HttpRequest {
        method: method.to_string(),
        target: target.to_string(),
        headers,
        body,
    }
}

pub fn json_body(r: &HttpResponse) -> Value {
    serde_json::from_slice(&r.body)
        .unwrap_or_else(|e| panic!("body is not JSON ({e}): {:?}", r.body))
}

pub fn error_code(r: &HttpResponse) -> String {
    json_body(r)["error"]["code"]
        .as_str()
        .unwrap_or("")
        .to_string()
}

pub fn remove_header(r: &mut HttpRequest, name: &str) {
    r.headers.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
}

pub fn set_header(r: &mut HttpRequest, name: &str, value: &str) {
    remove_header(r, name);
    r.headers.push((name.to_string(), value.to_string()));
}

/// A valid `ProgramTerms` JSON (the wire form of the SRS terms).
pub fn terms_json() -> Value {
    serde_json::to_value(terms()).expect("terms json")
}

pub fn terms() -> factorcheck_domain::shared::ProgramTerms {
    use factorcheck_domain::shared::*;
    ProgramTerms::new(
        vec![InvoiceStatus::Approved, InvoiceStatus::Scheduled],
        EvidenceGrade::A,
        BasisPoints::new(8000).expect("bp"),
        BasisPoints::new(10_000).expect("bp"),
        5,
        FreshnessLimit::from_secs(86_400).expect("freshness"),
        Money::usd(0).expect("money"),
    )
    .expect("terms")
}
