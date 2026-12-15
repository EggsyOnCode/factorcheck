//! Shared fixtures: a `World` with a supplier, two factors, one program and every port wired to a double or an
//! in-memory adapter (D-s4-l4a-1, D-s4-l4a-2). Flow helpers return `Result` so tests can assert errors.

pub mod doubles;

use doubles::*;
use ed25519_dalek::SigningKey;
use factorcheck_app::*;
use factorcheck_config::Config;
use factorcheck_domain::events::Event;
use factorcheck_domain::financing::Purchase;
use factorcheck_domain::receivables::{derive_invoice_key, NormalizationProfile, ProfileVersion};
use factorcheck_domain::reconciliation::RunPeriod;
use factorcheck_domain::shared::{
    BasisPoints, CustomerId, CustomerInvoiceRef, CustomerKind, Date, Ed25519PublicKey,
    EvidenceGrade, EvidenceId, EvidenceMethod, FreshnessLimit, HexBytes, Instant, InvoiceKey,
    InvoiceStatus, KeyEpoch, Money, ParticipantId, ParticipantRole, PoNumber, ProgramId,
    ProgramTerms, ProofRef, PurchaseId, RegistrationReceipt, SourceId, SourceType, Tag,
};
use factorcheck_ports::{
    AppError, CanonicalFact, EvidenceDraft, IdempotencyRecord, InvoiceFact, SourceRecord,
    StatusFact, UnitOfWork,
};
use factorcheck_testkit::memstore::MemStore;
use factorcheck_testkit::taglog::MemTagLog;
use std::collections::BTreeMap;
use std::sync::Arc;

pub const T0: i64 = 1_760_000_000_000;
pub const HOUR_MS: i64 = 3_600_000;
/// Distinctive amounts so that log tests can search for their digits (NFR-05).
pub const FACE_MINOR: i128 = 123_456_790;
pub const ADVANCE_MINOR: i128 = 98_765_432;
pub const APPROVED_MINOR: i128 = 200_000_000;

pub type TestApp = App<FlakyUow<MemStore>>;

/// A participant with its request-signing key and its per-program pseudonym signer.
pub struct Actor {
    pub id: ParticipantId,
    pub request_key: SigningKey,
    pub role: ParticipantRole,
    pub signer: Option<Arc<RecSigner>>,
}

impl Actor {
    fn new(role: ParticipantRole, seed: u8) -> Actor {
        let request_key = SigningKey::from_bytes(&[seed; 32]);
        let public = request_key.verifying_key().to_bytes();
        let id = ParticipantId::try_from_slice(&derive("participant", &[&public], 16)).expect("id");
        let signer = (role == ParticipantRole::Factor)
            .then(|| Arc::new(RecSigner::new(id, seed.wrapping_add(100))));
        Actor {
            id,
            request_key,
            role,
            signer,
        }
    }
    pub fn signing_public(&self) -> Ed25519PublicKey {
        Ed25519PublicKey::from_bytes(self.request_key.verifying_key().to_bytes())
    }
    pub fn pseudonym_public(&self) -> Ed25519PublicKey {
        self.signer.as_ref().expect("factor").public()
    }
}

pub fn default_terms() -> ProgramTerms {
    terms_with(10_000)
}

pub fn terms_with(concentration_bp: u16) -> ProgramTerms {
    ProgramTerms::new(
        vec![InvoiceStatus::Approved, InvoiceStatus::Scheduled],
        EvidenceGrade::A,
        BasisPoints::new(8000).expect("bp"),
        BasisPoints::new(concentration_bp).expect("bp"),
        5,
        FreshnessLimit::from_secs(86_400).expect("freshness"),
        Money::usd(0).expect("money"),
    )
    .expect("terms")
}

pub fn customer() -> CustomerId {
    CustomerId::new(CustomerKind::Ein, "123456789").expect("customer")
}

pub fn profile() -> NormalizationProfile {
    NormalizationProfile::new(customer(), ProfileVersion::new(1), Vec::new()).expect("profile")
}

pub fn usd(minor: i128) -> Money {
    Money::usd(minor).expect("money")
}

pub fn tag(n: u8) -> Tag {
    Tag::new([n; 32], KeyEpoch::new(1))
}

pub fn instant(ms: i64) -> Instant {
    Instant::from_millis(ms)
}

/// The invoice key of fixture invoice `n` (what a factor holds in clear, D-06).
pub fn invoice_key(n: u32) -> InvoiceKey {
    let p = profile();
    let po = p
        .normalize_po(&PoNumber::new("PO-1").expect("po"))
        .expect("po");
    let r = p
        .normalize_ref(&CustomerInvoiceRef::new(&format!("INV-{n}")).expect("ref"))
        .expect("ref");
    derive_invoice_key(&customer(), &po, &r)
}

pub struct World {
    pub app: Arc<TestApp>,
    pub uow: FlakyUow<MemStore>,
    pub store: MemStore,
    pub clock: TestClock,
    pub metrics: Arc<RecMetrics>,
    pub logs: Arc<RecLogs>,
    pub publisher: Arc<RecPublisher>,
    pub verifier: Arc<StubVerifier>,
    pub proofs: Arc<MemProofs>,
    pub enclave: Arc<StubEnclave>,
    pub alert_sink: Arc<RecAlertSink>,
    pub anchor: Arc<RecAnchor>,
    pub tag_log: Arc<MemTagLog>,
    pub cosigners: Vec<Arc<TestCoSigner>>,
    pub supplier: Actor,
    pub f1: Actor,
    pub f2: Actor,
    pub program: ProgramId,
}

impl World {
    pub fn new() -> World {
        World::with(default_terms(), Config::default())
    }

    pub fn with(terms: ProgramTerms, config: Config) -> World {
        World::with_cosigners(
            terms,
            config,
            vec![
                TestCoSigner::new(1, false),
                TestCoSigner::new(2, false),
                TestCoSigner::new(3, false),
            ],
        )
    }

    pub fn with_cosigners(
        terms: ProgramTerms,
        config: Config,
        cosigners: Vec<TestCoSigner>,
    ) -> World {
        let supplier = Actor::new(ParticipantRole::Supplier, 1);
        let f1 = Actor::new(ParticipantRole::Factor, 2);
        let f2 = Actor::new(ParticipantRole::Factor, 3);
        let clock = TestClock::new(T0);
        let store = MemStore::new();
        let uow = FlakyUow::new(store.clone());
        let metrics = Arc::new(RecMetrics::default());
        let logs = Arc::new(RecLogs::default());
        let publisher = Arc::new(RecPublisher::default());
        let verifier = Arc::new(StubVerifier::default());
        let proofs = Arc::new(MemProofs::default());
        let enclave = Arc::new(StubEnclave::default());
        let alert_sink = Arc::new(RecAlertSink::default());
        let anchor = Arc::new(RecAnchor::default());
        let tag_log = Arc::new(MemTagLog::new());
        let cosigners: Vec<Arc<TestCoSigner>> = cosigners.into_iter().map(Arc::new).collect();
        let mut signers: BTreeMap<ParticipantId, Arc<dyn factorcheck_ports::Signer + Send + Sync>> =
            BTreeMap::new();
        for f in [&f1, &f2] {
            signers.insert(f.id, f.signer.clone().expect("signer"));
        }
        let mut profiles = BTreeMap::new();
        profiles.insert(customer(), profile());
        let deps = AppDeps {
            clock: Arc::new(clock.clone()),
            tag_log: tag_log.clone(),
            signers,
            metrics: metrics.clone(),
            logs: logs.clone(),
            verifier: verifier.clone(),
            proofs: proofs.clone(),
            enclave: enclave.clone(),
            alert_sink: alert_sink.clone(),
            publisher: publisher.clone(),
            anchor: anchor.clone(),
            cosigners: cosigners
                .iter()
                .map(|c| c.clone() as Arc<dyn factorcheck_ports::AnchorCoSigner + Send + Sync>)
                .collect(),
            profiles,
        };
        let app = Arc::new(App::new(uow.clone(), deps, config));
        let mut world = World {
            app,
            uow,
            store,
            clock,
            metrics,
            logs,
            publisher,
            verifier,
            proofs,
            enclave,
            alert_sink,
            anchor,
            tag_log,
            cosigners,
            supplier,
            f1,
            f2,
            program: ProgramId::from_bytes([0; 32]),
        };
        world.bootstrap(terms);
        world
    }

    fn bootstrap(&mut self, terms: ProgramTerms) {
        self.register_self(&self.supplier, None, "boot-supplier")
            .expect("supplier");
        self.register_self(&self.f1, None, "boot-f1").expect("f1");
        self.register_self(&self.f2, None, "boot-f2").expect("f2");
        self.program = self
            .app
            .create_program(CreateProgram {
                idempotency_key: "boot-program".to_string(),
                actor: self.supplier.id,
                terms,
                key_epoch: KeyEpoch::new(1),
            })
            .expect("program");
        for (i, f) in [&self.f1, &self.f2].into_iter().enumerate() {
            self.register_self(f, Some(self.program), &format!("boot-join-{i}"))
                .expect("join");
        }
    }

    /// Self-registration command of an actor (`actor` equals the derived participant id, D-49.2).
    pub fn register_cmd(
        &self,
        who: &Actor,
        program: Option<ProgramId>,
        key: &str,
    ) -> RegisterParticipant {
        RegisterParticipant {
            idempotency_key: key.to_string(),
            actor: who.id,
            program_id: program,
            role: who.role,
            label: format!("label-{}", who.id.to_hex()),
            signing_key: who.signing_public(),
            pseudonym_key: if program.is_some() && who.role == ParticipantRole::Factor {
                Some(who.pseudonym_public())
            } else {
                None
            },
            anchor_address: None,
        }
    }

    pub fn register_self(
        &self,
        who: &Actor,
        program: Option<ProgramId>,
        key: &str,
    ) -> Result<ParticipantId, AppError> {
        self.app
            .register_participant(self.register_cmd(who, program, key))
    }

    /// Ingests the customer-side facts of fixture invoice `n` (approved `APPROVED_MINOR`, status Approved) as
    /// grade A evidence captured one hour ago. Returns the evidence ids (invoice fact, status fact).
    pub fn ingest_invoice(&self, n: u32) -> Vec<EvidenceId> {
        self.ingest_invoice_with(
            n,
            InvoiceStatus::Approved,
            None,
            self.clock.millis() - HOUR_MS,
        )
    }

    pub fn ingest_invoice_with(
        &self,
        n: u32,
        status: InvoiceStatus,
        paid: Option<i128>,
        captured_ms: i64,
    ) -> Vec<EvidenceId> {
        self.try_ingest(
            n,
            status,
            paid,
            captured_ms,
            &format!("ingest-{n}-{captured_ms}"),
        )
        .expect("ingest")
    }

    pub fn records(
        &self,
        n: u32,
        status: InvoiceStatus,
        paid: Option<i128>,
        captured_ms: i64,
    ) -> Vec<SourceRecord> {
        let reference = CustomerInvoiceRef::new(&format!("INV-{n}")).expect("ref");
        let po = PoNumber::new("PO-1").expect("po");
        let draft = |raw: &[u8]| EvidenceDraft {
            source_id: SourceId::new("portal-a").expect("source"),
            source_type: SourceType::CustomerPortal,
            method: EvidenceMethod::SignedMessage,
            captured_at: instant(captured_ms),
            proof_ref: ProofRef::from_bytes(sha256(raw)),
            paid_status_reported: true,
        };
        let raw_invoice = format!("raw-invoice-{n}-{captured_ms}").into_bytes();
        let raw_status = format!("raw-status-{n}-{captured_ms}").into_bytes();
        let records = vec![
            SourceRecord {
                fact: CanonicalFact::Invoice(InvoiceFact {
                    customer: customer(),
                    customer_invoice_ref: reference.clone(),
                    po_no: po.clone(),
                    original_amount: Some(usd(APPROVED_MINOR)),
                    approved_amount: Some(usd(APPROVED_MINOR)),
                    invoice_date: Some(Date::from_ymd(2025, 9, 1).expect("date")),
                    due_date: Some(Date::from_ymd(2025, 11, 1).expect("date")),
                }),
                evidence: draft(&raw_invoice),
                raw: HexBytes::new(raw_invoice),
            },
            SourceRecord {
                fact: CanonicalFact::Status(StatusFact {
                    customer: customer(),
                    customer_invoice_ref: reference,
                    po_no: po,
                    status,
                    paid_amount: paid.map(usd),
                    paid_date: paid.map(|_| Date::from_ymd(2025, 10, 20).expect("date")),
                    remit_to_hash: None,
                }),
                evidence: draft(&raw_status),
                raw: HexBytes::new(raw_status),
            },
        ];
        // The proofs are genuine: each verifies to exactly the fact and capture time of its record.
        self.prove_records(&records);
        records
    }

    /// Registers with the verifier what each record's proof establishes: its own fact at its own capture time.
    pub fn prove_records(&self, records: &[SourceRecord]) {
        for r in records {
            self.verifier.prove(
                r.raw.as_slice(),
                Proven {
                    facts: vec![r.fact.clone()],
                    captured_at: r.evidence.captured_at,
                    failure: None,
                },
            );
        }
    }

    /// Verifies every distinct evidence id as the supplier (facts of proof-carrying evidence take effect only
    /// once it is verified, lane l4facts). Returns the outcomes in order.
    pub fn verify_ids(&self, ids: &[EvidenceId]) -> Vec<Result<EvidenceView, AppError>> {
        let mut seen = Vec::new();
        let mut out = Vec::new();
        for id in ids {
            if !seen.contains(id) {
                seen.push(*id);
                out.push(self.app.verify(*id, self.supplier.id));
            }
        }
        out
    }

    pub fn try_ingest(
        &self,
        n: u32,
        status: InvoiceStatus,
        paid: Option<i128>,
        captured_ms: i64,
        key: &str,
    ) -> Result<Vec<EvidenceId>, AppError> {
        self.app.ingest(IngestSourceRecords {
            idempotency_key: key.to_string(),
            actor: self.supplier.id,
            program_id: self.program,
            records: self.records(n, status, paid, captured_ms),
        })
    }

    pub fn offer_cmd(
        &self,
        key: &str,
        to: &Actor,
        n: u32,
        evidence: Vec<EvidenceId>,
    ) -> SubmitOffer {
        SubmitOffer {
            idempotency_key: key.to_string(),
            actor: self.supplier.id,
            program_id: self.program,
            factor: to.id,
            invoice_key: invoice_key(n),
            face: usd(FACE_MINOR),
            requested_advance: usd(ADVANCE_MINOR),
            evidence_ids: evidence,
        }
    }

    /// The purchase id the application derives for an offer (D-49.2).
    pub fn purchase_id(&self, key: &str) -> PurchaseId {
        PurchaseId::try_from_slice(&derive(
            "purchase",
            &[
                self.program.as_bytes(),
                self.supplier.id.as_bytes(),
                key.as_bytes(),
            ],
            16,
        ))
        .expect("purchase id")
    }

    /// Ingest + offer of invoice `n` to `factor`: returns the Verified purchase.
    pub fn offered(&self, n: u32, factor: &Actor) -> PurchaseId {
        let evidence = self.ingest_invoice(n);
        let key = format!("offer-{n}-{}", factor.id.to_hex());
        self.app
            .submit_offer(self.offer_cmd(&key, factor, n, evidence))
            .expect("offer")
    }

    pub fn register(
        &self,
        who: &Actor,
        purchase: PurchaseId,
        tag_value: Tag,
        key: &str,
    ) -> Result<RegistrationReceipt, AppError> {
        self.app.register(Register {
            idempotency_key: key.to_string(),
            actor: who.id,
            purchase_id: purchase,
            tag: tag_value,
        })
    }

    pub fn status(&self, who: &Actor, purchase: PurchaseId) -> Result<PurchaseView, AppError> {
        self.app.status(purchase, who.id)
    }

    pub fn close(
        &self,
        who: &Actor,
        purchase: PurchaseId,
        reason: factorcheck_domain::financing::CloseReason,
        key: &str,
    ) -> Result<(), AppError> {
        self.app.close(ClosePurchase {
            idempotency_key: key.to_string(),
            actor: who.id,
            purchase_id: purchase,
            reason,
        })
    }

    pub fn period() -> RunPeriod {
        RunPeriod {
            start: Date::from_ymd(2025, 9, 1).expect("date"),
            end: Date::from_ymd(2025, 9, 30).expect("date"),
        }
    }

    pub fn tick(&self) -> Result<(), AppError> {
        self.app.tick(self.clock.instant())
    }

    // ---- reads straight from the store and the log ----

    pub fn events(&self) -> Vec<Event> {
        self.store
            .run(|tx| {
                Ok(tx
                    .events()
                    .scan(0, 100_000)?
                    .into_iter()
                    .map(|(_, e)| e)
                    .collect())
            })
            .expect("events")
    }

    pub fn outbox_pending(&self) -> usize {
        self.store
            .run(|tx| Ok(tx.outbox().pending(100_000)?.len()))
            .expect("outbox")
    }

    pub fn idempotency(&self, actor: &ParticipantId, key: &str) -> Option<IdempotencyRecord> {
        self.store
            .run(|tx| Ok(tx.idempotency().get(actor, key)?))
            .expect("idempotency")
    }

    pub fn purchase(&self, id: PurchaseId) -> Option<Purchase> {
        self.store
            .run(|tx| Ok(tx.purchases().load(&id)?))
            .expect("purchase")
    }

    pub fn tree_size(&self) -> u64 {
        use factorcheck_ports::TagLogStore;
        self.tag_log.head(&self.program).expect("head").0.get()
    }

    pub fn leaves(&self) -> Vec<factorcheck_domain::shared::Leaf> {
        use factorcheck_domain::shared::LeafIndex;
        use factorcheck_ports::TagLogStore;
        let size = self.tree_size();
        self.tag_log
            .leaves(&self.program, LeafIndex::new(0), LeafIndex::new(size))
            .expect("leaves")
    }

    pub fn event_names(&self) -> Vec<&'static str> {
        self.events().iter().map(|e| e.payload().name()).collect()
    }
}

pub fn code<T: std::fmt::Debug>(r: &Result<T, AppError>) -> &'static str {
    match r {
        Ok(v) => panic!("expected an error, got Ok({v:?})"),
        Err(e) => e.code(),
    }
}
