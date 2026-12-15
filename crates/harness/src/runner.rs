//! Replay of a scenario through the application services (FR-SCN-01).
//!
//! The world is the real [`App`] over the in-memory adapters, a fake clock moved by each timeline `at`, randomness
//! seeded from the scenario id, and the doubles of [`crate::doubles`] for the sources, the bank, the factor
//! exports and zkTLS evidence. Every timeline action reaches the application through a driving-port method;
//! `port_calls` is the trace of those calls.

use crate::doubles::{
    derive, sha256, AcceptingVerifier, AgreeingCoSigner, FactorNode, HarnessClock, MemProofs,
    NullLogs, NullMetrics, RecordingAnchor, SeededRng, SimulatedEnclave,
};
use crate::report::{Detection, Exposure, FraudCounts, Report, StrategyReport, TimelineRow};
use crate::scenario::{
    Action, Behavior, CustomerEvent, Entry, EntryExpect, InvoiceDef, Scenario, ScenarioError,
    ScenarioErrorKind, Source,
};
use ed25519_dalek::SigningKey;
use factorcheck_alertsink::RecordingSink;
use factorcheck_app::{
    App, AppDeps, ClosePurchase, CreateProgram, EvidenceService, FinancingService,
    IngestSourceRecords, ProgramService, ReconciliationService, RecordReceipt, Register,
    RegisterParticipant, RegistryService, ScheduleRun, Scheduler, SubmitOffer,
};
use factorcheck_config::Config;
use factorcheck_domain::financing::PurchaseState;
use factorcheck_domain::receivables::{
    derive_invoice_key, NormalizationProfile, ProfileVersion, Transform, TransformOp,
};
use factorcheck_domain::reconciliation::RunPeriod;
use factorcheck_domain::shared::{
    BasisPoints, ContentHash, CustomerId, CustomerInvoiceRef, CustomerKind, Date, Ed25519PublicKey,
    EvidenceGrade, EvidenceId, EvidenceMethod, FreshnessLimit, HexBytes, Instant, InvoiceKey,
    InvoiceStatus, KeyEpoch, Money, ParticipantId, ParticipantRole, PoNumber, ProgramId,
    ProgramTerms, ProofRef, PurchaseId, SourceId, SourceType, Tag, TreeSize,
};
use factorcheck_membus::MemBus;
use factorcheck_memstore::MemStore;
use factorcheck_ports::{
    AppError, BankFlow, CanonicalFact, CreditFact, EvidenceDraft, FactorBookRow, FlowDirection,
    InvoiceFact, SourceRecord, StatusFact, TagLogStore,
};
use factorcheck_taglog::MemTagLog;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// What one `probe` entry did against the operators (FR-REG-06, scenario 11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeResult {
    /// The probing factor handle.
    pub factor: String,
    /// Guessed references the probe tried to evaluate.
    pub attempted: u64,
    /// Guesses the operators evaluated (tag derived); the rest were refused by the quota.
    pub evaluated: u64,
}

/// Replay failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HarnessError {
    /// The scenario did not load.
    Scenario(ScenarioError),
    /// Timeline entry `index` carried an `expect` that the outcome contradicts, or a scenario-level `expect`
    /// failed (`index` is then the timeline length).
    Expectation { index: usize, message: String },
}

fn world_error(message: impl Into<String>) -> HarnessError {
    HarnessError::Scenario(ScenarioError {
        kind: ScenarioErrorKind::InvalidValue,
        message: message.into(),
    })
}

/// Customer-side truth of one invoice, moved by `customer_event` entries.
struct InvoiceState {
    def: InvoiceDef,
    customer: CustomerId,
    reference: CustomerInvoiceRef,
    po: PoNumber,
    key: InvoiceKey,
    status: InvoiceStatus,
    paid: Option<i128>,
    paid_date: Option<Date>,
    credit: Option<(i128, Date)>,
    claimed: Option<i128>,
}

/// An offer the supplier made, by timeline `id`.
struct OfferState {
    purchase: PurchaseId,
    invoice: String,
    factor: String,
    face: i128,
    advance: i128,
}

/// What the replay recorded about one executed entry.
struct Executed {
    id: Option<String>,
    action: &'static str,
    invoice: Option<String>,
    offer: Option<String>,
    code: Option<String>,
    tree_before: u64,
    tree_after: u64,
}

/// One scenario world: the real [`App`] over in-memory adapters, a fake clock moved by timeline `at`, seeded
/// randomness, and the mock sources, bank and factor exports driven by the scenario (D-s4-l4d-2).
pub struct Harness {
    scenario: Scenario,
    app: App<MemStore>,
    clock: HarnessClock,
    tag_log: Arc<MemTagLog>,
    program: ProgramId,
    supplier: ParticipantId,
    factors: BTreeMap<String, ParticipantId>,
    invoices: BTreeMap<String, InvoiceState>,
    offers: BTreeMap<String, OfferState>,
    evidence: BTreeMap<String, Vec<EvidenceId>>,
    verifier: Arc<AcceptingVerifier>,
    calls: Vec<String>,
    executed: Vec<Executed>,
    report: Option<Report>,
}

struct Identity {
    id: ParticipantId,
    request_public: Ed25519PublicKey,
}

fn identity(rng: &mut SeededRng) -> Identity {
    let key = SigningKey::from_bytes(&rng.bytes32());
    let public = key.verifying_key().to_bytes();
    Identity {
        id: ParticipantId::from_bytes(derive::<16>("participant", &[&public])),
        request_public: Ed25519PublicKey::from_bytes(public),
    }
}

fn customer_id(kind_is_ein: bool, digits: &str) -> Result<CustomerId, HarnessError> {
    let kind = if kind_is_ein {
        CustomerKind::Ein
    } else {
        CustomerKind::Duns
    };
    CustomerId::new(kind, digits).map_err(|e| world_error(format!("customer id: {e:?}")))
}

fn money(minor: i128) -> Result<Money, AppError> {
    Money::usd(minor).map_err(|_| AppError::InvalidRequest)
}

fn terms_of(scenario: &Scenario, config: &Config) -> Result<ProgramTerms, HarnessError> {
    let t = &scenario.terms;
    let eligible = t
        .eligible
        .iter()
        .filter_map(|s| InvoiceStatus::parse(s))
        .collect();
    let grade = EvidenceGrade::parse(&t.min_grade).ok_or_else(|| world_error("min_grade"))?;
    let bp = |v: u16| BasisPoints::new(v).map_err(|e| world_error(format!("basis points: {e:?}")));
    ProgramTerms::new(
        eligible,
        grade,
        bp(t.advance_rate_bp)?,
        bp(t.concentration_limit_bp
            .unwrap_or(config.concentration_limit.per_customer_bp))?,
        t.remittance_window_business_days
            .unwrap_or(config.remittance_window_business_days),
        FreshnessLimit::from_secs(config.evidence_freshness_secs)
            .map_err(|e| world_error(format!("freshness: {e:?}")))?,
        Money::usd(t.roll_forward_tolerance)
            .map_err(|e| world_error(format!("tolerance: {e:?}")))?,
    )
    .map_err(|e| world_error(format!("terms: {e:?}")))
}

fn profile_of(
    scenario: &Scenario,
    customer: &CustomerId,
    kind_is_ein: bool,
    digits: &str,
    version: u32,
) -> Result<NormalizationProfile, HarnessError> {
    let mut transforms = Vec::new();
    let inline = scenario
        .profiles
        .iter()
        .find(|p| p.kind_is_ein == kind_is_ein && p.digits == digits && p.version == version);
    for (op, args) in inline.map(|p| p.transforms.as_slice()).unwrap_or_default() {
        let op = TransformOp::parse(op).ok_or_else(|| world_error("transform op"))?;
        transforms.push(Transform {
            op,
            args: args.clone(),
        });
    }
    NormalizationProfile::new(*customer, ProfileVersion::new(version), transforms)
        .map_err(|e| world_error(format!("normalization profile: {e:?}")))
}

impl Harness {
    /// Builds the world: creates the program, registers the supplier and the factors and prepares the customer
    /// side.
    pub fn new(scenario: &Scenario) -> Result<Harness, HarnessError> {
        let scenario = scenario.clone();
        let mut rng = SeededRng::for_scenario(&scenario.id);
        let first = scenario.timeline.first().map_or(0, |e| e.at.millis());
        let clock = HarnessClock::new(first);
        let tag_log = Arc::new(MemTagLog::new());

        let mut config = Config::default();
        if let Some(secs) = scenario.terms.evidence_freshness_secs {
            config.evidence_freshness_secs = secs;
        }
        let terms = terms_of(&scenario, &config)?;

        let supplier = identity(&mut rng);
        let mut factors = BTreeMap::new();
        let mut identities = Vec::new();
        let mut signers: BTreeMap<ParticipantId, Arc<dyn factorcheck_ports::Signer + Send + Sync>> =
            BTreeMap::new();
        let mut pseudonym_keys = BTreeMap::new();
        for f in &scenario.factors {
            let who = identity(&mut rng);
            let node = FactorNode::new(who.id, rng.bytes32());
            pseudonym_keys.insert(who.id, node.public());
            signers.insert(who.id, Arc::new(node));
            factors.insert(f.handle.clone(), who.id);
            identities.push((f.handle.clone(), who));
        }

        let mut customers = BTreeMap::new();
        let mut profiles = BTreeMap::new();
        for c in &scenario.customers {
            let id = customer_id(c.kind_is_ein, &c.digits)?;
            let profile = profile_of(&scenario, &id, c.kind_is_ein, &c.digits, c.version)?;
            customers.insert(c.handle.clone(), (id, profile.clone()));
            profiles.insert(id, profile);
        }

        let mut invoices = BTreeMap::new();
        let supplier_claims: BTreeMap<&str, i128> = scenario
            .behaviors
            .iter()
            .filter_map(|b| match b {
                Behavior::Inflate { invoice, claimed } => Some((invoice.as_str(), *claimed)),
                _ => None,
            })
            .collect();
        for def in &scenario.invoices {
            let (customer, profile) = customers
                .get(&def.customer)
                .ok_or_else(|| world_error("invoice customer"))?;
            let reference = CustomerInvoiceRef::new(&def.customer_ref)
                .map_err(|e| world_error(format!("customer_ref: {e:?}")))?;
            let po = PoNumber::new(&def.po_no).map_err(|e| world_error(format!("po_no: {e:?}")))?;
            let norm =
                |r: Result<_, _>| r.map_err(|e| world_error(format!("normalization: {e:?}")));
            let key = derive_invoice_key(
                customer,
                &norm(profile.normalize_po(&po))?,
                &norm(profile.normalize_ref(&reference))?,
            );
            let status =
                InvoiceStatus::parse(&def.status).ok_or_else(|| world_error("invoice status"))?;
            invoices.insert(
                def.handle.clone(),
                InvoiceState {
                    def: def.clone(),
                    customer: *customer,
                    reference,
                    po,
                    key,
                    status,
                    paid: def.paid,
                    paid_date: def.paid_date,
                    credit: None,
                    claimed: supplier_claims.get(def.handle.as_str()).copied(),
                },
            );
        }

        let store = MemStore::new();
        let verifier = Arc::new(AcceptingVerifier::new());
        let deps = AppDeps {
            clock: Arc::new(clock.clone()),
            tag_log: tag_log.clone(),
            signers,
            metrics: Arc::new(NullMetrics),
            logs: Arc::new(NullLogs),
            verifier: verifier.clone(),
            proofs: Arc::new(MemProofs::default()),
            enclave: Arc::new(SimulatedEnclave),
            alert_sink: Arc::new(RecordingSink::new()),
            publisher: Arc::new(MemBus::new()),
            anchor: Arc::new(RecordingAnchor::default()),
            cosigners: (1..=3)
                .map(|n| {
                    Arc::new(AgreeingCoSigner::operator(n))
                        as Arc<dyn factorcheck_ports::AnchorCoSigner + Send + Sync>
                })
                .collect(),
            profiles,
        };
        let app = App::new(store, deps, config);

        let boot = |e: AppError| world_error(format!("world setup: {}", e.code()));
        let register = |who: &Identity,
                        role: ParticipantRole,
                        label: &str,
                        program: Option<ProgramId>,
                        pseudonym: Option<Ed25519PublicKey>,
                        key: String| {
            app.register_participant(RegisterParticipant {
                idempotency_key: key,
                actor: who.id,
                program_id: program,
                role,
                label: label.to_string(),
                signing_key: who.request_public,
                pseudonym_key: pseudonym,
                anchor_address: None,
            })
        };
        register(
            &supplier,
            ParticipantRole::Supplier,
            "supplier",
            None,
            None,
            "boot-supplier".to_string(),
        )
        .map_err(boot)?;
        for (handle, who) in &identities {
            register(
                who,
                ParticipantRole::Factor,
                handle,
                None,
                None,
                format!("boot-factor-{handle}"),
            )
            .map_err(boot)?;
        }
        let program = app
            .create_program(CreateProgram {
                idempotency_key: "boot-program".to_string(),
                actor: supplier.id,
                terms,
                key_epoch: KeyEpoch::new(scenario.key_epoch),
            })
            .map_err(boot)?;
        for (handle, who) in &identities {
            register(
                who,
                ParticipantRole::Factor,
                handle,
                Some(program),
                pseudonym_keys.get(&who.id).copied(),
                format!("boot-join-{handle}"),
            )
            .map_err(boot)?;
        }

        Ok(Harness {
            scenario,
            app,
            clock,
            tag_log,
            program,
            supplier: supplier.id,
            factors,
            invoices,
            offers: BTreeMap::new(),
            evidence: BTreeMap::new(),
            verifier,
            calls: Vec::new(),
            executed: Vec::new(),
            report: None,
        })
    }

    /// Replays the whole timeline against the app and returns the report. Callable once; a second call returns
    /// the same report.
    pub fn run(&mut self) -> Result<Report, HarnessError> {
        if let Some(report) = &self.report {
            return Ok(report.clone());
        }
        let timeline = self.scenario.timeline.clone();
        let mut rows = Vec::with_capacity(timeline.len());
        for (index, entry) in timeline.iter().enumerate() {
            self.clock.set(entry.at);
            let before = self.tree_size().get();
            let (outcome, offer, invoice) = self.apply(index, entry);
            let after = self.tree_size().get();
            let code = outcome.err().map(|e| e.code().to_string());
            check_entry_expect(index, entry.expect.as_ref(), code.as_deref())?;
            let simulated = code.is_none() && matches!(entry.action, Action::ScheduleRun { .. });
            rows.push(TimelineRow {
                index: index as u64,
                action: entry.action.name().to_string(),
                code: code.clone(),
                tree_size: after,
                simulated,
            });
            self.executed.push(Executed {
                id: entry.id.clone(),
                action: entry.action.name(),
                invoice,
                offer,
                code,
                tree_before: before,
                tree_after: after,
            });
        }
        let strategy = self.strategy_d()?;
        self.check_scenario_expect(&strategy)?;
        let report = Report {
            scenario: self.scenario.id.clone(),
            timeline: rows,
            strategies: vec![strategy],
        };
        self.report = Some(report.clone());
        Ok(report)
    }

    fn call(&mut self, name: &str) {
        self.calls.push(name.to_string());
    }

    fn key(&self, index: usize) -> String {
        format!("{}-{index}", self.scenario.id)
    }

    fn actor_of(&self, factor: &str) -> Result<ParticipantId, AppError> {
        self.factors.get(factor).copied().ok_or(AppError::NotFound)
    }

    /// Runs one entry. The outcome is the port's result; the invoice and offer handles feed the detection logic.
    fn apply(
        &mut self,
        index: usize,
        entry: &Entry,
    ) -> (Result<(), AppError>, Option<String>, Option<String>) {
        let key = self.key(index);
        match &entry.action {
            Action::Ingest { invoice, source } => {
                let outcome = self.ingest(index, key, invoice, *source);
                (outcome, None, Some(invoice.clone()))
            }
            Action::SubmitOffer {
                invoice,
                factor,
                face,
                advance,
            } => {
                let outcome = self.submit_offer(entry, key, invoice, factor, *face, *advance);
                (outcome, entry.id.clone(), Some(invoice.clone()))
            }
            Action::Register { offer } => {
                let outcome = self.register(key, offer);
                (outcome, Some(offer.clone()), self.invoice_of(offer))
            }
            Action::RecordReceipt {
                offer,
                amount,
                date,
            } => {
                let outcome = self.record_receipt(key, offer, *amount, *date);
                (outcome, Some(offer.clone()), self.invoice_of(offer))
            }
            Action::CloseOffer { offer, reason } => {
                let outcome = self.close(key, offer, *reason);
                (outcome, Some(offer.clone()), self.invoice_of(offer))
            }
            Action::CustomerEvent {
                invoice,
                event,
                amount,
                date,
            } => {
                self.customer_event(invoice, *event, *amount, *date);
                (Ok(()), None, Some(invoice.clone()))
            }
            Action::Tick => {
                self.call("Scheduler::tick");
                (Scheduler::tick(&self.app, self.clock.instant()), None, None)
            }
            Action::ScheduleRun { start, end } => {
                self.call("ReconciliationService::schedule");
                let outcome = self.app.schedule(ScheduleRun {
                    idempotency_key: key,
                    actor: self.supplier,
                    program_id: self.program,
                    period: RunPeriod {
                        start: *start,
                        end: *end,
                    },
                });
                (outcome.map(|_| ()), None, None)
            }
            Action::SetPortalTls { invoice } => (Ok(()), None, Some(invoice.clone())),
            Action::OperatorFault | Action::Probe => (Ok(()), None, None),
        }
    }

    fn invoice_of(&self, offer: &str) -> Option<String> {
        self.offers.get(offer).map(|o| o.invoice.clone())
    }

    fn ingest(
        &mut self,
        index: usize,
        key: String,
        invoice: &str,
        source: Source,
    ) -> Result<(), AppError> {
        let records = self.source_records(index, invoice, source)?;
        self.call("EvidenceService::ingest");
        let ids = self.app.ingest(IngestSourceRecords {
            idempotency_key: key,
            actor: self.supplier,
            program_id: self.program,
            records,
        })?;
        let customer_side = matches!(source, Source::Portal | Source::Cxml | Source::Ubl);
        let slot = self.evidence.entry(invoice.to_string()).or_default();
        if customer_side || slot.is_empty() {
            *slot = ids;
        }
        Ok(())
    }

    /// The mock source of the scenario: what `source` would report about `invoice` right now.
    fn source_records(
        &self,
        index: usize,
        invoice: &str,
        source: Source,
    ) -> Result<Vec<SourceRecord>, AppError> {
        let inv = self.invoices.get(invoice).ok_or(AppError::NotFound)?;
        let now = self.clock.instant();
        let (source_name, source_type, method) = match source {
            Source::Portal => (
                "portal",
                SourceType::CustomerPortal,
                EvidenceMethod::ZkTlsPresentation,
            ),
            Source::Cxml => (
                "cxml",
                SourceType::CustomerNetwork,
                EvidenceMethod::SignedMessage,
            ),
            Source::Ubl => (
                "ubl",
                SourceType::CustomerNetwork,
                EvidenceMethod::SignedMessage,
            ),
            Source::Supplier => (
                "supplier",
                SourceType::SupplierSystem,
                EvidenceMethod::Unverified,
            ),
            Source::Bank => ("bank", SourceType::Bank, EvidenceMethod::Unverified),
            Source::FactorBook => (
                "factor-book",
                SourceType::FactorBook,
                EvidenceMethod::Unverified,
            ),
        };
        let customer_side = matches!(source, Source::Portal | Source::Cxml | Source::Ubl);
        let facts: Vec<(&'static str, CanonicalFact)> = match source {
            Source::Bank => self.bank_facts(inv)?,
            Source::FactorBook => self.book_facts(invoice)?,
            _ if customer_side && !inv.def.in_truth => Vec::new(),
            _ => self.invoice_facts(inv, customer_side)?,
        };
        let source_id = SourceId::new(&format!("{source_name}-{}", inv.def.customer))
            .map_err(|_| AppError::InvalidRequest)?;
        let mut records = Vec::new();
        for (kind, fact) in facts {
            let raw = format!(
                "factorcheck-harness/v1|{}|{index}|{source_name}|{invoice}|{kind}|{}",
                self.scenario.id,
                now.millis()
            )
            .into_bytes();
            self.verifier.register(&raw, fact.clone(), now);
            records.push(SourceRecord {
                fact,
                evidence: EvidenceDraft {
                    source_id: source_id.clone(),
                    source_type,
                    method,
                    captured_at: now,
                    proof_ref: ProofRef::from_bytes(sha256(&raw)),
                    paid_status_reported: inv.def.paid_status_reported,
                },
                raw: HexBytes::new(raw),
            });
        }
        Ok(records)
    }

    fn invoice_facts(
        &self,
        inv: &InvoiceState,
        customer_side: bool,
    ) -> Result<Vec<(&'static str, CanonicalFact)>, AppError> {
        let (original, approved) = match (customer_side, inv.claimed) {
            (false, Some(claimed)) => (claimed, claimed),
            _ => (inv.def.original, inv.def.approved),
        };
        let mut facts = vec![
            (
                "invoice",
                CanonicalFact::Invoice(InvoiceFact {
                    customer: inv.customer,
                    customer_invoice_ref: inv.reference.clone(),
                    po_no: inv.po.clone(),
                    original_amount: Some(money(original)?),
                    approved_amount: Some(money(approved)?),
                    invoice_date: None,
                    due_date: None,
                }),
            ),
            (
                "status",
                CanonicalFact::Status(StatusFact {
                    customer: inv.customer,
                    customer_invoice_ref: inv.reference.clone(),
                    po_no: inv.po.clone(),
                    status: inv.status,
                    paid_amount: inv.paid.map(money).transpose()?,
                    paid_date: inv.paid_date,
                    remit_to_hash: None,
                }),
            ),
        ];
        if let Some((amount, date)) = inv.credit {
            facts.push((
                "credit",
                CanonicalFact::Credit(CreditFact {
                    customer: inv.customer,
                    customer_invoice_ref: inv.reference.clone(),
                    po_no: inv.po.clone(),
                    amount: money(amount)?,
                    credit_date: date,
                }),
            ));
        }
        Ok(facts)
    }

    fn bank_facts(
        &self,
        inv: &InvoiceState,
    ) -> Result<Vec<(&'static str, CanonicalFact)>, AppError> {
        let (Some(paid), Some(date)) = (inv.paid, inv.paid_date) else {
            return Ok(Vec::new());
        };
        Ok(vec![(
            "flow",
            CanonicalFact::BankFlow(BankFlow {
                date,
                amount: money(paid)?,
                direction: FlowDirection::Inflow,
                counterparty_hash: ContentHash::from_bytes(sha256(inv.def.customer.as_bytes())),
            }),
        )])
    }

    fn book_facts(&self, invoice: &str) -> Result<Vec<(&'static str, CanonicalFact)>, AppError> {
        let mut rows = Vec::new();
        for offer in self.offers.values().filter(|o| o.invoice == invoice) {
            let inv = self.invoices.get(invoice).ok_or(AppError::NotFound)?;
            rows.push((
                "row",
                CanonicalFact::FactorBookRow(FactorBookRow {
                    purchase_id: offer.purchase,
                    invoice_key_ref: inv.key,
                    face: money(offer.face)?,
                    outstanding: money(offer.face)?,
                    receipt_date: None,
                    receipt_amount: None,
                }),
            ));
        }
        Ok(rows)
    }

    fn submit_offer(
        &mut self,
        entry: &Entry,
        key: String,
        invoice: &str,
        factor: &str,
        face: i128,
        advance: i128,
    ) -> Result<(), AppError> {
        let factor_id = self.actor_of(factor)?;
        let invoice_key = self
            .invoices
            .get(invoice)
            .map(|i| i.key)
            .ok_or(AppError::NotFound)?;
        let purchase = PurchaseId::from_bytes(derive::<16>(
            "purchase",
            &[
                self.program.as_bytes(),
                self.supplier.as_bytes(),
                key.as_bytes(),
            ],
        ));
        if let Some(id) = &entry.id {
            self.offers.insert(
                id.clone(),
                OfferState {
                    purchase,
                    invoice: invoice.to_string(),
                    factor: factor.to_string(),
                    face,
                    advance,
                },
            );
        }
        let cmd = SubmitOffer {
            idempotency_key: key,
            actor: self.supplier,
            program_id: self.program,
            factor: factor_id,
            invoice_key,
            face: money(face)?,
            requested_advance: money(advance)?,
            evidence_ids: self.evidence.get(invoice).cloned().unwrap_or_default(),
        };
        self.call("FinancingService::submit_offer");
        self.app.submit_offer(cmd).map(|_| ())
    }

    /// The stand-in for the operators' blind evaluation (D-s4-l4d-3): the tag is a hash of the invoice key and the
    /// key epoch, so the same invoice always yields the same tag, whichever factor registers it.
    fn stand_in_tag(&self, invoice: &str) -> Result<Tag, AppError> {
        let key = self
            .invoices
            .get(invoice)
            .map(|i| i.key)
            .ok_or(AppError::NotFound)?;
        let epoch = KeyEpoch::new(self.scenario.key_epoch);
        let mut preimage = b"factorcheck/harness/tag/v1".to_vec();
        preimage.extend_from_slice(&epoch.get().to_be_bytes());
        preimage.extend_from_slice(key.as_bytes());
        Ok(Tag::new(sha256(&preimage), epoch))
    }

    fn offer(&self, offer: &str) -> Result<(PurchaseId, ParticipantId, String), AppError> {
        let state = self.offers.get(offer).ok_or(AppError::NotFound)?;
        Ok((
            state.purchase,
            self.actor_of(&state.factor)?,
            state.invoice.clone(),
        ))
    }

    fn register(&mut self, key: String, offer: &str) -> Result<(), AppError> {
        let (purchase_id, actor, invoice) = self.offer(offer)?;
        let tag = self.stand_in_tag(&invoice)?;
        self.call("RegistryService::register");
        self.app
            .register(Register {
                idempotency_key: key,
                actor,
                purchase_id,
                tag,
            })
            .map(|_| ())
    }

    fn record_receipt(
        &mut self,
        key: String,
        offer: &str,
        amount: i128,
        date: Date,
    ) -> Result<(), AppError> {
        let (purchase_id, actor, _) = self.offer(offer)?;
        let cmd = RecordReceipt {
            idempotency_key: key,
            actor,
            purchase_id,
            date,
            amount: money(amount)?,
        };
        self.call("FinancingService::record_receipt");
        self.app.record_receipt(cmd)
    }

    fn close(
        &mut self,
        key: String,
        offer: &str,
        reason: factorcheck_domain::financing::CloseReason,
    ) -> Result<(), AppError> {
        let (purchase_id, actor, _) = self.offer(offer)?;
        self.call("FinancingService::close");
        self.app.close(ClosePurchase {
            idempotency_key: key,
            actor,
            purchase_id,
            reason,
        })
    }

    /// A customer-side event changes what the customer sources report from now on; no port is involved.
    fn customer_event(
        &mut self,
        invoice: &str,
        event: CustomerEvent,
        amount: Option<i128>,
        date: Option<Date>,
    ) {
        let today = self.clock.instant().date().ok();
        let Some(inv) = self.invoices.get_mut(invoice) else {
            return;
        };
        let when = date.or(today);
        match event {
            CustomerEvent::Approve => inv.status = InvoiceStatus::Approved,
            CustomerEvent::Schedule => inv.status = InvoiceStatus::Scheduled,
            CustomerEvent::Reject => inv.status = InvoiceStatus::Rejected,
            CustomerEvent::Pay => {
                inv.status = InvoiceStatus::Paid;
                inv.paid = Some(amount.unwrap_or(inv.def.approved));
                inv.paid_date = when;
            }
            CustomerEvent::PartialPay => {
                inv.status = InvoiceStatus::PartiallyPaid;
                inv.paid = Some(amount.unwrap_or(0));
                inv.paid_date = when;
            }
            CustomerEvent::Credit => {
                inv.credit = when.map(|d| (amount.unwrap_or(0), d));
            }
        }
    }

    // ---- accessors -----------------------------------------------------------------------------------

    /// The application under replay; tests use it to check state through the driving ports.
    pub fn app(&self) -> &App<MemStore> {
        &self.app
    }

    /// The program the scenario runs in.
    pub fn program_id(&self) -> ProgramId {
        self.program
    }

    /// The participant id of a factor handle.
    pub fn participant_id(&self, factor: &str) -> Option<ParticipantId> {
        self.factors.get(factor).copied()
    }

    /// The purchase created by the `submit_offer` timeline entry with this `id`.
    pub fn purchase_id(&self, offer: &str) -> Option<PurchaseId> {
        self.offers.get(offer).map(|o| o.purchase)
    }

    /// Current size of the program's tag log, read from the log store.
    pub fn tree_size(&self) -> TreeSize {
        self.tag_log
            .head(&self.program)
            .map_or(TreeSize::new(0), |head| head.0)
    }

    /// The fake clock's reading.
    pub fn now(&self) -> Instant {
        self.clock.instant()
    }

    /// Trace of the driving-port methods the replay invoked, in order, as `"<Trait>::<method>"` (for example
    /// `"FinancingService::submit_offer"`). Every timeline action reaches the app through this port set only.
    pub fn port_calls(&self) -> &[String] {
        &self.calls
    }

    // ---- real-node accessors (L4wire scaffold, D-s4-l4wire-1; bodies owned by lane s4-l4wire) ----------------

    /// The invoice key the replay derived for an invoice handle (the factor client input of FR-REG-02).
    pub fn invoice_key(&self, invoice: &str) -> Option<InvoiceKey> {
        let _ = invoice;
        todo!("s4-l4wire: invoice key of a scenario invoice")
    }

    /// The tag the real threshold VOPRF operators produced for the registration attempt of the `submit_offer`
    /// entry `offer` (also when the registration was then rejected as a duplicate).
    pub fn tag_of(&self, offer: &str) -> Option<Tag> {
        let _ = offer;
        todo!("s4-l4wire: tag from the real operators")
    }

    /// One line `"<METHOD> <path>"` per HTTP request the replay sent to the node, in order. Never a host, a
    /// port or a header.
    pub fn http_requests(&self) -> &[String] {
        todo!("s4-l4wire: requests sent over real HTTP")
    }

    /// Number of presentations the real `PresentationVerifier` checked and accepted during the replay.
    pub fn presentations_verified(&self) -> u64 {
        todo!("s4-l4wire: real zkTLS verification count")
    }

    /// One line per operator fault effect, for example `"operator-2: equivocating evaluation discarded"`.
    pub fn operator_events(&self) -> &[String] {
        todo!("s4-l4wire: operator_fault effects")
    }

    /// Outcome of each `probe` entry, in order.
    pub fn probe_results(&self) -> &[ProbeResult] {
        todo!("s4-l4wire: probe effects")
    }

    // ---- metrics -------------------------------------------------------------------------------------

    /// Alerts addressed to the supplier and the factors, read through the reconciliation port.
    fn alerts(&mut self) -> Vec<(String, String)> {
        let mut parties = vec![("supplier".to_string(), self.supplier)];
        parties.extend(self.factors.iter().map(|(h, id)| (h.clone(), *id)));
        let mut out = Vec::new();
        for (recipient, id) in parties {
            self.call("ReconciliationService::alerts");
            if let Ok(views) = self.app.alerts(id) {
                out.extend(
                    views
                        .iter()
                        .map(|v| (recipient.clone(), v.content.kind().as_str().to_string())),
                );
            }
        }
        out.sort();
        out
    }

    fn detections(&self) -> Vec<Detection> {
        let errored = |action: &str, invoice: &str, code: Option<&str>| {
            self.executed.iter().any(|e| {
                e.action == action
                    && e.invoice.as_deref() == Some(invoice)
                    && match (&e.code, code) {
                        (Some(actual), Some(wanted)) => actual == wanted,
                        (Some(_), None) => true,
                        (None, _) => false,
                    }
            })
        };
        let point = |caught: bool| {
            if caught {
                "before_funding"
            } else {
                "undetected"
            }
        };
        let mut out = Vec::new();
        for behavior in &self.scenario.behaviors {
            let (fraud, subject, caught) = match behavior {
                Behavior::Inflate { invoice, .. } => (
                    "F1",
                    invoice,
                    errored("submit_offer", invoice, Some("financing.amount_mismatch")),
                ),
                Behavior::Fabricate { handle } => {
                    ("F1", handle, errored("submit_offer", handle, None))
                }
                Behavior::DoubleSale { invoice } => (
                    "F2",
                    invoice,
                    errored("register", invoice, Some("registry.duplicate_registration")),
                ),
                Behavior::Renumber { invoice } => (
                    "F2",
                    invoice,
                    errored("register", invoice, Some("registry.duplicate_registration")),
                ),
                Behavior::Dilute { invoice } => ("F3", invoice, false),
                Behavior::Divert { invoice } | Behavior::RepayFromNewMoney { invoice } => {
                    ("F4", invoice, false)
                }
                Behavior::Enumerate => continue,
            };
            out.push(Detection {
                fraud,
                subject: subject.clone(),
                point: point(caught),
            });
        }
        out.sort();
        out
    }

    /// Offers whose registration returned Ok, in timeline order: those purchases are Active, that is funded.
    fn funded(&self) -> Vec<&OfferState> {
        self.executed
            .iter()
            .filter(|e| e.action == "register" && e.code.is_none())
            .filter_map(|e| e.offer.as_deref().and_then(|o| self.offers.get(o)))
            .collect()
    }

    fn money_against_bad(&self) -> i128 {
        let funded = self.funded();
        let mut bad: BTreeSet<PurchaseId> = BTreeSet::new();
        for behavior in &self.scenario.behaviors {
            let (invoice, skip_first) = match behavior {
                Behavior::Inflate { invoice, .. }
                | Behavior::Dilute { invoice }
                | Behavior::Divert { invoice }
                | Behavior::RepayFromNewMoney { invoice } => (invoice, 0),
                Behavior::Fabricate { handle } => (handle, 0),
                Behavior::DoubleSale { invoice } | Behavior::Renumber { invoice } => (invoice, 1),
                Behavior::Enumerate => continue,
            };
            bad.extend(
                funded
                    .iter()
                    .filter(|o| &o.invoice == invoice)
                    .skip(skip_first)
                    .map(|o| o.purchase),
            );
        }
        funded
            .iter()
            .filter(|o| bad.contains(&o.purchase))
            .map(|o| o.advance)
            .sum()
    }

    fn exposure(&self) -> BTreeMap<String, Exposure> {
        let mut out = BTreeMap::new();
        let offered_to: BTreeSet<&str> = self.offers.values().map(|o| o.factor.as_str()).collect();
        out.insert(
            "supplier".to_string(),
            Exposure {
                invoice_keys: self.invoices.len() as u64,
                amounts: self.invoices.len() as u64,
                identities: offered_to.len() as u64,
            },
        );
        for handle in self.factors.keys() {
            let own: Vec<&OfferState> = self
                .offers
                .values()
                .filter(|o| &o.factor == handle)
                .collect();
            let keys: BTreeSet<&str> = own.iter().map(|o| o.invoice.as_str()).collect();
            out.insert(
                handle.clone(),
                Exposure {
                    invoice_keys: keys.len() as u64,
                    amounts: own.len() as u64,
                    identities: 0,
                },
            );
        }
        for blind in ["operator", "log"] {
            out.insert(blind.to_string(), Exposure::default());
        }
        out
    }

    fn false_positives(&self) -> u64 {
        let fraud_subjects: BTreeSet<&String> = self
            .scenario
            .behaviors
            .iter()
            .filter_map(|b| match b {
                Behavior::Inflate { invoice, .. }
                | Behavior::DoubleSale { invoice }
                | Behavior::Renumber { invoice }
                | Behavior::Dilute { invoice }
                | Behavior::Divert { invoice }
                | Behavior::RepayFromNewMoney { invoice } => Some(invoice),
                Behavior::Fabricate { handle } => Some(handle),
                Behavior::Enumerate => None,
            })
            .collect();
        self.executed
            .iter()
            .filter(|e| matches!(e.action, "submit_offer" | "register") && e.code.is_some())
            .filter(|e| {
                e.invoice
                    .as_ref()
                    .is_some_and(|i| !fraud_subjects.contains(i))
            })
            .count() as u64
    }

    fn strategy_d(&mut self) -> Result<StrategyReport, HarnessError> {
        let detections = self.detections();
        let mut frauds = [FraudCounts::default(); 4];
        for d in &detections {
            let slot = &mut frauds[usize::from(d.fraud.as_bytes()[1] - b'1')];
            slot.injected += 1;
            if d.point != "undetected" {
                slot.detected += 1;
            }
        }
        let bad = self.money_against_bad();
        Ok(StrategyReport {
            name: "D_factorcheck",
            frauds,
            detections,
            false_positives: self.false_positives(),
            money_against_bad_minor: bad,
            money_before_detection_minor: bad,
            data_exposed: self.exposure(),
            alerts: self.alerts(),
        })
    }

    fn check_scenario_expect(&mut self, strategy: &StrategyReport) -> Result<(), HarnessError> {
        let index = self.scenario.timeline.len();
        let fail = |message: String| HarnessError::Expectation { index, message };
        let expect = self.scenario.expect.clone();
        for id in &expect.tree_size_unchanged_after {
            let entry = self.executed.iter().find(|e| e.id.as_deref() == Some(id));
            if entry.is_none_or(|e| e.tree_before != e.tree_after) {
                return Err(fail(format!("tree size changed after `{id}`")));
            }
        }
        for (offer, wanted) in &expect.purchase_states {
            let purchase = self
                .purchase_id(offer)
                .ok_or_else(|| fail(format!("offer `{offer}` never ran")))?;
            self.call("FinancingService::status");
            let view = self
                .app
                .status(purchase, self.supplier)
                .map_err(|e| fail(format!("status of `{offer}`: {}", e.code())))?;
            let actual = view.state.as_str();
            // Registration activates the purchase in the same step (FR-FIN-04), so a registered purchase
            // reads Active; `registered` in a scenario means "holds a registration" (D-s4-l4d-4).
            let matches =
                actual == wanted || (wanted == "registered" && view.state == PurchaseState::Active);
            if !matches {
                return Err(fail(format!(
                    "purchase `{offer}` is {actual}, expected {wanted}"
                )));
            }
        }
        for (recipient, kind) in &expect.alerts {
            if !strategy.alerts.contains(&(recipient.clone(), kind.clone())) {
                return Err(fail(format!("no `{kind}` alert for `{recipient}`")));
            }
        }
        for (fraud, point) in &expect.detection {
            let found = strategy
                .detections
                .iter()
                .any(|d| d.fraud == fraud && d.point == point);
            if !found {
                return Err(fail(format!("no {fraud} detection at {point}")));
            }
        }
        Ok(())
    }
}

fn check_entry_expect(
    index: usize,
    expect: Option<&EntryExpect>,
    code: Option<&str>,
) -> Result<(), HarnessError> {
    let message = match (expect, code) {
        (Some(EntryExpect::Ok), Some(actual)) => format!("expected ok, got error {actual}"),
        (Some(EntryExpect::Error(wanted)), None) => format!("expected error {wanted}, got ok"),
        (Some(EntryExpect::Error(wanted)), Some(actual)) if wanted != actual => {
            format!("expected error {wanted}, got {actual}")
        }
        _ => return Ok(()),
    };
    Err(HarnessError::Expectation { index, message })
}

/// Loads, replays and reports a scenario.
pub fn run_scenario(scenario: &Scenario) -> Result<Report, HarnessError> {
    Harness::new(scenario)?.run()
}

/// `Scenario::from_yaml` then [`run_scenario`].
pub fn run_yaml(yaml: &str) -> Result<Report, HarnessError> {
    let scenario = Scenario::from_yaml(yaml).map_err(HarnessError::Scenario)?;
    run_scenario(&scenario)
}
