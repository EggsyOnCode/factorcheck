//! Replay of a scenario on the real node (FR-SCN-01, D-s4-l4wire-1).
//!
//! The world is a composed [`factorcheck_node::Node`] in this process: the application over HTTP, three real
//! threshold VOPRF operators, the real zkTLS verifier and the sealed reconciliation route. Every timeline action
//! reaches it as a signed HTTP request through a recording proxy (`http_requests`); tags come from the operators;
//! presentations are recorded with the real prover at the scenario instant (see [`crate::fixtures`]) and checked
//! by the real `PresentationVerifier` against the injected clock; reconciliation outputs are opened with the
//! participants' HPKE keys. `port_calls` is the trace of driving-port methods the replay used.

use crate::fixtures::{
    self, credentials_json, presentations_dir, read_fixture, recorded_records, Live, Page,
    PortalTls, ADAPTER_OPEN, ADAPTER_PAID, CREDENTIALS_ENV, PAID_ADAPTER,
};
use crate::proxy::Proxy;
use crate::report::{Detection, Exposure, FraudCounts, Report, StrategyReport, TimelineRow};
use crate::scenario::{
    Action, Behavior, CustomerEvent, Entry, EntryExpect, InvoiceDef, Route, Scenario,
    ScenarioError, ScenarioErrorKind, Source,
};
use crate::support::{derive, sha256, HarnessClock, NullLogs, SeededRng};
use crate::world::{key_shares, node_yaml, profile_yaml, NodeSettings, Scratch, Truth};
use ed25519_dalek::SigningKey;
use factorcheck_app::{
    ClosePurchase, CreateProgram, EvidenceService, FinancingService, IngestSourceRecords,
    OpenRegistrationIntent, ProgramService, ReconciliationService, RecordReceipt, Register,
    RegisterParticipant, RegistryService, SubmitOffer,
};
use factorcheck_domain::financing::PurchaseState;
use factorcheck_domain::receivables::{derive_invoice_key, NormalizationProfile};
use factorcheck_domain::reconciliation::EvidenceItem;
use factorcheck_domain::shared::{
    BasisPoints, ContentHash, CustomerId, CustomerInvoiceRef, CustomerKind, Date, Ed25519PublicKey,
    EvidenceGrade, EvidenceId, EvidenceMethod, FreshnessLimit, HexBytes, Instant, InvoiceKey,
    InvoiceStatus, KeyEpoch, Money, Nonce, ParticipantId, ParticipantRole, PoNumber, ProgramId,
    ProgramTerms, ProofRef, PurchaseId, SourceId, SourceType, Tag, TreeSize,
};
use factorcheck_node::{
    HttpOperator, KeyringSigner, Node, NodeConfig, NodeRuntime, RemoteServices,
};
use factorcheck_ports::{
    AppError, BankFlow, CanonicalFact, CreditFact, EvidenceDraft, EvidenceVerifier, Expectation,
    FactorBookRow, FlowDirection, InvoiceFact, OprfOperator, PortError, ProofBlob, Signer,
    SourceError, SourceRecord, StatusFact,
};
use factorcheck_src_cxml::{CxmlNetworkConfig, CxmlPresentationVerifier};
use factorcheck_src_portal::PortalConfig;
use factorcheck_voprf_client::{derive_tag, Intent, OperatorEndpoint, TagError};
use factorcheck_zktls::PresentationVerifier;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

/// What one `probe` entry did against the operators (FR-REG-06, scenario 11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeResult {
    /// The probing factor handle.
    pub factor: String,
    /// Guessed references the probe tried to evaluate.
    pub attempted: u64,
    /// Guesses the operators evaluated (tag derived); the rest were refused by the quota.
    pub evaluated: u64,
    /// Distinct victim keys whose tag the probe derived and found in the public tag log (D-s6-l6d-1).
    pub recovered: u64,
    /// Distinct keys registered by factors other than the probing factor (same definition as strategy B).
    pub victims: u64,
    /// `10000 * recovered / victims`, integer division, 0 when there are no victims.
    pub success_bp: u64,
}

/// The two sides of invariant I8 for one customer in one `schedule_run` entry (FR-REC-05).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct I8Fact {
    /// The timeline id of the `schedule_run` entry, for example `run-1`.
    pub run: String,
    /// The scenario customer handle.
    pub customer: String,
    /// Sum of `max(0, advance - receipts)` over the registered, open purchases of the customer's invoices.
    pub outstanding_minor: i128,
    /// Sum of approved-unpaid over the customer's usable invoices.
    pub approved_unpaid_minor: i128,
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

pub(crate) fn world_error(message: impl Into<String>) -> HarnessError {
    HarnessError::Scenario(ScenarioError {
        kind: ScenarioErrorKind::InvalidValue,
        message: message.into(),
    })
}

/// How one timeline entry failed: with a stable error code the report records, or because the world itself could
/// not be run (a missing recording, a node that did not start).
pub(crate) enum Failure {
    Code(&'static str),
    Fatal(HarnessError),
}

impl From<AppError> for Failure {
    fn from(e: AppError) -> Failure {
        Failure::Code(e.code())
    }
}

impl From<SourceError> for Failure {
    fn from(e: SourceError) -> Failure {
        Failure::Code(e.code())
    }
}

pub(crate) type Outcome = Result<(), Failure>;

/// One invoice of the customer side: its definition, derived key and moving truth.
pub(crate) struct InvoiceState {
    pub(crate) def: InvoiceDef,
    pub(crate) customer: CustomerId,
    pub(crate) reference: CustomerInvoiceRef,
    pub(crate) po: PoNumber,
    pub(crate) key: InvoiceKey,
    pub(crate) truth: Truth,
    pub(crate) claimed: Option<i128>,
}

/// An offer the supplier made, by timeline `id`.
pub(crate) struct OfferState {
    pub(crate) purchase: PurchaseId,
    pub(crate) invoice: String,
    pub(crate) factor: String,
    pub(crate) face: i128,
    pub(crate) advance: i128,
    pub(crate) registered: bool,
    pub(crate) closed: bool,
    pub(crate) receipts: Vec<(Date, i128)>,
}

/// One alert a participant opened from its own sealed run output.
pub(crate) struct OpenedAlert {
    pub(crate) recipient: String,
    pub(crate) kind: String,
    pub(crate) purchases: Vec<String>,
}

/// Refusal codes that accuse an invoice of fraud (D-s4-l4e-7); only these on a clean invoice are false
/// positives. Every other refusal is a program term.
const FRAUD_CLASS_CODES: [&str; 2] = [
    "financing.amount_mismatch",
    "registry.duplicate_registration",
];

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

/// A participant of the world.
pub(crate) struct Party {
    pub(crate) id: ParticipantId,
    pub(crate) signer: Option<Arc<KeyringSigner>>,
}

/// One scenario world on the real node.
pub struct Harness {
    pub(crate) scenario: Scenario,
    pub(crate) clock: HarnessClock,
    node: Option<Node>,
    pub(crate) remote: RemoteServices,
    proxy: Proxy,
    live: Option<Live>,
    scratch: Scratch,
    fixtures_dir: std::path::PathBuf,
    roots_pem: String,
    pub(crate) program: ProgramId,
    pub(crate) supplier: ParticipantId,
    pub(crate) factors: BTreeMap<String, Party>,
    pub(crate) invoices: BTreeMap<String, InvoiceState>,
    pub(crate) offers: BTreeMap<String, OfferState>,
    evidence: BTreeMap<String, Vec<EvidenceId>>,
    pub(crate) proofs: BTreeMap<String, Vec<EvidenceItem>>,
    pub(crate) latest_page: BTreeMap<String, Page>,
    tags: BTreeMap<String, Tag>,
    faulty: BTreeSet<u8>,
    pub(crate) rng: SeededRng,
    calls: Vec<String>,
    http: Vec<String>,
    verified: u64,
    operator_events: Vec<String>,
    probes: Vec<ProbeResult>,
    /// Tags the probes derived, per probe, awaiting the lookup in the public log at the end of the replay.
    probe_tags: Vec<Vec<Tag>>,
    pub(crate) i8: Vec<I8Fact>,
    pub(crate) run_alerts: Vec<OpenedAlert>,
    pub(crate) runs: usize,
    credit_notes: BTreeSet<String>,
    executed: Vec<Executed>,
    report: Option<Report>,
}

fn identity(rng: &mut SeededRng) -> (SigningKey, ParticipantId) {
    let key = SigningKey::from_bytes(&rng.bytes32());
    let id = ParticipantId::from_bytes(derive::<16>(
        "participant",
        &[&key.verifying_key().to_bytes()],
    ));
    (key, id)
}

fn customer_id(kind_is_ein: bool, digits: &str) -> Result<CustomerId, HarnessError> {
    let kind = if kind_is_ein {
        CustomerKind::Ein
    } else {
        CustomerKind::Duns
    };
    CustomerId::new(kind, digits).map_err(|e| world_error(format!("customer id: {e:?}")))
}

pub(crate) fn money(minor: i128) -> Result<Money, AppError> {
    Money::usd(minor).map_err(|_| AppError::InvalidRequest)
}

fn terms_of(scenario: &Scenario) -> Result<ProgramTerms, HarnessError> {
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
        bp(t.concentration_limit_bp.unwrap_or(2_500))?,
        t.remittance_window_business_days.unwrap_or(5),
        FreshnessLimit::from_secs(t.evidence_freshness_secs.unwrap_or(24 * 3600))
            .map_err(|e| world_error(format!("freshness: {e:?}")))?,
        Money::usd(t.roll_forward_tolerance)
            .map_err(|e| world_error(format!("tolerance: {e:?}")))?,
    )
    .map_err(|e| world_error(format!("terms: {e:?}")))
}

fn set_credentials_once() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| std::env::set_var(CREDENTIALS_ENV, credentials_json()));
}

/// One GET over a fresh connection; the body parsed as JSON.
fn get_json(addr: std::net::SocketAddr, target: &str) -> Option<serde_json::Value> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .ok()?;
    let request = format!("GET {target} HTTP/1.1\r\nHost: node\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).ok()?;
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).ok()?;
    let split = bytes.windows(4).position(|w| w == b"\r\n\r\n")?;
    serde_json::from_slice(&bytes[split + 4..]).ok()
}

type Evaluation = (
    factorcheck_ports::EvaluatedElement,
    factorcheck_ports::DleqProof,
);

/// An operator that answers with a corrupted DLEQ proof: the equivocation of scenario 10 as the client sees it.
struct Equivocating<'a>(&'a HttpOperator);

impl OprfOperator for Equivocating<'_> {
    fn share_key(&self, epoch: KeyEpoch) -> Result<factorcheck_ports::SharePublicKey, PortError> {
        self.0.share_key(epoch)
    }

    fn evaluate(
        &self,
        intent: &factorcheck_ports::IntentToken,
        blinded: &factorcheck_ports::BlindedElement,
    ) -> Result<Evaluation, PortError> {
        let (evaluated, mut proof) = self.0.evaluate(intent, blinded)?;
        proof.0[0] ^= 0x01;
        Ok((evaluated, proof))
    }

    fn evaluate_for_run(
        &self,
        intent: &factorcheck_ports::EnclaveIntentToken,
        blinded: &factorcheck_ports::BlindedElement,
    ) -> Result<Evaluation, PortError> {
        let (evaluated, mut proof) = self.0.evaluate_for_run(intent, blinded)?;
        proof.0[0] ^= 0x01;
        Ok((evaluated, proof))
    }
}

impl Harness {
    /// Builds the world: starts the node, registers the supplier and the factors and creates the program.
    pub fn new(scenario: &Scenario) -> Result<Harness, HarnessError> {
        let scenario = scenario.clone();
        set_credentials_once();
        let first = scenario.timeline.first().map_or(0, |e| e.at.millis());
        let clock = HarnessClock::new(first);
        let fixtures_dir = presentations_dir();
        let missing = |what: &str, e: SourceError| {
            world_error(format!(
                "{what} ({}): run scripts/record-presentations.sh",
                e.code()
            ))
        };
        let roots_pem = read_fixture(&fixtures_dir, "ca.pem").map_err(|e| missing("ca.pem", e))?;
        let notary_key =
            fixtures::notary_key(&fixtures_dir).map_err(|e| missing("notary.pub", e))?;
        let scratch =
            Scratch::new().map_err(|e| world_error(format!("scratch directory: {}", e.kind())))?;
        let mut rng = SeededRng::new(&scenario.id, "world");

        let mut customers = BTreeMap::new();
        for c in &scenario.customers {
            let id = customer_id(c.kind_is_ein, &c.digits)?;
            let shipped = c.kind_is_ein && c.digits == "123456789" && c.version == 3;
            if !shipped {
                let inline = scenario.profiles.iter().find(|p| {
                    p.kind_is_ein == c.kind_is_ein && p.digits == c.digits && p.version == c.version
                });
                let text = profile_yaml(
                    &format!("{}{}", if c.kind_is_ein { "E" } else { "D" }, c.digits),
                    c.version,
                    inline.map(|p| p.transforms.as_slice()).unwrap_or_default(),
                );
                std::fs::write(
                    scratch
                        .normalization()
                        .join(format!("{}@{}.yaml", c.handle, c.version)),
                    text,
                )
                .map_err(|e| world_error(format!("profile file: {}", e.kind())))?;
            }
            customers.insert(c.handle.clone(), id);
        }
        let profiles: Vec<NormalizationProfile> =
            factorcheck_normalization_yaml::load_dir(&scratch.normalization())
                .map_err(|e| world_error(format!("normalization profiles: {}", e.code())))?;

        let mut live = Live::start(&fixtures_dir).map_err(|e| missing("notary", e))?;
        let portal_addr = live
            .serve(Vec::new(), PortalTls::Tls12)
            .map_err(|e| missing("portal", e))?;

        let (supplier_key, supplier) = identity(&mut rng);
        let mut keyring = BTreeMap::new();
        keyring.insert(supplier, supplier_key.clone());
        let mut factors = BTreeMap::new();
        let mut signers: BTreeMap<ParticipantId, Arc<dyn Signer + Send + Sync>> = BTreeMap::new();
        let mut identities = Vec::new();
        for f in &scenario.factors {
            let (key, id) = identity(&mut rng);
            let signer = Arc::new(KeyringSigner::new(id, rng.bytes32()));
            signers.insert(id, signer.clone());
            keyring.insert(id, key.clone());
            factors.insert(
                f.handle.clone(),
                Party {
                    id,
                    signer: Some(signer),
                },
            );
            identities.push((f.handle.clone(), id, key));
        }

        let shares = key_shares(&mut rng);
        let roots_file = fixtures_dir.join("ca.pem");
        let yaml = node_yaml(&NodeSettings {
            scenario: &scenario,
            scratch: &scratch,
            roots_file: &roots_file,
            notary_key_hex: notary_key
                .as_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
            notary_addr: live.notary.addr(),
            portal_addr,
            shares,
        });
        let config = NodeConfig::from_yaml_str(&yaml)
            .map_err(|e| world_error(format!("node configuration: {}", e.code())))?;
        let node = Node::start(
            config,
            NodeRuntime {
                clock: Arc::new(clock.clone()),
                signers,
                rng_seed: rng.bytes32(),
                logs: Arc::new(NullLogs),
                warnings: Box::new(std::io::sink()),
                base_dir: scratch.root().to_path_buf(),
            },
        )
        .map_err(|e| world_error(format!("node start: {}", e.code())))?;
        let proxy = Proxy::start(node.api_addr())
            .map_err(|e| world_error(format!("proxy: {}", e.kind())))?;
        let remote = RemoteServices::new(
            proxy.addr(),
            keyring,
            Arc::new(clock.clone()),
            rng.bytes32(),
        );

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
            let customer = *customers
                .get(&def.customer)
                .ok_or_else(|| world_error("invoice customer"))?;
            let profile = profiles
                .iter()
                .find(|p| *p.customer() == customer)
                .ok_or_else(|| world_error("no normalization profile for the customer"))?;
            let reference = CustomerInvoiceRef::new(&def.customer_ref)
                .map_err(|e| world_error(format!("customer_ref: {e:?}")))?;
            let po = PoNumber::new(&def.po_no).map_err(|e| world_error(format!("po_no: {e:?}")))?;
            let norm =
                |r: Result<_, _>| r.map_err(|e| world_error(format!("normalization: {e:?}")));
            let key = derive_invoice_key(
                &customer,
                &norm(profile.normalize_po(&po))?,
                &norm(profile.normalize_ref(&reference))?,
            );
            invoices.insert(
                def.handle.clone(),
                InvoiceState {
                    def: def.clone(),
                    customer,
                    reference,
                    po,
                    key,
                    truth: Truth::from_def(def),
                    claimed: supplier_claims.get(def.handle.as_str()).copied(),
                },
            );
        }

        let run_rng = SeededRng::new(&scenario.id, "run");
        let mut harness = Harness {
            scenario,
            clock,
            node: Some(node),
            remote,
            proxy,
            live: Some(live),
            scratch,
            fixtures_dir,
            roots_pem,
            program: ProgramId::from_bytes([0u8; 32]),
            supplier,
            factors,
            invoices,
            offers: BTreeMap::new(),
            evidence: BTreeMap::new(),
            proofs: BTreeMap::new(),
            latest_page: BTreeMap::new(),
            tags: BTreeMap::new(),
            faulty: BTreeSet::new(),
            rng: run_rng,
            calls: Vec::new(),
            http: Vec::new(),
            verified: 0,
            operator_events: Vec::new(),
            probes: Vec::new(),
            probe_tags: Vec::new(),
            i8: Vec::new(),
            run_alerts: Vec::new(),
            runs: 0,
            credit_notes: BTreeSet::new(),
            executed: Vec::new(),
            report: None,
        };
        harness.bootstrap(&supplier_key, &identities)?;
        harness.sync();
        Ok(harness)
    }

    fn bootstrap(
        &mut self,
        supplier_key: &SigningKey,
        identities: &[(String, ParticipantId, SigningKey)],
    ) -> Result<(), HarnessError> {
        let boot = |e: AppError| world_error(format!("world setup: {}", e.code()));
        let public =
            |key: &SigningKey| Ed25519PublicKey::from_bytes(key.verifying_key().to_bytes());
        self.remote
            .register_participant(RegisterParticipant {
                idempotency_key: "boot-supplier".to_string(),
                actor: self.supplier,
                program_id: None,
                role: ParticipantRole::Supplier,
                label: "supplier".to_string(),
                signing_key: public(supplier_key),
                pseudonym_key: None,
                anchor_address: None,
            })
            .map_err(boot)?;
        for (handle, id, key) in identities {
            self.remote
                .register_participant(RegisterParticipant {
                    idempotency_key: format!("boot-factor-{handle}"),
                    actor: *id,
                    program_id: None,
                    role: ParticipantRole::Factor,
                    label: handle.clone(),
                    signing_key: public(key),
                    pseudonym_key: None,
                    anchor_address: None,
                })
                .map_err(boot)?;
        }
        self.program = self
            .remote
            .create_program(CreateProgram {
                idempotency_key: "boot-program".to_string(),
                actor: self.supplier,
                terms: terms_of(&self.scenario)?,
                key_epoch: KeyEpoch::new(self.scenario.key_epoch),
            })
            .map_err(boot)?;
        for (handle, id, key) in identities {
            let signer = self
                .factors
                .get(handle)
                .and_then(|p| p.signer.clone())
                .ok_or_else(|| world_error("factor signer"))?;
            let (_, pseudonym_key) = signer
                .identity(&self.program)
                .map_err(|_| world_error("factor identity"))?;
            self.remote
                .register_participant(RegisterParticipant {
                    idempotency_key: format!("boot-join-{handle}"),
                    actor: *id,
                    program_id: Some(self.program),
                    role: ParticipantRole::Factor,
                    label: handle.clone(),
                    signing_key: public(key),
                    pseudonym_key: Some(pseudonym_key),
                    anchor_address: None,
                })
                .map_err(boot)?;
        }
        Ok(())
    }

    pub(crate) fn node(&self) -> &Node {
        self.node
            .as_ref()
            .expect("the node runs until the harness is dropped")
    }

    pub(crate) fn call(&mut self, name: &str) {
        self.calls.push(name.to_string());
    }

    fn sync(&mut self) {
        self.http = self.proxy.requests();
    }

    /// Replays the whole timeline and returns the report. Callable once; a second call returns the same report.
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
            let code = match outcome {
                Ok(()) => None,
                Err(Failure::Code(code)) => Some(code.to_string()),
                Err(Failure::Fatal(error)) => return Err(error),
            };
            let after = self.tree_size().get();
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
            self.sync();
        }
        self.finish_probes();
        let strategy = self.strategy_d();
        self.check_scenario_expect(&strategy)?;
        self.sync();
        let report = Report {
            scenario: self.scenario.id.clone(),
            timeline: rows,
            strategies: vec![strategy],
            notes: self.notes(),
        };
        self.report = Some(report.clone());
        Ok(report)
    }

    /// Modelling notes the Markdown report carries (the JSON report schema is frozen).
    fn notes(&self) -> Vec<String> {
        let mut notes = Vec::new();
        for invoice in &self.credit_notes {
            notes.push(format!(
                "A credit note on {invoice} is modelled as a reduced approved amount in the next presentation: the mock portal has no credit field."
            ));
        }
        if self.invoices.values().any(|i| {
            matches!(
                i.truth.status,
                InvoiceStatus::Paid | InvoiceStatus::PartiallyPaid
            )
        }) {
            notes.push(
                "A paid invoice shows its paid amount and payment date in the mock portal's amount and due date fields, read by the portal-a-paid adapter."
                    .to_string(),
            );
        }
        notes
    }

    fn key(&self, index: usize) -> String {
        format!("{}-{index}", self.scenario.id)
    }

    fn actor_of(&self, factor: &str) -> Result<ParticipantId, AppError> {
        self.factors
            .get(factor)
            .map(|p| p.id)
            .ok_or(AppError::NotFound)
    }

    /// Runs one entry. The outcome is the port's result; the invoice and offer handles feed the detection logic.
    fn apply(&mut self, index: usize, entry: &Entry) -> (Outcome, Option<String>, Option<String>) {
        let key = self.key(index);
        match &entry.action {
            Action::Ingest { invoice, source } => {
                let outcome = self.ingest(key, invoice, *source);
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
                let outcome = self.node().tick().map_err(Failure::from);
                (outcome, None, None)
            }
            Action::ScheduleRun { start, end } => {
                let label = entry.id.clone().unwrap_or_else(|| format!("entry-{index}"));
                let outcome = self.schedule_run(key, &label, *start, *end);
                (outcome, None, None)
            }
            Action::SetPortalTls { invoice, tls13 } => {
                if let Some(inv) = self.invoices.get_mut(invoice) {
                    inv.truth.tls13 = *tls13;
                }
                (Ok(()), None, Some(invoice.clone()))
            }
            Action::OperatorFault { operator } => {
                self.faulty.insert(*operator);
                (Ok(()), None, None)
            }
            Action::Probe { factor, guesses } => {
                let outcome = self.probe(factor, *guesses);
                (outcome, None, None)
            }
        }
    }

    fn invoice_of(&self, offer: &str) -> Option<String> {
        self.offers.get(offer).map(|o| o.invoice.clone())
    }

    // ---- ingest ---------------------------------------------------------------------------------------

    fn ingest(&mut self, key: String, invoice: &str, source: Source) -> Outcome {
        let proven = crate::world::proven_source(&self.scenario, invoice, source);
        let records = if proven {
            self.portal_records(invoice)?
        } else {
            self.source_records(invoice, source)?
        };
        self.call("EvidenceService::ingest");
        let ids = self.remote.ingest(IngestSourceRecords {
            idempotency_key: key,
            actor: self.supplier,
            program_id: self.program,
            records: records.clone(),
        })?;
        let mut distinct = Vec::new();
        for id in ids {
            if !distinct.contains(&id) {
                distinct.push(id);
            }
        }
        let fresh = distinct.clone();
        let customer_side = matches!(source, Source::Portal | Source::Cxml | Source::Ubl);
        let slot = self.evidence.entry(invoice.to_string()).or_default();
        if customer_side || slot.is_empty() {
            *slot = distinct;
        }
        if proven {
            self.keep_proofs(invoice, &records);
        }
        // A supplier client verifies what it ingested; a Paid status takes effect only once its evidence is
        // verified, and the tick settles on it (S01, D-s4-l4e-8).
        let paid = self.invoices.get(invoice).is_some_and(|i| {
            matches!(
                i.truth.status,
                InvoiceStatus::Paid | InvoiceStatus::PartiallyPaid
            )
        });
        if paid && proven {
            for id in &fresh {
                self.call("EvidenceService::verify");
                self.remote.verify(*id, self.supplier)?;
            }
        }
        Ok(())
    }

    /// The portal records of `invoice` now: the recording made at this instant, or, where the portal serves no
    /// presentation (TLS 1.3 only, an invoice the customer has no record of), the real prover's failure.
    fn portal_records(&mut self, invoice: &str) -> Result<Vec<SourceRecord>, Failure> {
        let now = self.clock.instant();
        let today = now
            .date()
            .map_err(|_| Failure::Code(AppError::InvalidRequest.code()))?;
        let (def, truth) = {
            let inv = self.invoices.get(invoice).ok_or(AppError::NotFound)?;
            (inv.def.clone(), inv.truth.clone())
        };
        let network = def.route == Route::Cxml;
        let page = if network {
            truth.network_page(&def, now.millis() / 1000)?
        } else {
            truth.page(&def, now.millis() / 1000, today)?
        };
        if truth.credited() {
            self.credit_notes.insert(invoice.to_string());
        }
        let records = if !network && (!def.in_truth || truth.tls13) {
            let shown = if def.in_truth {
                vec![page.invoice()]
            } else {
                Vec::new()
            };
            let tls = if truth.tls13 {
                PortalTls::Tls13
            } else {
                PortalTls::Tls12
            };
            let normalization = self.scratch.normalization();
            let clock = Box::new(self.clock.clone());
            let live = self
                .live
                .as_mut()
                .ok_or(Failure::Code(SourceError::Unavailable.code()))?;
            live.serve(shown, tls)?;
            live.fetch(&page, clock, &normalization)?
        } else {
            recorded_records(&self.fixtures_dir, &page).map_err(|e| {
                Failure::Fatal(world_error(format!(
                    "no recorded presentation for {} at {} ({}): run scripts/record-presentations.sh",
                    page.reference,
                    page.at_secs,
                    e.code()
                )))
            })?
        };
        self.verify_client_side(&page, &records)?;
        self.latest_page.insert(invoice.to_string(), page);
        Ok(records)
    }

    /// Proves again every invoice whose latest portal proof would be older than the freshness limit at the
    /// current clock reading, from the recording made at this instant, and keeps the new proof next to the old.
    pub(crate) fn refresh_proofs(&mut self) -> Outcome {
        let now = self.clock.instant();
        let limit = self
            .scenario
            .terms
            .evidence_freshness_secs
            .unwrap_or(24 * 3600);
        let handles: Vec<String> = self.latest_page.keys().cloned().collect();
        for handle in handles {
            let stale = self.latest_page.get(&handle).is_some_and(|p| {
                crate::world::needs_refresh(p.at_secs, now.millis() / 1000, limit)
            });
            if stale {
                let records = self.portal_records(&handle)?;
                self.keep_proofs(&handle, &records);
            }
        }
        Ok(())
    }

    /// The supplier's own check of a presentation before it is sent, with the real `PresentationVerifier` against
    /// the injected clock (what the portal adapter does after proving).
    fn verify_client_side(&mut self, page: &Page, records: &[SourceRecord]) -> Result<(), Failure> {
        let Some(first) = records.first() else {
            return Ok(());
        };
        if page.network {
            return self.verify_network_client_side(page, first);
        }
        let text = if page.adapter() == PAID_ADAPTER {
            ADAPTER_PAID
        } else {
            ADAPTER_OPEN
        };
        let config = PortalConfig::parse(text)?;
        let customer = config.resolve_customer(&self.scratch.normalization())?;
        let mapping = config.fact_mapping(customer, factorcheck_domain::shared::Currency::Usd);
        let verifier = PresentationVerifier::new(mapping, &self.roots_pem);
        let notary_key = fixtures::notary_key(&self.fixtures_dir)?;
        let freshness = FreshnessLimit::from_secs(
            self.scenario
                .terms
                .evidence_freshness_secs
                .unwrap_or(24 * 3600),
        )
        .map_err(|_| Failure::Code(SourceError::ConfigInvalid.code()))?;
        verifier
            .verify(
                &ProofBlob {
                    method: EvidenceMethod::ZkTlsPresentation,
                    bytes: first.raw.as_slice().to_vec(),
                },
                &Expectation {
                    source_id: config.adapter.clone(),
                    source_type: SourceType::CustomerPortal,
                    expected_host: Some(config.host.clone()),
                    expected_fields: config.fields.keys().cloned().collect(),
                    notary_key: Some(notary_key),
                    signer_key: None,
                    now: self.clock.instant(),
                    freshness,
                },
            )
            .map_err(|_| Failure::Code(SourceError::Malformed.code()))?;
        self.verified += 1;
        Ok(())
    }

    /// The supplier's own check of a cXML presentation, with the real `CxmlPresentationVerifier` against the
    /// injected clock (D-s4-l4cxml-10).
    fn verify_network_client_side(
        &mut self,
        _page: &Page,
        first: &SourceRecord,
    ) -> Result<(), Failure> {
        let config = CxmlNetworkConfig::parse(fixtures::ADAPTER_NETWORK)?;
        let customer = config.resolve_customer(&self.scratch.normalization())?;
        let freshness = FreshnessLimit::from_secs(
            self.scenario
                .terms
                .evidence_freshness_secs
                .unwrap_or(24 * 3600),
        )
        .map_err(|_| Failure::Code(SourceError::ConfigInvalid.code()))?;
        CxmlPresentationVerifier::new(customer, &self.roots_pem)
            .verify(
                &ProofBlob {
                    method: EvidenceMethod::ZkTlsPresentation,
                    bytes: first.raw.as_slice().to_vec(),
                },
                &Expectation {
                    source_id: config.adapter.clone(),
                    source_type: SourceType::CustomerNetwork,
                    expected_host: Some(config.host.clone()),
                    expected_fields: Vec::new(),
                    notary_key: Some(fixtures::notary_key(&self.fixtures_dir)?),
                    signer_key: None,
                    now: self.clock.instant(),
                    freshness,
                },
            )
            .map_err(|_| Failure::Code(SourceError::Malformed.code()))?;
        self.verified += 1;
        Ok(())
    }

    /// Keeps each distinct proof of an invoice as an evidence item of the supplier's sealed input.
    fn keep_proofs(&mut self, invoice: &str, records: &[SourceRecord]) {
        let items = self.proofs.entry(invoice.to_string()).or_default();
        for record in records {
            if items.iter().any(|i| i.proof == record.raw) {
                continue;
            }
            items.push(EvidenceItem {
                source_id: record.evidence.source_id.clone(),
                source_type: record.evidence.source_type,
                method: record.evidence.method,
                captured_at: record.evidence.captured_at,
                paid_status_reported: record.evidence.paid_status_reported,
                proof: record.raw.clone(),
            });
        }
    }

    /// Records of the sources the replay does not prove: a bank, a factor book, the supplier's own system and
    /// customer networks without a signed-message verifier. They carry no proof, so their method is
    /// `Unverified` and they never earn a grade they did not prove (D-05, D-s4-l4facts-4).
    fn source_records(&self, invoice: &str, source: Source) -> Result<Vec<SourceRecord>, Failure> {
        let inv = self.invoices.get(invoice).ok_or(AppError::NotFound)?;
        let now = self.clock.instant();
        let (source_name, source_type) = match source {
            Source::Portal | Source::Cxml => ("cxml", SourceType::CustomerNetwork),
            Source::Ubl => ("ubl", SourceType::CustomerNetwork),
            Source::Supplier => ("supplier", SourceType::SupplierSystem),
            Source::Bank => ("bank", SourceType::Bank),
            Source::FactorBook => ("factor-book", SourceType::FactorBook),
        };
        let customer_side = matches!(source, Source::Cxml | Source::Ubl);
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
                "factorcheck-harness/v2|{}|{source_name}|{invoice}|{kind}|{}",
                self.scenario.id,
                now.millis()
            )
            .into_bytes();
            records.push(SourceRecord {
                fact,
                evidence: EvidenceDraft {
                    source_id: source_id.clone(),
                    source_type,
                    method: EvidenceMethod::Unverified,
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
            _ => (inv.def.original, inv.truth.approved),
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
                    status: inv.truth.status,
                    paid_amount: inv.truth.paid.map(money).transpose()?,
                    paid_date: inv.truth.paid_date,
                    remit_to_hash: None,
                }),
            ),
        ];
        if let Some((amount, date)) = inv.truth.credit {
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
        let (Some(paid), Some(date)) = (inv.truth.paid, inv.truth.paid_date) else {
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

    // ---- financing and registry -------------------------------------------------------------------------

    fn submit_offer(
        &mut self,
        entry: &Entry,
        key: String,
        invoice: &str,
        factor: &str,
        face: i128,
        advance: i128,
    ) -> Outcome {
        let factor_id = self.actor_of(factor)?;
        let invoice_key = self
            .invoices
            .get(invoice)
            .map(|i| i.key)
            .ok_or(AppError::NotFound)?;
        let derived = PurchaseId::from_bytes(derive::<16>(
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
                    purchase: derived,
                    invoice: invoice.to_string(),
                    factor: factor.to_string(),
                    face,
                    advance,
                    registered: false,
                    closed: false,
                    receipts: Vec::new(),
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
        let purchase = self.remote.submit_offer(cmd)?;
        if let Some(offer) = entry.id.as_ref().and_then(|id| self.offers.get_mut(id)) {
            offer.purchase = purchase;
        }
        Ok(())
    }

    fn offer(&self, offer: &str) -> Result<(PurchaseId, ParticipantId, String), AppError> {
        let state = self.offers.get(offer).ok_or(AppError::NotFound)?;
        Ok((
            state.purchase,
            self.actor_of(&state.factor)?,
            state.invoice.clone(),
        ))
    }

    fn fresh_nonce(&mut self) -> Nonce {
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&self.rng.bytes32()[..16]);
        Nonce::from_bytes(nonce)
    }

    /// The factor client of FR-REG-02: open the intent over HTTP, blind and evaluate at the three real operators,
    /// verify each DLEQ proof, combine two evaluations into the tag, register over HTTP.
    fn register(&mut self, key: String, offer: &str) -> Outcome {
        let (purchase_id, actor, invoice) = self.offer(offer)?;
        let invoice_key = self
            .invoices
            .get(&invoice)
            .map(|i| i.key)
            .ok_or(AppError::NotFound)?;
        let expiry = Instant::from_millis(self.clock.instant().millis() + 5 * 60 * 1000);
        let nonce = self.fresh_nonce();
        self.call("RegistryService::open_intent");
        let token = self.remote.open_intent(OpenRegistrationIntent {
            idempotency_key: format!("{key}-intent"),
            actor,
            purchase_id,
            expiry,
            nonce,
        })?;
        let tag = self.derive_tag(&token, &invoice_key)?;
        self.tags.insert(offer.to_string(), tag);
        self.call("RegistryService::register");
        self.remote.register(Register {
            idempotency_key: key,
            actor,
            purchase_id,
            tag,
        })?;
        if let Some(state) = self.offers.get_mut(offer) {
            state.registered = true;
        }
        Ok(())
    }

    /// One factor-client tag derivation against the node's real operators. An operator named by an
    /// `operator_fault` answers with a corrupted proof, which the client's DLEQ check discards (I5).
    fn derive_tag(
        &mut self,
        token: &factorcheck_ports::IntentToken,
        invoice_key: &InvoiceKey,
    ) -> Result<Tag, AppError> {
        let epoch = KeyEpoch::new(self.scenario.key_epoch);
        let unavailable = |_| AppError::Port(PortError::Unavailable);
        let clients: Vec<HttpOperator> = self
            .node()
            .operator_addrs()
            .into_iter()
            .map(HttpOperator::new)
            .collect();
        let faulty: Vec<Equivocating<'_>> = clients.iter().map(Equivocating).collect();
        let mut endpoints = Vec::new();
        for (i, client) in clients.iter().enumerate() {
            let published = client.share_key(epoch).map_err(unavailable)?;
            let index = u8::try_from(i + 1).unwrap_or(u8::MAX);
            let operator: &dyn OprfOperator = if self.faulty.contains(&index) {
                &faulty[i]
            } else {
                client
            };
            endpoints.push(OperatorEndpoint {
                operator,
                published,
            });
        }
        let derived = derive_tag(
            invoice_key,
            epoch,
            Intent::Factor(token),
            &endpoints,
            &mut self.rng,
        )
        .map_err(|e| match e {
            TagError::InsufficientShares { .. } => AppError::Port(PortError::Unavailable),
            TagError::Blind => AppError::Port(PortError::Internal),
        })?;
        for index in &derived.discarded {
            self.operator_events.push(format!(
                "operator-{}: equivocating evaluation discarded",
                index.0
            ));
        }
        Ok(derived.tag)
    }

    /// The enumeration attack of scenario 11: the factor evaluates, in order, the candidate list of strategy B's
    /// attacker (D-s6-l6d-1) through the real operators. The operators' quota (FR-REG-06) refuses the
    /// evaluations past the limit. Every evaluated guess yields a tag; `finish_probes` looks the tags up in the
    /// public log once the replay is over.
    fn probe(&mut self, factor: &str, guesses: u64) -> Outcome {
        let signer = self
            .factors
            .get(factor)
            .and_then(|p| p.signer.clone())
            .ok_or(AppError::NotFound)?;
        let list = crate::strategies::b::candidates(&self.scenario, factor, guesses)
            .map_err(Failure::Fatal)?;
        let mut evaluated = 0u64;
        let mut tags = Vec::new();
        for (guess, candidate) in list.iter().enumerate() {
            let Some(bytes) = candidate else {
                continue;
            };
            let expiry = Instant::from_millis(self.clock.instant().millis() + 5 * 60 * 1000);
            let nonce = self.fresh_nonce();
            let purchase = PurchaseId::from_bytes(derive::<16>(
                "probe-purchase",
                &[self.scenario.id.as_bytes(), &(guess as u64).to_be_bytes()],
            ));
            let token = signer
                .sign_intent(&self.program, purchase, expiry, nonce)
                .map_err(AppError::Port)?;
            let key = InvoiceKey::from_bytes(*bytes);
            if let Ok(tag) = self.derive_tag(&token, &key) {
                evaluated += 1;
                tags.push(tag);
            }
        }
        self.probes.push(ProbeResult {
            factor: factor.to_string(),
            attempted: guesses,
            evaluated,
            recovered: 0,
            victims: 0,
            success_bp: 0,
        });
        self.probe_tags.push(tags);
        Ok(())
    }

    /// The tags of the register leaves of the real public tag log, read over HTTP like any factor can.
    fn public_log_tags(&self) -> BTreeSet<Tag> {
        let size = self.tree_size().get();
        let target = format!(
            "/v1/programs/{}/log/leaves?from=0&to={size}",
            self.program.to_hex()
        );
        let mut out = BTreeSet::new();
        let Some(body) = get_json(self.proxy.addr(), &target) else {
            return out;
        };
        for hex in body["leaves"].as_array().into_iter().flatten() {
            let Some(text) = hex.as_str() else { continue };
            let bytes: Vec<u8> = (0..text.len() / 2)
                .filter_map(|i| u8::from_str_radix(text.get(2 * i..2 * i + 2)?, 16).ok())
                .collect();
            if let Ok(leaf) = factorcheck_domain::shared::Leaf::from_wire_bytes(&bytes) {
                if leaf.leaf_type() == factorcheck_domain::shared::LeafType::Register {
                    out.insert(*leaf.tag());
                }
            }
        }
        out
    }

    /// Looks the tags each probe derived up in the public tag log and counts the victim keys among them: tags
    /// registered by factors other than the prober (the definition of victims of strategy B, D-s6-l6a-10).
    fn finish_probes(&mut self) {
        if self.probes.is_empty() {
            return;
        }
        let log = self.public_log_tags();
        for (i, tags) in std::mem::take(&mut self.probe_tags).into_iter().enumerate() {
            let prober = self.probes[i].factor.clone();
            let victim_tags: BTreeSet<Tag> = self
                .offers
                .iter()
                .filter(|(_, o)| o.registered && o.factor != prober)
                .filter_map(|(id, _)| self.tags.get(id).copied())
                .collect();
            let found: BTreeSet<&Tag> = tags
                .iter()
                .filter(|t| log.contains(*t) && victim_tags.contains(*t))
                .collect();
            let probe = &mut self.probes[i];
            probe.victims = victim_tags.len() as u64;
            probe.recovered = found.len() as u64;
            probe.success_bp = (10_000 * probe.recovered)
                .checked_div(probe.victims)
                .unwrap_or(0);
        }
    }

    fn record_receipt(&mut self, key: String, offer: &str, amount: i128, date: Date) -> Outcome {
        let (purchase_id, actor, _) = self.offer(offer)?;
        let cmd = RecordReceipt {
            idempotency_key: key,
            actor,
            purchase_id,
            date,
            amount: money(amount)?,
        };
        self.call("FinancingService::record_receipt");
        self.remote.record_receipt(cmd)?;
        if let Some(state) = self.offers.get_mut(offer) {
            state.receipts.push((date, amount));
        }
        Ok(())
    }

    fn close(
        &mut self,
        key: String,
        offer: &str,
        reason: factorcheck_domain::financing::CloseReason,
    ) -> Outcome {
        let (purchase_id, actor, _) = self.offer(offer)?;
        self.call("FinancingService::close");
        self.remote.close(ClosePurchase {
            idempotency_key: key,
            actor,
            purchase_id,
            reason,
        })?;
        if let Some(state) = self.offers.get_mut(offer) {
            state.closed = true;
        }
        Ok(())
    }

    /// A customer-side event changes what the customer sources show from now on; nothing is sent.
    fn customer_event(
        &mut self,
        invoice: &str,
        event: CustomerEvent,
        amount: Option<i128>,
        date: Option<Date>,
    ) {
        let today = self.clock.instant().date().ok();
        if let Some(inv) = self.invoices.get_mut(invoice) {
            inv.truth.apply(event, amount, date, today);
        }
    }

    // ---- accessors -----------------------------------------------------------------------------------

    /// The program the scenario runs in.
    pub fn program_id(&self) -> ProgramId {
        self.program
    }

    /// The participant id of a factor handle.
    pub fn participant_id(&self, factor: &str) -> Option<ParticipantId> {
        self.factors.get(factor).map(|p| p.id)
    }

    /// The purchase created by the `submit_offer` timeline entry with this `id`.
    pub fn purchase_id(&self, offer: &str) -> Option<PurchaseId> {
        self.offers.get(offer).map(|o| o.purchase)
    }

    /// Current size of the program's tag log, read from the node's public log head.
    pub fn tree_size(&self) -> TreeSize {
        let target = format!("/v1/programs/{}/log/head", self.program.to_hex());
        let size = get_json(self.proxy.addr(), &target)
            .and_then(|v| v["tree_size"].as_u64())
            .unwrap_or(0);
        TreeSize::new(size)
    }

    /// The fake clock's reading.
    pub fn now(&self) -> Instant {
        self.clock.instant()
    }

    /// Trace of the driving-port methods the replay invoked, in order, as `"<Trait>::<method>"`.
    pub fn port_calls(&self) -> &[String] {
        &self.calls
    }

    /// The invoice key the replay derived for an invoice handle (the factor client input of FR-REG-02).
    pub fn invoice_key(&self, invoice: &str) -> Option<InvoiceKey> {
        self.invoices.get(invoice).map(|i| i.key)
    }

    /// The tag the real threshold VOPRF operators produced for the registration attempt of the `submit_offer`
    /// entry `offer` (also when the registration was then rejected as a duplicate).
    pub fn tag_of(&self, offer: &str) -> Option<Tag> {
        self.tags.get(offer).copied()
    }

    /// One line `"<METHOD> <path>"` per HTTP request the replay sent to the node, in order. Never a host, a
    /// port or a header.
    pub fn http_requests(&self) -> &[String] {
        &self.http
    }

    /// Number of presentations the real `PresentationVerifier` checked and accepted during the replay.
    pub fn presentations_verified(&self) -> u64 {
        self.verified
    }

    /// One line per operator fault effect, for example `"operator-2: equivocating evaluation discarded"`.
    pub fn operator_events(&self) -> &[String] {
        &self.operator_events
    }

    /// The two sides of I8 per `schedule_run` entry and customer, in run order.
    pub fn i8_facts(&self) -> &[I8Fact] {
        &self.i8
    }

    /// Outcome of each `probe` entry, in order.
    pub fn probe_results(&self) -> &[ProbeResult] {
        &self.probes
    }

    // ---- metrics -------------------------------------------------------------------------------------

    /// Alerts addressed to the supplier and the factors: those the application stores (read through the
    /// reconciliation port) and those the participants opened from their sealed run outputs.
    fn alerts(&mut self) -> Vec<(String, String)> {
        let mut parties = vec![("supplier".to_string(), self.supplier)];
        parties.extend(self.factors.iter().map(|(h, p)| (h.clone(), p.id)));
        let mut out = BTreeSet::new();
        for (recipient, id) in parties {
            self.call("ReconciliationService::alerts");
            if let Ok(views) = self.remote.alerts(id) {
                out.extend(
                    views
                        .iter()
                        .map(|v| (recipient.clone(), v.content.kind().as_str().to_string())),
                );
            }
        }
        for alert in &self.run_alerts {
            if alert.kind != "run_completed" {
                out.insert((alert.recipient.clone(), alert.kind.clone()));
            }
        }
        out.into_iter().collect()
    }

    /// Invoices (by handle) whose purchases a sealed run output named in an alert of `kind`, for any recipient.
    fn alerted_invoices(&self, kind: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for alert in self.run_alerts.iter().filter(|a| a.kind == kind) {
            for offer in self
                .offers
                .values()
                .filter(|o| alert.purchases.contains(&o.purchase.to_hex()))
            {
                out.insert(offer.invoice.clone());
            }
        }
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
        let early = |caught: bool| {
            if caught {
                "before_funding"
            } else {
                "undetected"
            }
        };
        let at_reconciliation = |caught: bool| {
            if caught {
                "at_reconciliation"
            } else {
                "undetected"
            }
        };
        let over_advance = self.alerted_invoices("over_advance_detected");
        let remittance = self.alerted_invoices("remittance_break_detected");
        let early_repayment = self.alerted_invoices("early_repayment_flag");
        let mut out = Vec::new();
        for behavior in &self.scenario.behaviors {
            let (fraud, subject, point) = match behavior {
                Behavior::Inflate { invoice, .. } => (
                    "F1",
                    invoice,
                    early(errored(
                        "submit_offer",
                        invoice,
                        Some("financing.amount_mismatch"),
                    )),
                ),
                Behavior::Fabricate { handle } => {
                    ("F1", handle, early(errored("submit_offer", handle, None)))
                }
                Behavior::DoubleSale { invoice } | Behavior::Renumber { invoice } => (
                    "F2",
                    invoice,
                    early(errored(
                        "register",
                        invoice,
                        Some("registry.duplicate_registration"),
                    )),
                ),
                Behavior::Dilute { invoice } => (
                    "F3",
                    invoice,
                    at_reconciliation(over_advance.contains(invoice)),
                ),
                Behavior::Divert { invoice } => (
                    "F4",
                    invoice,
                    at_reconciliation(remittance.contains(invoice)),
                ),
                Behavior::RepayFromNewMoney { invoice } => (
                    "F4",
                    invoice,
                    at_reconciliation(early_repayment.contains(invoice)),
                ),
                Behavior::Enumerate => continue,
            };
            out.push(Detection {
                fraud,
                subject: subject.clone(),
                point,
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

    fn fraud_subjects(&self) -> BTreeSet<&String> {
        self.scenario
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
            .collect()
    }

    fn false_positives(&self) -> u64 {
        self.refusals_of_clean_invoices()
            .filter(|e| {
                e.code
                    .as_deref()
                    .is_some_and(|c| FRAUD_CLASS_CODES.contains(&c))
            })
            .count() as u64
    }

    /// Refusals of offers and registrations on invoices that are no fraud subject.
    fn refusals_of_clean_invoices(&self) -> impl Iterator<Item = &Executed> {
        let subjects = self.fraud_subjects();
        self.executed
            .iter()
            .filter(|e| matches!(e.action, "submit_offer" | "register") && e.code.is_some())
            .filter(move |e| e.invoice.as_ref().is_some_and(|i| !subjects.contains(i)))
    }

    /// Refusals of clean invoices that the program terms require and that accuse nobody (stale evidence,
    /// grade, advance rate, status, concentration; D-s4-l4e-7). Kept out of the frozen report: code and count.
    pub fn program_term_refusals(&self) -> BTreeMap<String, u64> {
        let mut out = BTreeMap::new();
        for e in self.refusals_of_clean_invoices() {
            if let Some(code) = e.code.as_deref().filter(|c| !FRAUD_CLASS_CODES.contains(c)) {
                *out.entry(code.to_string()).or_default() += 1;
            }
        }
        out
    }

    fn strategy_d(&mut self) -> StrategyReport {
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
        StrategyReport {
            name: "D_factorcheck",
            frauds,
            detections,
            false_positives: self.false_positives(),
            money_against_bad_minor: bad,
            money_before_detection_minor: bad,
            data_exposed: self.exposure(),
            alerts: self.alerts(),
        }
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
                .remote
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

impl Drop for Harness {
    fn drop(&mut self) {
        if let Some(node) = self.node.take() {
            node.shutdown();
        }
        if let Some(live) = self.live.take() {
            live.shutdown();
        }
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
