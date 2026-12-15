//! Shared fixtures: a recording stub of every driving port and delegate. Test code only.
//!
//! Expected API of `factorcheck_cli` (see the L4c red commit message): `run(args, &Services) -> Outcome`,
//! `Services`, `Outcome { code, stdout, stderr }`, `CliError`, `ScenarioRunner`, `Prover`, `BenchRunner`,
//! `NotWired`. Contract fixed by the tests:
//!   * stdout of a successful command is compact JSON with object keys sorted, one trailing LF;
//!   * stderr of a failed command is the `docs/api.md` section 5 error body with one trailing LF;
//!   * exit codes: 0 success, 1 application or delegate error, 2 usage error, 3 audit found problems.

use factorcheck_app::{
    AlertView, AuditReport, ClosePurchase, ConsentToDisclose, CreateProgram, EvidenceService,
    EvidenceView, FinancingService, IngestSourceRecords, OpenRegistrationIntent, ProgramService,
    PurchaseView, ReconciliationService, RecordReceipt, Register, RegisterParticipant,
    RegistryService, RunView, ScheduleRun, SubmitOffer, SubmitSealedInput,
};
use factorcheck_cli::{
    BenchRequest, BenchRunner, CliError, Outcome, ProveRequest, Prover, ScenarioReport,
    ScenarioRunner, Services,
};
use factorcheck_domain::registry::{AuditFindings, RegistryError};
use factorcheck_domain::shared::{
    AlertId, ConsistencyProof, EvidenceId, InclusionProof, Instant, LeafIndex, MerkleRoot,
    NodeHash, ParticipantId, ProgramId, PurchaseId, RegistrationReceipt, RunId, TreeSize,
};
use factorcheck_ports::{AppError, AttestationDoc, Clock, IntentToken, SignedAnchor};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Mutex;

/// The instant the stub clock reports (inside the fake Nitro PKI validity, 2027-01-15).
pub const CLOCK_MS: i64 = 1_800_000_000_000;

pub fn pid(n: u8) -> ParticipantId {
    ParticipantId::from_bytes([n; 16])
}

pub fn prog(n: u8) -> ProgramId {
    ProgramId::from_bytes([n; 32])
}

/// What a stub method saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    RegisterParticipant(RegisterParticipant),
    CreateProgram,
    Ingest(IngestSourceRecords),
    EvidenceGet(EvidenceId, ParticipantId),
    EvidenceVerify(EvidenceId, ParticipantId),
    Offer,
    Receipt,
    Close(ClosePurchase),
    Status(PurchaseId, ParticipantId),
    Intent,
    Register(Register),
    Audit(ProgramId, TreeSize),
    Inclusion(ProgramId, LeafIndex, TreeSize),
    Consistency(ProgramId, TreeSize, TreeSize),
    Anchor(ProgramId),
    Schedule,
    RunResult(RunId, ParticipantId),
    Attestation,
    Input,
    Consent(ConsentToDisclose),
    Alerts(ParticipantId),
    Scenario(String),
    Prove(ProveRequest),
    Bench(BenchRequest),
}

/// Recording stub of every driving port and delegate.
pub struct Stub {
    pub calls: Mutex<Vec<Call>>,
    pub scenario: Result<ScenarioReport, CliError>,
    pub prove: Result<String, CliError>,
    pub bench: Result<String, CliError>,
    pub audit_report: AuditReport,
}

pub fn app_err() -> AppError {
    AppError::Registry(RegistryError::UnknownRegistration)
}

pub const APP_ERR_CODE: &str = "registry.unknown_registration";

impl Stub {
    pub fn new() -> Stub {
        Stub {
            calls: Mutex::new(Vec::new()),
            scenario: Err(CliError::new("cli.not_implemented", "scenario not wired")),
            prove: Err(CliError::new("cli.not_implemented", "prove not wired")),
            bench: Err(CliError::new("cli.not_implemented", "bench not wired")),
            audit_report: AuditReport {
                findings: AuditFindings {
                    size: TreeSize::new(3),
                    root: MerkleRoot::from_bytes([7; 32]),
                    active_registrations: 2,
                    duplicate_active_tags: Vec::new(),
                },
                anchors_checked: 1,
                anchors_consistent: true,
            },
        }
    }

    fn rec(&self, call: Call) {
        self.calls.lock().expect("calls").push(call);
    }

    pub fn calls(&self) -> Vec<Call> {
        self.calls.lock().expect("calls").clone()
    }

    pub fn services(&self) -> Services<'_> {
        Services {
            program: self,
            evidence: self,
            financing: self,
            registry: self,
            reconciliation: self,
            scenario: self,
            prover: self,
            bench: self,
            clock: self,
        }
    }

    pub fn run(&self, args: &[&str]) -> Outcome {
        factorcheck_cli::run(args, &self.services())
    }
}

impl Clock for Stub {
    fn now(&self) -> Instant {
        Instant::from_millis(CLOCK_MS)
    }
}

impl ProgramService for Stub {
    fn create_program(&self, _cmd: CreateProgram) -> Result<ProgramId, AppError> {
        self.rec(Call::CreateProgram);
        Ok(prog(1))
    }
    fn register_participant(&self, cmd: RegisterParticipant) -> Result<ParticipantId, AppError> {
        self.rec(Call::RegisterParticipant(cmd));
        Ok(pid(2))
    }
}

impl EvidenceService for Stub {
    fn ingest(&self, cmd: IngestSourceRecords) -> Result<Vec<EvidenceId>, AppError> {
        self.rec(Call::Ingest(cmd));
        Ok(vec![
            EvidenceId::from_bytes([3; 16]),
            EvidenceId::from_bytes([4; 16]),
        ])
    }
    fn evidence(&self, id: EvidenceId, as_party: ParticipantId) -> Result<EvidenceView, AppError> {
        self.rec(Call::EvidenceGet(id, as_party));
        Err(app_err())
    }
    fn verify(&self, id: EvidenceId, as_party: ParticipantId) -> Result<EvidenceView, AppError> {
        self.rec(Call::EvidenceVerify(id, as_party));
        Err(app_err())
    }
}

impl FinancingService for Stub {
    fn submit_offer(&self, _cmd: SubmitOffer) -> Result<PurchaseId, AppError> {
        self.rec(Call::Offer);
        Ok(PurchaseId::from_bytes([5; 16]))
    }
    fn record_receipt(&self, _cmd: RecordReceipt) -> Result<(), AppError> {
        self.rec(Call::Receipt);
        Ok(())
    }
    fn close(&self, cmd: ClosePurchase) -> Result<(), AppError> {
        self.rec(Call::Close(cmd));
        Ok(())
    }
    fn status(&self, id: PurchaseId, as_party: ParticipantId) -> Result<PurchaseView, AppError> {
        self.rec(Call::Status(id, as_party));
        Err(app_err())
    }
}

impl RegistryService for Stub {
    fn open_intent(&self, _cmd: OpenRegistrationIntent) -> Result<IntentToken, AppError> {
        self.rec(Call::Intent);
        Err(app_err())
    }
    fn register(&self, cmd: Register) -> Result<RegistrationReceipt, AppError> {
        self.rec(Call::Register(cmd));
        Err(app_err())
    }
    fn audit(&self, program: ProgramId, at: TreeSize) -> Result<AuditReport, AppError> {
        self.rec(Call::Audit(program, at));
        Ok(self.audit_report.clone())
    }
    fn inclusion(
        &self,
        program: ProgramId,
        index: LeafIndex,
        size: TreeSize,
    ) -> Result<InclusionProof, AppError> {
        self.rec(Call::Inclusion(program, index, size));
        Ok(InclusionProof {
            leaf_index: index,
            tree_size: size,
            path: vec![NodeHash::from_bytes([9; 32])],
        })
    }
    fn consistency(
        &self,
        program: ProgramId,
        old: TreeSize,
        new: TreeSize,
    ) -> Result<ConsistencyProof, AppError> {
        self.rec(Call::Consistency(program, old, new));
        Ok(ConsistencyProof {
            old_size: old,
            new_size: new,
            path: vec![NodeHash::from_bytes([8; 32]), NodeHash::from_bytes([6; 32])],
        })
    }
    fn latest_anchor(&self, program: ProgramId) -> Result<Option<SignedAnchor>, AppError> {
        self.rec(Call::Anchor(program));
        Ok(None)
    }
}

impl ReconciliationService for Stub {
    fn schedule(&self, _cmd: ScheduleRun) -> Result<RunId, AppError> {
        self.rec(Call::Schedule);
        Ok(RunId::from_bytes([10; 16]))
    }
    fn result(&self, id: RunId, as_party: ParticipantId) -> Result<RunView, AppError> {
        self.rec(Call::RunResult(id, as_party));
        Err(app_err())
    }
    fn attestation(&self) -> Result<AttestationDoc, AppError> {
        self.rec(Call::Attestation);
        Err(app_err())
    }
    fn submit_input(&self, _cmd: SubmitSealedInput) -> Result<(), AppError> {
        self.rec(Call::Input);
        Ok(())
    }
    fn consent(&self, cmd: ConsentToDisclose) -> Result<AlertView, AppError> {
        self.rec(Call::Consent(cmd));
        Err(app_err())
    }
    fn alerts(&self, as_party: ParticipantId) -> Result<Vec<AlertView>, AppError> {
        self.rec(Call::Alerts(as_party));
        Ok(Vec::new())
    }
}

impl ScenarioRunner for Stub {
    fn run(&self, scenario_yaml: &str) -> Result<ScenarioReport, CliError> {
        self.rec(Call::Scenario(scenario_yaml.to_string()));
        self.scenario.clone()
    }
}

impl Prover for Stub {
    fn prove(&self, request: &ProveRequest) -> Result<String, CliError> {
        self.rec(Call::Prove(request.clone()));
        self.prove.clone()
    }
}

impl BenchRunner for Stub {
    fn run(&self, request: &BenchRequest) -> Result<String, CliError> {
        self.rec(Call::Bench(request.clone()));
        self.bench.clone()
    }
}

/// Writes `contents` to a per-run scratch file and returns its path.
pub fn tmp_file(name: &str, contents: &str) -> String {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("l4c-cli");
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let path = dir.join(name);
    std::fs::write(&path, contents).expect("write scratch file");
    path.to_str().expect("utf-8 path").to_string()
}

/// Parses stdout as JSON and checks the canonical rendering: compact, keys sorted, one trailing LF.
pub fn json_stdout(out: &Outcome) -> Value {
    assert!(
        out.stdout.ends_with('\n'),
        "one trailing LF: {:?}",
        out.stdout
    );
    let value: Value =
        serde_json::from_str(out.stdout.trim_end_matches('\n')).expect("stdout is JSON");
    assert_eq!(
        format!("{}\n", serde_json::to_string(&value).expect("render")),
        out.stdout,
        "compact JSON with sorted keys"
    );
    value
}

/// Parses stderr as the `docs/api.md` section 5 error body and returns (code, whole body).
pub fn error_code(out: &Outcome) -> String {
    assert!(
        out.stderr.ends_with('\n'),
        "one trailing LF: {:?}",
        out.stderr
    );
    let body: Value =
        serde_json::from_str(out.stderr.trim_end_matches('\n')).expect("stderr is JSON");
    let error = body.get("error").expect("error member");
    assert!(
        error.get("message").and_then(Value::as_str).is_some(),
        "message"
    );
    assert_eq!(
        error.get("details"),
        Some(&Value::Object(Default::default())),
        "details {{}}"
    );
    error
        .get("code")
        .and_then(Value::as_str)
        .expect("code")
        .to_string()
}

pub fn hex_of<const N: usize>(bytes: [u8; N]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn args_map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

pub fn alert_id(n: u8) -> AlertId {
    AlertId::from_bytes([n; 16])
}
