//! `factorcheck`: composition root of the command line (FR-API-02, D-31, D-s4-l4c-1).
//!
//! `factorcheck serve --config <file>` runs a node (`factorcheck_node::Node`) on loopback. The other commands
//! use the node named by `FACTORCHECK_NODE` (with the keyring file named by `FACTORCHECK_KEYRING`) through
//! `RemoteServices`; without `FACTORCHECK_NODE` the use-case commands answer `port.unavailable`, while the
//! commands that need no state (`log audit --leaves`, `enclave verify`, help) work in full. `scenario run` replays on the harness (`factorcheck_harness`) and `prove` runs the supplier-side
//! prover; `bench` runs the NFR-11 suites of `factorcheck-bench`.

use factorcheck_app::{
    AlertView, AuditReport, ClosePurchase, ConsentToDisclose, CreateProgram, EvidenceService,
    EvidenceView, FinancingService, IngestSourceRecords, OpenRegistrationIntent, ProgramService,
    PurchaseView, ReconciliationService, RecordReceipt, Register, RegisterParticipant,
    RegistryService, RunView, ScheduleRun, SubmitOffer, SubmitSealedInput,
};
use factorcheck_app::{LogRecord, LogSink};
use factorcheck_cli::{run, BenchRequest, BenchRunner, CliError, Services};

mod delegates;
use factorcheck_clock::SystemClock;
use factorcheck_domain::shared::{
    ConsistencyProof, EvidenceId, InclusionProof, Instant, LeafIndex, ParticipantId, ProgramId,
    PurchaseId, RegistrationReceipt, RunId, TreeSize,
};
use factorcheck_node::{
    keyring_from_json, signers_from_json, Node, NodeConfig, NodeError, NodeRuntime, RemoteServices,
};
use factorcheck_ports::{AppError, AttestationDoc, Clock, IntentToken, PortError, SignedAnchor};
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;

/// Wall-clock source for `enclave verify` when `--now` is absent (D-33).
struct WallClock(SystemClock);

impl Clock for WallClock {
    fn now(&self) -> Instant {
        Instant::from_millis(self.0.now_millis())
    }
}

/// Structured logs as JSON lines on stderr. The records carry identifiers only (NFR-05).
struct StderrLogs;

impl LogSink for StderrLogs {
    fn log(&self, record: LogRecord) {
        let mut fields = serde_json::Map::new();
        for (key, value) in &record.fields {
            fields.insert((*key).to_string(), Value::String(value.clone()));
        }
        let line = json!({"level": format!("{:?}", record.level), "event": record.event, "fields": fields});
        let _ = writeln!(std::io::stderr(), "{line}");
    }
}

/// Stands in for the use cases until a node is wired into the binary: every call is `port.unavailable`.
struct Detached;

fn unavailable<T>() -> Result<T, AppError> {
    Err(AppError::Port(PortError::Unavailable))
}

impl ProgramService for Detached {
    fn create_program(&self, _cmd: CreateProgram) -> Result<ProgramId, AppError> {
        unavailable()
    }
    fn register_participant(&self, _cmd: RegisterParticipant) -> Result<ParticipantId, AppError> {
        unavailable()
    }
}

impl EvidenceService for Detached {
    fn ingest(&self, _cmd: IngestSourceRecords) -> Result<Vec<EvidenceId>, AppError> {
        unavailable()
    }
    fn evidence(
        &self,
        _id: EvidenceId,
        _as_party: ParticipantId,
    ) -> Result<EvidenceView, AppError> {
        unavailable()
    }
    fn verify(&self, _id: EvidenceId, _as_party: ParticipantId) -> Result<EvidenceView, AppError> {
        unavailable()
    }
}

impl FinancingService for Detached {
    fn submit_offer(&self, _cmd: SubmitOffer) -> Result<PurchaseId, AppError> {
        unavailable()
    }
    fn record_receipt(&self, _cmd: RecordReceipt) -> Result<(), AppError> {
        unavailable()
    }
    fn close(&self, _cmd: ClosePurchase) -> Result<(), AppError> {
        unavailable()
    }
    fn status(&self, _id: PurchaseId, _as_party: ParticipantId) -> Result<PurchaseView, AppError> {
        unavailable()
    }
}

impl RegistryService for Detached {
    fn open_intent(&self, _cmd: OpenRegistrationIntent) -> Result<IntentToken, AppError> {
        unavailable()
    }
    fn register(&self, _cmd: Register) -> Result<RegistrationReceipt, AppError> {
        unavailable()
    }
    fn audit(&self, _program: ProgramId, _at: TreeSize) -> Result<AuditReport, AppError> {
        unavailable()
    }
    fn inclusion(
        &self,
        _program: ProgramId,
        _index: LeafIndex,
        _size: TreeSize,
    ) -> Result<InclusionProof, AppError> {
        unavailable()
    }
    fn consistency(
        &self,
        _program: ProgramId,
        _old: TreeSize,
        _new: TreeSize,
    ) -> Result<ConsistencyProof, AppError> {
        unavailable()
    }
    fn latest_anchor(&self, _program: ProgramId) -> Result<Option<SignedAnchor>, AppError> {
        unavailable()
    }
}

impl ReconciliationService for Detached {
    fn schedule(&self, _cmd: ScheduleRun) -> Result<RunId, AppError> {
        unavailable()
    }
    fn result(&self, _id: RunId, _as_party: ParticipantId) -> Result<RunView, AppError> {
        unavailable()
    }
    fn attestation(&self) -> Result<AttestationDoc, AppError> {
        unavailable()
    }
    fn submit_input(&self, _cmd: SubmitSealedInput) -> Result<(), AppError> {
        unavailable()
    }
    fn consent(&self, _cmd: ConsentToDisclose) -> Result<AlertView, AppError> {
        unavailable()
    }
    fn alerts(&self, _as_party: ParticipantId) -> Result<Vec<AlertView>, AppError> {
        unavailable()
    }
}

/// An error body of `docs/api.md` section 5 on stderr.
fn error_body(code: &str, message: &str) -> String {
    json!({"error": {"code": code, "message": message, "details": {}}}).to_string() + "\n"
}

fn random_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    seed
}

fn node_failure(error: &NodeError) -> ExitCode {
    let _ = std::io::stderr().write_all(error_body(error.code(), &error.to_string()).as_bytes());
    ExitCode::from(1)
}

/// `factorcheck serve --config <file>`: runs until the process is killed.
fn serve(args: &[String]) -> ExitCode {
    let path = match args {
        [flag, path] if flag == "--config" => path,
        _ => {
            let body = error_body("cli.usage", "usage: factorcheck serve --config <file>");
            let _ = std::io::stderr().write_all(body.as_bytes());
            return ExitCode::from(2);
        }
    };
    let path = Path::new(path);
    let started = (|| {
        let config = NodeConfig::from_path(path)?;
        let base_dir = path.parent().map(Path::to_path_buf).unwrap_or_default();
        let signers = match config.signers_file() {
            Some(file) => {
                let file = base_dir.join(file);
                let text = std::fs::read_to_string(&file)
                    .map_err(|e| NodeError::Io(format!("{}: {}", file.display(), e.kind())))?;
                signers_from_json(&text)?
            }
            None => BTreeMap::new(),
        };
        Node::start(
            config,
            NodeRuntime {
                clock: Arc::new(WallClock(SystemClock::new())),
                signers,
                rng_seed: random_seed(),
                logs: Arc::new(StderrLogs),
                warnings: Box::new(std::io::stderr()),
                base_dir,
            },
        )
    })();
    match started {
        Ok(node) => {
            println!("factorcheck listening on {}", node.api_addr());
            let _ = std::io::stdout().flush();
            loop {
                std::thread::park();
            }
        }
        Err(error) => node_failure(&error),
    }
}

/// The node a command line talks to: `FACTORCHECK_NODE` with the keyring file named by `FACTORCHECK_KEYRING`.
fn remote() -> Result<Option<(RemoteServices, SocketAddr)>, ExitCode> {
    let Ok(address) = std::env::var("FACTORCHECK_NODE") else {
        return Ok(None);
    };
    let usage = |message: &str| {
        let _ = std::io::stderr().write_all(error_body("cli.usage", message).as_bytes());
        ExitCode::from(2)
    };
    let addr: SocketAddr = address
        .parse()
        .map_err(|_| usage("FACTORCHECK_NODE must be a socket address such as 127.0.0.1:8080"))?;
    let keyring = match std::env::var("FACTORCHECK_KEYRING") {
        Ok(file) => {
            let text = std::fs::read_to_string(&file)
                .map_err(|e| node_failure(&NodeError::Io(format!("{file}: {}", e.kind()))))?;
            keyring_from_json(&text).map_err(|e| node_failure(&e))?
        }
        Err(_) => BTreeMap::new(),
    };
    let services = RemoteServices::new(
        addr,
        keyring,
        Arc::new(WallClock(SystemClock::new())),
        random_seed(),
    );
    Ok(Some((services, addr)))
}

/// Names the node address in a `port.unavailable` error body: the application error carries no text.
fn name_the_node(stderr: &str, addr: SocketAddr) -> String {
    let Ok(mut body) = serde_json::from_str::<Value>(stderr) else {
        return stderr.to_string();
    };
    if body["error"]["code"] != "port.unavailable" {
        return stderr.to_string();
    }
    body["error"]["message"] = Value::String(format!("node at {addr} is unavailable"));
    body.to_string() + "\n"
}

/// Whether `stderr` is the error body of a `cli.usage` error.
fn is_usage_error(stderr: &str) -> bool {
    serde_json::from_str::<Value>(stderr).is_ok_and(|body| body["error"]["code"] == "cli.usage")
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("serve") {
        return serve(&args[1..]);
    }
    let remote = match remote() {
        Ok(remote) => remote,
        Err(code) => return code,
    };
    let detached = Detached;
    let clock = WallClock(SystemClock::new());
    let (program, evidence, financing, registry, reconciliation): (
        &dyn ProgramService,
        &dyn EvidenceService,
        &dyn FinancingService,
        &dyn RegistryService,
        &dyn ReconciliationService,
    ) = match &remote {
        Some((r, _)) => (r, r, r, r, r),
        None => (&detached, &detached, &detached, &detached, &detached),
    };
    let bench: Box<dyn BenchRunner> = match factorcheck_bench::SuiteRunner::from_env() {
        Ok(runner) => Box::new(runner),
        Err(error) => Box::new(BadScale(error.to_string())),
    };
    let services = Services {
        program,
        evidence,
        financing,
        registry,
        reconciliation,
        scenario: &delegates::HarnessRunner,
        prover: &delegates::PortalProver,
        bench: &*bench,
        clock: &clock,
    };
    let outcome = run(&args, &services);
    // A delegate reports a missing argument as `cli.usage`; the exit code of a usage error is 2.
    let code = if outcome.code == 1 && is_usage_error(&outcome.stderr) {
        2
    } else {
        outcome.code
    };
    let stderr = match &remote {
        Some((_, addr)) => name_the_node(&outcome.stderr, *addr),
        None => outcome.stderr,
    };
    // A closed pipe is not an error worth a panic; the exit code still reports the result.
    let _ = std::io::stdout().write_all(outcome.stdout.as_bytes());
    let _ = std::io::stderr().write_all(stderr.as_bytes());
    ExitCode::from(code)
}

/// `bench` when `FACTORCHECK_BENCH_SCALE` names no scale: every request is refused with that reason.
struct BadScale(String);

impl BenchRunner for BadScale {
    fn run(&self, _request: &BenchRequest) -> Result<String, CliError> {
        Err(CliError {
            code: "bench.invalid_scale".to_string(),
            message: self.0.clone(),
        })
    }
}
