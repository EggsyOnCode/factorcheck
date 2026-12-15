//! `factorcheck`: composition root of the command line (FR-API-02, D-31, D-s4-l4c-1).
//!
//! No node state is wired into this binary yet: the use-case commands answer `port.unavailable`, while the
//! commands that need no state (`log audit --leaves`, `enclave verify`, help) work in full. Scenario, prove
//! and bench use the not-wired delegates until their lanes land.

use factorcheck_app::{
    AlertView, AuditReport, ClosePurchase, ConsentToDisclose, CreateProgram, EvidenceService,
    EvidenceView, FinancingService, IngestSourceRecords, OpenRegistrationIntent, ProgramService,
    PurchaseView, ReconciliationService, RecordReceipt, Register, RegisterParticipant,
    RegistryService, RunView, ScheduleRun, SubmitOffer, SubmitSealedInput,
};
use factorcheck_cli::{run, NotWired, Services};
use factorcheck_clock::SystemClock;
use factorcheck_domain::shared::{
    ConsistencyProof, EvidenceId, InclusionProof, Instant, LeafIndex, ParticipantId, ProgramId,
    PurchaseId, RegistrationReceipt, RunId, TreeSize,
};
use factorcheck_ports::{AppError, AttestationDoc, Clock, IntentToken, PortError, SignedAnchor};
use std::io::Write;
use std::process::ExitCode;

/// Wall-clock source for `enclave verify` when `--now` is absent (D-33).
struct WallClock(SystemClock);

impl Clock for WallClock {
    fn now(&self) -> Instant {
        Instant::from_millis(self.0.now_millis())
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

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let detached = Detached;
    let clock = WallClock(SystemClock::new());
    let services = Services {
        program: &detached,
        evidence: &detached,
        financing: &detached,
        registry: &detached,
        reconciliation: &detached,
        scenario: &NotWired,
        prover: &NotWired,
        bench: &NotWired,
        clock: &clock,
    };
    let outcome = run(&args, &services);
    // A closed pipe is not an error worth a panic; the exit code still reports the result.
    let _ = std::io::stdout().write_all(outcome.stdout.as_bytes());
    let _ = std::io::stderr().write_all(outcome.stderr.as_bytes());
    ExitCode::from(outcome.code)
}
