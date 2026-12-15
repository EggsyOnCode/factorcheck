//! Driving ports: the use-case traits (SRS 7.1, FR-API-01; D-12, D-14). Implemented by lane L4a, called by
//! the HTTP adapter, the CLI, the scenario harness and the scheduler.
//!
//! The method set and signatures follow SRS 7.1 literally. Two kinds of deviation (confirmed,
//! D-49.8): read methods take `as_party` where NFR-09 and I7 require the caller's identity, and methods
//! are added where FR-API-01 lists an operation that SRS 7.1 has no method for.

use crate::commands::{
    ClosePurchase, ConsentToDisclose, CreateProgram, IngestSourceRecords, OpenRegistrationIntent,
    RecordReceipt, Register, RegisterParticipant, ScheduleRun, SubmitOffer, SubmitSealedInput,
};
use crate::views::{AlertView, AuditReport, EvidenceView, PurchaseView, RunView};
use factorcheck_domain::shared::{
    ConsistencyProof, EvidenceId, InclusionProof, Instant, LeafIndex, ParticipantId, ProgramId,
    PurchaseId, RegistrationReceipt, RunId, TreeSize,
};
use factorcheck_ports::{AppError, AttestationDoc, IntentToken, SignedAnchor};

/// Program setup and participant registration (FR-API-01).
pub trait ProgramService {
    /// Creates a program.
    fn create_program(&self, cmd: CreateProgram) -> Result<ProgramId, AppError>;
    /// Registers a participant and optionally adds it to a program.
    fn register_participant(&self, cmd: RegisterParticipant) -> Result<ParticipantId, AppError>;
}

/// Evidence upload, verification and status (FR-SRC-01, FR-FIN-02, FR-API-01).
pub trait EvidenceService {
    /// Ingests source records as evidence and customer facts.
    fn ingest(&self, cmd: IngestSourceRecords) -> Result<Vec<EvidenceId>, AppError>;
    /// Read-only view of an evidence record (`GET /v1/evidence/{id}`, D-49.20); changes nothing. State is
    /// evaluated lazily at read time (D-03). `as_party` is the caller (NFR-09).
    fn evidence(&self, id: EvidenceId, as_party: ParticipantId) -> Result<EvidenceView, AppError>;
    /// Verifies an evidence record against its stored proof, records the outcome and returns its view.
    /// Has side effects, so it is not behind a GET. `as_party` is the caller (NFR-09).
    fn verify(&self, id: EvidenceId, as_party: ParticipantId) -> Result<EvidenceView, AppError>;
}

/// Offers, purchases and their lifecycle (FR-FIN-01 to FR-FIN-08).
pub trait FinancingService {
    /// Submits an offer.
    fn submit_offer(&self, cmd: SubmitOffer) -> Result<PurchaseId, AppError>;
    /// Records a receipt.
    fn record_receipt(&self, cmd: RecordReceipt) -> Result<(), AppError>;
    /// Withdraws, repurchases or defaults a purchase.
    fn close(&self, cmd: ClosePurchase) -> Result<(), AppError>;
    /// Purchase status for the caller (a factor sees only its own purchases, NFR-09).
    fn status(&self, id: PurchaseId, as_party: ParticipantId) -> Result<PurchaseView, AppError>;
}

/// Registration intents, registrations, log proofs and anchors (FR-REG-04 to FR-REG-10, FR-API-01).
pub trait RegistryService {
    /// Opens a registration intent.
    fn open_intent(&self, cmd: OpenRegistrationIntent) -> Result<IntentToken, AppError>;
    /// Registers a tag; duplicate tags are rejected with `AppError::Registry` (D-30).
    fn register(&self, cmd: Register) -> Result<RegistrationReceipt, AppError>;
    /// Recomputes duplicates and anchor consistency from the public log of `program` at `at`
    /// (FR-REG-10, D-49.16).
    fn audit(&self, program: ProgramId, at: TreeSize) -> Result<AuditReport, AppError>;
    /// Inclusion proof of a leaf at a size (FR-REG-08, FR-API-01 "log proofs").
    fn inclusion(
        &self,
        program: ProgramId,
        index: LeafIndex,
        size: TreeSize,
    ) -> Result<InclusionProof, AppError>;
    /// Consistency proof between two sizes (FR-REG-08).
    fn consistency(
        &self,
        program: ProgramId,
        old: TreeSize,
        new: TreeSize,
    ) -> Result<ConsistencyProof, AppError>;
    /// Latest anchor of a program (FR-API-01 "anchors").
    fn latest_anchor(&self, program: ProgramId) -> Result<Option<SignedAnchor>, AppError>;
}

/// Reconciliation runs and alerts (FR-REC-01, FR-REC-06, FR-ALR-01 to FR-ALR-03).
pub trait ReconciliationService {
    /// Schedules a run.
    fn schedule(&self, cmd: ScheduleRun) -> Result<RunId, AppError>;
    /// Result of a run for the given party (own output only, I7).
    fn result(&self, id: RunId, as_party: ParticipantId) -> Result<RunView, AppError>;
    /// Attestation document of the enclave (FR-REC-02).
    fn attestation(&self) -> Result<AttestationDoc, AppError>;
    /// Submits a sealed input to a run.
    fn submit_input(&self, cmd: SubmitSealedInput) -> Result<(), AppError>;
    /// Records consent to disclose identity for an alert (D-10).
    fn consent(&self, cmd: ConsentToDisclose) -> Result<AlertView, AppError>;
    /// Alerts addressed to the caller (FR-API-01 "alerts").
    fn alerts(&self, as_party: ParticipantId) -> Result<Vec<AlertView>, AppError>;
}

/// Scheduler tick: persists lazy state, dispatches the outbox, starts due runs and anchors (SRS 7.1, D-03,
/// D-14).
pub trait Scheduler {
    /// Runs one tick at `now`.
    fn tick(&self, now: Instant) -> Result<(), AppError>;
}
