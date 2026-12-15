//! The application object: one struct that implements every driving port over a unit of work and the driven
//! ports (SRS 7.1, 7.2; NFR-05 to NFR-08, NFR-12; D-14, D-30, D-42).
//!
//! TEST-AUTHOR SCAFFOLD (D-s4-l4a-1): the shapes below are what the red tests compile against; every method
//! body is `todo!()`. Lane L4a's implementer replaces the bodies, may add modules (one per use case), may
//! tighten field visibility and may add private state (for example per-program locks), but keeps the public
//! names `App`, `AppDeps`, `App::new` and the trait impls.

use crate::commands::{
    ClosePurchase, ConsentToDisclose, CreateProgram, IngestSourceRecords, OpenRegistrationIntent,
    RecordReceipt, Register, RegisterParticipant, ScheduleRun, SubmitOffer, SubmitSealedInput,
};
use crate::services::{
    EvidenceService, FinancingService, ProgramService, ReconciliationService, RegistryService,
    Scheduler,
};
use crate::telemetry::LogSink;
use crate::views::{AlertView, AuditReport, EvidenceView, PurchaseView, RunView};
use factorcheck_config::Config;
use factorcheck_domain::receivables::NormalizationProfile;
use factorcheck_domain::shared::{
    ConsistencyProof, CustomerId, EvidenceId, InclusionProof, Instant, LeafIndex, ParticipantId,
    ProgramId, PurchaseId, RegistrationReceipt, RunId, TreeSize,
};
use factorcheck_ports::{
    AlertSink, Anchor, AnchorCoSigner, AppError, AttestationDoc, Clock, EventPublisher,
    EvidenceVerifier, IntentToken, MetricsSink, ProofStore, ReconciliationEnclave, SignedAnchor,
    Signer, TagLogStore, UnitOfWork,
};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Every driven port except the unit of work (which is the generic parameter of [`App`], D-14).
///
/// All trait objects are `Send + Sync` so that one `App` can serve concurrent requests (NFR-06).
pub struct AppDeps {
    /// The only source of the current instant (D-33).
    pub clock: Arc<dyn Clock + Send + Sync>,
    /// Leaf store and proof server; one instance serves every program (D-49.16).
    pub tag_log: Arc<dyn TagLogStore + Send + Sync>,
    /// The factors' nodes: one `Signer` per factor, keyed by the factor's `ParticipantId` (D-42,
    /// D-s4-l4a-2). A command by a factor without an entry fails with `AppError::Forbidden`.
    pub signers: BTreeMap<ParticipantId, Arc<dyn Signer + Send + Sync>>,
    /// Metrics sink (NFR-12).
    pub metrics: Arc<dyn MetricsSink + Send + Sync>,
    /// Structured logs (NFR-12, NFR-05, D-s4-l4a-6).
    pub logs: Arc<dyn LogSink + Send + Sync>,
    /// Evidence proof verification (zkTLS and signed messages).
    pub verifier: Arc<dyn EvidenceVerifier + Send + Sync>,
    /// Content-addressed raw proof storage (FR-ZK-05).
    pub proofs: Arc<dyn ProofStore + Send + Sync>,
    /// The reconciliation enclave.
    pub enclave: Arc<dyn ReconciliationEnclave + Send + Sync>,
    /// Alert delivery (FR-ALR-03).
    pub alert_sink: Arc<dyn AlertSink + Send + Sync>,
    /// Event delivery after commit (D-14).
    pub publisher: Arc<dyn EventPublisher + Send + Sync>,
    /// Anchor publication (FR-REG-09).
    pub anchor: Arc<dyn Anchor + Send + Sync>,
    /// One co-signer per operator (FR-REG-09).
    pub cosigners: Vec<Arc<dyn AnchorCoSigner + Send + Sync>>,
    /// Normalization profile per customer used to derive invoice keys at ingest (FR-INV-02, FR-INV-03,
    /// D-s4-l4a-3).
    pub profiles: BTreeMap<CustomerId, NormalizationProfile>,
}

/// The application: implements [`ProgramService`], [`EvidenceService`], [`FinancingService`],
/// [`RegistryService`], [`ReconciliationService`] and [`Scheduler`].
pub struct App<U: UnitOfWork> {
    /// Unit of work (repositories, outbox, events, idempotency).
    pub uow: U,
    /// Driven ports.
    pub deps: AppDeps,
    /// Typed configuration (NFR-13): anchor period and size, intent expiry bound, freshness.
    pub config: Config,
}

impl<U: UnitOfWork> App<U> {
    /// Builds the application from its ports and configuration.
    pub fn new(_uow: U, _deps: AppDeps, _config: Config) -> App<U> {
        todo!("L4a: application wiring, D-14")
    }
}

impl<U: UnitOfWork> ProgramService for App<U> {
    fn create_program(&self, _cmd: CreateProgram) -> Result<ProgramId, AppError> {
        todo!("L4a: create_program, FR-API-01, NFR-07")
    }
    fn register_participant(&self, _cmd: RegisterParticipant) -> Result<ParticipantId, AppError> {
        todo!("L4a: register_participant, FR-API-01, NFR-07")
    }
}

impl<U: UnitOfWork> EvidenceService for App<U> {
    fn ingest(&self, _cmd: IngestSourceRecords) -> Result<Vec<EvidenceId>, AppError> {
        todo!("L4a: ingest, FR-SRC-01, NFR-07")
    }
    fn evidence(
        &self,
        _id: EvidenceId,
        _as_party: ParticipantId,
    ) -> Result<EvidenceView, AppError> {
        todo!("L4a: evidence view, FR-API-01")
    }
    fn verify(&self, _id: EvidenceId, _as_party: ParticipantId) -> Result<EvidenceView, AppError> {
        todo!("L4a: evidence verify, FR-FIN-02")
    }
}

impl<U: UnitOfWork> FinancingService for App<U> {
    fn submit_offer(&self, _cmd: SubmitOffer) -> Result<PurchaseId, AppError> {
        todo!("L4a: submit_offer, FR-FIN-01, NFR-07")
    }
    fn record_receipt(&self, _cmd: RecordReceipt) -> Result<(), AppError> {
        todo!("L4a: record_receipt, FR-FIN-07, NFR-07")
    }
    fn close(&self, _cmd: ClosePurchase) -> Result<(), AppError> {
        todo!("L4a: close, FR-FIN-07, FR-FIN-08, NFR-07")
    }
    fn status(&self, _id: PurchaseId, _as_party: ParticipantId) -> Result<PurchaseView, AppError> {
        todo!("L4a: purchase status, NFR-09")
    }
}

impl<U: UnitOfWork> RegistryService for App<U> {
    fn open_intent(&self, _cmd: OpenRegistrationIntent) -> Result<IntentToken, AppError> {
        todo!("L4a: open_intent, FR-REG-05")
    }
    fn register(&self, _cmd: Register) -> Result<RegistrationReceipt, AppError> {
        todo!("L4a: register, FR-REG-04, FR-REG-07, D-30, NFR-06, NFR-07")
    }
    fn audit(&self, _program: ProgramId, _at: TreeSize) -> Result<AuditReport, AppError> {
        todo!("L4a: audit, FR-REG-10")
    }
    fn inclusion(
        &self,
        _program: ProgramId,
        _index: LeafIndex,
        _size: TreeSize,
    ) -> Result<InclusionProof, AppError> {
        todo!("L4a: inclusion, FR-REG-08")
    }
    fn consistency(
        &self,
        _program: ProgramId,
        _old: TreeSize,
        _new: TreeSize,
    ) -> Result<ConsistencyProof, AppError> {
        todo!("L4a: consistency, FR-REG-08")
    }
    fn latest_anchor(&self, _program: ProgramId) -> Result<Option<SignedAnchor>, AppError> {
        todo!("L4a: latest_anchor, FR-API-01")
    }
}

impl<U: UnitOfWork> ReconciliationService for App<U> {
    fn schedule(&self, _cmd: ScheduleRun) -> Result<RunId, AppError> {
        todo!("L4a: schedule, FR-REC-01, NFR-07")
    }
    fn result(&self, _id: RunId, _as_party: ParticipantId) -> Result<RunView, AppError> {
        todo!("L4a: result, FR-REC-06, I7")
    }
    fn attestation(&self) -> Result<AttestationDoc, AppError> {
        todo!("L4a: attestation, FR-REC-02")
    }
    fn submit_input(&self, _cmd: SubmitSealedInput) -> Result<(), AppError> {
        todo!("L4a: submit_input, FR-REC-01, NFR-07")
    }
    fn consent(&self, _cmd: ConsentToDisclose) -> Result<AlertView, AppError> {
        todo!("L4a: consent, FR-ALR-01, D-10")
    }
    fn alerts(&self, _as_party: ParticipantId) -> Result<Vec<AlertView>, AppError> {
        todo!("L4a: alerts, FR-ALR-03")
    }
}

impl<U: UnitOfWork> Scheduler for App<U> {
    fn tick(&self, _now: Instant) -> Result<(), AppError> {
        todo!("L4a: scheduler tick, D-03, D-14, FR-REG-09")
    }
}
