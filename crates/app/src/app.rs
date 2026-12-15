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
use crate::core::Runtime;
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
    pub(crate) runtime: Runtime,
}

impl<U: UnitOfWork> App<U> {
    /// Builds the application from its ports and configuration.
    pub fn new(uow: U, deps: AppDeps, config: Config) -> App<U> {
        App {
            uow,
            deps,
            config,
            runtime: Runtime::default(),
        }
    }
}

impl<U: UnitOfWork> ProgramService for App<U> {
    fn create_program(&self, cmd: CreateProgram) -> Result<ProgramId, AppError> {
        self.create_program_uc(cmd)
    }
    fn register_participant(&self, cmd: RegisterParticipant) -> Result<ParticipantId, AppError> {
        self.register_participant_uc(cmd)
    }
}

impl<U: UnitOfWork> EvidenceService for App<U> {
    fn ingest(&self, cmd: IngestSourceRecords) -> Result<Vec<EvidenceId>, AppError> {
        self.ingest_uc(cmd)
    }
    fn evidence(&self, id: EvidenceId, as_party: ParticipantId) -> Result<EvidenceView, AppError> {
        self.evidence_uc(id, as_party)
    }
    fn verify(&self, id: EvidenceId, as_party: ParticipantId) -> Result<EvidenceView, AppError> {
        self.verify_uc(id, as_party)
    }
}

impl<U: UnitOfWork> FinancingService for App<U> {
    fn submit_offer(&self, cmd: SubmitOffer) -> Result<PurchaseId, AppError> {
        self.submit_offer_uc(cmd)
    }
    fn record_receipt(&self, cmd: RecordReceipt) -> Result<(), AppError> {
        self.record_receipt_uc(cmd)
    }
    fn close(&self, cmd: ClosePurchase) -> Result<(), AppError> {
        self.close_uc(cmd)
    }
    fn status(&self, id: PurchaseId, as_party: ParticipantId) -> Result<PurchaseView, AppError> {
        self.status_uc(id, as_party)
    }
}

impl<U: UnitOfWork> RegistryService for App<U> {
    fn open_intent(&self, cmd: OpenRegistrationIntent) -> Result<IntentToken, AppError> {
        self.open_intent_uc(cmd)
    }
    fn register(&self, cmd: Register) -> Result<RegistrationReceipt, AppError> {
        self.register_uc(cmd)
    }
    fn audit(&self, program: ProgramId, at: TreeSize) -> Result<AuditReport, AppError> {
        self.audit_uc(program, at)
    }
    fn inclusion(
        &self,
        program: ProgramId,
        index: LeafIndex,
        size: TreeSize,
    ) -> Result<InclusionProof, AppError> {
        self.inclusion_uc(program, index, size)
    }
    fn consistency(
        &self,
        program: ProgramId,
        old: TreeSize,
        new: TreeSize,
    ) -> Result<ConsistencyProof, AppError> {
        self.consistency_uc(program, old, new)
    }
    fn latest_anchor(&self, program: ProgramId) -> Result<Option<SignedAnchor>, AppError> {
        self.latest_anchor_uc(program)
    }
}

impl<U: UnitOfWork> ReconciliationService for App<U> {
    fn schedule(&self, cmd: ScheduleRun) -> Result<RunId, AppError> {
        self.schedule_uc(cmd)
    }
    fn result(&self, id: RunId, as_party: ParticipantId) -> Result<RunView, AppError> {
        self.result_uc(id, as_party)
    }
    fn attestation(&self) -> Result<AttestationDoc, AppError> {
        self.attestation_uc()
    }
    fn submit_input(&self, cmd: SubmitSealedInput) -> Result<(), AppError> {
        self.submit_input_uc(cmd)
    }
    fn consent(&self, cmd: ConsentToDisclose) -> Result<AlertView, AppError> {
        self.consent_uc(cmd)
    }
    fn alerts(&self, as_party: ParticipantId) -> Result<Vec<AlertView>, AppError> {
        self.alerts_uc(as_party)
    }
}

impl<U: UnitOfWork> Scheduler for App<U> {
    fn tick(&self, now: Instant) -> Result<(), AppError> {
        self.tick_uc(now)
    }
}
