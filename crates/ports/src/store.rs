//! Repositories, unit of work, outbox, event store, idempotency (SRS 7.2, 3.4; NFR-06, NFR-07, NFR-08;
//! D-14, D-30).
//!
//! Repositories are one per aggregate with optimistic concurrency by version: `save(&aggregate,
//! expected_version)` fails with `PortError::Conflict` when the stored version differs (new aggregates use
//! `expected_version` 0). All of them are reached inside a `UnitOfWork::run` closure through `Tx`.

use crate::alert::AlertLog;
use crate::error::{AppError, PortError};
use factorcheck_domain::events::{AggregateId, Event};
use factorcheck_domain::evidence::EvidenceRecord;
use factorcheck_domain::financing::Purchase;
use factorcheck_domain::participants::Participant;
use factorcheck_domain::program::Program;
use factorcheck_domain::receivables::Invoice;
use factorcheck_domain::reconciliation::ReconciliationRun;
use factorcheck_domain::shared::{
    EvidenceId, Instant, InvoiceKey, ParticipantId, ProgramId, PurchaseId, RunId,
};

/// Invoice aggregates (SRS 7.2).
pub trait InvoiceRepo {
    /// Loads the invoice of (program, key).
    fn load(&self, program: &ProgramId, key: &InvoiceKey) -> Result<Option<Invoice>, PortError>;
    /// Saves with optimistic concurrency.
    fn save(&mut self, invoice: &Invoice, expected_version: u64) -> Result<(), PortError>;
    /// All invoices of a program, ordered by invoice key (NFR-02).
    fn by_program(&self, program: &ProgramId) -> Result<Vec<Invoice>, PortError>;
}

/// Purchase aggregates (SRS 7.2).
pub trait PurchaseRepo {
    /// Loads a purchase.
    fn load(&self, id: &PurchaseId) -> Result<Option<Purchase>, PortError>;
    /// Saves with optimistic concurrency.
    fn save(&mut self, purchase: &Purchase, expected_version: u64) -> Result<(), PortError>;
    /// All purchases of a program, ordered by purchase ID (NFR-02).
    fn by_program(&self, program: &ProgramId) -> Result<Vec<Purchase>, PortError>;
}

/// Reconciliation runs (SRS 7.2).
pub trait RunRepo {
    /// Loads a run.
    fn load(&self, id: &RunId) -> Result<Option<ReconciliationRun>, PortError>;
    /// Saves with optimistic concurrency.
    fn save(&mut self, run: &ReconciliationRun, expected_version: u64) -> Result<(), PortError>;
}

/// Evidence records (D-14).
pub trait EvidenceRepo {
    /// Loads a record.
    fn load(&self, id: &EvidenceId) -> Result<Option<EvidenceRecord>, PortError>;
    /// Saves with optimistic concurrency.
    fn save(&mut self, record: &EvidenceRecord, expected_version: u64) -> Result<(), PortError>;
    /// Finds a record by content hash of its proof (FR-ZK-05: stored content-addressed).
    fn by_proof_ref(
        &self,
        proof_ref: &factorcheck_domain::shared::ProofRef,
    ) -> Result<Option<EvidenceRecord>, PortError>;
}

/// Programs (D-14).
pub trait ProgramRepo {
    /// Loads a program.
    fn load(&self, id: &ProgramId) -> Result<Option<Program>, PortError>;
    /// Saves with optimistic concurrency.
    fn save(&mut self, program: &Program, expected_version: u64) -> Result<(), PortError>;
}

/// Participants (D-14).
pub trait ParticipantRepo {
    /// Loads a participant; the HTTP adapter authenticates against its stored key (NFR-09).
    fn load(&self, id: &ParticipantId) -> Result<Option<Participant>, PortError>;
    /// Saves with optimistic concurrency.
    fn save(&mut self, participant: &Participant, expected_version: u64) -> Result<(), PortError>;
}

/// Append-only stored events: every state change is traceable to a command or tick (NFR-08, D-14).
pub trait EventStore {
    /// Appends events in order and returns the sequence number of the first.
    fn append(&mut self, events: &[Event]) -> Result<u64, PortError>;
    /// Events of one aggregate, in order.
    fn load_aggregate(&self, id: &AggregateId) -> Result<Vec<Event>, PortError>;
    /// Events from a sequence number (inclusive), at most `limit`.
    fn scan(&self, from_seq: u64, limit: usize) -> Result<Vec<(u64, Event)>, PortError>;
}

/// One pending outbox row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxEntry {
    /// Strictly increasing sequence number; delivery is in this order (D-14).
    pub seq: u64,
    /// The event to deliver.
    pub event: Event,
}

/// Transactional outbox: events are enqueued inside the unit of work and delivered after commit, in
/// order; a failed handler leaves the entry pending for the next tick (at-least-once, idempotent
/// handlers, D-14).
pub trait Outbox {
    /// Enqueues events atomically with the aggregate saves.
    fn enqueue(&mut self, events: &[Event]) -> Result<(), PortError>;
    /// Oldest pending entries, at most `limit`.
    fn pending(&self, limit: usize) -> Result<Vec<OutboxEntry>, PortError>;
    /// Marks an entry delivered.
    fn mark_delivered(&mut self, seq: u64) -> Result<(), PortError>;
}

/// A stored command result (NFR-07, FR-API-03).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotencyRecord {
    /// SHA-256 of the canonical request, to detect key reuse with a different request.
    pub request_hash: [u8; 32],
    /// The original response, serialized by the caller (HTTP body or command result).
    pub response: Vec<u8>,
    /// When the command first ran.
    pub stored_at: Instant,
}

/// Idempotency records keyed by (caller, idempotency key) (NFR-07). A repeat returns the original result
/// with no new side effects, including log appends and rejected duplicates (D-30).
pub trait IdempotencyStore {
    /// Looks up a record.
    fn get(
        &self,
        caller: &ParticipantId,
        key: &str,
    ) -> Result<Option<IdempotencyRecord>, PortError>;
    /// Stores a record; fails with `PortError::Conflict` if one exists.
    fn put(
        &mut self,
        caller: &ParticipantId,
        key: &str,
        record: IdempotencyRecord,
    ) -> Result<(), PortError>;
}

/// Transaction handle: typed repository accessors plus `outbox()` and `idempotency()` (D-14).
pub trait Tx {
    /// Invoices.
    fn invoices(&mut self) -> &mut dyn InvoiceRepo;
    /// Evidence records.
    fn evidence(&mut self) -> &mut dyn EvidenceRepo;
    /// Purchases.
    fn purchases(&mut self) -> &mut dyn PurchaseRepo;
    /// Reconciliation runs.
    fn runs(&mut self) -> &mut dyn RunRepo;
    /// Programs.
    fn programs(&mut self) -> &mut dyn ProgramRepo;
    /// Participants.
    fn participants(&mut self) -> &mut dyn ParticipantRepo;
    /// Alert log.
    fn alerts(&mut self) -> &mut dyn AlertLog;
    /// Stored events.
    fn events(&mut self) -> &mut dyn EventStore;
    /// Outbox.
    fn outbox(&mut self) -> &mut dyn Outbox;
    /// Idempotency records.
    fn idempotency(&mut self) -> &mut dyn IdempotencyStore;
}

/// Unit of work (SRS 7.2 as completed by D-14). Generic, therefore not object-safe: the application takes
/// it as a generic parameter. Commits when the closure returns `Ok`, rolls back on `Err`.
pub trait UnitOfWork {
    /// Runs `f` in one transaction.
    fn run<T>(&self, f: impl FnOnce(&mut dyn Tx) -> Result<T, AppError>) -> Result<T, AppError>;
}

/// Delivers events after commit (SRS 7.2). Adapter: `membus` (synchronous, ordered, SRS 7.3).
pub trait EventPublisher {
    /// Publishes events in order.
    fn publish(&self, events: &[Event]) -> Result<(), PortError>;
}
