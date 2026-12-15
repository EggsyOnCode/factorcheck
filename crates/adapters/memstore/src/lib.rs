//! In-memory repositories, unit of work, event store, outbox, idempotency store and alert log (SRS 7.3
//! `memstore`; NFR-06, NFR-07, NFR-08; D-14, D-s4-l4a-5).
//!
//! Design: committed state is an immutable snapshot behind a mutex. A transaction takes the snapshot when it
//! starts, reads through it and stages its writes in per-table overlays; `run` holds no lock while the closure
//! executes. At commit the staged writes are validated against the committed versions and applied atomically;
//! a mismatch is `PortError::Conflict` and nothing is applied (optimistic concurrency, NFR-06).
//!
//! Domain aggregates always report version 0 and cannot be restored, so this adapter tracks versions itself
//! (D-s4-l4a-5): `save(x, expected)` is compared with the version the transaction observed when it loaded
//! the aggregate, or with `expected` when it did not load it.

use factorcheck_domain::events::{AggregateId, Event};
use factorcheck_domain::evidence::EvidenceRecord;
use factorcheck_domain::financing::Purchase;
use factorcheck_domain::participants::Participant;
use factorcheck_domain::program::Program;
use factorcheck_domain::receivables::Invoice;
use factorcheck_domain::reconciliation::{Alert, DeliveryStatus, ReconciliationRun};
use factorcheck_domain::shared::{
    AlertId, EvidenceId, Instant, InvoiceKey, ParticipantId, ProgramId, ProofRef, PurchaseId, RunId,
};
use factorcheck_ports::{
    AlertLog, AppError, EventStore, EvidenceRepo, IdempotencyRecord, IdempotencyStore, InvoiceRepo,
    Outbox, OutboxEntry, ParticipantRepo, PortError, ProgramRepo, PurchaseRepo, RunRepo, Tx,
    UnitOfWork,
};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};

/// Committed rows of one aggregate type with the version of each.
#[derive(Debug, Clone)]
struct Table<K: Ord, V> {
    rows: BTreeMap<K, (V, u64)>,
}

impl<K: Ord, V> Default for Table<K, V> {
    fn default() -> Self {
        Table {
            rows: BTreeMap::new(),
        }
    }
}

/// One committed database state.
#[derive(Debug, Clone, Default)]
struct State {
    invoices: Table<(ProgramId, InvoiceKey), Invoice>,
    evidence: Table<EvidenceId, EvidenceRecord>,
    purchases: Table<PurchaseId, Purchase>,
    runs: Table<RunId, ReconciliationRun>,
    programs: Table<ProgramId, Program>,
    participants: Table<ParticipantId, Participant>,
    events: Vec<Event>,
    outbox: BTreeMap<u64, Event>,
    next_outbox: u64,
    idempotency: BTreeMap<(ParticipantId, String), IdempotencyRecord>,
    alerts: Vec<Alert>,
    deliveries: BTreeMap<AlertId, Vec<(DeliveryStatus, Instant)>>,
}

/// Handle to one in-memory database; clones share the same state (D-s4-l4a-5).
#[derive(Debug, Clone, Default)]
pub struct MemStore {
    committed: Arc<Mutex<Arc<State>>>,
}

impl MemStore {
    /// An empty store.
    pub fn new() -> MemStore {
        MemStore::default()
    }

    fn lock(&self) -> Result<MutexGuard<'_, Arc<State>>, PortError> {
        self.committed.lock().map_err(|_| PortError::Internal)
    }
}

/// A staged write of one aggregate: the value and the committed version it must still find at commit.
struct Entry<V> {
    value: V,
    base: u64,
}

type Reader<K, V> = fn(&State) -> &Table<K, V>;
type Writer<K, V> = fn(&mut State) -> &mut Table<K, V>;

/// Overlay of one table inside a transaction.
struct Repo<K: Ord + Clone, V: Clone> {
    snapshot: Arc<State>,
    read: Reader<K, V>,
    write: Writer<K, V>,
    staged: BTreeMap<K, Entry<V>>,
    loaded: RefCell<BTreeMap<K, u64>>,
}

impl<K: Ord + Clone, V: Clone> Repo<K, V> {
    fn new(snapshot: &Arc<State>, read: Reader<K, V>, write: Writer<K, V>) -> Repo<K, V> {
        Repo {
            snapshot: Arc::clone(snapshot),
            read,
            write,
            staged: BTreeMap::new(),
            loaded: RefCell::new(BTreeMap::new()),
        }
    }

    fn committed_version(&self, key: &K) -> u64 {
        (self.read)(&self.snapshot)
            .rows
            .get(key)
            .map_or(0, |(_, version)| *version)
    }

    fn load(&self, key: &K) -> Option<V> {
        if let Some(entry) = self.staged.get(key) {
            return Some(entry.value.clone());
        }
        let (value, version) = (self.read)(&self.snapshot).rows.get(key)?;
        self.loaded.borrow_mut().insert(key.clone(), *version);
        Some(value.clone())
    }

    fn save(&mut self, key: K, value: &V, expected: u64) -> Result<(), PortError> {
        let base = match self.staged.get(&key) {
            Some(entry) => entry.base,
            None => self.loaded.borrow().get(&key).copied().unwrap_or(expected),
        };
        if self.committed_version(&key) != base {
            return Err(PortError::Conflict);
        }
        let value = value.clone();
        self.staged.insert(key, Entry { value, base });
        Ok(())
    }

    /// Committed and staged values passing `keep`, in key order.
    fn list(&self, keep: impl Fn(&V) -> bool) -> Vec<V> {
        let mut merged: BTreeMap<&K, &V> = BTreeMap::new();
        for (key, (value, _)) in &(self.read)(&self.snapshot).rows {
            merged.insert(key, value);
        }
        for (key, entry) in &self.staged {
            merged.insert(key, &entry.value);
        }
        merged
            .into_values()
            .filter(|value| keep(value))
            .cloned()
            .collect()
    }

    fn validate(&self, committed: &State) -> Result<(), PortError> {
        let table = (self.read)(committed);
        for (key, entry) in &self.staged {
            let version = table.rows.get(key).map_or(0, |(_, version)| *version);
            if version != entry.base {
                return Err(PortError::Conflict);
            }
        }
        Ok(())
    }

    fn apply(self, committed: &mut State) {
        let table = (self.write)(committed);
        for (key, entry) in self.staged {
            table.rows.insert(key, (entry.value, entry.base + 1));
        }
    }
}

/// One alert-log operation, replayed in order at commit.
enum AlertOp {
    Append(Alert),
    Delivery(AlertId, DeliveryStatus, Instant),
    Consent(AlertId, ParticipantId),
}

/// Applies one operation to an alert list; deliveries live elsewhere.
fn apply_alert_op(alerts: &mut Vec<Alert>, op: &AlertOp) -> Result<(), PortError> {
    match op {
        AlertOp::Append(alert) => alerts.push(alert.clone()),
        AlertOp::Delivery(..) => {}
        AlertOp::Consent(id, by) => {
            let alert = alerts
                .iter_mut()
                .find(|a| a.id() == id)
                .ok_or(PortError::NotFound)?;
            alert.consent(by).map_err(|_| PortError::InvalidArgument)?;
        }
    }
    Ok(())
}

struct MemTx {
    snapshot: Arc<State>,
    invoices: Repo<(ProgramId, InvoiceKey), Invoice>,
    evidence: Repo<EvidenceId, EvidenceRecord>,
    purchases: Repo<PurchaseId, Purchase>,
    runs: Repo<RunId, ReconciliationRun>,
    programs: Repo<ProgramId, Program>,
    participants: Repo<ParticipantId, Participant>,
    events: Vec<Event>,
    outbox: Vec<Event>,
    delivered: BTreeSet<u64>,
    idempotency: BTreeMap<(ParticipantId, String), IdempotencyRecord>,
    alert_ops: Vec<AlertOp>,
}

impl MemTx {
    fn begin(snapshot: Arc<State>) -> MemTx {
        MemTx {
            invoices: Repo::new(&snapshot, |s| &s.invoices, |s| &mut s.invoices),
            evidence: Repo::new(&snapshot, |s| &s.evidence, |s| &mut s.evidence),
            purchases: Repo::new(&snapshot, |s| &s.purchases, |s| &mut s.purchases),
            runs: Repo::new(&snapshot, |s| &s.runs, |s| &mut s.runs),
            programs: Repo::new(&snapshot, |s| &s.programs, |s| &mut s.programs),
            participants: Repo::new(&snapshot, |s| &s.participants, |s| &mut s.participants),
            snapshot,
            events: Vec::new(),
            outbox: Vec::new(),
            delivered: BTreeSet::new(),
            idempotency: BTreeMap::new(),
            alert_ops: Vec::new(),
        }
    }

    /// Validates every staged write against the committed state, then applies all of them.
    fn commit(self, committed: &mut Arc<State>) -> Result<(), PortError> {
        self.invoices.validate(committed)?;
        self.evidence.validate(committed)?;
        self.purchases.validate(committed)?;
        self.runs.validate(committed)?;
        self.programs.validate(committed)?;
        self.participants.validate(committed)?;
        if self
            .idempotency
            .keys()
            .any(|key| committed.idempotency.contains_key(key))
        {
            return Err(PortError::Conflict);
        }
        let mut alerts = committed.alerts.clone();
        for op in &self.alert_ops {
            apply_alert_op(&mut alerts, op).map_err(|_| PortError::Conflict)?;
        }
        let state = Arc::make_mut(committed);
        state.alerts = alerts;
        self.invoices.apply(state);
        self.evidence.apply(state);
        self.purchases.apply(state);
        self.runs.apply(state);
        self.programs.apply(state);
        self.participants.apply(state);
        state.events.extend(self.events);
        for event in self.outbox {
            state.outbox.insert(state.next_outbox, event);
            state.next_outbox += 1;
        }
        for seq in &self.delivered {
            state.outbox.remove(seq);
        }
        state.idempotency.extend(self.idempotency);
        for op in &self.alert_ops {
            if let AlertOp::Delivery(id, status, at) = op {
                state
                    .deliveries
                    .entry(*id)
                    .or_default()
                    .push((*status, *at));
            }
        }
        Ok(())
    }

    /// Committed alerts with this transaction's operations applied.
    fn alerts_view(&self) -> Result<Vec<Alert>, PortError> {
        let mut alerts = self.snapshot.alerts.clone();
        for op in &self.alert_ops {
            apply_alert_op(&mut alerts, op)?;
        }
        Ok(alerts)
    }
}

impl InvoiceRepo for MemTx {
    fn load(&self, program: &ProgramId, key: &InvoiceKey) -> Result<Option<Invoice>, PortError> {
        Ok(self.invoices.load(&(*program, *key)))
    }
    fn save(&mut self, invoice: &Invoice, expected_version: u64) -> Result<(), PortError> {
        let key = (*invoice.program_id(), *invoice.key());
        self.invoices.save(key, invoice, expected_version)
    }
    fn by_program(&self, program: &ProgramId) -> Result<Vec<Invoice>, PortError> {
        Ok(self.invoices.list(|i| i.program_id() == program))
    }
}

impl PurchaseRepo for MemTx {
    fn load(&self, id: &PurchaseId) -> Result<Option<Purchase>, PortError> {
        Ok(self.purchases.load(id))
    }
    fn save(&mut self, purchase: &Purchase, expected_version: u64) -> Result<(), PortError> {
        self.purchases
            .save(*purchase.id(), purchase, expected_version)
    }
    fn by_program(&self, program: &ProgramId) -> Result<Vec<Purchase>, PortError> {
        Ok(self.purchases.list(|p| p.program_id() == program))
    }
}

impl RunRepo for MemTx {
    fn load(&self, id: &RunId) -> Result<Option<ReconciliationRun>, PortError> {
        Ok(self.runs.load(id))
    }
    fn save(&mut self, run: &ReconciliationRun, expected_version: u64) -> Result<(), PortError> {
        self.runs.save(*run.id(), run, expected_version)
    }
}

impl EvidenceRepo for MemTx {
    fn load(&self, id: &EvidenceId) -> Result<Option<EvidenceRecord>, PortError> {
        Ok(self.evidence.load(id))
    }
    fn save(&mut self, record: &EvidenceRecord, expected_version: u64) -> Result<(), PortError> {
        self.evidence.save(*record.id(), record, expected_version)
    }
    fn by_proof_ref(&self, proof_ref: &ProofRef) -> Result<Option<EvidenceRecord>, PortError> {
        Ok(self
            .evidence
            .list(|r| r.proof_ref() == proof_ref)
            .into_iter()
            .next())
    }
}

impl ProgramRepo for MemTx {
    fn load(&self, id: &ProgramId) -> Result<Option<Program>, PortError> {
        Ok(self.programs.load(id))
    }
    fn save(&mut self, program: &Program, expected_version: u64) -> Result<(), PortError> {
        self.programs.save(*program.id(), program, expected_version)
    }
}

impl ParticipantRepo for MemTx {
    fn load(&self, id: &ParticipantId) -> Result<Option<Participant>, PortError> {
        Ok(self.participants.load(id))
    }
    fn save(&mut self, participant: &Participant, expected_version: u64) -> Result<(), PortError> {
        self.participants
            .save(*participant.id(), participant, expected_version)
    }
}

impl EventStore for MemTx {
    fn append(&mut self, events: &[Event]) -> Result<u64, PortError> {
        let first = (self.snapshot.events.len() + self.events.len()) as u64;
        self.events.extend_from_slice(events);
        Ok(first)
    }
    fn load_aggregate(&self, id: &AggregateId) -> Result<Vec<Event>, PortError> {
        Ok(self
            .snapshot
            .events
            .iter()
            .chain(self.events.iter())
            .filter(|e| e.aggregate() == id)
            .cloned()
            .collect())
    }
    fn scan(&self, from_seq: u64, limit: usize) -> Result<Vec<(u64, Event)>, PortError> {
        let skip = usize::try_from(from_seq).map_err(|_| PortError::InvalidArgument)?;
        Ok((0u64..)
            .zip(self.snapshot.events.iter().chain(self.events.iter()))
            .skip(skip)
            .take(limit)
            .map(|(seq, event)| (seq, event.clone()))
            .collect())
    }
}

impl Outbox for MemTx {
    fn enqueue(&mut self, events: &[Event]) -> Result<(), PortError> {
        self.outbox.extend_from_slice(events);
        Ok(())
    }
    fn pending(&self, limit: usize) -> Result<Vec<OutboxEntry>, PortError> {
        let committed = self
            .snapshot
            .outbox
            .iter()
            .map(|(seq, event)| (*seq, event.clone()));
        let staged = (self.snapshot.next_outbox..).zip(self.outbox.iter().cloned());
        Ok(committed
            .chain(staged)
            .filter(|(seq, _)| !self.delivered.contains(seq))
            .take(limit)
            .map(|(seq, event)| OutboxEntry { seq, event })
            .collect())
    }
    fn mark_delivered(&mut self, seq: u64) -> Result<(), PortError> {
        self.delivered.insert(seq);
        Ok(())
    }
}

impl IdempotencyStore for MemTx {
    fn get(
        &self,
        caller: &ParticipantId,
        key: &str,
    ) -> Result<Option<IdempotencyRecord>, PortError> {
        let id = (*caller, key.to_string());
        Ok(self
            .idempotency
            .get(&id)
            .or_else(|| self.snapshot.idempotency.get(&id))
            .cloned())
    }
    fn put(
        &mut self,
        caller: &ParticipantId,
        key: &str,
        record: IdempotencyRecord,
    ) -> Result<(), PortError> {
        let id = (*caller, key.to_string());
        if self.idempotency.contains_key(&id) || self.snapshot.idempotency.contains_key(&id) {
            return Err(PortError::Conflict);
        }
        self.idempotency.insert(id, record);
        Ok(())
    }
}

impl AlertLog for MemTx {
    fn append(&mut self, alert: &Alert) -> Result<(), PortError> {
        self.alert_ops.push(AlertOp::Append(alert.clone()));
        Ok(())
    }
    fn record_delivery(
        &mut self,
        id: &AlertId,
        status: DeliveryStatus,
        at: Instant,
    ) -> Result<(), PortError> {
        self.alert_ops.push(AlertOp::Delivery(*id, status, at));
        Ok(())
    }
    fn record_consent(&mut self, id: &AlertId, by: &ParticipantId) -> Result<(), PortError> {
        self.alert_ops.push(AlertOp::Consent(*id, *by));
        if let Err(error) = self.alerts_view() {
            self.alert_ops.pop();
            return Err(error);
        }
        Ok(())
    }
    fn load(&self, id: &AlertId) -> Result<Option<Alert>, PortError> {
        Ok(self.alerts_view()?.into_iter().find(|a| a.id() == id))
    }
    fn for_recipient(&self, to: &ParticipantId) -> Result<Vec<Alert>, PortError> {
        Ok(self
            .alerts_view()?
            .into_iter()
            .filter(|a| a.recipient() == to)
            .collect())
    }
    fn delivery_status(&self, id: &AlertId) -> Result<Option<DeliveryStatus>, PortError> {
        let staged = self.alert_ops.iter().rev().find_map(|op| match op {
            AlertOp::Delivery(alert, status, _) if alert == id => Some(*status),
            _ => None,
        });
        let committed = self
            .snapshot
            .deliveries
            .get(id)
            .and_then(|history| history.last())
            .map(|(status, _)| *status);
        if staged.is_some() || committed.is_some() {
            return Ok(staged.or(committed));
        }
        let known = self.alerts_view()?.iter().any(|a| a.id() == id);
        Ok(known.then_some(DeliveryStatus::Pending))
    }
}

impl Tx for MemTx {
    fn invoices(&mut self) -> &mut dyn InvoiceRepo {
        self
    }
    fn evidence(&mut self) -> &mut dyn EvidenceRepo {
        self
    }
    fn purchases(&mut self) -> &mut dyn PurchaseRepo {
        self
    }
    fn runs(&mut self) -> &mut dyn RunRepo {
        self
    }
    fn programs(&mut self) -> &mut dyn ProgramRepo {
        self
    }
    fn participants(&mut self) -> &mut dyn ParticipantRepo {
        self
    }
    fn alerts(&mut self) -> &mut dyn AlertLog {
        self
    }
    fn events(&mut self) -> &mut dyn EventStore {
        self
    }
    fn outbox(&mut self) -> &mut dyn Outbox {
        self
    }
    fn idempotency(&mut self) -> &mut dyn IdempotencyStore {
        self
    }
}

impl UnitOfWork for MemStore {
    fn run<T>(&self, f: impl FnOnce(&mut dyn Tx) -> Result<T, AppError>) -> Result<T, AppError> {
        let snapshot = Arc::clone(&*self.lock()?);
        let mut tx = MemTx::begin(snapshot);
        let value = f(&mut tx)?;
        let mut committed = self.lock()?;
        tx.commit(&mut committed)?;
        Ok(value)
    }
}
