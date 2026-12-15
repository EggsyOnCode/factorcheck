//! The use-case runtime: the conflict-retry loop, per-program serialization, idempotent commands, the event
//! outbox and post-commit effects (SRS 7.1, 7.2; NFR-05 to NFR-08, NFR-12; D-14, D-30, D-s4-l4a-4, -6).
//!
//! A use case is a closure run by [`App::transact`] inside one unit of work. It returns its result and records
//! what must happen after a successful commit (metrics, logs, alert deliveries, index updates) in an
//! [`Effects`] value that is thrown away when the attempt conflicts or fails, so retries never double count.

use crate::app::App;
use crate::codec::{decode_outcome, encode_outcome, Reply};
use crate::telemetry::{LogLevel, LogRecord};
use factorcheck_domain::events::{AggregateId, Event};
use factorcheck_domain::participants::Participant;
use factorcheck_domain::program::Program;
use factorcheck_domain::reconciliation::{Alert, DeliveryStatus};
use factorcheck_domain::shared::{
    EvidenceId, Instant, ParticipantId, ParticipantRole, ProgramId, PurchaseId, RunId,
};
use factorcheck_ports::{
    AppError, IdempotencyRecord, Metric, PortError, SignedRunOutput, Tx, UnitOfWork,
};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};

/// Retries after the first attempt before `AppError::Conflict` (D-14, D-s4-l4a-4).
const MAX_RETRIES: u32 = 3;
/// Outbox entries read per dispatch round.
const DISPATCH_BATCH: usize = 256;

/// One metric operation recorded for after the commit.
pub(crate) enum MetricOp {
    Increment(Metric, Vec<(&'static str, String)>, u64),
    Gauge(Metric, i64),
    Observe(Metric, u64),
}

/// What a committed attempt owes the outside world.
#[derive(Default)]
pub(crate) struct Effects {
    /// Structured log fields in emission order (never keys, references or amounts, NFR-05).
    pub fields: Vec<(&'static str, String)>,
    pub metrics: Vec<MetricOp>,
    pub alerts: Vec<(ParticipantId, Alert)>,
    pub programs: Vec<ProgramId>,
    pub runs: Vec<RunId>,
    pub evidence: Vec<EvidenceId>,
    /// Program each new evidence record was ingested into (D-s4-l4facts-2).
    pub evidence_programs: Vec<(EvidenceId, ProgramId)>,
    pub submissions: Vec<(RunId, ParticipantId)>,
    pub purchases: Vec<(PurchaseId, ProgramId)>,
}

impl Effects {
    /// Sets (or replaces) a log field.
    pub fn field(&mut self, name: &'static str, value: String) {
        match self.fields.iter_mut().find(|(n, _)| *n == name) {
            Some(slot) => slot.1 = value,
            None => self.fields.push((name, value)),
        }
    }

    pub fn count(&mut self, metric: Metric, labels: &[(&'static str, &str)]) {
        let labels = labels.iter().map(|(k, v)| (*k, (*v).to_string())).collect();
        self.metrics.push(MetricOp::Increment(metric, labels, 1));
    }

    pub fn gauge(&mut self, metric: Metric, value: i64) {
        self.metrics.push(MetricOp::Gauge(metric, value));
    }

    pub fn observe(&mut self, metric: Metric, millis: u64) {
        self.metrics.push(MetricOp::Observe(metric, millis));
    }
}

/// Worklist the scheduler tick walks. The frozen repository ports have no listing methods for programs, runs
/// or evidence, so the application remembers what it has created (D-s4-l4a-12).
#[derive(Default)]
pub(crate) struct Index {
    pub programs: BTreeSet<ProgramId>,
    pub runs: BTreeSet<RunId>,
    pub evidence: BTreeSet<EvidenceId>,
    pub evidence_program: BTreeMap<EvidenceId, ProgramId>,
    pub submitted: BTreeMap<RunId, BTreeSet<ParticipantId>>,
    pub purchases: BTreeMap<PurchaseId, ProgramId>,
}

/// Private mutable state of an [`App`].
#[derive(Default)]
pub(crate) struct Runtime {
    locks: Mutex<BTreeMap<ProgramId, Arc<Mutex<()>>>>,
    dispatch: Mutex<()>,
    pub index: Mutex<Index>,
    pub outputs: Mutex<BTreeMap<RunId, SignedRunOutput>>,
    /// Leaves already appended per (actor, idempotency key, purchase), so a retry after exhausted conflicts
    /// reuses the leaf instead of appending a duplicate (NFR-06, NFR-07, D-s4-l4a-16).
    pub appended: Mutex<BTreeMap<(String, String, String), crate::registry_uc::Appended>>,
}

pub(crate) fn locked<T>(mutex: &Mutex<T>) -> Result<MutexGuard<'_, T>, AppError> {
    mutex
        .lock()
        .map_err(|_| AppError::Port(PortError::Internal))
}

/// Who runs a transaction and how it is logged.
pub(crate) struct Spec<'a> {
    /// Log event name, `factorcheck.<use_case>`.
    pub event: &'static str,
    /// Request id for logs: the idempotency key where there is one.
    pub request_id: Option<&'a str>,
    /// Program whose log appends this transaction serializes (NFR-06).
    pub program: Option<ProgramId>,
    /// Batch imports: no outbox dispatch after commit and replays are not counted (D-s4-l4a-13).
    pub batch: bool,
}

/// Result of an idempotent command body.
pub(crate) enum Step<T> {
    Replay(Vec<u8>),
    Done(Result<T, AppError>),
}

impl<U: UnitOfWork> App<U> {
    /// The program a purchase belongs to, from what this application has created, so the per-program lock can
    /// be taken before the unit of work starts (D-s4-l4a-12).
    pub(crate) fn program_of(&self, id: &PurchaseId) -> Option<ProgramId> {
        locked(&self.runtime.index)
            .ok()
            .and_then(|index| index.purchases.get(id).copied())
    }

    pub(crate) fn now(&self) -> Instant {
        self.deps.clock.now()
    }

    /// Runs `body` in a unit of work with conflict retries; on commit applies the recorded effects. `code_of`
    /// names the failure code of a committed outcome for the log record.
    pub(crate) fn transact<R>(
        &self,
        spec: &Spec<'_>,
        body: impl Fn(&mut dyn Tx, &mut Effects, Instant) -> Result<R, AppError>,
        code_of: impl Fn(&R) -> Option<&'static str>,
    ) -> Result<R, AppError> {
        self.transact_at(spec, None, body, code_of)
    }

    /// [`App::transact`] with the instant given by the caller (the scheduler tick passes its own `now`).
    pub(crate) fn transact_at<R>(
        &self,
        spec: &Spec<'_>,
        at: Option<Instant>,
        body: impl Fn(&mut dyn Tx, &mut Effects, Instant) -> Result<R, AppError>,
        code_of: impl Fn(&R) -> Option<&'static str>,
    ) -> Result<R, AppError> {
        let lock = match spec.program {
            Some(program) => Some(self.program_lock(&program)?),
            None => None,
        };
        let _guard = match &lock {
            Some(lock) => Some(locked(lock)?),
            None => None,
        };
        let mut retries = 0;
        loop {
            let mut fx = Effects::default();
            let now = at.unwrap_or_else(|| self.now());
            let attempt = self.uow.run(|tx| body(tx, &mut fx, now));
            match attempt {
                Ok(outcome) => {
                    let code = code_of(&outcome);
                    self.log(spec, &fx.fields, code);
                    self.finish(fx, now, spec.batch);
                    return Ok(outcome);
                }
                Err(AppError::Port(PortError::Conflict)) if retries < MAX_RETRIES => {
                    retries += 1;
                    self.deps.metrics.increment(Metric::ConflictRetries, &[], 1);
                }
                Err(error) => {
                    let error = match error {
                        AppError::Port(PortError::Conflict) => AppError::Conflict,
                        other => other,
                    };
                    self.log(spec, &fx.fields, Some(error.code()));
                    if !spec.batch {
                        // Whatever is still pending from earlier commits is retried on every use case.
                        self.dispatch_outbox();
                    }
                    return Err(error);
                }
            }
        }
    }

    /// An idempotent command: a repeat of (caller, key) returns the stored outcome with no new effects, the
    /// same key with another request is `IdempotencyKeyReuse` (NFR-07, FR-API-03). `body` returns the
    /// committed outcome: `Ok(Err(e))` is a rejection that changed state and is stored and replayed (D-30),
    /// while an outer `Err` rolls everything back and stores nothing.
    pub(crate) fn command<T: Reply>(
        &self,
        spec: &Spec<'_>,
        caller: &ParticipantId,
        key: &str,
        hash: [u8; 32],
        body: impl Fn(&mut dyn Tx, &mut Effects, Instant) -> Result<Result<T, AppError>, AppError>,
    ) -> Result<T, AppError> {
        let step = self.transact(
            spec,
            |tx, fx, now| {
                if let Some(record) = tx.idempotency().get(caller, key)? {
                    if record.request_hash != hash {
                        return Err(AppError::IdempotencyKeyReuse);
                    }
                    if !spec.batch {
                        fx.count(Metric::IdempotentReplays, &[]);
                    }
                    return Ok(Step::Replay(record.response));
                }
                let outcome = body(tx, fx, now)?;
                let Some(response) = encode_outcome(&outcome) else {
                    return outcome.map(|value| Step::Done(Ok(value)));
                };
                let record = IdempotencyRecord {
                    request_hash: hash,
                    response,
                    stored_at: now,
                };
                tx.idempotency().put(caller, key, record)?;
                Ok(Step::Done(outcome))
            },
            |step| match step {
                Step::Done(Err(error)) => Some(error.code()),
                _ => None,
            },
        )?;
        match step {
            Step::Done(outcome) => outcome,
            Step::Replay(bytes) => {
                decode_outcome(&bytes).unwrap_or_else(|| Err(AppError::Port(PortError::Integrity)))
            }
        }
    }

    fn program_lock(&self, program: &ProgramId) -> Result<Arc<Mutex<()>>, AppError> {
        let mut locks = locked(&self.runtime.locks)?;
        Ok(Arc::clone(locks.entry(*program).or_default()))
    }

    fn log(&self, spec: &Spec<'_>, fields: &[(&'static str, String)], code: Option<&'static str>) {
        let mut record = Vec::new();
        if let Some(id) = spec.request_id {
            record.push(("request_id", id.to_string()));
        }
        record.extend(fields.iter().cloned());
        let level = match code {
            Some(code) => {
                record.push(("code", code.to_string()));
                LogLevel::Warn
            }
            None => LogLevel::Info,
        };
        self.deps.logs.log(LogRecord {
            level,
            event: spec.event,
            fields: record,
        });
    }

    /// Effects of a committed attempt: metrics, index, alert deliveries, then the outbox.
    fn finish(&self, fx: Effects, now: Instant, batch: bool) {
        for op in &fx.metrics {
            match op {
                MetricOp::Increment(metric, labels, by) => {
                    let labels: Vec<(&str, &str)> =
                        labels.iter().map(|(k, v)| (*k, v.as_str())).collect();
                    self.deps.metrics.increment(*metric, &labels, *by);
                }
                MetricOp::Gauge(metric, value) => self.deps.metrics.set_gauge(*metric, &[], *value),
                MetricOp::Observe(metric, millis) => {
                    self.deps.metrics.observe_millis(*metric, &[], *millis);
                }
            }
        }
        if let Ok(mut index) = locked(&self.runtime.index) {
            index.programs.extend(fx.programs);
            index.runs.extend(fx.runs);
            index.evidence.extend(fx.evidence);
            index.evidence_program.extend(fx.evidence_programs);
            index.purchases.extend(fx.purchases);
            for (run, participant) in fx.submissions {
                index.submitted.entry(run).or_default().insert(participant);
            }
        }
        self.deliver_alerts(fx.alerts, now);
        if !batch {
            self.dispatch_outbox();
        }
    }

    /// Delivers alerts through the sink and records the outcome; trouble is recorded, never raised (FR-ALR-03).
    fn deliver_alerts(&self, alerts: Vec<(ParticipantId, Alert)>, now: Instant) {
        for (to, alert) in alerts {
            let status = match self.deps.alert_sink.deliver(to, &alert) {
                Ok(()) => DeliveryStatus::Delivered,
                Err(_) => DeliveryStatus::Failed,
            };
            self.deps
                .metrics
                .increment(Metric::AlertsDelivered, &[("status", status.as_str())], 1);
            let recorded = self.uow.run(|tx| {
                tx.alerts().record_delivery(alert.id(), status, now)?;
                Ok(())
            });
            if let Err(error) = recorded {
                self.log_failure("factorcheck.alert_delivery", &error);
            }
        }
    }

    pub(crate) fn log_failure(&self, event: &'static str, error: &AppError) {
        self.deps.logs.log(LogRecord {
            level: LogLevel::Error,
            event,
            fields: vec![("code", error.code().to_string())],
        });
    }

    /// Delivers pending outbox entries after commit, oldest first, one at a time; the first failure stops the
    /// round and leaves that entry and every later one pending for the next tick, so delivery is in order and
    /// at least once (D-14).
    pub(crate) fn dispatch_outbox(&self) {
        let Ok(_guard) = locked(&self.runtime.dispatch) else {
            return;
        };
        let result = self.drain_outbox();
        let pending = result.and_then(|()| {
            self.uow
                .run(|tx| Ok(tx.outbox().pending(usize::MAX)?.len()))
        });
        match pending {
            Ok(count) => self.deps.metrics.set_gauge(
                Metric::OutboxPending,
                &[],
                i64::try_from(count).unwrap_or(i64::MAX),
            ),
            Err(error) => self.log_failure("factorcheck.outbox", &error),
        }
    }

    fn drain_outbox(&self) -> Result<(), AppError> {
        loop {
            let batch = self
                .uow
                .run(|tx| Ok(tx.outbox().pending(DISPATCH_BATCH)?))?;
            let full = batch.len() == DISPATCH_BATCH;
            for entry in batch {
                if self
                    .deps
                    .publisher
                    .publish(std::slice::from_ref(&entry.event))
                    .is_err()
                {
                    return Ok(());
                }
                self.uow
                    .run(|tx| Ok(tx.outbox().mark_delivered(entry.seq)?))?;
            }
            if !full {
                return Ok(());
            }
        }
    }

    /// Stores events and enqueues them in the outbox, in order. Each event gets the sequence "events of its
    /// aggregate stored so far plus its index in this batch" (`docs/wire/encoding.md`), because aggregates
    /// load with version 0 and would otherwise derive equal ids (D-s4-l4a-11).
    pub(crate) fn emit(&self, tx: &mut dyn Tx, events: Vec<Event>) -> Result<(), AppError> {
        let mut next: Vec<(AggregateId, u64)> = Vec::new();
        let mut stamped = Vec::with_capacity(events.len());
        for event in events {
            let aggregate = event.aggregate().clone();
            let slot = match next.iter().position(|(a, _)| *a == aggregate) {
                Some(slot) => slot,
                None => {
                    let stored = tx.events().load_aggregate(&aggregate)?.len() as u64;
                    next.push((aggregate.clone(), stored));
                    next.len() - 1
                }
            };
            let sequence = next[slot].1;
            next[slot].1 += 1;
            stamped.push(Event::new(
                aggregate,
                sequence,
                event.occurred_at(),
                event.payload().clone(),
            ));
        }
        tx.events().append(&stamped)?;
        tx.outbox().enqueue(&stamped)?;
        Ok(())
    }
}

/// The caller as a registered participant, `Unauthenticated` otherwise (NFR-09).
pub(crate) fn participant(tx: &mut dyn Tx, id: &ParticipantId) -> Result<Participant, AppError> {
    tx.participants().load(id)?.ok_or(AppError::Unauthenticated)
}

pub(crate) fn program(tx: &mut dyn Tx, id: &ProgramId) -> Result<Program, AppError> {
    tx.programs().load(id)?.ok_or(AppError::NotFound)
}

/// A registered participant of the given role, `Forbidden` otherwise.
pub(crate) fn require_role(
    tx: &mut dyn Tx,
    id: &ParticipantId,
    role: ParticipantRole,
) -> Result<Participant, AppError> {
    let who = participant(tx, id)?;
    if who.role() == role {
        Ok(who)
    } else {
        Err(AppError::Forbidden)
    }
}

/// `Forbidden` unless `id` is a member of `program`.
pub(crate) fn require_member(program: &Program, id: &ParticipantId) -> Result<(), AppError> {
    if program.members().contains_key(id) {
        Ok(())
    } else {
        Err(AppError::Forbidden)
    }
}
