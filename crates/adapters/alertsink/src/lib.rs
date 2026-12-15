//! Alert adapters (SRS 7.3; FR-ALR-03; D-14): a recording sink, a writer (stdout) sink, an append-only in-memory
//! alert log and the dispatch step that records delivery status.
#![forbid(unsafe_code)]

use factorcheck_domain::reconciliation::{Alert, AlertContent, DeliveryStatus};
use factorcheck_domain::shared::{AlertId, Instant, ParticipantId};
use factorcheck_ports::{AlertLog, AlertSink, PortError};
use std::io::Write;
use std::sync::{Arc, Mutex};

/// Recording sink: keeps every delivered alert in order; clones share the record. Can be made to fail.
#[derive(Clone, Default)]
pub struct RecordingSink {
    state: Arc<Mutex<Vec<(ParticipantId, Alert)>>>,
    failure: Arc<Mutex<Option<PortError>>>,
}

impl RecordingSink {
    /// Empty sink that accepts every alert.
    pub fn new() -> RecordingSink {
        RecordingSink::default()
    }

    /// Sink whose `deliver` fails with `error` (nothing is recorded).
    pub fn failing(error: PortError) -> RecordingSink {
        let sink = RecordingSink::new();
        sink.set_failure(Some(error));
        sink
    }

    /// Switches failure injection on (`Some`) or off (`None`) for all clones.
    pub fn set_failure(&self, error: Option<PortError>) {
        *lock(&self.failure) = error;
    }

    /// Delivered alerts in delivery order.
    pub fn delivered(&self) -> Vec<(ParticipantId, Alert)> {
        lock(&self.state).clone()
    }
}

impl AlertSink for RecordingSink {
    fn deliver(&self, to: ParticipantId, alert: &Alert) -> Result<(), PortError> {
        if let Some(error) = *lock(&self.failure) {
            return Err(error);
        }
        lock(&self.state).push((to, alert.clone()));
        Ok(())
    }
}

/// Locks a mutex; a poisoned lock still holds consistent data here (every critical section is one push or
/// one assignment), so the guard is recovered.
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Sink writing one line per alert to a writer (stdout in the CLI).
pub struct WriterSink<W: Write> {
    writer: Mutex<W>,
}

impl<W: Write> WriterSink<W> {
    /// Wraps a writer.
    pub fn new(writer: W) -> WriterSink<W> {
        WriterSink {
            writer: Mutex::new(writer),
        }
    }

    /// Returns the writer.
    pub fn into_inner(self) -> W {
        self.writer
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl<W: Write> AlertSink for WriterSink<W> {
    /// Writes `recipient=<hex> alert=<hex> kind=<alert type> content=<body variant>` and a newline. The body
    /// itself (tags, proofs) is never written (NFR-05).
    fn deliver(&self, to: ParticipantId, alert: &Alert) -> Result<(), PortError> {
        let line = format!(
            "recipient={} alert={} kind={} content={}\n",
            to.to_hex(),
            alert.id().to_hex(),
            alert.content().kind().as_str(),
            content_name(alert.content()),
        );
        let mut writer = lock(&self.writer);
        writer
            .write_all(line.as_bytes())
            .and_then(|()| writer.flush())
            .map_err(|_| PortError::Unavailable)
    }
}

/// Snake-case name of the body variant (the alert type alone cannot tell the three duplicate bodies apart).
fn content_name(content: &AlertContent) -> &'static str {
    match content {
        AlertContent::DuplicateRejected { .. } => "duplicate_rejected",
        AlertContent::DuplicateWinner { .. } => "duplicate_winner",
        AlertContent::DuplicateSupplier { .. } => "duplicate_supplier",
        AlertContent::OverAdvance { .. } => "over_advance",
        AlertContent::RemittanceBreak { .. } => "remittance_break",
        AlertContent::ConcentrationBreach { .. } => "concentration_breach",
        AlertContent::RollForwardBreak { .. } => "roll_forward_break",
        AlertContent::EarlyRepayment { .. } => "early_repayment",
        AlertContent::RemittanceUnknown { .. } => "remittance_unknown",
        AlertContent::UnmatchedPurchase { .. } | AlertContent::UnmatchedSupplier => {
            todo!("D-55: content names of the unmatched alerts (lane s4-l4unmatched)")
        }
        AlertContent::SupplierNotice { .. } => "supplier_notice",
        AlertContent::RunCompleted => "run_completed",
    }
}

/// Append-only in-memory alert log with delivery-status history (FR-ALR-03).
#[derive(Default)]
pub struct InMemoryAlertLog {
    alerts: Vec<Alert>,
    history: Vec<(AlertId, DeliveryStatus, Instant)>,
}

impl InMemoryAlertLog {
    /// Empty log.
    pub fn new() -> InMemoryAlertLog {
        InMemoryAlertLog::default()
    }

    /// Every recorded status change of `id`, oldest first (the history is kept, never overwritten).
    pub fn delivery_history(&self, id: &AlertId) -> Vec<(DeliveryStatus, Instant)> {
        self.history
            .iter()
            .filter(|(alert, _, _)| alert == id)
            .map(|(_, status, at)| (*status, *at))
            .collect()
    }

    fn position(&self, id: &AlertId) -> Option<usize> {
        self.alerts.iter().position(|a| a.id() == id)
    }
}

impl AlertLog for InMemoryAlertLog {
    fn append(&mut self, alert: &Alert) -> Result<(), PortError> {
        if self.position(alert.id()).is_some() {
            return Err(PortError::Conflict);
        }
        self.alerts.push(alert.clone());
        self.history
            .push((*alert.id(), DeliveryStatus::Pending, alert.raised_at()));
        Ok(())
    }

    fn record_delivery(
        &mut self,
        id: &AlertId,
        status: DeliveryStatus,
        at: Instant,
    ) -> Result<(), PortError> {
        if self.position(id).is_none() {
            return Err(PortError::NotFound);
        }
        self.history.push((*id, status, at));
        Ok(())
    }

    fn record_consent(&mut self, id: &AlertId, by: &ParticipantId) -> Result<(), PortError> {
        let index = self.position(id).ok_or(PortError::NotFound)?;
        self.alerts[index]
            .consent(by)
            .map_err(|_| PortError::InvalidArgument)
    }

    fn load(&self, id: &AlertId) -> Result<Option<Alert>, PortError> {
        Ok(self.position(id).map(|i| self.alerts[i].clone()))
    }

    fn for_recipient(&self, to: &ParticipantId) -> Result<Vec<Alert>, PortError> {
        Ok(self
            .alerts
            .iter()
            .filter(|a| a.recipient() == to)
            .cloned()
            .collect())
    }

    fn delivery_status(&self, id: &AlertId) -> Result<Option<DeliveryStatus>, PortError> {
        Ok(self
            .history
            .iter()
            .rev()
            .find(|(alert, _, _)| alert == id)
            .map(|(_, status, _)| *status))
    }
}

/// Delivers `alert` to `to` through `sink` and records the outcome in `log` (FR-ALR-03, D-14): `Delivered` on
/// success, `Failed` when the sink fails (the failure is recorded, not returned, so the next tick retries). An
/// error of the log itself is returned.
pub fn dispatch(
    sink: &dyn AlertSink,
    log: &mut dyn AlertLog,
    to: &ParticipantId,
    alert: &Alert,
    at: Instant,
) -> Result<DeliveryStatus, PortError> {
    let status = match sink.deliver(*to, alert) {
        Ok(()) => DeliveryStatus::Delivered,
        Err(_) => DeliveryStatus::Failed,
    };
    log.record_delivery(alert.id(), status, at)?;
    Ok(status)
}
