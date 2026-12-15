//! Alert adapters (SRS 7.3; FR-ALR-03; D-14): a recording sink, a writer (stdout) sink, an append-only in-memory
//! alert log and the dispatch step that records delivery status. L3c API SKELETON written by the test author;
//! behaviour bodies are `todo!`.
#![forbid(unsafe_code)]

use factorcheck_domain::reconciliation::{Alert, DeliveryStatus};
use factorcheck_domain::shared::{AlertId, Instant, ParticipantId};
use factorcheck_ports::{AlertLog, AlertSink, PortError};
use std::io::Write;
use std::sync::{Arc, Mutex};

/// Recording sink: keeps every delivered alert in order; clones share the record. Can be made to fail.
#[derive(Clone, Default)]
pub struct RecordingSink {
    state: Arc<Mutex<Vec<(ParticipantId, Alert)>>>,
}

impl RecordingSink {
    /// Empty sink that accepts every alert.
    pub fn new() -> RecordingSink {
        RecordingSink::default()
    }

    /// Sink whose `deliver` fails with `error` (nothing is recorded).
    pub fn failing(_error: PortError) -> RecordingSink {
        todo!("L3c: FR-ALR-03")
    }

    /// Switches failure injection on (`Some`) or off (`None`) for all clones.
    pub fn set_failure(&self, _error: Option<PortError>) {
        todo!("L3c: FR-ALR-03")
    }

    /// Delivered alerts in delivery order.
    pub fn delivered(&self) -> Vec<(ParticipantId, Alert)> {
        let _ = &self.state;
        todo!("L3c: FR-ALR-03")
    }
}

impl AlertSink for RecordingSink {
    fn deliver(&self, _to: ParticipantId, _alert: &Alert) -> Result<(), PortError> {
        todo!("L3c: FR-ALR-03")
    }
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
        todo!("L3c: FR-ALR-03")
    }
}

impl<W: Write> AlertSink for WriterSink<W> {
    fn deliver(&self, _to: ParticipantId, _alert: &Alert) -> Result<(), PortError> {
        let _ = &self.writer;
        todo!("L3c: FR-ALR-03")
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
    pub fn delivery_history(&self, _id: &AlertId) -> Vec<(DeliveryStatus, Instant)> {
        let _ = (&self.alerts, &self.history);
        todo!("L3c: FR-ALR-03")
    }
}

impl AlertLog for InMemoryAlertLog {
    fn append(&mut self, _alert: &Alert) -> Result<(), PortError> {
        todo!("L3c: FR-ALR-03")
    }

    fn record_delivery(
        &mut self,
        _id: &AlertId,
        _status: DeliveryStatus,
        _at: Instant,
    ) -> Result<(), PortError> {
        todo!("L3c: FR-ALR-03")
    }

    fn record_consent(&mut self, _id: &AlertId, _by: &ParticipantId) -> Result<(), PortError> {
        todo!("L3c: FR-ALR-01, D-10")
    }

    fn load(&self, _id: &AlertId) -> Result<Option<Alert>, PortError> {
        todo!("L3c: FR-ALR-03")
    }

    fn for_recipient(&self, _to: &ParticipantId) -> Result<Vec<Alert>, PortError> {
        todo!("L3c: FR-ALR-03")
    }

    fn delivery_status(&self, _id: &AlertId) -> Result<Option<DeliveryStatus>, PortError> {
        todo!("L3c: FR-ALR-03")
    }
}

/// Delivers `alert` to `to` through `sink` and records the outcome in `log` (FR-ALR-03, D-14): `Delivered` on
/// success, `Failed` when the sink fails (the failure is recorded, not returned, so the next tick retries). An
/// error of the log itself is returned.
pub fn dispatch(
    _sink: &dyn AlertSink,
    _log: &mut dyn AlertLog,
    _to: &ParticipantId,
    _alert: &Alert,
    _at: Instant,
) -> Result<DeliveryStatus, PortError> {
    todo!("L3c: FR-ALR-03")
}
