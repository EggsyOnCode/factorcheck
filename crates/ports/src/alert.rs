//! Alert delivery and the append-only alert log (SRS 7.2; FR-ALR-01 to FR-ALR-03; D-04, D-10, D-29).

use crate::error::PortError;
use factorcheck_domain::reconciliation::{Alert, DeliveryStatus};
use factorcheck_domain::shared::{AlertId, Instant, ParticipantId};

/// Delivers an alert to one participant (SRS 7.2). Adapters: recording sink, stdout, webhook (SRS 7.3).
pub trait AlertSink {
    /// Delivers `alert` to `to`.
    fn deliver(&self, to: ParticipantId, alert: &Alert) -> Result<(), PortError>;
}

/// Append-only alert record with delivery status (FR-ALR-03). Accessed through `Tx::alerts`.
pub trait AlertLog {
    /// Records a new alert with status `Pending`.
    fn append(&mut self, alert: &Alert) -> Result<(), PortError>;

    /// Records a delivery status change; the history is kept, never overwritten (FR-ALR-03).
    fn record_delivery(
        &mut self,
        id: &AlertId,
        status: DeliveryStatus,
        at: Instant,
    ) -> Result<(), PortError>;

    /// Records `ConsentToDisclose` by a participant for an alert (D-10).
    fn record_consent(&mut self, id: &AlertId, by: &ParticipantId) -> Result<(), PortError>;

    /// Loads an alert with its consent state.
    fn load(&self, id: &AlertId) -> Result<Option<Alert>, PortError>;

    /// Alerts addressed to a participant, in raise order.
    fn for_recipient(&self, to: &ParticipantId) -> Result<Vec<Alert>, PortError>;

    /// Latest delivery status of an alert.
    fn delivery_status(&self, id: &AlertId) -> Result<Option<DeliveryStatus>, PortError>;
}
