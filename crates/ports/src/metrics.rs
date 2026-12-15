//! Metrics sink port and the frozen metric names (NFR-12; D-23; `docs/wire/metrics.md`).

/// Metric kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetricKind {
    /// Monotonic counter.
    Counter,
    /// Value that goes up and down.
    Gauge,
    /// Histogram of durations.
    Histogram,
}

/// Every metric of `docs/wire/metrics.md`. The names are frozen; lane L4a registers each and tests that it
/// increments (D-23).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Metric {
    /// `factorcheck_offers_submitted_total`.
    OffersSubmitted,
    /// `factorcheck_offer_rejections_total`, label `reason`.
    OfferRejections,
    /// `factorcheck_purchases_activated_total`.
    PurchasesActivated,
    /// `factorcheck_duplicates_detected_total`.
    DuplicatesDetected,
    /// `factorcheck_registrations_appended_total`, label `leaf_type`.
    RegistrationsAppended,
    /// `factorcheck_tag_log_size`.
    TagLogSize,
    /// `factorcheck_anchors_published_total`.
    AnchorsPublished,
    /// `factorcheck_anchor_lag_seconds`.
    AnchorLagSeconds,
    /// `factorcheck_operator_evaluations_total`, label `factor`.
    OperatorEvaluations,
    /// `factorcheck_operator_rate_limited_total`, label `factor`.
    OperatorRateLimited,
    /// `factorcheck_reconciliation_runs_total`, label `state`.
    ReconciliationRuns,
    /// `factorcheck_reconciliation_run_duration_seconds`.
    ReconciliationRunDuration,
    /// `factorcheck_alerts_raised_total`, label `kind`.
    AlertsRaised,
    /// `factorcheck_alerts_delivered_total`, label `status`.
    AlertsDelivered,
    /// `factorcheck_outbox_pending`.
    OutboxPending,
    /// `factorcheck_conflict_retries_total`.
    ConflictRetries,
    /// `factorcheck_idempotent_replays_total`.
    IdempotentReplays,
    /// `factorcheck_http_requests_total`, labels `method`, `route`, `status`.
    HttpRequests,
}

impl Metric {
    /// Every metric, in declaration order.
    pub const ALL: &'static [Metric] = &[
        Metric::OffersSubmitted,
        Metric::OfferRejections,
        Metric::PurchasesActivated,
        Metric::DuplicatesDetected,
        Metric::RegistrationsAppended,
        Metric::TagLogSize,
        Metric::AnchorsPublished,
        Metric::AnchorLagSeconds,
        Metric::OperatorEvaluations,
        Metric::OperatorRateLimited,
        Metric::ReconciliationRuns,
        Metric::ReconciliationRunDuration,
        Metric::AlertsRaised,
        Metric::AlertsDelivered,
        Metric::OutboxPending,
        Metric::ConflictRetries,
        Metric::IdempotentReplays,
        Metric::HttpRequests,
    ];

    /// The frozen Prometheus name.
    pub fn name(self) -> &'static str {
        match self {
            Metric::OffersSubmitted => "factorcheck_offers_submitted_total",
            Metric::OfferRejections => "factorcheck_offer_rejections_total",
            Metric::PurchasesActivated => "factorcheck_purchases_activated_total",
            Metric::DuplicatesDetected => "factorcheck_duplicates_detected_total",
            Metric::RegistrationsAppended => "factorcheck_registrations_appended_total",
            Metric::TagLogSize => "factorcheck_tag_log_size",
            Metric::AnchorsPublished => "factorcheck_anchors_published_total",
            Metric::AnchorLagSeconds => "factorcheck_anchor_lag_seconds",
            Metric::OperatorEvaluations => "factorcheck_operator_evaluations_total",
            Metric::OperatorRateLimited => "factorcheck_operator_rate_limited_total",
            Metric::ReconciliationRuns => "factorcheck_reconciliation_runs_total",
            Metric::ReconciliationRunDuration => "factorcheck_reconciliation_run_duration_seconds",
            Metric::AlertsRaised => "factorcheck_alerts_raised_total",
            Metric::AlertsDelivered => "factorcheck_alerts_delivered_total",
            Metric::OutboxPending => "factorcheck_outbox_pending",
            Metric::ConflictRetries => "factorcheck_conflict_retries_total",
            Metric::IdempotentReplays => "factorcheck_idempotent_replays_total",
            Metric::HttpRequests => "factorcheck_http_requests_total",
        }
    }

    /// Counter, gauge or histogram.
    pub fn kind(self) -> MetricKind {
        match self {
            Metric::TagLogSize | Metric::AnchorLagSeconds | Metric::OutboxPending => {
                MetricKind::Gauge
            }
            Metric::ReconciliationRunDuration => MetricKind::Histogram,
            _ => MetricKind::Counter,
        }
    }
}

/// Records metrics (NFR-12). Adapters: Prometheus text exporter behind `GET /metrics`, noop for unit tests.
/// Labels never carry invoice keys, references, amounts or credentials (NFR-05, `docs/wire/metrics.md`);
/// values are integers (NFR-03 spirit: no floats).
pub trait MetricsSink {
    /// Adds `by` to a counter.
    fn increment(&self, metric: Metric, labels: &[(&str, &str)], by: u64);
    /// Sets a gauge.
    fn set_gauge(&self, metric: Metric, labels: &[(&str, &str)], value: i64);
    /// Observes a duration in milliseconds into a histogram.
    fn observe_millis(&self, metric: Metric, labels: &[(&str, &str)], millis: u64);
}
