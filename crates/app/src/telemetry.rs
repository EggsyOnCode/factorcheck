//! Structured log sink (NFR-12, NFR-05; D-s4-l4a-6). The app may not depend on `tracing` (archtest app
//! allowlist is serde and thiserror), so it logs through this port; the composition root maps it to `tracing`
//! JSON output. A record carries an event name and string fields only: invoice keys, references, amounts and
//! credentials must never be put into a field (NFR-05); tags appear truncated to 8 hex characters.

/// Severity of a log record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    /// Diagnostic detail.
    Debug,
    /// Normal operation.
    Info,
    /// Recoverable problem (for example a conflict retry).
    Warn,
    /// Failed use case.
    Error,
}

/// One structured log record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogRecord {
    /// Severity.
    pub level: LogLevel,
    /// Event name, `factorcheck.<use_case>` (OTel span naming, `docs/wire/metrics.md`).
    pub event: &'static str,
    /// Fields in emission order: `request_id` (the idempotency key where there is one), `program_id`,
    /// `aggregate_id`, `code` (error code), `count`, `tag` (8 hex characters at most), `tree_size`.
    pub fields: Vec<(&'static str, String)>,
}

/// Receives log records. Implementations must be cheap and must not block.
pub trait LogSink {
    /// Emits one record.
    fn log(&self, record: LogRecord);
}
