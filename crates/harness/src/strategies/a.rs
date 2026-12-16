//! Strategy A, spreadsheet funding with field audits (FR-BL-01).

use super::StrategyRun;
use crate::runner::HarnessError;
use crate::scenario::Scenario;
use factorcheck_domain::shared::Instant;

/// One field audit of a sampled invoice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Audit {
    pub invoice: String,
    /// First funding instant of the invoice plus 30 days.
    pub at: Instant,
    /// `at` is not after the scenario horizon (the instant of the last timeline entry).
    pub within_horizon: bool,
}

/// What strategy A measured besides the report metrics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extras {
    pub funded_invoices: u64,
    pub sample_size: u64,
    pub horizon: Instant,
    /// Sorted by invoice handle.
    pub audits: Vec<Audit>,
}

/// Runs strategy A on the scenario.
pub fn run(_scenario: &Scenario) -> Result<StrategyRun<Extras>, HarnessError> {
    todo!("L6a: strategy A_spreadsheet (FR-BL-01)")
}
