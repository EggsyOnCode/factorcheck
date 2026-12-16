//! Baseline strategies A, B and C (FR-BL-01 to FR-BL-03, FR-BL-05; D-21), run on the same loaded scenario as
//! FactorCheck. Each `run` returns the FR-SCN-03 metrics as the report strategy type plus strategy-specific extras.
//! Lane L6b wires these into the comparison report.

pub mod a;
pub mod b;
pub mod c;

use crate::report::StrategyReport;

/// A baseline run: the report strategy block and the strategy's extra measurements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrategyRun<E> {
    pub(crate) report: StrategyReport,
    pub extras: E,
}

#[cfg(test)]
mod tests;
