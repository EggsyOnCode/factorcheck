//! Strategy C, central trusted registry (FR-BL-03).

use super::StrategyRun;
use crate::runner::HarnessError;
use crate::scenario::Scenario;
use std::collections::BTreeMap;

/// What strategy C measured besides the report metrics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extras {
    /// Records one non-owner party can read: the operator's count, every received record including refused ones.
    pub records_visible_to_non_owner: u64,
    /// Records visible to each party and not owned by it: `operator` and every factor handle.
    pub visible_by_party: BTreeMap<String, u64>,
}

/// Runs strategy C on the scenario.
pub fn run(_scenario: &Scenario) -> Result<StrategyRun<Extras>, HarnessError> {
    todo!("L6a: strategy C_central_registry (FR-BL-03)")
}
