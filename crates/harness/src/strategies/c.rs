//! Strategy C, central trusted registry (FR-BL-03).

use super::{assemble, Model, Outcome, Refusal, StrategyRun};
use crate::report::Exposure;
use crate::runner::HarnessError;
use crate::scenario::Scenario;
use std::collections::{BTreeMap, BTreeSet};

/// What strategy C measured besides the report metrics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extras {
    /// Records one non-owner party can read: the operator's count, every received record including refused ones.
    pub records_visible_to_non_owner: u64,
    /// Records visible to each party and not owned by it: `operator` and every factor handle.
    pub visible_by_party: BTreeMap<String, u64>,
}

/// Runs strategy C on the scenario.
pub fn run(scenario: &Scenario) -> Result<StrategyRun<Extras>, HarnessError> {
    let model = Model::new(scenario)?;
    let mut held: BTreeSet<[u8; 32]> = BTreeSet::new();
    let mut outcome = Outcome::default();
    for (i, a) in model.attempts.iter().enumerate() {
        if held.contains(&a.key) {
            outcome.refused.push((i, Refusal::Duplicate));
        } else if a.advance > a.face {
            outcome.refused.push((i, Refusal::OverAdvance));
        } else {
            held.insert(a.key);
            outcome.funded.push(i);
        }
    }
    let records = model.attempts.len() as u64;
    let keys: BTreeSet<&[u8; 32]> = model.attempts.iter().map(|a| &a.key).collect();
    let factors: BTreeSet<&str> = model.attempts.iter().map(|a| a.factor.as_str()).collect();
    let mut exposure = model.base_exposure();
    exposure.insert(
        "operator".to_string(),
        Exposure {
            invoice_keys: keys.len() as u64,
            amounts: records,
            identities: factors.len() as u64,
        },
    );
    let mut visible_by_party: BTreeMap<String, u64> = scenario
        .factors
        .iter()
        .map(|f| (f.handle.clone(), 0))
        .collect();
    visible_by_party.insert("operator".to_string(), records);
    let report = assemble(
        "C_central_registry",
        &model,
        &outcome,
        &BTreeMap::new(),
        exposure,
    );
    Ok(StrategyRun {
        report,
        extras: Extras {
            records_visible_to_non_owner: records,
            visible_by_party,
        },
    })
}
