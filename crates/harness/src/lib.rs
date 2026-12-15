//! Scenario harness (FR-SCN-01 to FR-SCN-04; D-13, D-21, D-47, D-49.15).
//!
//! Public API per D-s4-l4d-1; the replay world is described in D-s4-l4d-2 to D-s4-l4d-4.

mod doubles;
pub mod report;
pub mod runner;
pub mod scenario;

pub use report::Report;
pub use runner::{run_scenario, run_yaml, Harness, HarnessError, ProbeResult};
pub use scenario::{Scenario, ScenarioError, ScenarioErrorKind};
