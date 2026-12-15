//! Scenario harness (FR-SCN-01 to FR-SCN-04; D-13, D-21, D-47, D-49.15).
//!
//! TEST-AUTHOR SCAFFOLD (D-s4-l4d-1): the shapes below are what the red tests compile against; every body is
//! `todo!()`. Lane L4d's implementer replaces the bodies, may add modules, fields and private state, and may
//! add dependencies, but keeps the public names, signatures and the semantics documented here.

pub mod report;
pub mod runner;
pub mod scenario;

pub use report::Report;
pub use runner::{run_scenario, run_yaml, Harness, HarnessError};
pub use scenario::{Scenario, ScenarioError, ScenarioErrorKind};
