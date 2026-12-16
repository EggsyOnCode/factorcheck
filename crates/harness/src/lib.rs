//! Scenario harness (FR-SCN-01 to FR-SCN-04; D-13, D-21, D-47, D-49.15).
//!
//! Public API per D-s4-l4d-1. The replay world is the real node composition (D-s4-l4wire-1): signed requests over
//! HTTP, real threshold VOPRF operators, the real zkTLS verifier and the sealed reconciliation route.
#![forbid(unsafe_code)]

pub mod fixtures;
mod proxy;
mod reconcile;
pub mod recorder;
pub mod report;
pub mod runner;
pub mod scenario;
pub mod strategies;
mod support;
mod world;

pub use report::Report;
pub use runner::{run_scenario, run_yaml, Harness, HarnessError, I8Fact, ProbeResult};
pub use scenario::{Scenario, ScenarioError, ScenarioErrorKind};
