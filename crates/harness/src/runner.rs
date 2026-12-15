//! Replay of a scenario through the application services (FR-SCN-01).

use crate::report::Report;
use crate::scenario::{Scenario, ScenarioError};
use factorcheck_app::App;
use factorcheck_domain::shared::{Instant, ParticipantId, ProgramId, PurchaseId, TreeSize};
use factorcheck_memstore::MemStore;

/// Replay failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HarnessError {
    /// The scenario did not load.
    Scenario(ScenarioError),
    /// Timeline entry `index` carried an `expect` that the outcome contradicts, or a scenario-level `expect`
    /// failed (`index` is then the timeline length).
    Expectation { index: usize, message: String },
}

/// One scenario world: the real [`App`] over in-memory adapters, a fake clock moved by timeline `at`, seeded
/// randomness, and the mock sources, bank and factor exports driven by the scenario (D-s4-l4d-2).
pub struct Harness {}

impl Harness {
    /// Builds the world: creates the program, registers the factors and customers' profiles and operators.
    pub fn new(_scenario: &Scenario) -> Result<Harness, HarnessError> {
        todo!("L4d")
    }

    /// Replays the whole timeline against the app and returns the report. Callable once.
    pub fn run(&mut self) -> Result<Report, HarnessError> {
        todo!("L4d")
    }

    /// The application under replay; tests use it to check state through the driving ports.
    pub fn app(&self) -> &App<MemStore> {
        todo!("L4d")
    }

    /// The program the scenario runs in.
    pub fn program_id(&self) -> ProgramId {
        todo!("L4d")
    }

    /// The participant id of a factor handle.
    pub fn participant_id(&self, _factor: &str) -> Option<ParticipantId> {
        todo!("L4d")
    }

    /// The purchase created by the `submit_offer` timeline entry with this `id`.
    pub fn purchase_id(&self, _offer: &str) -> Option<PurchaseId> {
        todo!("L4d")
    }

    /// Current size of the program's tag log, read from the log store.
    pub fn tree_size(&self) -> TreeSize {
        todo!("L4d")
    }

    /// The fake clock's reading.
    pub fn now(&self) -> Instant {
        todo!("L4d")
    }

    /// Trace of the driving-port methods the replay invoked, in order, as `"<Trait>::<method>"` (for example
    /// `"FinancingService::submit_offer"`). Every timeline action reaches the app through this port set only.
    pub fn port_calls(&self) -> &[String] {
        todo!("L4d")
    }
}

/// Loads, replays and reports a scenario.
pub fn run_scenario(_scenario: &Scenario) -> Result<Report, HarnessError> {
    todo!("L4d")
}

/// `Scenario::from_yaml` then [`run_scenario`].
pub fn run_yaml(_yaml: &str) -> Result<Report, HarnessError> {
    todo!("L4d")
}
