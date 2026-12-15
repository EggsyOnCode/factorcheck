//! FactorCheck command line (FR-API-02, D-31): the same use cases as the HTTP API plus `prove`, `log audit`,
//! `enclave verify`, `scenario run <file>` and `bench run`.
//!
//! `run` parses the arguments with clap ([`args`]), calls the driving ports or a delegate ([`exec`]) and renders
//! the result as compact JSON with sorted keys (D-s4-l4c-2). Scenario, prove and bench go through small traits
//! (D-s4-l4c-1); until their lanes land they answer `cli.not_implemented`.

use factorcheck_app::{
    EvidenceService, FinancingService, ProgramService, ReconciliationService, RegistryService,
};
use factorcheck_ports::Clock;
use std::collections::BTreeMap;

mod args;
mod exec;

/// Failure reported by a delegate (scenario harness, prover, bench) or by the CLI itself. Rendered on stderr
/// as the error body of `docs/api.md` section 5: `{"error":{"code":..,"message":..,"details":{}}}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    /// Stable machine code, for example `cli.not_implemented`.
    pub code: String,
    /// Human-readable message; never contains keys, references or amounts (NFR-05).
    pub message: String,
}

impl CliError {
    /// Builds an error from a code and a message.
    pub fn new(code: &str, message: &str) -> CliError {
        CliError {
            code: code.to_string(),
            message: message.to_string(),
        }
    }

    /// The `cli.not_implemented` error naming the unwired command.
    pub fn not_implemented(command: &str) -> CliError {
        CliError::new(
            "cli.not_implemented",
            &format!("`{command}` is not wired in this build"),
        )
    }
}

/// Deterministic scenario report: the golden JSON and its Markdown rendering (FR-SCN-04).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScenarioReport {
    /// Deterministic JSON report.
    pub json: String,
    /// Markdown rendering.
    pub markdown: String,
}

/// Runs a scenario file through the harness (L4d). The CLI only passes the file text.
pub trait ScenarioRunner {
    /// Runs the scenario in `scenario_yaml`.
    fn run(&self, scenario_yaml: &str) -> Result<ScenarioReport, CliError>;
}

/// What `factorcheck prove` asks of a portal or network adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProveRequest {
    /// Adapter name from `--adapter`.
    pub adapter: String,
    /// `--arg key=value` pairs, ordered by key.
    pub args: BTreeMap<String, String>,
}

/// Produces a proof by running a portal or network adapter (zkTLS lane).
pub trait Prover {
    /// Returns the text to print on stdout.
    fn prove(&self, request: &ProveRequest) -> Result<String, CliError>;
}

/// What `factorcheck bench run` asks of the benchmark suite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BenchRequest {
    /// `--suite` value, if given.
    pub suite: Option<String>,
}

/// Runs benchmarks (Stage 6, L6c).
pub trait BenchRunner {
    /// Returns the text to print on stdout.
    fn run(&self, request: &BenchRequest) -> Result<String, CliError>;
}

/// Placeholder delegate for every command whose lane has not landed: each method returns
/// `CliError::not_implemented`.
#[derive(Debug, Clone, Copy, Default)]
pub struct NotWired;

impl ScenarioRunner for NotWired {
    fn run(&self, scenario_yaml: &str) -> Result<ScenarioReport, CliError> {
        let _ = scenario_yaml;
        Err(CliError::not_implemented("scenario run"))
    }
}

impl Prover for NotWired {
    fn prove(&self, request: &ProveRequest) -> Result<String, CliError> {
        let _ = request;
        Err(CliError::not_implemented("prove"))
    }
}

impl BenchRunner for NotWired {
    fn run(&self, request: &BenchRequest) -> Result<String, CliError> {
        let _ = request;
        Err(CliError::not_implemented("bench run"))
    }
}

/// Everything the CLI calls: the driving ports of the application layer (the same use cases the HTTP API
/// serves) and the delegates. Built by the composition root `bin/factorcheck`.
pub struct Services<'a> {
    /// Program setup and participant registration.
    pub program: &'a dyn ProgramService,
    /// Evidence.
    pub evidence: &'a dyn EvidenceService,
    /// Offers and purchases.
    pub financing: &'a dyn FinancingService,
    /// Intents, registrations, log proofs, audit and anchors.
    pub registry: &'a dyn RegistryService,
    /// Runs, attestation, alerts.
    pub reconciliation: &'a dyn ReconciliationService,
    /// Scenario harness delegate.
    pub scenario: &'a dyn ScenarioRunner,
    /// Prover delegate.
    pub prover: &'a dyn Prover,
    /// Benchmark delegate.
    pub bench: &'a dyn BenchRunner,
    /// Source of "now" for `enclave verify` when `--now` is absent (D-33).
    pub clock: &'a dyn Clock,
}

/// Result of one invocation: process exit code and the two output streams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// Exit code: 0 success, 1 application or delegate error, 2 usage error, 3 audit found problems.
    pub code: u8,
    /// Standard output.
    pub stdout: String,
    /// Standard error.
    pub stderr: String,
}

/// Runs one invocation. `args` excludes the program name (`["log", "audit", "--leaves", "f.json"]`).
pub fn run<S: AsRef<str>>(args: &[S], services: &Services<'_>) -> Outcome {
    exec::run(args, services)
}
