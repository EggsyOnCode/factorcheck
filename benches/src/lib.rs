//! NFR-11 benchmarks (lane L6c, D-20). SKELETON written by the test author: every body is `todo!()` and names the
//! behaviour the red tests in `benches/tests` fix. The implementer replaces the bodies and may add private items
//! and dependencies, but must not change these public signatures without a `red-fix:` by the test author.
#![forbid(unsafe_code)]

use factorcheck_cli::{BenchRequest, BenchRunner, CliError};

/// Names of the four suites, in report order: `offer_to_activation`, `threshold_round`, `log_append`,
/// `reconciliation`.
pub fn suite_names() -> [&'static str; 4] {
    todo!("L6c: the four NFR-11 suite names in report order")
}

/// The NFR-11 budget of a suite in nanoseconds (50 ms, 20 ms, 5 ms, 10 s), `None` for an unknown suite.
pub fn budget_nanos(suite: &str) -> Option<u64> {
    let _ = suite;
    todo!("L6c: NFR-11 budgets")
}

/// The 2x-slack limit of a budget (D-20), saturating at `u64::MAX`.
pub fn limit_nanos(budget: u64) -> u64 {
    let _ = budget;
    todo!("L6c: 2x slack")
}

/// Nearest-rank percentile (`pct` in 1..=100) of unsorted nanosecond samples; `None` for no samples or a
/// percentile outside 1..=100. Integer arithmetic only (NFR-03).
pub fn percentile(samples: &[u64], pct: u32) -> Option<u64> {
    let _ = (samples, pct);
    todo!("L6c: nearest-rank percentile")
}

/// `12_345_678` -> `"12.345678 ms"` (integer arithmetic, six decimals, never panics).
pub fn format_millis(nanos: u64) -> String {
    let _ = nanos;
    todo!("L6c: exact millisecond text")
}

/// Outcome of comparing a measurement with its budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// At or under the budget.
    WithinBudget,
    /// Over the budget but at or under the 2x-slack limit.
    WithinSlack,
    /// Over the 2x-slack limit: gates the stage.
    Exceeded,
}

/// Compares `measured` with `budget`; being exactly at a limit is not exceeding it.
pub fn judge(measured: u64, budget: u64) -> Verdict {
    let _ = (measured, budget);
    todo!("L6c: budget and 2x slack decision")
}

/// One measured NFR-11 number with everything needed to read it honestly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Measurement {
    /// Suite name, one of `suite_names()`.
    pub name: String,
    /// `"p99"` or `"total"`.
    pub metric: String,
    /// The exact result in nanoseconds.
    pub measured_nanos: u64,
    /// The NFR-11 budget in nanoseconds.
    pub budget_nanos: u64,
    /// Number of samples behind the figure (offers, rounds, appends; purchases for reconciliation).
    pub samples: usize,
    /// Plain-text size of the case, for example `log prefilled to 1000000 leaves`.
    pub scale: String,
    /// What the figure includes.
    pub includes: String,
    /// What the figure excludes.
    pub excludes: String,
    /// Extra labelled numbers (nanoseconds or counts), reported next to the headline figure.
    pub breakdown: Vec<(String, u64)>,
}

impl Measurement {
    /// `judge(measured_nanos, budget_nanos)`.
    pub fn verdict(&self) -> Verdict {
        todo!("L6c")
    }
}

/// Report text: for each measurement its name, metric, exact result, budget, 2x limit, verdict, scale, includes,
/// excludes and breakdown; ends with a `result:` line (see the tests).
pub fn render_report(measurements: &[Measurement]) -> String {
    let _ = measurements;
    todo!("L6c: report")
}

/// 0 when no measurement is `Exceeded`, else 1.
pub fn exit_code(measurements: &[Measurement]) -> i32 {
    let _ = measurements;
    todo!("L6c")
}

/// Benchmark failure that is not a limit being exceeded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BenchError {
    /// `--suite` names no suite.
    UnknownSuite(String),
    /// `FACTORCHECK_BENCH_SCALE` is neither `full` nor `tiny`.
    InvalidScale(String),
    /// A component could not be built or driven.
    Setup(String),
}

/// Sizes of one benchmark run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunConfig {
    /// `"full"` or `"tiny"` (printed in the report).
    pub label: String,
    /// Offers taken from offer to activation.
    pub offer_samples: usize,
    /// Threshold evaluation rounds.
    pub round_samples: usize,
    /// Leaves in the log before the timed appends.
    pub log_prefill_leaves: u64,
    /// Timed appends.
    pub log_samples: usize,
    /// Purchases in the reconciliation run.
    pub recon_purchases: usize,
    /// Factors the purchases are spread over.
    pub recon_factors: usize,
    /// Suppliers the purchases are spread over.
    pub recon_suppliers: usize,
    /// Distinct customers behind the invoices.
    pub recon_customers: usize,
    /// Proofs verified one by one to price a single proof verification.
    pub proof_verify_samples: usize,
}

impl RunConfig {
    /// The NFR-11 sizes (10^6 leaves, 100 000 purchases, realistic spread).
    pub fn full() -> RunConfig {
        todo!("L6c")
    }

    /// Small sizes for tests; labelled `"tiny"`.
    pub fn tiny() -> RunConfig {
        todo!("L6c")
    }

    /// `None` or `"full"` -> `full()`, `"tiny"` -> `tiny()`, anything else `InvalidScale`.
    pub fn from_scale(scale: Option<&str>) -> Result<RunConfig, BenchError> {
        let _ = scale;
        todo!("L6c")
    }
}

/// Offer to activation through the composed node over HTTP (without zkTLS proving); p99 over `offer_samples`.
pub fn run_offer_to_activation(config: &RunConfig) -> Result<Measurement, BenchError> {
    let _ = config;
    todo!("L6c")
}

/// One threshold evaluation round against three real operators on loopback with DLEQ verification; p99.
pub fn run_threshold_round(config: &RunConfig) -> Result<Measurement, BenchError> {
    let _ = config;
    todo!("L6c")
}

/// Append to the real tag log prefilled to `log_prefill_leaves`; p99 over `log_samples`.
pub fn run_log_append(config: &RunConfig) -> Result<Measurement, BenchError> {
    let _ = config;
    todo!("L6c")
}

/// Reconciliation over `recon_purchases` in the simulated enclave with sealed inputs; total time, with the
/// per-proof verification and per-invoice tag derivation reported separately in `breakdown`.
pub fn run_reconciliation(config: &RunConfig) -> Result<Measurement, BenchError> {
    let _ = config;
    todo!("L6c")
}

/// Runs one suite by name, or all four in report order when `suite` is `None`.
pub fn run_suite(config: &RunConfig, suite: Option<&str>) -> Result<Vec<Measurement>, BenchError> {
    let _ = (config, suite);
    todo!("L6c")
}

/// Report text and exit code of a run; a `BenchError` is rendered as text with exit code 2.
pub fn execute(config: &RunConfig, suite: Option<&str>) -> (String, i32) {
    let _ = (config, suite);
    todo!("L6c")
}

/// `Ok(report)` when no limit is exceeded; otherwise `Err(CliError)` with code `bench.limit_exceeded` and the
/// whole report as message.
pub fn finish(measurements: &[Measurement]) -> Result<String, CliError> {
    let _ = measurements;
    todo!("L6c")
}

/// The `factorcheck bench run` delegate (wired in `bin/factorcheck`).
#[derive(Debug, Clone)]
pub struct SuiteRunner {
    /// Sizes to run.
    pub config: RunConfig,
}

impl SuiteRunner {
    /// A runner with the scale taken from `FACTORCHECK_BENCH_SCALE` (default full).
    pub fn from_env() -> Result<SuiteRunner, BenchError> {
        todo!("L6c")
    }
}

impl BenchRunner for SuiteRunner {
    fn run(&self, request: &BenchRequest) -> Result<String, CliError> {
        let _ = request;
        todo!("L6c")
    }
}

/// Entry of the `factorcheck-bench` binary: args are `[--suite NAME]`, scale from `FACTORCHECK_BENCH_SCALE`.
/// Prints the report on stdout (errors on stderr) and returns the process exit code.
pub fn cli_main(args: Vec<String>) -> i32 {
    let _ = args;
    todo!("L6c")
}
