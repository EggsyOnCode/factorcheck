//! NFR-11 benchmarks (lane L6c, D-20). SKELETON written by the test author: every body is `todo!()` and names the
//! behaviour the red tests in `benches/tests` fix. The implementer replaces the bodies and may add private items
//! and dependencies, but must not change these public signatures without a `red-fix:` by the test author.
#![forbid(unsafe_code)]

mod log_suite;
mod offer_suite;
mod operators;
mod proving;
mod recon_suite;
mod support;
mod threshold_suite;

use factorcheck_cli::{BenchRequest, BenchRunner, CliError};
use std::fmt::Write as _;

/// Names of the four suites, in report order: `offer_to_activation`, `threshold_round`, `log_append`,
/// `reconciliation`.
pub fn suite_names() -> [&'static str; 4] {
    [
        "offer_to_activation",
        "threshold_round",
        "log_append",
        "reconciliation",
    ]
}

const MILLIS: u64 = 1_000_000;

/// The NFR-11 budget of a suite in nanoseconds (50 ms, 20 ms, 5 ms, 10 s), `None` for an unknown suite.
pub fn budget_nanos(suite: &str) -> Option<u64> {
    match suite {
        "offer_to_activation" => Some(50 * MILLIS),
        "threshold_round" => Some(20 * MILLIS),
        "log_append" => Some(5 * MILLIS),
        "reconciliation" => Some(10_000 * MILLIS),
        _ => None,
    }
}

/// The 2x-slack limit of a budget (D-20), saturating at `u64::MAX`.
pub fn limit_nanos(budget: u64) -> u64 {
    budget.saturating_mul(2)
}

/// Nearest-rank percentile (`pct` in 1..=100) of unsorted nanosecond samples; `None` for no samples or a
/// percentile outside 1..=100. Integer arithmetic only (NFR-03).
pub fn percentile(samples: &[u64], pct: u32) -> Option<u64> {
    if samples.is_empty() || !(1..=100).contains(&pct) {
        return None;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let n = u64::try_from(sorted.len()).ok()?;
    let rank = (u64::from(pct) * n).div_ceil(100).max(1);
    sorted.get(usize::try_from(rank - 1).ok()?).copied()
}

/// `12_345_678` -> `"12.345678 ms"` (integer arithmetic, six decimals, never panics).
pub fn format_millis(nanos: u64) -> String {
    format!("{}.{:06} ms", nanos / MILLIS, nanos % MILLIS)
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
    if measured <= budget {
        Verdict::WithinBudget
    } else if measured <= limit_nanos(budget) {
        Verdict::WithinSlack
    } else {
        Verdict::Exceeded
    }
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
        judge(self.measured_nanos, self.budget_nanos)
    }
}

/// Report text: for each measurement its name, metric, exact result, budget, 2x limit, verdict, scale, includes,
/// excludes and breakdown; ends with a `result:` line (see the tests).
pub fn render_report(measurements: &[Measurement]) -> String {
    let mut out = String::new();
    for m in measurements {
        let word = match m.verdict() {
            Verdict::WithinBudget => "PASS",
            Verdict::WithinSlack => "SLACK",
            Verdict::Exceeded => "FAIL",
        };
        let _ = writeln!(
            out,
            "{} {} {} budget {} limit {} {}",
            m.name,
            m.metric,
            format_millis(m.measured_nanos),
            format_millis(m.budget_nanos),
            format_millis(limit_nanos(m.budget_nanos)),
            word
        );
        let _ = writeln!(out, "  scale: {} ({} samples)", m.scale, m.samples);
        let _ = writeln!(out, "  includes: {}", m.includes);
        let _ = writeln!(out, "  excludes: {}", m.excludes);
        for (label, value) in &m.breakdown {
            let _ = writeln!(out, "  {label}: {value}");
        }
    }
    let exceeded = measurements
        .iter()
        .filter(|m| m.verdict() == Verdict::Exceeded)
        .count();
    let slack = measurements
        .iter()
        .filter(|m| m.verdict() == Verdict::WithinSlack)
        .count();
    if exceeded > 0 {
        let _ = writeln!(
            out,
            "result: FAIL, {exceeded} of {} numbers above the 2x limit",
            measurements.len()
        );
    } else if slack > 0 {
        let _ = writeln!(
            out,
            "result: PASS, {slack} of {} numbers above budget but within the 2x limit",
            measurements.len()
        );
    } else {
        let _ = writeln!(
            out,
            "result: PASS, {} numbers within budget",
            measurements.len()
        );
    }
    out
}

/// 0 when no measurement is `Exceeded`, else 1.
pub fn exit_code(measurements: &[Measurement]) -> i32 {
    i32::from(
        measurements
            .iter()
            .any(|m| m.verdict() == Verdict::Exceeded),
    )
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
    /// Runs (one supplier each) the purchases are split over; the full case is one run (NFR-11: a reconciliation
    /// run over 100 000 purchases), the smoke case splits to exercise the summing.
    pub recon_suppliers: usize,
    /// Distinct customers behind the invoices.
    pub recon_customers: usize,
    /// Proofs verified one by one to price a single proof verification.
    pub proof_verify_samples: usize,
}

impl RunConfig {
    /// The NFR-11 sizes (10^6 leaves, 100 000 purchases, realistic spread).
    pub fn full() -> RunConfig {
        RunConfig {
            label: "full".to_string(),
            offer_samples: 200,
            round_samples: 300,
            log_prefill_leaves: 1_000_000,
            log_samples: 2_000,
            recon_purchases: 100_000,
            recon_factors: 3,
            recon_suppliers: 1,
            recon_customers: 50,
            proof_verify_samples: 10,
        }
    }

    /// Small sizes for tests; labelled `"tiny"`.
    pub fn tiny() -> RunConfig {
        RunConfig {
            label: "tiny".to_string(),
            offer_samples: 2,
            round_samples: 5,
            log_prefill_leaves: 1_000,
            log_samples: 20,
            recon_purchases: 200,
            recon_factors: 2,
            recon_suppliers: 2,
            recon_customers: 4,
            proof_verify_samples: 2,
        }
    }

    /// `None` or `"full"` -> `full()`, `"tiny"` -> `tiny()`, anything else `InvalidScale`.
    pub fn from_scale(scale: Option<&str>) -> Result<RunConfig, BenchError> {
        match scale {
            None | Some("full") => Ok(RunConfig::full()),
            Some("tiny") => Ok(RunConfig::tiny()),
            Some(other) => Err(BenchError::InvalidScale(other.to_string())),
        }
    }
}

/// Offer to activation through the composed node over HTTP (without zkTLS proving); p99 over `offer_samples`.
pub fn run_offer_to_activation(config: &RunConfig) -> Result<Measurement, BenchError> {
    offer_suite::run(config)
}

/// One threshold evaluation round against three real operators on loopback with DLEQ verification; p99.
pub fn run_threshold_round(config: &RunConfig) -> Result<Measurement, BenchError> {
    threshold_suite::run(config)
}

/// Append to the real tag log prefilled to `log_prefill_leaves`; p99 over `log_samples`.
pub fn run_log_append(config: &RunConfig) -> Result<Measurement, BenchError> {
    log_suite::run(config)
}

/// Reconciliation over `recon_purchases` in the simulated enclave with sealed inputs; total time, with the
/// per-proof verification and per-invoice tag derivation reported separately in `breakdown`.
pub fn run_reconciliation(config: &RunConfig) -> Result<Measurement, BenchError> {
    recon_suite::run(config)
}

/// Runs one suite by name, or all four in report order when `suite` is `None`.
pub fn run_suite(config: &RunConfig, suite: Option<&str>) -> Result<Vec<Measurement>, BenchError> {
    let names: Vec<&str> = match suite {
        None => suite_names().to_vec(),
        Some(name) => match suite_names().into_iter().find(|n| *n == name) {
            Some(known) => vec![known],
            None => return Err(BenchError::UnknownSuite(name.to_string())),
        },
    };
    names
        .into_iter()
        .map(|name| match name {
            "offer_to_activation" => run_offer_to_activation(config),
            "threshold_round" => run_threshold_round(config),
            "log_append" => run_log_append(config),
            _ => run_reconciliation(config),
        })
        .collect()
}

/// Report text and exit code of a run; a `BenchError` is rendered as text with exit code 2.
pub fn execute(config: &RunConfig, suite: Option<&str>) -> (String, i32) {
    match run_suite(config, suite) {
        Ok(measurements) => (render_report(&measurements), exit_code(&measurements)),
        Err(error) => (format!("error: {}\n", describe(&error)), 2),
    }
}

impl std::fmt::Display for BenchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&describe(self))
    }
}

fn describe(error: &BenchError) -> String {
    match error {
        BenchError::UnknownSuite(name) => format!(
            "unknown suite `{name}`; the suites are {}",
            suite_names().join(", ")
        ),
        BenchError::InvalidScale(name) => {
            format!("unknown scale `{name}`; FACTORCHECK_BENCH_SCALE is `full` or `tiny`")
        }
        BenchError::Setup(message) => format!("benchmark setup failed: {message}"),
    }
}

/// `Ok(report)` when no limit is exceeded; otherwise `Err(CliError)` with code `bench.limit_exceeded` and the
/// whole report as message.
pub fn finish(measurements: &[Measurement]) -> Result<String, CliError> {
    let report = render_report(measurements);
    if exit_code(measurements) == 0 {
        Ok(report)
    } else {
        Err(CliError {
            code: "bench.limit_exceeded".to_string(),
            message: report,
        })
    }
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
        let scale = std::env::var("FACTORCHECK_BENCH_SCALE").ok();
        Ok(SuiteRunner {
            config: RunConfig::from_scale(scale.as_deref())?,
        })
    }
}

impl BenchRunner for SuiteRunner {
    fn run(&self, request: &BenchRequest) -> Result<String, CliError> {
        match run_suite(&self.config, request.suite.as_deref()) {
            Ok(measurements) => finish(&measurements),
            Err(error) => Err(cli_error(&error)),
        }
    }
}

fn cli_error(error: &BenchError) -> CliError {
    let code = match error {
        BenchError::UnknownSuite(_) => "cli.unknown_suite",
        BenchError::InvalidScale(_) => "bench.invalid_scale",
        BenchError::Setup(_) => "bench.setup_failed",
    };
    CliError {
        code: code.to_string(),
        message: describe(error),
    }
}

/// Entry of the `factorcheck-bench` binary: args are `[--suite NAME]`, scale from `FACTORCHECK_BENCH_SCALE`.
/// Prints the report on stdout (errors on stderr) and returns the process exit code.
pub fn cli_main(args: Vec<String>) -> i32 {
    let mut suite: Option<String> = None;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        if arg == "--suite" {
            match iter.next() {
                Some(name) => suite = Some(name),
                None => return usage("--suite needs a suite name"),
            }
        } else if let Some(name) = arg.strip_prefix("--suite=") {
            suite = Some(name.to_string());
        } else {
            return usage(&format!("unexpected argument `{arg}`"));
        }
    }
    let scale = std::env::var("FACTORCHECK_BENCH_SCALE").ok();
    let config = match RunConfig::from_scale(scale.as_deref()) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("error: {}", describe(&error));
            return 2;
        }
    };
    let (text, code) = execute(&config, suite.as_deref());
    if code == 2 {
        eprint!("{text}");
    } else {
        print!("{text}");
    }
    code
}

fn usage(problem: &str) -> i32 {
    eprintln!("error: {problem}\nusage: factorcheck-bench [--suite NAME]");
    2
}
