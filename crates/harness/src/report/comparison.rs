//! Comparison report (FR-BL-04, FR-BL-06, S11): strategies A to D on identical scenario inputs, written to
//! `docs/report.md` and to one comparison golden per scenario.
//!
//! Every scenario is replayed once on the real node (strategy D) and once through each baseline model. The D block
//! and the timeline of a comparison golden are the replay's own, so they are byte for byte the M8 golden's (D-21).
//! Nothing here reads a clock or the environment, and all arithmetic is integer (NFR-03).

use super::{Report, StrategyReport};
use crate::runner::Harness;
use crate::scenario::Scenario;
use crate::strategies::b::Enumeration;
use crate::strategies::{a, b, c};
use std::fmt::Write;
use std::path::{Path, PathBuf};

/// The 13 golden scenarios of SRS 9.4, in order.
const GOLDEN_IDS: [&str; 13] = [
    "s01-clean-program",
    "s02-inflated-invoice",
    "s03-fabricated-invoice",
    "s04-double-sale",
    "s05-renumbered-double-sale",
    "s06-dilution-after-funding",
    "s07-diverted-collections",
    "s08-repayment-from-new-money",
    "s09-missing-paid-status",
    "s10-equivocating-operator",
    "s11-enumeration-attempt",
    "s12-tls13-portal-and-cxml",
    "s13-stale-evidence",
];

/// The supplementary long-horizon scenario, outside the 13 goldens.
const SUPPLEMENTARY_ID: &str = "x01-long-horizon-mixed-frauds";

const ENUMERATION_ID: &str = "s11-enumeration-attempt";

const STRATEGIES: [&str; 4] = [
    "A_spreadsheet",
    "B_salted_hash",
    "C_central_registry",
    "D_factorcheck",
];

/// What the comparison needs of one scenario.
struct Result {
    id: &'static str,
    /// Strategies A, B, C and D, with the timeline of the replay.
    report: Report,
    audits_inside: u64,
    audits_total: u64,
    invoices: u64,
    funded_invoices: u64,
    enumeration: Enumeration,
    /// `(attempted, evaluated)` of the first probe of the replay against the real operators.
    probe: (u64, u64),
}

/// The generated files: the report text and `(scenario id, canonical JSON)` per scenario.
pub struct Generated {
    pub report: String,
    pub goldens: Vec<(&'static str, String)>,
}

fn scenario_file(root: &Path, id: &str) -> PathBuf {
    let dir = root.join("testdata/scenarios");
    if id == SUPPLEMENTARY_ID {
        dir.join("supplementary").join(format!("{id}.yaml"))
    } else {
        dir.join(format!("{id}.yaml"))
    }
}

fn run_scenario(root: &Path, id: &'static str) -> std::result::Result<Result, String> {
    let path = scenario_file(root, id);
    let yaml = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let scenario = Scenario::from_yaml(&yaml).map_err(|e| format!("{id}: {e:?}"))?;
    let mut harness = Harness::new(&scenario).map_err(|e| format!("{id}: {e:?}"))?;
    let replay = harness.run().map_err(|e| format!("{id}: {e:?}"))?;
    let probe = harness
        .probe_results()
        .first()
        .map_or((0, 0), |p| (p.attempted, p.evaluated));
    let run_a = a::run(&scenario).map_err(|e| format!("{id}: strategy A: {e:?}"))?;
    let run_b = b::run(&scenario).map_err(|e| format!("{id}: strategy B: {e:?}"))?;
    let run_c = c::run(&scenario).map_err(|e| format!("{id}: strategy C: {e:?}"))?;
    let audits_inside = run_a
        .extras
        .audits
        .iter()
        .filter(|x| x.within_horizon)
        .count() as u64;
    let mut strategies = vec![run_a.report, run_b.report, run_c.report];
    strategies.extend(replay.strategies);
    Ok(Result {
        id,
        report: Report {
            scenario: replay.scenario,
            timeline: replay.timeline,
            strategies,
            notes: Vec::new(),
        },
        audits_inside,
        audits_total: run_a.extras.sample_size,
        invoices: scenario.invoices.len() as u64,
        funded_invoices: run_a.extras.funded_invoices,
        enumeration: run_b.extras.enumeration,
        probe,
    })
}

/// The cells of one strategy, summed over some scenarios.
#[derive(Default, Clone, Copy)]
struct Summary {
    /// `(detected, injected)` of F1 to F4.
    frauds: [(u64, u64); 4],
    before_funding: u64,
    at_reconciliation: u64,
    after_default: u64,
    undetected: u64,
    false_positives: u64,
    money_against_bad: i128,
    money_before_detection: i128,
}

impl Summary {
    fn add(&mut self, s: &StrategyReport) {
        for (sum, counts) in self.frauds.iter_mut().zip(s.frauds.iter()) {
            sum.0 += counts.detected;
            sum.1 += counts.injected;
        }
        for d in &s.detections {
            match d.point {
                "before_funding" => self.before_funding += 1,
                "at_reconciliation" => self.at_reconciliation += 1,
                "after_default" => self.after_default += 1,
                _ => self.undetected += 1,
            }
        }
        self.false_positives += s.false_positives;
        self.money_against_bad += s.money_against_bad_minor;
        self.money_before_detection += s.money_before_detection_minor;
    }

    fn detected(&self) -> u64 {
        self.frauds.iter().map(|f| f.0).sum()
    }

    fn injected(&self) -> u64 {
        self.frauds.iter().map(|f| f.1).sum()
    }
}

fn summarize(results: &[&Result], strategy: usize) -> Summary {
    let mut sum = Summary::default();
    for r in results {
        sum.add(&r.report.strategies[strategy]);
    }
    sum
}

fn row(cells: &[String]) -> String {
    format!("| {} |\n", cells.join(" | "))
}

fn separator(columns: usize) -> String {
    row(&vec!["---".to_string(); columns])
}

fn comparison_table(results: &[&Result]) -> String {
    let header = [
        "strategy",
        "F1 detected/injected",
        "F2 detected/injected",
        "F3 detected/injected",
        "F4 detected/injected",
        "detected before funding",
        "detected at reconciliation",
        "detected after default",
        "undetected",
        "false positives",
        "money advanced against bad invoices (minor)",
        "money advanced before detection (minor)",
    ]
    .map(String::from);
    let mut out = row(&header);
    out.push_str(&separator(header.len()));
    for (i, name) in STRATEGIES.iter().enumerate() {
        let s = summarize(results, i);
        let mut cells = vec![(*name).to_string()];
        cells.extend(s.frauds.iter().map(|(d, n)| format!("{d}/{n}")));
        cells.push(s.before_funding.to_string());
        cells.push(s.at_reconciliation.to_string());
        cells.push(s.after_default.to_string());
        cells.push(s.undetected.to_string());
        cells.push(s.false_positives.to_string());
        cells.push(s.money_against_bad.to_string());
        cells.push(s.money_before_detection.to_string());
        out.push_str(&row(&cells));
    }
    out
}

fn headlines(results: &[&Result]) -> String {
    let mut out = String::new();
    for (i, name) in STRATEGIES.iter().enumerate() {
        let s = summarize(results, i);
        let _ = writeln!(
            out,
            "- {name}: {} of {} injected frauds detected",
            s.detected(),
            s.injected()
        );
    }
    out
}

fn audit_line(results: &[&Result]) -> String {
    let inside: u64 = results.iter().map(|r| r.audits_inside).sum();
    let total: u64 = results.iter().map(|r| r.audits_total).sum();
    format!("A audits inside the run horizon: {inside} of {total}")
}

fn per_scenario_table(results: &[&Result]) -> String {
    let header = [
        "scenario",
        "strategy",
        "F1",
        "F2",
        "F3",
        "F4",
        "false positives",
        "money advanced against bad invoices (minor)",
        "money advanced before detection (minor)",
    ]
    .map(String::from);
    let mut out = row(&header);
    out.push_str(&separator(header.len()));
    for r in results {
        for s in &r.report.strategies {
            let mut cells = vec![r.id.to_string(), s.name.to_string()];
            cells.extend(
                s.frauds
                    .iter()
                    .map(|f| format!("{}/{}", f.detected, f.injected)),
            );
            cells.push(s.false_positives.to_string());
            cells.push(s.money_against_bad_minor.to_string());
            cells.push(s.money_before_detection_minor.to_string());
            out.push_str(&row(&cells));
        }
    }
    out
}

fn enumeration_table(r: &Result) -> String {
    let e = &r.enumeration;
    let header = [
        "strategy",
        "guesses attempted",
        "guesses evaluated",
        "keys recovered",
        "victim keys",
        "success (basis points)",
    ]
    .map(String::from);
    let mut out = row(&header);
    out.push_str(&separator(header.len()));
    out.push_str(&row(&[
        "B_salted_hash".to_string(),
        e.guesses.to_string(),
        e.candidates_tried.to_string(),
        e.recovered.to_string(),
        e.victims.to_string(),
        e.success_bp.to_string(),
    ]));
    out.push_str(&row(&[
        "D_factorcheck".to_string(),
        r.probe.0.to_string(),
        r.probe.1.to_string(),
        "0".to_string(),
        e.victims.to_string(),
        "0".to_string(),
    ]));
    out
}

/// `(before funding, at reconciliation)` detections of D for the frauds F3 and F4 over the results.
fn d_late_detections(results: &[&Result]) -> (u64, u64) {
    let mut before = 0;
    let mut at = 0;
    for r in results {
        for d in &r.report.strategies[3].detections {
            if d.fraud == "F3" || d.fraud == "F4" {
                match d.point {
                    "before_funding" => before += 1,
                    "at_reconciliation" => at += 1,
                    _ => {}
                }
            }
        }
    }
    (before, at)
}

const INTRO: &str = "This report compares four ways of stopping a supplier from financing the same invoice, or a false \
invoice, through factoring companies, on the same simulated cases. A factor advances money against an invoice a \
customer owes; the frauds tested are F1 (an inflated or invented invoice), F2 (the same invoice sold twice), F3 \
(the invoice is diluted after funding, for example by a credit note) and F4 (the customer's payment is diverted or \
used to repay an earlier advance). Every number below is generated from the scenario files by one command, \
`make report`, and a test fails when this file is out of date.";

const STRATEGY_LINES: &str = "- A_spreadsheet: Each factor keeps its own records and audits a small sample of funded invoices thirty days \
after funding, with no sharing between factors and no check against the customer before money moves.\n\
- B_salted_hash: Factors share one salt and register a salted hash of each invoice key in a common registry, which \
refuses a hash that is already there but never compares amounts or asks the customer.\n\
- C_central_registry: One central operator receives every invoice key, amount and factor identity in clear and \
refuses duplicate keys, but it only knows what the participants report and has no customer-side proof.\n\
- D_factorcheck: The full FactorCheck mechanism, in which threshold operators derive blinded tags so duplicates \
are caught without revealing invoices, customer-side evidence is verified before funding, and a sealed \
reconciliation compares advances with what the customer paid.\n";

fn method_section() -> String {
    "All four strategies read the identical scenario file: the same invoices, offers, timeline and injected \
frauds. Strategy D is a replay of that file on the real node composition; strategies A, B and C are \
deterministic models run on the same loaded scenario, defined in docs/decisions.md (D-21, and D-s6-l6a-1 to \
D-s6-l6a-21 for the baselines). Runs are deterministic: no clock, no randomness and no floating point is used, so \
two runs give byte-identical files.\n\n\
The scenarios were written to exercise the frauds, so the counts below show whether each mechanism can catch a \
given fraud, not how often frauds happen or how often each mechanism would catch them in the real-world. A \
fraud counts as detected at the first point where a strategy caught it: before funding, at reconciliation, or \
after default. Money is in minor units and summed as integers. The D part of every golden is unchanged from the \
M8 goldens (D-21); the four-strategy results are stored beside them in testdata/scenarios/comparison.\n\n\
Strategy A audits thirty days after funding (D-s6-l6a-4) and models a 5 percent sample rounded up \
(D-s6-l6a-2); the baselines get the benefit of the doubt where the decisions say so, for example B uses the \
same key normalization as D (D-s6-l6a-7) and A is credited with seeing F1, F3 and F4 in the audited invoice \
(D-s6-l6a-5).\n"
        .to_string()
}

fn horizon_section(goldens: &[&Result]) -> String {
    format!(
        "Strategy A audits a sampled invoice 30 days after its first funding (D-s6-l6a-4), and every golden \
scenario is shorter than 30 days. Inside the 13 goldens A_spreadsheet therefore cannot catch anything by audit, \
so its row above reflects the horizon of the scenarios and not only the strength of audits. The supplementary \
section below uses a longer scenario where an audit can happen.\n\n{}\n",
        audit_line(goldens)
    )
}

fn supplementary_section(x01: &Result) -> String {
    let all = [x01];
    let a = summarize(&all, 0);
    let d = summarize(&all, 3);
    let f3 = d.frauds[2];
    let mut out = format!(
        "The scenario {SUPPLEMENTARY_ID} is longer than the 30 day audit lag and has {} invoices carrying {} injected \
frauds of all four classes, the rest clean, so a field audit of strategy A can fall inside the run. It is not one of \
the 13 goldens, was written for this comparison, and is replayed once. The table has the same columns as the \
overall comparison.\n\n",
        x01.invoices,
        d.injected()
    );
    out.push_str(&comparison_table(&all));
    out.push('\n');
    out.push_str(&headlines(&all));
    let _ = write!(out, "\n{}\n\n", audit_line(&all));
    let _ = writeln!(
        out,
        "A funded {} invoices here and audits a sample of {}, so it detected {} of {} injected frauds: an audit only \
finds a fraud when a sampled invoice carries one.",
        x01.funded_invoices,
        x01.audits_total,
        a.detected(),
        a.injected()
    );
    if f3.0 < f3.1 {
        let _ = writeln!(
            out,
            "\nFactorCheck detected {} of {} F3 frauds here: the over-advance check is made per customer in aggregate, \
so a dilution that leaves the customer's total within the advance limit is not seen. The result is included \
although it is unflattering for D.",
            f3.0, f3.1
        );
    } else {
        let _ = writeln!(
            out,
            "\nFactorCheck detected all {} injected F3 frauds here.",
            f3.1
        );
    }
    out
}

fn limits_section(goldens: &[&Result]) -> String {
    let (before, at) = d_late_detections(goldens);
    format!(
        "- F3 and F4 are caught only at reconciliation, after money was advanced: over the 13 goldens D detected \
{at} of them at reconciliation and {before} before funding, so for those frauds FactorCheck limits the loss and \
raises the alarm but does not prevent the first advance.\n\
- FactorCheck depends on evidence sources: the customer-side check is only as good as the portal or cXML record \
it reads, and a stale or missing record (scenarios S09 and S13) is a case it must handle, not one it removes.\n\
- Everything here is simulated: the enclave is simulated, the notary and portals are local mocks, state is \
in-memory, and the operators run in one process on one machine, so network faults, real attestation and \
persistence are not tested by this report.\n\
- The scenarios are few and were written by the authors of the mechanism, so they can miss frauds nobody \
thought of.\n\
- Scale is a separate result: the reconciliation benchmark of NFR-11, over a large number of purchases, misses \
its time budget by a wide margin. See docs/bench.md for the measured numbers; they are not repeated here \
because this report's tests cannot check them.\n"
    )
}

fn render(results: &[Result]) -> String {
    let goldens: Vec<&Result> = results
        .iter()
        .filter(|r| r.id != SUPPLEMENTARY_ID)
        .collect();
    let x01 = results
        .iter()
        .find(|r| r.id == SUPPLEMENTARY_ID)
        .map_or(&results[0], |r| r);
    let s11 = results
        .iter()
        .find(|r| r.id == ENUMERATION_ID)
        .map_or(&results[0], |r| r);
    let mut out = String::from("# FactorCheck comparison report\n\n");
    let _ = write!(
        out,
        "{INTRO}\n\n## The four strategies\n\n{STRATEGY_LINES}\n"
    );
    let _ = write!(out, "## Method and assumptions\n\n{}\n", method_section());
    let _ = write!(
        out,
        "## Overall comparison\n\nSummed over the 13 golden scenarios; F cells are detected/injected.\n\n{}\n{}\n",
        comparison_table(&goldens),
        headlines(&goldens)
    );
    let _ = write!(out, "## Audit horizon\n\n{}\n", horizon_section(&goldens));
    let _ = write!(
        out,
        "## Per-scenario results\n\n{}\n",
        per_scenario_table(&goldens)
    );
    let e = &s11.enumeration;
    let _ = write!(
        out,
        "## Scenario 11: enumeration attempt\n\nIn scenario 11 a factor tries to learn other factors' invoice keys by \
guessing. Against the salted-hash registry (B) the guesses are checked offline against the registry; against \
FactorCheck (D) every guess has to be evaluated by the operators, which refuse beyond a quota. B recovered {} of \
{} victim keys; D recovered none.\n\n{}\n",
        e.recovered,
        e.victims,
        enumeration_table(s11)
    );
    let _ = write!(
        out,
        "## Supplementary: long horizon\n\n{}\n",
        supplementary_section(x01)
    );
    let _ = write!(
        out,
        "## Where FactorCheck does not do better\n\n{}",
        limits_section(&goldens)
    );
    out
}

/// Replays every scenario once and renders the report and the goldens.
pub fn generate(root: &Path) -> std::result::Result<Generated, String> {
    let mut results = Vec::new();
    for id in GOLDEN_IDS.iter().copied().chain([SUPPLEMENTARY_ID]) {
        results.push(run_scenario(root, id)?);
    }
    let report = render(&results);
    let goldens = results.iter().map(|r| (r.id, r.report.to_json())).collect();
    Ok(Generated { report, goldens })
}

struct Options {
    root: PathBuf,
    report: Option<PathBuf>,
    goldens: Option<PathBuf>,
}

fn parse(args: &[String]) -> std::result::Result<Options, String> {
    let mut root = None;
    let mut report = None;
    let mut goldens = None;
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--root" => root = Some(PathBuf::from(value)),
            "--report" => report = Some(PathBuf::from(value)),
            "--goldens" => goldens = Some(PathBuf::from(value)),
            other => return Err(format!("unknown option {other}")),
        }
    }
    Ok(Options {
        root: root.ok_or("--root is required")?,
        report,
        goldens,
    })
}

fn targets(o: &Options, generated: &Generated) -> Vec<(PathBuf, String)> {
    let report = o
        .report
        .clone()
        .unwrap_or_else(|| o.root.join("docs/report.md"));
    let dir = o
        .goldens
        .clone()
        .unwrap_or_else(|| o.root.join("testdata/scenarios/comparison"));
    let mut files = vec![(report, generated.report.clone())];
    for (id, json) in &generated.goldens {
        files.push((dir.join(format!("{id}.report.json")), json.clone()));
    }
    files
}

fn write_all(files: &[(PathBuf, String)]) -> std::result::Result<(), String> {
    for (path, text) in files {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

fn check_all(files: &[(PathBuf, String)]) -> std::result::Result<(), String> {
    let stale: Vec<String> = files
        .iter()
        .filter(|(path, text)| std::fs::read(path).map_or(true, |disk| disk != text.as_bytes()))
        .map(|(path, _)| path.display().to_string())
        .collect();
    if stale.is_empty() {
        Ok(())
    } else {
        Err(format!("stale: {} (run `make report`)", stale.join(", ")))
    }
}

/// `write` or `check` with `--root`, `--report`, `--goldens`; exit code 0, 1 on failure or a stale file, 2 on bad
/// arguments.
pub fn run(args: &[String]) -> u8 {
    let Some((sub, rest)) = args.split_first() else {
        eprintln!("usage: comparison-report write|check --root <repo> [--report <file>] [--goldens <dir>]");
        return 2;
    };
    if sub != "write" && sub != "check" {
        eprintln!("usage: comparison-report write|check --root <repo> [--report <file>] [--goldens <dir>]");
        return 2;
    }
    let options = match parse(rest) {
        Ok(o) => o,
        Err(message) => {
            eprintln!("comparison-report: {message}");
            return 2;
        }
    };
    let outcome = generate(&options.root).and_then(|generated| {
        let files = targets(&options, &generated);
        if sub == "write" {
            write_all(&files)
        } else {
            check_all(&files)
        }
    });
    match outcome {
        Ok(()) => 0,
        Err(message) => {
            eprintln!("comparison-report: {message}");
            1
        }
    }
}
