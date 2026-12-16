//! Shared helpers: expected values, markdown table parsing.

use crate::report::{Report, StrategyReport};
use crate::runner::{Harness, I8Fact, ProbeResult};
use crate::scenario::Scenario;
use crate::strategies::{a, b, c};
use regex::Regex;
use serde_json::Value;
use std::path::PathBuf;
use std::sync::OnceLock;

pub const GOLDEN_IDS: [&str; 13] = [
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

/// The supplementary long-horizon scenario (outside the 13 goldens).
pub const SUPP_ID: &str = "x01-long-horizon-mixed-frauds";

pub const STRATEGIES: [&str; 4] = [
    "A_spreadsheet",
    "B_salted_hash",
    "C_central_registry",
    "D_factorcheck",
];

pub const OVERALL_HEADER: [&str; 12] = [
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
];

pub const PER_SCENARIO_HEADER: [&str; 9] = [
    "scenario",
    "strategy",
    "F1",
    "F2",
    "F3",
    "F4",
    "false positives",
    "money advanced against bad invoices (minor)",
    "money advanced before detection (minor)",
];

pub fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

pub fn scenario_path(id: &str) -> PathBuf {
    let dir = root().join("testdata/scenarios");
    if id == SUPP_ID {
        dir.join("supplementary").join(format!("{id}.yaml"))
    } else {
        dir.join(format!("{id}.yaml"))
    }
}

pub fn load(id: &str) -> Scenario {
    let path = scenario_path(id);
    let yaml = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    Scenario::from_yaml(&yaml).unwrap_or_else(|e| panic!("{id} loads: {e:?}"))
}

pub fn all_ids() -> Vec<&'static str> {
    let mut ids = GOLDEN_IDS.to_vec();
    ids.push(SUPP_ID);
    ids
}

pub fn comparison_golden_path(id: &str) -> PathBuf {
    root()
        .join("testdata/scenarios/comparison")
        .join(format!("{id}.report.json"))
}

/// The text and the parsed value of the comparison golden of `id`.
pub fn comparison_golden(id: &str) -> (String, Value) {
    let path = comparison_golden_path(id);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("comparison golden {}: {e}", path.display()));
    let value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{id} golden json: {e}"));
    (text, value)
}

pub fn m8_golden(id: &str) -> Value {
    let path = root()
        .join("testdata/scenarios/golden")
        .join(format!("{id}.report.json"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).expect("m8 golden json")
}

/// One strategy block as a JSON value, through the report's own serialiser.
pub fn strategy_value(strategy: &StrategyReport, scenario: &str) -> Value {
    let report = Report {
        scenario: scenario.to_string(),
        timeline: Vec::new(),
        strategies: vec![strategy.clone()],
        notes: Vec::new(),
    };
    let value: Value = serde_json::from_str(&report.to_json()).expect("report json");
    value["strategies"][0].clone()
}

/// Strategies A, B and C as JSON values, from running the strategy functions on the scenario.
pub fn abc_values(id: &str) -> Vec<Value> {
    let s = load(id);
    vec![
        strategy_value(&a::run(&s).expect("A runs").report, id),
        strategy_value(&b::run(&s).expect("B runs").report, id),
        strategy_value(&c::run(&s).expect("C runs").report, id),
    ]
}

/// One replay of the supplementary scenario on the real node: the report, the per-run I8 facts (new API, lane
/// L6d: `Harness::i8_facts`) and the alert kinds of D, cached for the whole test run.
pub struct SuppRun {
    pub report: Report,
    pub i8: Vec<I8Fact>,
}

pub fn supp_run() -> &'static SuppRun {
    static REPLAY: OnceLock<SuppRun> = OnceLock::new();
    REPLAY.get_or_init(|| {
        let scenario = load(SUPP_ID);
        let mut harness = Harness::new(&scenario).expect("world builds");
        let report = harness.run().expect("the supplementary scenario replays");
        SuppRun {
            report,
            i8: harness.i8_facts().to_vec(),
        }
    })
}

/// One replay of the supplementary scenario on the real node, cached for the whole test run.
pub fn supp_replay() -> &'static Report {
    &supp_run().report
}

/// The probe of scenario 11 against the real operators, from ONE replay shared by every test of the run.
pub fn s11_probe() -> &'static ProbeResult {
    static PROBE: OnceLock<ProbeResult> = OnceLock::new();
    PROBE.get_or_init(|| {
        let scenario = load("s11-enumeration-attempt");
        let mut harness = Harness::new(&scenario).expect("world builds");
        harness.run().expect("scenario 11 replays");
        let results = harness.probe_results();
        assert_eq!(results.len(), 1, "one probe entry");
        results[0].clone()
    })
}

pub fn supp_d_value() -> Value {
    let value: Value = serde_json::from_str(&supp_replay().to_json()).expect("report json");
    value["strategies"][0].clone()
}

/// Independent expectation for one scenario: A, B, C computed, D from the M8 golden (or the replay).
pub fn expected_strategies(id: &str) -> Vec<Value> {
    let mut all = abc_values(id);
    if id == SUPP_ID {
        all.push(supp_d_value());
    } else {
        all.push(m8_golden(id)["strategies"][0].clone());
    }
    all
}

/// What the report states about one strategy of one scenario, or summed over scenarios.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Summary {
    /// `(detected, injected)` of F1 to F4.
    pub frauds: [(u64, u64); 4],
    pub before_funding: u64,
    pub at_reconciliation: u64,
    pub after_default: u64,
    pub undetected: u64,
    pub false_positives: u64,
    pub money_against_bad: i128,
    pub money_before_detection: i128,
}

impl Summary {
    pub fn of(strategy: &Value) -> Summary {
        let mut s = Summary::default();
        for (i, name) in ["F1", "F2", "F3", "F4"].iter().enumerate() {
            s.frauds[i] = (
                strategy["frauds"][name]["detected"]
                    .as_u64()
                    .expect("detected"),
                strategy["frauds"][name]["injected"]
                    .as_u64()
                    .expect("injected"),
            );
        }
        for d in strategy["detections"].as_array().expect("detections") {
            match d["point"].as_str().expect("point") {
                "before_funding" => s.before_funding += 1,
                "at_reconciliation" => s.at_reconciliation += 1,
                "after_default" => s.after_default += 1,
                "undetected" => s.undetected += 1,
                other => panic!("unknown detection point {other}"),
            }
        }
        s.false_positives = strategy["false_positives"].as_u64().expect("fp");
        s.money_against_bad = strategy["money_advanced_against_bad_invoices_minor"]
            .as_str()
            .expect("money")
            .parse()
            .expect("money integer");
        s.money_before_detection = strategy["money_advanced_before_detection_minor"]
            .as_str()
            .expect("money")
            .parse()
            .expect("money integer");
        s
    }

    pub fn add(&mut self, other: &Summary) {
        for i in 0..4 {
            self.frauds[i].0 += other.frauds[i].0;
            self.frauds[i].1 += other.frauds[i].1;
        }
        self.before_funding += other.before_funding;
        self.at_reconciliation += other.at_reconciliation;
        self.after_default += other.after_default;
        self.undetected += other.undetected;
        self.false_positives += other.false_positives;
        self.money_against_bad += other.money_against_bad;
        self.money_before_detection += other.money_before_detection;
    }

    pub fn detected(&self) -> u64 {
        self.frauds.iter().map(|f| f.0).sum()
    }

    pub fn injected(&self) -> u64 {
        self.frauds.iter().map(|f| f.1).sum()
    }

    /// The cells of the overall table row (after the strategy name).
    pub fn overall_cells(&self) -> Vec<String> {
        let mut cells: Vec<String> = self
            .frauds
            .iter()
            .map(|(d, i)| format!("{d}/{i}"))
            .collect();
        cells.push(self.before_funding.to_string());
        cells.push(self.at_reconciliation.to_string());
        cells.push(self.after_default.to_string());
        cells.push(self.undetected.to_string());
        cells.push(self.false_positives.to_string());
        cells.push(self.money_against_bad.to_string());
        cells.push(self.money_before_detection.to_string());
        cells
    }
}

pub fn report_path() -> PathBuf {
    root().join("docs/report.md")
}

pub fn report_md() -> String {
    let path = report_path();
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The lines of the `## <heading>` section (without the heading line), up to the next `## ` heading.
pub fn section(md: &str, heading: &str) -> Vec<String> {
    let wanted = format!("## {heading}");
    let mut lines = md.lines();
    let found = lines.by_ref().any(|l| l.trim_end() == wanted);
    assert!(found, "docs/report.md has no `{wanted}` heading");
    lines
        .take_while(|l| !l.starts_with("## "))
        .map(str::to_string)
        .collect()
}

/// The `## ` headings in order of appearance.
pub fn headings(md: &str) -> Vec<String> {
    md.lines()
        .filter(|l| l.starts_with("## "))
        .map(|l| l[3..].trim_end().to_string())
        .collect()
}

/// A markdown table: header cells and body rows.
#[derive(Debug)]
pub struct Table {
    pub header: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

fn cells(line: &str) -> Vec<String> {
    line.trim()
        .trim_start_matches('|')
        .trim_end_matches('|')
        .split('|')
        .map(|c| c.trim().to_string())
        .collect()
}

/// All tables in the lines (a table is a run of lines starting with `|`; the second line is the separator).
pub fn tables(lines: &[String]) -> Vec<Table> {
    let mut out = Vec::new();
    let mut run: Vec<&String> = Vec::new();
    let mut flush = |run: &mut Vec<&String>| {
        if run.len() >= 2 {
            let sep = cells(run[1]);
            assert!(
                sep.iter()
                    .all(|c| !c.is_empty() && c.chars().all(|ch| ch == '-' || ch == ':')),
                "second line of a table is a separator"
            );
            out.push(Table {
                header: cells(run[0]),
                rows: run[2..].iter().map(|l| cells(l)).collect(),
            });
        }
        run.clear();
    };
    for line in lines {
        if line.trim_start().starts_with('|') {
            run.push(line);
        } else {
            flush(&mut run);
        }
    }
    flush(&mut run);
    out
}

pub fn single_table(lines: &[String], what: &str) -> Table {
    let mut all = tables(lines);
    assert_eq!(
        all.len(),
        1,
        "{what}: exactly one table, found {}",
        all.len()
    );
    all.remove(0)
}

pub fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

/// First capture group of the first line matching `pattern` in the lines.
pub fn capture(lines: &[String], pattern: &str) -> Option<Vec<String>> {
    let re = Regex::new(pattern).expect("pattern");
    lines.iter().find_map(|l| {
        re.captures(l).map(|c| {
            c.iter()
                .skip(1)
                .map(|m| m.map(|m| m.as_str().to_string()).unwrap_or_default())
                .collect()
        })
    })
}

/// `(k, n)` of the line `A audits inside the run horizon: K of N` computed from strategy A's extras.
pub fn expected_audits(ids: &[&str]) -> (u64, u64) {
    let mut inside = 0;
    let mut total = 0;
    for id in ids {
        let run = a::run(&load(id)).expect("A runs");
        total += run.extras.sample_size;
        inside += run
            .extras
            .audits
            .iter()
            .filter(|x| x.within_horizon)
            .count() as u64;
    }
    (inside, total)
}
