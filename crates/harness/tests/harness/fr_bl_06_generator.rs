//! FR-BL-06: one command generates `docs/report.md` and the comparison goldens from identical inputs; two runs
//! are byte-identical; a stale report or golden fails the check.
//!
//! Command contract (the `comparison-report` binary of this crate, declared in Cargo.toml; `make report` runs
//! `write`, `make report-check` runs `check`):
//!   comparison-report write --root <repo root> [--report <file>] [--goldens <dir>]
//!   comparison-report check --root <repo root> [--report <file>] [--goldens <dir>]
//! Defaults: `<root>/docs/report.md` and `<root>/testdata/scenarios/comparison`. `write` replays the 13 golden
//! scenarios and the supplementary one (each once) and writes both outputs; `check` regenerates in memory and
//! exits 0 when the files on disk are byte-identical, else non-zero naming the stale file.

use crate::common::{canonical, schema, validate};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;

const IDS: [&str; 14] = [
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
    "x01-long-horizon-mixed-frauds",
];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("factorcheck-l6b-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

fn exe() -> &'static str {
    option_env!("CARGO_BIN_EXE_comparison-report").unwrap_or_else(|| {
        panic!("the `comparison-report` binary is not declared in crates/harness/Cargo.toml")
    })
}

fn invoke(sub: &str, report: &Path, goldens: &Path) -> Output {
    Command::new(exe())
        .arg(sub)
        .arg("--root")
        .arg(root())
        .arg("--report")
        .arg(report)
        .arg("--goldens")
        .arg(goldens)
        .output()
        .expect("spawn comparison-report")
}

struct Generated {
    report: String,
    goldens: Vec<(String, String)>,
}

fn read_generated(report: &Path, goldens: &Path) -> Generated {
    Generated {
        report: std::fs::read_to_string(report).expect("generated report"),
        goldens: IDS
            .iter()
            .map(|id| {
                let p = goldens.join(format!("{id}.report.json"));
                (
                    id.to_string(),
                    std::fs::read_to_string(&p)
                        .unwrap_or_else(|e| panic!("generated golden {}: {e}", p.display())),
                )
            })
            .collect(),
    }
}

/// Two `write` runs into two scratch locations, done once for the whole test binary.
fn two_runs() -> &'static (Generated, Generated) {
    static RUNS: OnceLock<(Generated, Generated)> = OnceLock::new();
    RUNS.get_or_init(|| {
        let mut out = Vec::new();
        for name in ["one", "two"] {
            let dir = scratch(name);
            let report = dir.join("report.md");
            let goldens = dir.join("goldens");
            let result = invoke("write", &report, &goldens);
            assert!(
                result.status.success(),
                "write failed: {}",
                String::from_utf8_lossy(&result.stderr)
            );
            out.push(read_generated(&report, &goldens));
        }
        let second = out.pop().expect("two");
        let first = out.pop().expect("one");
        (first, second)
    })
}

#[test]
fn fr_bl_06_write_produces_the_report_and_one_golden_per_scenario() {
    let (first, _) = two_runs();
    assert!(first
        .report
        .starts_with("# FactorCheck comparison report\n"));
    assert_eq!(first.goldens.len(), 14);
}

#[test]
fn fr_bl_06_two_generator_runs_are_byte_identical() {
    let (first, second) = two_runs();
    assert_eq!(
        first.report.as_bytes(),
        second.report.as_bytes(),
        "report differs between runs"
    );
    for ((id, a), (_, b)) in first.goldens.iter().zip(&second.goldens) {
        assert_eq!(
            a.as_bytes(),
            b.as_bytes(),
            "{id}: golden differs between runs"
        );
    }
}

#[test]
fn fr_bl_06_the_committed_report_equals_a_fresh_generation() {
    let (fresh, _) = two_runs();
    let committed = std::fs::read_to_string(root().join("docs/report.md")).expect("docs/report.md");
    assert_eq!(
        committed, fresh.report,
        "docs/report.md is stale: run `make report`"
    );
}

#[test]
fn fr_bl_06_the_committed_comparison_goldens_equal_a_fresh_generation() {
    let (fresh, _) = two_runs();
    for (id, text) in &fresh.goldens {
        let path = root()
            .join("testdata/scenarios/comparison")
            .join(format!("{id}.report.json"));
        let committed =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert_eq!(
            &committed, text,
            "{id}: comparison golden is stale: run `make report`"
        );
    }
}

#[test]
fn fr_bl_06_check_passes_on_the_committed_files() {
    let result = Command::new(exe())
        .arg("check")
        .arg("--root")
        .arg(root())
        .output()
        .expect("spawn");
    assert!(
        result.status.success(),
        "check failed: {}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn fr_bl_06_a_stale_report_makes_check_fail() {
    let dir = scratch("stale-report");
    let report = dir.join("report.md");
    let mut text = std::fs::read_to_string(root().join("docs/report.md")).expect("report");
    text.push_str("one more line\n");
    std::fs::write(&report, text).expect("write stale");
    let goldens = root().join("testdata/scenarios/comparison");
    let result = invoke("check", &report, &goldens);
    assert!(
        !result.status.success(),
        "a stale report must fail the check"
    );
    let said = String::from_utf8_lossy(&result.stderr).to_lowercase()
        + &String::from_utf8_lossy(&result.stdout).to_lowercase();
    assert!(
        said.contains("stale"),
        "the message says the file is stale: {said}"
    );
}

#[test]
fn fr_bl_06_a_stale_comparison_golden_makes_check_fail() {
    let dir = scratch("stale-golden");
    let goldens = dir.join("goldens");
    std::fs::create_dir_all(&goldens).expect("dir");
    let src = root().join("testdata/scenarios/comparison");
    for id in IDS {
        let name = format!("{id}.report.json");
        let mut text = std::fs::read_to_string(src.join(&name)).expect("golden");
        if id == "s04-double-sale" {
            text = text.replacen("\"false_positives\":0", "\"false_positives\":9", 1);
        }
        std::fs::write(goldens.join(&name), text).expect("copy");
    }
    let result = invoke("check", &root().join("docs/report.md"), &goldens);
    assert!(
        !result.status.success(),
        "a stale golden must fail the check"
    );
}

#[test]
fn fr_bl_06_comparison_goldens_validate_against_the_frozen_report_schema_and_are_canonical() {
    let report_schema = schema("report.schema.json");
    for id in IDS {
        let path = root()
            .join("testdata/scenarios/comparison")
            .join(format!("{id}.report.json"));
        let text =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let value: Value = serde_json::from_str(&text).expect("json");
        validate(&report_schema, &report_schema, &value)
            .unwrap_or_else(|e| panic!("{id}: report schema: {e}"));
        assert_eq!(text, canonical(&value), "{id}: canonical JSON");
    }
}

#[test]
fn fr_bl_06_makefile_has_report_and_report_check_targets_that_run_the_generator() {
    let makefile = std::fs::read_to_string(root().join("Makefile")).expect("Makefile");
    for (target, sub) in [("report", "write"), ("report-check", "check")] {
        let head = format!("\n{target}:");
        let start = makefile
            .find(&head)
            .unwrap_or_else(|| panic!("Makefile target `{target}`"));
        let body: String = makefile[start + head.len()..]
            .lines()
            .take_while(|l| {
                l.is_empty() || l.starts_with('\t') || l.starts_with(' ') || l.starts_with('#')
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            body.contains("comparison-report"),
            "`{target}` runs comparison-report"
        );
        assert!(body.contains(sub), "`{target}` uses the `{sub}` subcommand");
    }
    assert!(
        makefile
            .lines()
            .any(|l| l.starts_with(".PHONY:") && l.contains("report")),
        "report targets are phony"
    );
}

#[test]
fn fr_bl_06_report_code_uses_no_floating_point_nfr_03() {
    let re = regex::Regex::new(r"\b(f32|f64)\b").expect("re");
    let src = root().join("crates/harness/src");
    let mut stack = vec![src];
    let mut offenders = Vec::new();
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("dir").flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).expect("source");
                if re.is_match(&text) {
                    offenders.push(path.display().to_string());
                }
            }
        }
    }
    assert!(offenders.is_empty(), "floating point in: {offenders:?}");
}
