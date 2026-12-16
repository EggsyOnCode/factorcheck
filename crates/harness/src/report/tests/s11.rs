//! S11: the enumeration attempt. Scenario 11 gets its baseline columns; the measured enumeration success of the
//! salted-hash registry (B) is stated against zero for FactorCheck (D).

use super::common::*;
use crate::runner::Harness;
use crate::strategies::b;
use std::sync::OnceLock;

const S11: &str = "s11-enumeration-attempt";

/// `(attempted, evaluated)` of the probe of scenario 11 against the real operators, from one replay.
fn d_probe() -> (u64, u64) {
    static PROBE: OnceLock<(u64, u64)> = OnceLock::new();
    *PROBE.get_or_init(|| {
        let scenario = load(S11);
        let mut harness = Harness::new(&scenario).expect("world builds");
        harness.run().expect("scenario 11 replays");
        let results = harness.probe_results();
        assert_eq!(results.len(), 1, "one probe entry");
        (results[0].attempted, results[0].evaluated)
    })
}

#[test]
fn s11_comparison_golden_has_baseline_columns_with_identical_inputs() {
    let (_, v) = comparison_golden(S11);
    let names: Vec<&str> = v["strategies"]
        .as_array()
        .expect("strategies")
        .iter()
        .map(|s| s["strategy"].as_str().expect("name"))
        .collect();
    assert_eq!(names, STRATEGIES.to_vec());
    // The legitimate registration by factor A is in every strategy's view; no fraud is injected.
    for s in v["strategies"].as_array().expect("strategies") {
        assert_eq!(Summary::of(s).injected(), 0);
        assert_eq!(Summary::of(s).false_positives, 0);
    }
}

#[test]
fn s11_report_has_one_enumeration_table_with_b_against_d() {
    let lines = section(&report_md(), "Scenario 11: enumeration attempt");
    let table = single_table(&lines, "scenario 11");
    assert_eq!(
        table.header,
        strings(&[
            "strategy",
            "guesses attempted",
            "guesses evaluated",
            "keys recovered",
            "victim keys",
            "success (basis points)",
        ])
    );
    let names: Vec<&str> = table.rows.iter().map(|r| r[0].as_str()).collect();
    assert_eq!(names, vec!["B_salted_hash", "D_factorcheck"]);
}

#[test]
fn s11_b_row_is_the_measured_enumeration_of_the_strategy_run() {
    let e = b::run(&load(S11)).expect("B runs").extras.enumeration;
    let table = single_table(
        &section(&report_md(), "Scenario 11: enumeration attempt"),
        "scenario 11",
    );
    assert_eq!(
        table.rows[0],
        vec![
            "B_salted_hash".to_string(),
            e.guesses.to_string(),
            e.candidates_tried.to_string(),
            e.recovered.to_string(),
            e.victims.to_string(),
            e.success_bp.to_string(),
        ]
    );
    assert!(
        e.success_bp > 0,
        "the offline attack on the plain salted hash succeeds"
    );
    assert!(e.recovered >= 1);
}

#[test]
fn s11_d_row_recovers_nothing_and_the_operators_evaluated_only_their_quota() {
    let (attempted, evaluated) = d_probe();
    assert_eq!(attempted, 10_000);
    assert!(evaluated < attempted, "the quota refused guesses");
    let victims = b::run(&load(S11))
        .expect("B runs")
        .extras
        .enumeration
        .victims;
    let table = single_table(
        &section(&report_md(), "Scenario 11: enumeration attempt"),
        "scenario 11",
    );
    assert_eq!(
        table.rows[1],
        vec![
            "D_factorcheck".to_string(),
            attempted.to_string(),
            evaluated.to_string(),
            "0".to_string(),
            victims.to_string(),
            "0".to_string(),
        ]
    );
}

#[test]
fn s11_the_factorcheck_block_of_scenario_11_is_unchanged_from_the_m8_golden() {
    let (_, v) = comparison_golden(S11);
    assert_eq!(
        serde_json::to_string(&v["strategies"][3]).expect("json"),
        serde_json::to_string(&m8_golden(S11)["strategies"][0]).expect("json")
    );
}
