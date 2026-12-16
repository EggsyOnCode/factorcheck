//! S11: the enumeration attempt. Scenario 11 gets its baseline columns; the measured enumeration success of the
//! salted-hash registry (B) is stated against the measured recovery of the FactorCheck probe (D, L6d: the same
//! candidate list in the same order, tags derived through the real operators, looked up in the real tag log).

use super::common::*;
use crate::strategies::b;

const S11: &str = "s11-enumeration-attempt";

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
fn s11_d_row_is_the_measured_probe_of_the_operators() {
    let p = s11_probe();
    assert_eq!(p.attempted, 10_000);
    assert!(p.evaluated < p.attempted, "the quota refused guesses");
    let e = b::run(&load(S11)).expect("B runs").extras.enumeration;
    assert_eq!(p.victims, e.victims, "same victims as B (D-s6-l6a-10)");
    // Recovered is what the evaluated prefix of the shared list reaches, not a literal.
    let reached = e
        .victim_positions
        .iter()
        .filter(|pos| **pos <= p.evaluated)
        .count() as u64;
    assert_eq!(p.recovered, reached);
    let table = single_table(
        &section(&report_md(), "Scenario 11: enumeration attempt"),
        "scenario 11",
    );
    assert_eq!(
        table.rows[1],
        vec![
            "D_factorcheck".to_string(),
            p.attempted.to_string(),
            p.evaluated.to_string(),
            p.recovered.to_string(),
            p.victims.to_string(),
            p.success_bp.to_string(),
        ]
    );
}

#[test]
fn s11_the_probe_of_scenario_11_does_not_reach_the_victim_within_the_quota() {
    // Reported as measured: the victim key is at position 5051 of the shared list and the operators evaluated
    // the first 1000 guesses only, so D recovers 0 of 1 here, by measurement and not by construction.
    let p = s11_probe();
    assert_eq!((p.attempted, p.evaluated), (10_000, 1000));
    assert_eq!((p.recovered, p.victims, p.success_bp), (0, 1, 0));
}

#[test]
fn s11_the_factorcheck_block_of_scenario_11_is_unchanged_from_the_m8_golden() {
    let (_, v) = comparison_golden(S11);
    assert_eq!(
        serde_json::to_string(&v["strategies"][3]).expect("json"),
        serde_json::to_string(&m8_golden(S11)["strategies"][0]).expect("json")
    );
}
