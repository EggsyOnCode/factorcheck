//! FR-SCN-03 on the real node: F3 and F4 are detected from real reconciliation output (OverAdvanceDetected,
//! RemittanceBreakDetected, EarlyRepaymentFlag) and reported with their detection point (D-s4-l4wire-1).

use crate::common::*;
use factorcheck_harness::{run_yaml, Report};
use serde_json::Value;

fn run(name: &str) -> (Report, Value) {
    let report = run_yaml(&scenario_yaml(name)).unwrap_or_else(|e| panic!("{name}: {e:?}"));
    let v = report_value(&report);
    (report, v)
}

fn alert_kinds(d: &Value) -> Vec<String> {
    d["alerts"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|x| x["kind"].as_str().expect("kind").to_string())
                .collect()
        })
        .unwrap_or_default()
}

fn detection<'a>(d: &'a Value, fraud: &str) -> Vec<&'a Value> {
    d["detections"]
        .as_array()
        .expect("detections")
        .iter()
        .filter(|x| x["fraud"] == fraud)
        .collect()
}

#[test]
fn fr_scn_03_wire_f4_diverted_collections_raise_remittance_break_at_reconciliation() {
    let (report, v) = run("w01-f4-divert");
    let d = strategy(&v, "D_factorcheck");
    assert_eq!(d["frauds"]["F4"]["injected"], 1);
    assert_eq!(d["frauds"]["F4"]["detected"], 1);
    let f4 = detection(d, "F4");
    assert_eq!(f4.len(), 1);
    assert_eq!(f4[0]["subject"], "inv-1");
    assert_eq!(f4[0]["point"], "at_reconciliation");
    assert!(alert_kinds(d).contains(&"remittance_break_detected".to_string()));
    assert_eq!(d["false_positives"], 0);
    assert!(report.to_markdown().contains("at_reconciliation"));
}

#[test]
fn fr_scn_03_wire_f3_dilution_raises_over_advance_at_reconciliation() {
    let (_, v) = run("w02-f3-dilute");
    let d = strategy(&v, "D_factorcheck");
    assert_eq!(d["frauds"]["F3"]["injected"], 1);
    assert_eq!(d["frauds"]["F3"]["detected"], 1);
    let f3 = detection(d, "F3");
    assert_eq!(f3[0]["point"], "at_reconciliation");
    assert!(alert_kinds(d).contains(&"over_advance_detected".to_string()));
}

#[test]
fn fr_scn_03_wire_f4_repayment_from_new_money_raises_early_repayment_flag() {
    let (_, v) = run("w03-f4-early-repayment");
    let d = strategy(&v, "D_factorcheck");
    assert_eq!(d["frauds"]["F4"]["injected"], 1);
    assert_eq!(d["frauds"]["F4"]["detected"], 1);
    assert_eq!(detection(d, "F4")[0]["point"], "at_reconciliation");
    assert!(alert_kinds(d).contains(&"early_repayment_flag".to_string()));
}

#[test]
fn fr_scn_03_wire_money_advanced_is_counted_before_reconciliation_caught_it() {
    for name in ["w01-f4-divert", "w02-f3-dilute", "w03-f4-early-repayment"] {
        let (_, v) = run(name);
        let d = strategy(&v, "D_factorcheck");
        assert_eq!(
            d["money_advanced_against_bad_invoices_minor"], "80000",
            "{name}"
        );
        assert_eq!(
            d["money_advanced_before_detection_minor"], "80000",
            "{name}"
        );
    }
}

#[test]
fn fr_scn_03_wire_a_clean_run_has_no_detection_no_break_alert_and_no_false_positive() {
    let (_, v) = run("w04-clean-run");
    let d = strategy(&v, "D_factorcheck");
    for fraud in ["F1", "F2", "F3", "F4"] {
        assert_eq!(d["frauds"][fraud]["injected"], 0, "{fraud}");
        assert_eq!(d["frauds"][fraud]["detected"], 0, "{fraud}");
    }
    assert!(d["detections"].as_array().expect("detections").is_empty());
    let kinds = alert_kinds(d);
    for bad in [
        "over_advance_detected",
        "remittance_break_detected",
        "early_repayment_flag",
        "roll_forward_break_detected",
    ] {
        assert!(!kinds.contains(&bad.to_string()), "{bad} in {kinds:?}");
    }
    assert_eq!(d["false_positives"], 0);
    assert_eq!(d["money_advanced_against_bad_invoices_minor"], "0");
}

#[test]
fn fr_scn_03_wire_f1_and_f2_detection_points_survive_the_real_node() {
    let (_, v) = run("st03-inflated-invoice");
    assert_eq!(
        detection(strategy(&v, "D_factorcheck"), "F1")[0]["point"],
        "before_funding"
    );
    let (_, v) = run("st02-double-sale");
    assert_eq!(
        detection(strategy(&v, "D_factorcheck"), "F2")[0]["point"],
        "before_funding"
    );
}

#[test]
fn fr_scn_03_wire_new_reports_validate_against_the_frozen_report_schema() {
    let schema = schema("report.schema.json");
    for name in [
        "w01-f4-divert",
        "w02-f3-dilute",
        "w03-f4-early-repayment",
        "w04-clean-run",
        "w05-equivocating-operator",
        "w07-portal-tls-downgrade",
        "w08-tls13-only-portal",
        "w09-stale-evidence",
    ] {
        let (_, v) = run(name);
        validate(&schema, &schema, &v).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}
