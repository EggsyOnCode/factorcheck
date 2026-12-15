//! FR-SCN-03 (and the FR-BL-05 shape): per-strategy fraud metrics in the report, valid against the frozen
//! report schema. Only D_factorcheck is produced by this lane; A to C arrive with L6a (D-21).

use crate::common::*;
use factorcheck_harness::{run_yaml, Report};
use proptest::prelude::*;
use serde_json::Value;

fn report(name: &str) -> Value {
    report_value(&run_yaml(&scenario_yaml(name)).expect("run"))
}

fn assert_valid(report: &Report) {
    let schema = schema("report.schema.json");
    validate(&schema, &schema, &report_value(report))
        .unwrap_or_else(|e| panic!("report schema: {e}"));
}

#[test]
fn fr_scn_03_reports_validate_against_the_frozen_report_schema() {
    for name in SELF_TESTS {
        assert_valid(&run_yaml(&scenario_yaml(name)).expect("run"));
    }
}

#[test]
fn fr_scn_03_report_carries_version_and_scenario_id() {
    let v = report("st01-happy-path");
    assert_eq!(v["schema_version"], 1);
    assert_eq!(v["scenario"], "st01-happy-path");
}

#[test]
fn fr_scn_03_factorcheck_strategy_is_present() {
    let v = report("st01-happy-path");
    let names: Vec<&str> = v["strategies"]
        .as_array()
        .expect("strategies")
        .iter()
        .map(|s| s["strategy"].as_str().expect("name"))
        .collect();
    assert!(names.contains(&"D_factorcheck"), "{names:?}");
    // order follows D-21: A, B, C, D (subset allowed until L6a)
    let order = [
        "A_spreadsheet",
        "B_salted_hash",
        "C_central_registry",
        "D_factorcheck",
    ];
    let idx: Vec<usize> = names
        .iter()
        .map(|n| order.iter().position(|o| o == n).expect("known strategy"))
        .collect();
    assert!(idx.windows(2).all(|w| w[0] < w[1]), "{names:?}");
}

#[test]
fn fr_scn_03_clean_scenario_has_no_frauds_no_false_positives_no_bad_money() {
    let v = report("st01-happy-path");
    let d = strategy(&v, "D_factorcheck");
    for f in ["F1", "F2", "F3", "F4"] {
        assert_eq!(d["frauds"][f]["injected"], 0, "{f}");
        assert_eq!(d["frauds"][f]["detected"], 0, "{f}");
    }
    assert_eq!(d["detections"].as_array().expect("detections").len(), 0);
    assert_eq!(d["false_positives"], 0);
    assert_eq!(d["money_advanced_against_bad_invoices_minor"], "0");
    assert_eq!(d["money_advanced_before_detection_minor"], "0");
}

#[test]
fn fr_scn_03_f1_inflation_is_detected_before_funding() {
    let v = report("st03-inflated-invoice");
    let d = strategy(&v, "D_factorcheck");
    assert_eq!(d["frauds"]["F1"]["injected"], 1);
    assert_eq!(d["frauds"]["F1"]["detected"], 1);
    assert_eq!(d["detections"][0]["fraud"], "F1");
    assert_eq!(d["detections"][0]["subject"], "inv-1");
    assert_eq!(d["detections"][0]["point"], "before_funding");
    assert_eq!(d["money_advanced_against_bad_invoices_minor"], "0");
}

#[test]
fn fr_scn_03_f2_double_sale_is_detected_before_funding() {
    let v = report("st02-double-sale");
    let d = strategy(&v, "D_factorcheck");
    assert_eq!(d["frauds"]["F2"]["injected"], 1);
    assert_eq!(d["frauds"]["F2"]["detected"], 1);
    assert_eq!(d["detections"][0]["fraud"], "F2");
    assert_eq!(d["detections"][0]["point"], "before_funding");
    assert_eq!(d["false_positives"], 0);
}

#[test]
fn fr_scn_03_f4_injection_is_counted_and_has_a_detection_point() {
    let v = report("st04-lifecycle");
    let d = strategy(&v, "D_factorcheck");
    assert_eq!(d["frauds"]["F4"]["injected"], 1);
    let f4: Vec<&Value> = d["detections"]
        .as_array()
        .expect("detections")
        .iter()
        .filter(|x| x["fraud"] == "F4")
        .collect();
    assert_eq!(f4.len(), 1);
    assert!([
        "before_funding",
        "at_reconciliation",
        "after_default",
        "undetected"
    ]
    .contains(&f4[0]["point"].as_str().expect("point")));
}

#[test]
fn fr_scn_03_detected_counts_match_detections_list() {
    for name in SELF_TESTS {
        let v = report(name);
        for s in v["strategies"].as_array().expect("strategies") {
            for f in ["F1", "F2", "F3", "F4"] {
                let entries: Vec<&Value> = s["detections"]
                    .as_array()
                    .expect("detections")
                    .iter()
                    .filter(|x| x["fraud"] == f)
                    .collect();
                let detected = entries
                    .iter()
                    .filter(|x| x["point"] != "undetected")
                    .count() as u64;
                assert_eq!(
                    s["frauds"][f]["injected"].as_u64().expect("injected"),
                    entries.len() as u64,
                    "{name} {f}"
                );
                assert_eq!(
                    s["frauds"][f]["detected"].as_u64().expect("detected"),
                    detected,
                    "{name} {f}"
                );
            }
        }
    }
}

#[test]
fn fr_scn_03_detections_are_sorted_by_fraud_then_subject() {
    for name in SELF_TESTS {
        let v = report(name);
        for s in v["strategies"].as_array().expect("strategies") {
            let keys: Vec<(String, String)> = s["detections"]
                .as_array()
                .expect("detections")
                .iter()
                .map(|d| {
                    (
                        d["fraud"].as_str().expect("f").to_string(),
                        d["subject"].as_str().expect("s").to_string(),
                    )
                })
                .collect();
            let mut sorted = keys.clone();
            sorted.sort();
            assert_eq!(keys, sorted, "{name}");
        }
    }
}

#[test]
fn fr_scn_03_alerts_are_sorted_by_recipient_then_kind() {
    for name in SELF_TESTS {
        let v = report(name);
        let d = strategy(&v, "D_factorcheck");
        if let Some(alerts) = d.get("alerts") {
            let keys: Vec<(String, String)> = alerts
                .as_array()
                .expect("alerts")
                .iter()
                .map(|a| {
                    (
                        a["recipient"].as_str().expect("r").to_string(),
                        a["kind"].as_str().expect("k").to_string(),
                    )
                })
                .collect();
            let mut sorted = keys.clone();
            sorted.sort();
            assert_eq!(keys, sorted, "{name}");
        }
    }
}

#[test]
fn fr_scn_03_data_exposed_lists_every_party_and_the_log_exposes_nothing() {
    let v = report("st02-double-sale");
    let d = strategy(&v, "D_factorcheck");
    let exposed = d["data_exposed"].as_object().expect("data_exposed");
    for party in ["supplier", "factor-a", "factor-b", "operator", "log"] {
        assert!(
            exposed.contains_key(party),
            "party {party} in {:?}",
            exposed.keys().collect::<Vec<_>>()
        );
    }
    for party in ["operator", "log"] {
        assert_eq!(
            exposed[party]["invoice_keys"], 0,
            "{party} sees no raw invoice keys"
        );
        assert_eq!(exposed[party]["amounts"], 0, "{party} sees no amounts");
        assert_eq!(
            exposed[party]["identities"], 0,
            "{party} sees no identities"
        );
    }
}

#[test]
fn fr_scn_03_money_is_a_decimal_string_never_a_number() {
    for name in SELF_TESTS {
        let v = report(name);
        let d = strategy(&v, "D_factorcheck");
        assert!(d["money_advanced_against_bad_invoices_minor"].is_string());
        assert!(d["money_advanced_before_detection_minor"].is_string());
    }
}

#[test]
fn fr_scn_03_timeline_section_follows_the_entries() {
    let v = report("st01-happy-path");
    let t = v["timeline"].as_array().expect("timeline");
    assert_eq!(t.len(), 3);
    let actions: Vec<&str> = t
        .iter()
        .map(|e| e["action"].as_str().expect("action"))
        .collect();
    assert_eq!(actions, ["ingest", "submit_offer", "register"]);
    for (i, e) in t.iter().enumerate() {
        assert_eq!(e["index"], i as u64);
        assert_eq!(e["outcome"], "ok");
        assert!(e.get("code").is_none());
        assert!(e["tree_size"].is_u64());
    }
    assert_eq!(t[2]["tree_size"], 1);
}

#[test]
fn fr_scn_03_error_entries_carry_the_code() {
    let v = report("st03-inflated-invoice");
    assert_eq!(v["timeline"][1]["outcome"], "error");
    assert_eq!(v["timeline"][1]["code"], "financing.amount_mismatch");
}

#[test]
fn fr_scn_03_tree_size_never_decreases_along_the_timeline() {
    for name in SELF_TESTS {
        let v = report(name);
        let sizes: Vec<u64> = v["timeline"]
            .as_array()
            .expect("timeline")
            .iter()
            .map(|e| e["tree_size"].as_u64().expect("size"))
            .collect();
        assert!(sizes.windows(2).all(|w| w[0] <= w[1]), "{name}: {sizes:?}");
    }
}

#[test]
fn fr_scn_03_markdown_names_scenario_strategy_and_entries() {
    let r = run_yaml(&scenario_yaml("st02-double-sale")).expect("run");
    let md = r.to_markdown();
    assert!(md.starts_with("# "), "{md}");
    assert!(md.contains("st02-double-sale"));
    assert!(md.contains("D_factorcheck"));
    assert!(md.contains("registry.duplicate_registration"));
    assert!(md.contains("before_funding"));
    assert!(md.ends_with('\n'));
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 16, failure_persistence: None, rng_seed: proptest::test_runner::RngSeed::Fixed(0x5C03), ..ProptestConfig::default() })]

    #[test]
    fn fr_scn_03_generated_reports_validate_and_are_internally_consistent(face in 1_000i128..1_000_000_000, factors in 1usize..=3, sold in 0usize..=3) {
        let r = run_yaml(&generated_yaml("gen-2", face, sold, factors)).expect("run");
        let schema = schema("report.schema.json");
        prop_assert!(validate(&schema, &schema, &report_value(&r)).is_ok());
        let v = report_value(&r);
        let d = strategy(&v, "D_factorcheck");
        for f in ["F1", "F2", "F3", "F4"] {
            let inj = d["frauds"][f]["injected"].as_u64().expect("injected");
            let det = d["frauds"][f]["detected"].as_u64().expect("detected");
            prop_assert!(det <= inj);
        }
    }

    #[test]
    fn fr_scn_03_duplicate_registration_is_an_error_entry_and_leaves_the_tree_size(face in 1_000i128..1_000_000_000, factors in 2usize..=3) {
        let r = run_yaml(&generated_yaml("gen-3", face, factors, factors)).expect("run");
        let v = report_value(&r);
        let t = v["timeline"].as_array().expect("timeline");
        let regs: Vec<&Value> = t.iter().filter(|e| e["action"] == "register").collect();
        prop_assert_eq!(regs.len(), factors);
        prop_assert_eq!(&regs[0]["outcome"], "ok");
        for later in &regs[1..] {
            prop_assert_eq!(&later["outcome"], "error");
            prop_assert_eq!(&later["code"], "registry.duplicate_registration");
            prop_assert_eq!(&later["tree_size"], &regs[0]["tree_size"]);
        }
    }
}
