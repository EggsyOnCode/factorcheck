//! FR-BL-06: all strategies consume identical scenario inputs and the runs are deterministic. The comparison
//! goldens hold the four strategies of one scenario in the schema order.

use super::common::*;

#[test]
fn fr_bl_06_a_comparison_golden_exists_for_each_golden_scenario_and_the_supplementary_one() {
    for id in all_ids() {
        assert!(comparison_golden_path(id).is_file(), "{id}");
    }
}

#[test]
fn fr_bl_06_comparison_goldens_list_the_four_strategies_in_schema_order() {
    for id in all_ids() {
        let (_, v) = comparison_golden(id);
        assert_eq!(v["scenario"], id);
        assert_eq!(v["schema_version"], 1);
        let names: Vec<&str> = v["strategies"]
            .as_array()
            .unwrap_or_else(|| panic!("{id}: strategies"))
            .iter()
            .map(|s| s["strategy"].as_str().expect("name"))
            .collect();
        assert_eq!(names, STRATEGIES.to_vec(), "{id}");
    }
}

#[test]
fn fr_bl_06_a_to_c_blocks_equal_an_independent_run_of_the_strategy_functions() {
    for id in all_ids() {
        let (_, v) = comparison_golden(id);
        for (i, expected) in abc_values(id).iter().enumerate() {
            assert_eq!(
                serde_json::to_string(&v["strategies"][i]).expect("json"),
                serde_json::to_string(expected).expect("json"),
                "{id}: strategy {}",
                STRATEGIES[i]
            );
        }
    }
}

#[test]
fn fr_bl_06_all_strategies_see_identical_inputs_so_injected_frauds_are_equal() {
    for id in all_ids() {
        let (_, v) = comparison_golden(id);
        let first = Summary::of(&v["strategies"][0]);
        for s in v["strategies"].as_array().expect("strategies") {
            let this = Summary::of(s);
            for k in 0..4 {
                assert_eq!(
                    this.frauds[k].1,
                    first.frauds[k].1,
                    "{id}: injected F{}",
                    k + 1
                );
            }
            let subjects = |x: &serde_json::Value| -> Vec<(String, String)> {
                x["detections"]
                    .as_array()
                    .expect("detections")
                    .iter()
                    .map(|d| {
                        (
                            d["fraud"].as_str().expect("f").to_string(),
                            d["subject"].as_str().expect("s").to_string(),
                        )
                    })
                    .collect()
            };
            assert_eq!(
                subjects(s),
                subjects(&v["strategies"][0]),
                "{id}: injected frauds"
            );
        }
    }
}

#[test]
fn fr_bl_06_comparison_goldens_carry_no_float_no_null_no_timestamp() {
    let decimal = regex::Regex::new(r"\d\.\d").expect("re");
    let timestamp = regex::Regex::new(r"\d{4}-\d{2}-\d{2}T").expect("re");
    for id in all_ids() {
        let (text, _) = comparison_golden(id);
        assert!(!text.contains("null"), "{id}");
        assert!(
            !text.contains('\n'),
            "{id}: canonical JSON has no whitespace"
        );
        assert!(!decimal.is_match(&text), "{id}: no decimal numbers");
        assert!(!timestamp.is_match(&text), "{id}: no timestamps");
    }
}

#[test]
fn fr_bl_06_supplementary_scenario_is_long_dense_and_mixed() {
    let yaml = std::fs::read_to_string(scenario_path(SUPP_ID)).expect("scenario file");
    let s = load(SUPP_ID);
    assert!(s.invoices.len() >= 20, "at least 20 invoices");
    let first = s
        .timeline
        .iter()
        .map(|e| e.at.millis())
        .min()
        .expect("entries");
    let last = s
        .timeline
        .iter()
        .map(|e| e.at.millis())
        .max()
        .expect("entries");
    assert!(
        last - first > 30 * 86_400_000,
        "horizon longer than 30 days"
    );
    for (code, kinds) in [
        ("F1", ["inflate", "fabricate"].as_slice()),
        ("F2", ["double_sale", "renumber"].as_slice()),
        ("F3", ["dilute"].as_slice()),
        (
            "F4",
            ["divert_collections", "repay_from_new_money"].as_slice(),
        ),
    ] {
        assert!(
            kinds.iter().any(|k| yaml.contains(&format!("kind: {k}"))),
            "mixed frauds: {code}"
        );
    }
    assert!(!GOLDEN_IDS.contains(&SUPP_ID), "outside the 13 goldens");
}

#[test]
fn fr_bl_06_supplementary_audit_of_strategy_a_falls_inside_the_horizon() {
    let (inside, total) = expected_audits(&[SUPP_ID]);
    assert!(
        total >= 1 && inside >= 1,
        "audits inside horizon {inside} of {total}"
    );
}

#[test]
fn fr_bl_06_no_golden_scenario_has_an_audit_inside_its_horizon() {
    let (inside, total) = expected_audits(&GOLDEN_IDS);
    assert!(total > 0);
    assert_eq!(
        inside, 0,
        "every golden is shorter than the 30 day audit lag"
    );
}
