//! FR-SCN-02: declarative YAML scenarios over the frozen schema (D-13, D-47).

use crate::common::*;
use factorcheck_harness::{Scenario, ScenarioErrorKind};
use proptest::prelude::*;

fn err_kind(yaml: &str) -> ScenarioErrorKind {
    Scenario::from_yaml(yaml)
        .expect_err("scenario must be rejected")
        .kind
}

fn base() -> String {
    scenario_yaml("st01-happy-path")
}

#[test]
fn fr_scn_02_self_tests_load() {
    for name in SELF_TESTS {
        let s = Scenario::from_yaml(&scenario_yaml(name)).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(s.id(), name);
        assert!(s.timeline_len() >= 2);
    }
}

#[test]
fn fr_scn_02_self_tests_conform_to_the_frozen_scenario_schema() {
    let schema = schema("scenario.schema.json");
    for name in SELF_TESTS {
        let doc = yaml_to_json(&scenario_yaml(name));
        validate(&schema, &schema, &doc).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

#[test]
fn fr_scn_02_timeline_len_counts_entries() {
    assert_eq!(
        Scenario::from_yaml(&base()).expect("load").timeline_len(),
        3
    );
    assert_eq!(
        Scenario::from_yaml(&scenario_yaml("st04-lifecycle"))
            .expect("load")
            .timeline_len(),
        8
    );
}

#[test]
fn fr_scn_02_load_reads_a_file() {
    let path = tests_dir().join("scenarios").join("st01-happy-path.yaml");
    let s = Scenario::load(&path).expect("load from path");
    assert_eq!(s.id(), "st01-happy-path");
}

#[test]
fn fr_scn_02_load_of_a_missing_file_is_an_error() {
    let path = tests_dir().join("scenarios").join("does-not-exist.yaml");
    assert!(Scenario::load(&path).is_err());
}

#[test]
fn fr_scn_02_unknown_top_level_key_fails_at_load() {
    assert_eq!(
        err_kind(&format!("{}extra_key: 1\n", base())),
        ScenarioErrorKind::UnknownKey
    );
}

#[test]
fn fr_scn_02_unknown_key_inside_an_invoice_fails_at_load() {
    let y = base().replace("route: portal\n", "route: portal\n    surprise: 1\n");
    assert_eq!(err_kind(&y), ScenarioErrorKind::UnknownKey);
}

#[test]
fn fr_scn_02_missing_required_keys_fail_at_load() {
    for (needle, label) in [
        ("program:", "program"),
        ("timeline:", "timeline"),
        ("invoices:", "invoices"),
        ("factors:", "factors"),
    ] {
        let y = base().replace(needle, &format!("x_{label}:"));
        let kind = err_kind(&y);
        assert!(
            matches!(
                kind,
                ScenarioErrorKind::MissingKey | ScenarioErrorKind::UnknownKey
            ),
            "{label}: {kind:?}"
        );
    }
    let y = base().replace("id: st01-happy-path\n", "");
    assert_eq!(err_kind(&y), ScenarioErrorKind::MissingKey);
    let y = base().replace("schema_version: 1\n", "");
    assert_eq!(err_kind(&y), ScenarioErrorKind::MissingKey);
}

#[test]
fn fr_scn_02_wrong_schema_version_is_invalid() {
    assert_eq!(
        err_kind(&base().replace("schema_version: 1", "schema_version: 2")),
        ScenarioErrorKind::InvalidValue
    );
}

#[test]
fn fr_scn_02_bad_id_pattern_is_invalid() {
    assert_eq!(
        err_kind(&base().replace("id: st01-happy-path", "id: Bad_ID")),
        ScenarioErrorKind::InvalidValue
    );
}

#[test]
fn fr_scn_02_float_amount_is_a_syntax_error() {
    assert_eq!(
        err_kind(&base().replace("original_minor: \"100000\"", "original_minor: 1000.5")),
        ScenarioErrorKind::Syntax
    );
}

#[test]
fn fr_scn_02_non_yaml_is_a_syntax_error() {
    assert_eq!(
        err_kind("a: [unclosed\n  - b: {"),
        ScenarioErrorKind::Syntax
    );
}

#[test]
fn fr_scn_02_bad_amount_string_is_invalid() {
    for bad in ["-5", "007", "12.5", "abc", ""] {
        let y = base().replace(
            "original_minor: \"100000\"",
            &format!("original_minor: \"{bad}\""),
        );
        assert_eq!(
            err_kind(&y),
            ScenarioErrorKind::InvalidValue,
            "amount {bad:?}"
        );
    }
}

#[test]
fn fr_scn_02_bad_customer_id_and_profile_are_invalid() {
    let y = base().replace("E123456789", "X12");
    assert_eq!(err_kind(&y), ScenarioErrorKind::InvalidValue);
    let y = base().replace("retailer-a@3", "retailer-a");
    assert_eq!(err_kind(&y), ScenarioErrorKind::InvalidValue);
}

#[test]
fn fr_scn_02_bad_enums_are_invalid() {
    assert_eq!(
        err_kind(&base().replace("route: portal", "route: carrier-pigeon")),
        ScenarioErrorKind::InvalidValue
    );
    assert_eq!(
        err_kind(&base().replace("tls: \"1.2\"", "tls: \"1.1\"")),
        ScenarioErrorKind::InvalidValue
    );
    assert_eq!(
        err_kind(&base().replace("action: ingest", "action: teleport")),
        ScenarioErrorKind::InvalidValue
    );
    assert_eq!(
        err_kind(&base().replace("source: portal }", "source: telepathy }")),
        ScenarioErrorKind::InvalidValue
    );
}

#[test]
fn fr_scn_02_bad_instant_is_invalid() {
    assert_eq!(
        err_kind(&base().replace("2026-03-02T10:00:00Z", "2026-03-02 10:00")),
        ScenarioErrorKind::InvalidValue
    );
}

#[test]
fn fr_scn_02_unknown_handles_are_rejected() {
    let y = base().replace(
        "invoice: inv-1, source: portal",
        "invoice: inv-9, source: portal",
    );
    assert_eq!(err_kind(&y), ScenarioErrorKind::UnknownHandle);
    let y = base().replace(
        "factor: factor-a, face_minor",
        "factor: factor-z, face_minor",
    );
    assert_eq!(err_kind(&y), ScenarioErrorKind::UnknownHandle);
    let y = base().replace("args: { offer: offer-a }", "args: { offer: offer-missing }");
    assert_eq!(err_kind(&y), ScenarioErrorKind::UnknownHandle);
    let y = base().replace("customer: retailer-a", "customer: retailer-z");
    assert_eq!(err_kind(&y), ScenarioErrorKind::UnknownHandle);
    let y = base().replace(
        "actor: factor-a, action: register",
        "actor: factor-q, action: register",
    );
    assert_eq!(err_kind(&y), ScenarioErrorKind::UnknownHandle);
    let y = base().replace("offer-a: registered", "offer-nope: registered");
    assert_eq!(err_kind(&y), ScenarioErrorKind::UnknownHandle);
}

#[test]
fn fr_scn_02_supplier_behavior_must_name_known_invoices_and_factors() {
    let y = scenario_yaml("st02-double-sale").replace(
        "factors: [factor-a, factor-b]",
        "factors: [factor-a, factor-z]",
    );
    assert_eq!(err_kind(&y), ScenarioErrorKind::UnknownHandle);
    let y = scenario_yaml("st03-inflated-invoice").replace(
        "kind: inflate, invoice: inv-1",
        "kind: inflate, invoice: inv-8",
    );
    assert_eq!(err_kind(&y), ScenarioErrorKind::UnknownHandle);
    let y = scenario_yaml("st03-inflated-invoice").replace("kind: inflate", "kind: sabotage");
    assert_eq!(err_kind(&y), ScenarioErrorKind::InvalidValue);
}

#[test]
fn fr_scn_02_decreasing_at_is_out_of_order() {
    let y = base().replace("2026-03-02T10:05:00Z", "2026-03-02T09:00:00Z");
    assert_eq!(err_kind(&y), ScenarioErrorKind::OutOfOrder);
}

#[test]
fn fr_scn_02_equal_at_is_allowed() {
    let y = base().replace("2026-03-02T10:05:00Z", "2026-03-02T10:00:00Z");
    assert!(Scenario::from_yaml(&y).is_ok());
}

#[test]
fn fr_scn_02_duplicate_handles_are_invalid() {
    let y = base().replace("invoices:\n", "invoices:\n  - { handle: inv-1, customer: retailer-a, customer_ref: \"INV-0002\", po_no: \"PO-2\", supplier_number: \"S-2\", original_minor: \"5\", approved_minor: \"5\", status: approved, route: portal, tls: \"1.2\" }\n");
    assert_eq!(err_kind(&y), ScenarioErrorKind::InvalidValue);
    let y = scenario_yaml("st02-double-sale").replace("handle: factor-b", "handle: factor-a");
    assert_eq!(err_kind(&y), ScenarioErrorKind::InvalidValue);
    let y = base().replace("id: reg-a", "id: offer-a");
    assert_eq!(err_kind(&y), ScenarioErrorKind::InvalidValue);
}

#[test]
fn fr_scn_02_program_needs_at_least_one_factor() {
    let y = base().replace("  - { handle: factor-a, label: \"Factor A\" }\n", "");
    assert!(Scenario::from_yaml(&y).is_err());
}

/// st04 on the cXML route (the shipped st04 uses the portal route so the real node can verify its evidence).
fn cxml_variant() -> String {
    scenario_yaml("st04-lifecycle")
        .replace("route: portal\n    tls: \"1.2\"\n", "route: cxml\n")
        .replace("source: portal", "source: cxml")
}

#[test]
fn fr_scn_02_paid_status_reported_defaults_follow_d_47() {
    let portal = Scenario::from_yaml(&base()).expect("load");
    assert_eq!(portal.paid_status_reported("inv-1"), Some(true));
    let cxml = Scenario::from_yaml(&cxml_variant()).expect("load");
    assert_eq!(cxml.paid_status_reported("inv-1"), Some(false));
    assert_eq!(cxml.paid_status_reported("nope"), None);
}

#[test]
fn fr_scn_02_explicit_paid_status_reported_overrides_the_route_default() {
    let y = cxml_variant().replace(
        "route: cxml\n",
        "route: cxml\n    paid_status_reported: true\n",
    );
    assert_eq!(
        Scenario::from_yaml(&y)
            .expect("load")
            .paid_status_reported("inv-1"),
        Some(true)
    );
    let y = base().replace(
        "route: portal\n",
        "route: portal\n    paid_status_reported: false\n",
    );
    assert_eq!(
        Scenario::from_yaml(&y)
            .expect("load")
            .paid_status_reported("inv-1"),
        Some(false)
    );
}

#[test]
fn fr_scn_02_ubl_route_reports_paid_by_default() {
    let y = base().replace("route: portal\n    tls: \"1.2\"\n", "route: ubl\n");
    assert_eq!(
        Scenario::from_yaml(&y)
            .expect("load")
            .paid_status_reported("inv-1"),
        Some(true)
    );
}

#[test]
fn fr_scn_02_error_display_names_the_kind() {
    let e = Scenario::from_yaml("schema_version: 1\nzzz: 1\n").expect_err("rejected");
    assert!(e.to_string().starts_with(&format!("{:?}", e.kind)));
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 24, failure_persistence: None, rng_seed: proptest::test_runner::RngSeed::Fixed(0xF4C7), ..ProptestConfig::default() })]

    #[test]
    fn fr_scn_02_generated_scenarios_load_and_conform(face in 1_000i128..1_000_000_000, factors in 1usize..=3, sold in 0usize..=3) {
        let yaml = generated_yaml("gen-1", face, sold, factors);
        let s = Scenario::from_yaml(&yaml).expect("generated scenario loads");
        prop_assert_eq!(s.id(), "gen-1");
        prop_assert_eq!(s.timeline_len(), 1 + 2 * sold.min(factors));
        let schema = schema("scenario.schema.json");
        prop_assert!(validate(&schema, &schema, &yaml_to_json(&yaml)).is_ok());
    }
}
