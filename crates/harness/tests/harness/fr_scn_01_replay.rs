//! FR-SCN-01: replay through the same application services, mock sources driven by the scenario.

use crate::common::*;
use factorcheck_harness::{run_scenario, run_yaml, Harness, HarnessError, Scenario};

const PORT_TRAITS: [&str; 5] = [
    "EvidenceService",
    "FinancingService",
    "RegistryService",
    "ReconciliationService",
    "Scheduler",
];

fn load(name: &str) -> Scenario {
    Scenario::from_yaml(&scenario_yaml(name)).expect("self-test scenario loads")
}

fn replay(name: &str) -> (Harness, factorcheck_harness::Report) {
    let scenario = load(name);
    let mut harness = Harness::new(&scenario).expect("world builds");
    let report = harness.run().expect("replay succeeds");
    (harness, report)
}

#[test]
fn fr_scn_01_happy_path_replays_and_grows_the_log_by_one_leaf() {
    let (harness, report) = replay("st01-happy-path");
    assert_eq!(report.scenario_id(), "st01-happy-path");
    assert_eq!(harness.tree_size().get(), 1);
    assert!(harness.purchase_id("offer-a").is_some());
    assert!(harness.participant_id("factor-a").is_some());
    assert!(harness.participant_id("nobody").is_none());
    assert!(harness.purchase_id("offer-unknown").is_none());
}

#[test]
fn fr_scn_01_replay_only_reaches_the_app_through_driving_ports() {
    let (harness, _) = replay("st01-happy-path");
    let calls = harness.port_calls();
    assert!(
        calls.contains(&"EvidenceService::ingest".to_string()),
        "{calls:?}"
    );
    assert!(
        calls.contains(&"FinancingService::submit_offer".to_string()),
        "{calls:?}"
    );
    assert!(
        calls.contains(&"RegistryService::register".to_string()),
        "{calls:?}"
    );
    for call in calls {
        let (port, method) = call
            .split_once("::")
            .unwrap_or_else(|| panic!("bad trace entry {call}"));
        assert!(
            PORT_TRAITS.contains(&port),
            "{call} is not a known driving port"
        );
        assert!(!method.is_empty());
    }
}

#[test]
fn fr_scn_01_every_timeline_entry_reaches_a_port() {
    for name in SELF_TESTS {
        let scenario = load(name);
        let len = scenario.timeline_len();
        let mut harness = Harness::new(&scenario).expect("world");
        harness.run().expect("run");
        assert!(
            harness.port_calls().len() >= len,
            "{name}: {} calls for {len} entries",
            harness.port_calls().len()
        );
    }
}

#[test]
fn fr_scn_01_every_action_class_reaches_its_port() {
    let (harness, _) = replay("st04-lifecycle");
    let calls = harness.port_calls();
    for expected in [
        "EvidenceService::ingest",
        "FinancingService::submit_offer",
        "RegistryService::register",
        "FinancingService::record_receipt",
        "Scheduler::tick",
        "ReconciliationService::schedule",
        "FinancingService::close",
    ] {
        assert!(
            calls.contains(&expected.to_string()),
            "missing {expected} in {calls:?}"
        );
    }
}

#[test]
fn fr_scn_01_the_fake_clock_follows_the_timeline() {
    let (harness, _) = replay("st01-happy-path");
    assert_eq!(harness.now().millis(), MAR_2_10H_MS + 10 * 60 * 1000);
    let (harness, _) = replay("st04-lifecycle");
    // 2026-04-01T10:00:00Z
    assert_eq!(harness.now().millis(), 1_775_037_600_000);
}

#[test]
fn fr_scn_01_double_sale_is_rejected_by_the_app_and_the_log_does_not_grow() {
    let (harness, report) = replay("st02-double-sale");
    assert_eq!(harness.tree_size().get(), 1);
    let v = report_value(&report);
    let timeline = v["timeline"].as_array().expect("timeline");
    assert_eq!(timeline.len(), 5);
    assert_eq!(timeline[4]["outcome"], "error");
    assert_eq!(timeline[4]["code"], "registry.duplicate_registration");
    assert_eq!(timeline[3]["tree_size"], 1);
    assert_eq!(
        timeline[4]["tree_size"], 1,
        "D-04: rejected append leaves the tree size unchanged"
    );
}

#[test]
fn fr_scn_01_inflated_offer_is_refused_by_the_app_before_funding() {
    let (harness, report) = replay("st03-inflated-invoice");
    assert_eq!(harness.tree_size().get(), 0);
    let v = report_value(&report);
    assert_eq!(v["timeline"][1]["outcome"], "error");
    assert_eq!(v["timeline"][1]["code"], "financing.amount_mismatch");
}

#[test]
fn fr_scn_01_expectation_contradicting_the_outcome_fails_with_its_index() {
    let yaml = scenario_yaml("st01-happy-path")
        .replace("action: register, id: reg-a, args: { offer: offer-a }, expect: { ok: true }", "action: register, id: reg-a, args: { offer: offer-a }, expect: { error: \"registry.duplicate_registration\" }");
    match run_yaml(&yaml) {
        Err(HarnessError::Expectation { index, .. }) => assert_eq!(index, 2),
        other => panic!("expected Expectation at 2, got {other:?}"),
    }
}

#[test]
fn fr_scn_01_wrong_error_code_fails_the_expectation() {
    let yaml = scenario_yaml("st03-inflated-invoice")
        .replace("financing.amount_mismatch", "financing.stale_evidence");
    assert!(matches!(
        run_yaml(&yaml),
        Err(HarnessError::Expectation { index: 1, .. })
    ));
}

#[test]
fn fr_scn_01_scenario_level_expectation_failure_reports_the_timeline_length() {
    let yaml = scenario_yaml("st01-happy-path").replace("offer-a: registered", "offer-a: rejected");
    match run_yaml(&yaml) {
        Err(HarnessError::Expectation { index, .. }) => assert_eq!(index, 3),
        other => panic!("expected Expectation at 3, got {other:?}"),
    }
}

#[test]
fn fr_scn_01_tree_size_unchanged_after_expectation_is_checked() {
    // reg-a grows the log, so claiming it left the size unchanged must fail.
    let yaml = scenario_yaml("st01-happy-path").replace(
        "expect:\n  purchase_states: { offer-a: registered }",
        "expect:\n  tree_size_unchanged_after: [reg-a]\n  purchase_states: { offer-a: registered }",
    );
    assert!(matches!(
        run_yaml(&yaml),
        Err(HarnessError::Expectation { .. })
    ));
}

#[test]
fn fr_scn_01_load_errors_surface_as_scenario_errors() {
    let err = run_yaml("schema_version: 1\nbogus: 1\n").expect_err("bad scenario");
    assert!(matches!(err, HarnessError::Scenario(_)), "{err:?}");
}

#[test]
fn fr_scn_01_run_scenario_equals_manual_replay() {
    let scenario = load("st02-double-sale");
    let direct = run_scenario(&scenario).expect("run_scenario");
    let (_, manual) = replay("st02-double-sale");
    assert_eq!(direct.to_json(), manual.to_json());
}

#[test]
fn fr_scn_01_customer_events_drive_the_mock_sources() {
    // The pay event of st04 changes customer-side truth; the later receipt of 0 against a paid invoice is
    // visible to reconciliation, not hidden: the replay completes and the report keeps every entry.
    let (_, report) = replay("st04-lifecycle");
    let v = report_value(&report);
    assert_eq!(v["timeline"].as_array().expect("timeline").len(), 8);
    assert_eq!(v["timeline"][3]["action"], "customer_event");
}
