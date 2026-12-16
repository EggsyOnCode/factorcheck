//! SRS 9.4 golden scenarios S01 to S13 end to end over HTTP on the real node (the replay world of the harness:
//! signed requests, real threshold VOPRF operators, the real zkTLS verifier, the sealed reconciliation route).
//! Each scenario has a test that asserts its key outcome directly (error code, alert type, detection point,
//! tree size) and a test that compares the report with the golden file byte for byte and runs twice.
//! The expectations were written from the SRS narrative first (D-04, D-03, D-25, D-47, D-55, D-21).

use crate::common::*;
use crate::golden::*;
use serde_json::Value;
use std::process::Command;

const IDS: [&str; 13] = [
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

// ---- inventory, schemas, regeneration --------------------------------------------------------------------------

#[test]
fn s01_s13_all_thirteen_scenarios_exist_as_yaml_with_a_golden_report() {
    for (i, id) in IDS.iter().enumerate() {
        assert!(id.starts_with(&format!("s{:02}-", i + 1)), "{id}");
        assert!(
            scenarios_dir().join(format!("{id}.yaml")).is_file(),
            "{id}.yaml"
        );
        assert!(golden_path(id).is_file(), "golden of {id}");
        let yaml = yaml_to_json(&golden_yaml(id));
        assert_eq!(yaml["id"], *id, "the id is the file name");
    }
}

#[test]
fn s01_s13_scenarios_and_goldens_validate_against_the_frozen_schemas() {
    let scenario_schema = schema("scenario.schema.json");
    let report_schema = schema("report.schema.json");
    for id in IDS {
        let scenario = yaml_to_json(&golden_yaml(id));
        validate(&scenario_schema, &scenario_schema, &scenario)
            .unwrap_or_else(|e| panic!("{id} scenario schema: {e}"));
        let text = std::fs::read_to_string(golden_path(id)).expect("golden");
        let golden: serde_json::Value = serde_json::from_str(&text).expect("golden json");
        validate(&report_schema, &report_schema, &golden)
            .unwrap_or_else(|e| panic!("{id} report schema: {e}"));
        assert_eq!(golden["scenario"], id);
        assert_eq!(
            text,
            canonical(&golden),
            "{id}: the golden is canonical JSON (docs/wire/canonical-json.md)"
        );
    }
}

#[test]
fn s01_s13_every_scenario_loads_with_the_harness_loader() {
    for id in IDS {
        factorcheck_harness::Scenario::from_yaml(&golden_yaml(id))
            .unwrap_or_else(|e| panic!("{id}: {e:?}"));
    }
}

#[test]
fn s01_s13_goldens_are_rewritten_only_on_explicit_request() {
    // Without the confirmation flag the script refuses and no golden changes.
    let before: Vec<String> = IDS
        .iter()
        .map(|id| std::fs::read_to_string(golden_path(id)).expect("golden"))
        .collect();
    let script = scenarios_dir().join("../../scripts/regenerate-goldens.sh");
    assert!(script.is_file(), "scripts/regenerate-goldens.sh exists");
    let out = Command::new("bash")
        .arg(&script)
        .env_remove(UPDATE_ENV)
        .output()
        .expect("run script");
    assert!(!out.status.success(), "no --confirm, no regeneration");
    let after: Vec<String> = IDS
        .iter()
        .map(|id| std::fs::read_to_string(golden_path(id)).expect("golden"))
        .collect();
    assert_eq!(before, after);
    let text = std::fs::read_to_string(&script).expect("script text");
    assert!(
        text.contains("--confirm"),
        "the script names its confirmation flag"
    );
    assert!(text.contains(UPDATE_ENV));
}

// ---- S01 clean program -----------------------------------------------------------------------------------------

#[test]
fn s01_clean_program_no_alerts_no_frauds_and_every_purchase_settles() {
    // The scenario's own expect requires offer-1..3 to be `settled` (checked by the harness through the status
    // API), so a successful replay already proves it.
    let (harness, _, v) = replay_golden("s01-clean-program");
    for entry in rows(&v) {
        assert_eq!(entry["outcome"], "ok", "{entry}");
    }
    assert!(alerts(&v).is_empty(), "{:?}", alerts(&v));
    no_frauds(&v);
    assert_eq!(d(&v)["false_positives"], 0);
    assert_eq!(d(&v)["money_advanced_against_bad_invoices_minor"], "0");
    // Three registrations, then three release leaves when the tick settles the purchases.
    assert_eq!(row(&v, 8)["tree_size"], 3);
    assert_eq!(row(&v, 19)["action"], "tick");
    assert_eq!(row(&v, 19)["tree_size"], 6);
    assert_eq!(harness.tree_size().get(), 6);
    assert_eq!(
        row(&v, 18)["simulated"],
        true,
        "the run uses the simulated enclave (D-19)"
    );
}

#[test]
fn s01_the_three_invoices_go_through_one_reconciliation_and_every_purchase_settles() {
    let y = yaml_to_json(&golden_yaml("s01-clean-program"));
    assert_eq!(y["invoices"].as_array().expect("invoices").len(), 3);
    let (_, _, v) = replay_golden("s01-clean-program");
    let runs: Vec<&Value> = rows(&v)
        .iter()
        .filter(|r| r["action"] == "schedule_run")
        .collect();
    assert_eq!(runs.len(), 1, "one reconciliation over all three invoices");
    assert_eq!(runs[0]["outcome"], "ok", "no reconciliation.invalid_input");
    assert!(runs[0].get("code").is_none());
    // the purchases settled: three registration leaves and three release leaves
    let last = row(&v, rows(&v).len() - 1);
    assert_eq!(last["action"], "tick");
    assert_eq!(last["tree_size"], 6);
}

#[test]
fn s01_single_invoice_paid_evidence_is_verified_so_the_tick_settles_the_purchase() {
    // The settlement half of S01 in isolation, with one invoice so that it does not depend on runs over several
    // invoice keys. The tick settles an Active purchase only when the customer-side invoice reads Paid, which
    // needs the paid presentation to have been verified (EvidenceService::verify) after its ingest: the replay
    // must do what a supplier client does, ingest then verify.
    let yaml = std::fs::read_to_string(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/scenarios/s01-single-invoice-settles.yaml"),
    )
    .expect("scenario");
    let (harness, _, v) = replay_text(&yaml);
    let last = rows(&v).len() - 1;
    assert_eq!(row(&v, last)["action"], "tick");
    assert_eq!(
        row(&v, last)["tree_size"],
        2,
        "registration leaf plus release leaf"
    );
    assert_eq!(harness.tree_size().get(), 2);
    assert!(alerts(&v).is_empty(), "{:?}", alerts(&v));
}

#[test]
fn s01_clean_program_golden_and_two_runs_byte_identical() {
    assert_golden_and_determinism("s01-clean-program");
}

// ---- S02 inflated invoice --------------------------------------------------------------------------------------

#[test]
fn s02_inflated_invoice_is_rejected_at_offer_with_amount_mismatch() {
    let y = golden_yaml("s02-inflated-invoice");
    assert!(y.contains("\"927125\""), "USD 9,271.25 offered");
    assert!(y.contains("\"17984\""), "USD 179.84 approved");
    let (harness, _, v) = replay_golden("s02-inflated-invoice");
    assert_eq!(row(&v, 1)["action"], "submit_offer");
    assert_eq!(row(&v, 1)["outcome"], "error");
    assert_eq!(row(&v, 1)["code"], "financing.amount_mismatch");
    assert_eq!(harness.tree_size().get(), 0, "nothing was registered");
    assert_eq!(
        detections(&v),
        vec![("F1".into(), "inv-1".into(), "before_funding".into())]
    );
    assert_eq!(d(&v)["frauds"]["F1"]["injected"], 1);
    assert_eq!(d(&v)["frauds"]["F1"]["detected"], 1);
    assert_eq!(d(&v)["money_advanced_against_bad_invoices_minor"], "0");
    assert_eq!(d(&v)["false_positives"], 0);
}

#[test]
fn s02_inflated_invoice_golden_and_two_runs_byte_identical() {
    assert_golden_and_determinism("s02-inflated-invoice");
}

// ---- S03 fabricated invoice ------------------------------------------------------------------------------------

#[test]
fn s03_fabricated_invoice_is_refused_at_offer_with_grade_below_minimum_and_never_registers() {
    // SRS 9.4 scenario 3: no customer record, only grade C evidence, ineligible. The node accepts the supplier's
    // own system as Unverified grade C evidence (FR-SRC-02, D-s4-l4e-6), so the offer is refused for its grade.
    let y = yaml_to_json(&golden_yaml("s03-fabricated-invoice"));
    assert_eq!(y["program"]["terms"]["min_grade"], "A");
    let (harness, _, v) = replay_golden("s03-fabricated-invoice");
    // the customer network holds no record: nothing customer-side was proven
    assert_eq!(harness.presentations_verified(), 0);
    assert_eq!(row(&v, 0)["outcome"], "ok");
    assert_eq!(
        row(&v, 1)["outcome"],
        "ok",
        "the supplier's own record is ingested"
    );
    assert_eq!(row(&v, 2)["action"], "submit_offer");
    assert_eq!(row(&v, 2)["outcome"], "error");
    assert_eq!(row(&v, 2)["code"], "financing.grade_below_minimum");
    assert_eq!(row(&v, 2)["tree_size"], 0);
    assert_eq!(harness.tree_size().get(), 0);
    assert_eq!(
        detections(&v),
        vec![("F1".into(), "ghost".into(), "before_funding".into())]
    );
    assert_eq!(d(&v)["money_advanced_against_bad_invoices_minor"], "0");
    assert_eq!(d(&v)["false_positives"], 0);
}

#[test]
fn s03_fabricated_invoice_golden_and_two_runs_byte_identical() {
    assert_golden_and_determinism("s03-fabricated-invoice");
}

// ---- S04 double sale -------------------------------------------------------------------------------------------

#[test]
fn s04_double_sale_second_registration_raises_duplicate_and_the_tree_does_not_grow() {
    let (harness, _, v) = replay_golden("s04-double-sale");
    assert_eq!(row(&v, 3)["action"], "register");
    assert_eq!(row(&v, 3)["outcome"], "ok");
    assert_eq!(row(&v, 3)["tree_size"], 1);
    assert_eq!(row(&v, 4)["action"], "register");
    assert_eq!(row(&v, 4)["outcome"], "error");
    assert_eq!(row(&v, 4)["code"], "registry.duplicate_registration");
    assert_eq!(
        row(&v, 4)["tree_size"],
        row(&v, 3)["tree_size"],
        "D-04: the rejected append wrote no leaf"
    );
    assert_eq!(harness.tree_size().get(), 1);
    assert_eq!(
        harness.tag_of("offer-a"),
        harness.tag_of("offer-b"),
        "both factors derived the same tag for the same invoice"
    );
    assert!(harness.tag_of("offer-a").is_some());
    for who in ["factor-a", "factor-b", "supplier"] {
        assert!(
            has_alert(&v, who, "duplicate_detected"),
            "{who}: {:?}",
            alerts(&v)
        );
    }
    assert_eq!(
        detections(&v),
        vec![("F2".into(), "inv-1".into(), "before_funding".into())]
    );
    assert_eq!(d(&v)["money_advanced_against_bad_invoices_minor"], "0");
}

#[test]
fn s04_double_sale_golden_and_two_runs_byte_identical() {
    assert_golden_and_determinism("s04-double-sale");
}

// ---- S05 renumbered double sale --------------------------------------------------------------------------------

#[test]
fn s05_renumbered_double_sale_is_still_detected_and_the_tree_does_not_grow() {
    let (harness, _, v) = replay_golden("s05-renumbered-double-sale");
    // the supplier's own number is never a key input (FR-INV-04): both records have one key and one tag
    assert_eq!(harness.invoice_key("inv-1"), harness.invoice_key("inv-1r"));
    assert!(harness.invoice_key("inv-1").is_some());
    assert_eq!(harness.tag_of("offer-a"), harness.tag_of("offer-b"));
    assert_eq!(row(&v, 5)["action"], "register");
    assert_eq!(row(&v, 5)["outcome"], "error");
    assert_eq!(row(&v, 5)["code"], "registry.duplicate_registration");
    assert_eq!(row(&v, 5)["tree_size"], row(&v, 4)["tree_size"], "D-04");
    assert_eq!(harness.tree_size().get(), 1);
    assert_eq!(
        detections(&v),
        vec![("F2".into(), "inv-1r".into(), "before_funding".into())]
    );
    for who in ["factor-a", "factor-b", "supplier"] {
        assert!(has_alert(&v, who, "duplicate_detected"), "{who}");
    }
}

#[test]
fn s05_renumbered_double_sale_golden_and_two_runs_byte_identical() {
    assert_golden_and_determinism("s05-renumbered-double-sale");
}

// ---- S06 dilution after funding --------------------------------------------------------------------------------

#[test]
fn s06_dilution_after_funding_raises_over_advance_detected() {
    let (_, _, v) = replay_golden("s06-dilution-after-funding");
    assert!(
        has_alert(&v, "factor-a", "over_advance_detected"),
        "{:?}",
        alerts(&v)
    );
    assert!(has_alert(&v, "supplier", "over_advance_detected"));
    assert_eq!(
        detections(&v),
        vec![("F3".into(), "inv-1".into(), "at_reconciliation".into())]
    );
    assert_eq!(d(&v)["frauds"]["F3"]["detected"], 1);
    assert_eq!(d(&v)["money_advanced_against_bad_invoices_minor"], "320000");
    // the real-attestation variant is deferred (docs/trace-deferred.yaml): the run is marked simulated
    let run = row(&v, 5);
    assert_eq!(run["action"], "schedule_run");
    assert_eq!(run["simulated"], true);
}

#[test]
fn s06_dilution_after_funding_golden_and_two_runs_byte_identical() {
    assert_golden_and_determinism("s06-dilution-after-funding");
}

// ---- S07 diverted collections ----------------------------------------------------------------------------------

#[test]
fn s07_diverted_collections_raise_remittance_break_after_the_window() {
    let y = golden_yaml("s07-diverted-collections");
    assert!(y.contains("remittance_window_business_days: 5"));
    let (_, _, v) = replay_golden("s07-diverted-collections");
    assert!(
        has_alert(&v, "factor-a", "remittance_break_detected"),
        "{:?}",
        alerts(&v)
    );
    assert!(has_alert(&v, "supplier", "remittance_break_detected"));
    assert!(!has_alert(&v, "factor-a", "remittance_unknown"));
    // I8 as written: the customer's approved-unpaid amount is 0 once it has paid, while the factor's purchase is
    // still outstanding, so the same run also raises OverAdvanceDetected (D-s4-l4e-2).
    assert!(
        has_alert(&v, "factor-a", "over_advance_detected"),
        "{:?}",
        alerts(&v)
    );
    assert_eq!(
        detections(&v),
        vec![("F4".into(), "inv-1".into(), "at_reconciliation".into())]
    );
    assert_eq!(d(&v)["money_advanced_against_bad_invoices_minor"], "432000");
    assert_eq!(row(&v, 5)["simulated"], true);
}

#[test]
fn s07_diverted_collections_golden_and_two_runs_byte_identical() {
    assert_golden_and_determinism("s07-diverted-collections");
}

// ---- S08 repayment from new money ------------------------------------------------------------------------------

#[test]
fn s08_repayment_from_new_money_raises_early_repayment_flag() {
    let (_, _, v) = replay_golden("s08-repayment-from-new-money");
    assert!(
        has_alert(&v, "factor-a", "early_repayment_flag"),
        "{:?}",
        alerts(&v)
    );
    assert!(has_alert(&v, "supplier", "early_repayment_flag"));
    assert!(!has_alert(&v, "factor-a", "remittance_break_detected"));
    assert_eq!(
        detections(&v),
        vec![("F4".into(), "inv-1".into(), "at_reconciliation".into())]
    );
    assert_eq!(d(&v)["money_advanced_against_bad_invoices_minor"], "72000");
}

#[test]
fn s08_repayment_from_new_money_golden_and_two_runs_byte_identical() {
    assert_golden_and_determinism("s08-repayment-from-new-money");
}

// ---- S09 missing paid status (real cXML route) -----------------------------------------------------------------

#[test]
fn s09_missing_paid_status_gives_unknown_and_no_false_break_over_the_real_cxml_route() {
    let y = yaml_to_json(&golden_yaml("s09-missing-paid-status"));
    assert_eq!(
        y["invoices"][0]["route"], "cxml",
        "the real cXML route (FR-SRC-04)"
    );
    let (harness, _, v) = replay_golden("s09-missing-paid-status");
    // both cXML ingests were proven over zkTLS and checked by the real verifier
    assert!(
        harness.presentations_verified() >= 2,
        "{}",
        harness.presentations_verified()
    );
    assert!(
        has_alert(&v, "factor-a", "remittance_unknown"),
        "{:?}",
        alerts(&v)
    );
    assert!(!alerts(&v)
        .iter()
        .any(|(_, k)| k == "remittance_break_detected"));
    assert_eq!(d(&v)["false_positives"], 0);
    no_frauds(&v);
    assert_eq!(row(&v, 5)["simulated"], true);
    assert_eq!(row(&v, 5)["outcome"], "ok");
}

#[test]
fn s09_missing_paid_status_golden_and_two_runs_byte_identical() {
    assert_golden_and_determinism("s09-missing-paid-status");
}

// ---- S10 equivocating operator ---------------------------------------------------------------------------------

#[test]
fn s10_equivocating_operator_evaluation_is_discarded_and_registration_succeeds() {
    let faulty = golden_yaml("s10-equivocating-operator");
    let honest: String = faulty
        .lines()
        .filter(|l| !l.contains("operator_fault"))
        .map(|l| format!("{l}\n"))
        .collect();
    let (with_fault, _, v) = replay_text(&faulty);
    let (without, _, _) = replay_text(&honest);
    let events = with_fault.operator_events();
    assert!(
        events
            .iter()
            .any(|e| e.contains("operator-2") && e.contains("discarded")),
        "DLEQ verification failed and the evaluation was discarded: {events:?}"
    );
    assert!(without.operator_events().is_empty());
    assert_eq!(row(&v, 3)["action"], "register");
    assert_eq!(row(&v, 3)["outcome"], "ok");
    assert_eq!(
        with_fault.tag_of("offer-a"),
        without.tag_of("offer-a"),
        "two honest operators still give the unsplit-key tag (I5)"
    );
    assert!(with_fault.tag_of("offer-a").is_some());
    assert_eq!(with_fault.tree_size().get(), 1);
}

#[test]
fn s10_equivocating_operator_golden_and_two_runs_byte_identical() {
    assert_golden_and_determinism("s10-equivocating-operator");
}

// ---- S11 enumeration attempt -----------------------------------------------------------------------------------

/// One replay of S11 shared by its tests: 10 000 guesses cost about 18 minutes in a debug build on the
/// reference machine (about 110 ms per guess, each an HTTP round trip to the operators), so the scenario runs
/// once per test binary. Its report is compared with the golden recorded by an earlier process, which is the
/// byte-identity check across runs (FR-SCN-04).
struct S11Run {
    elapsed: std::time::Duration,
    json: String,
    value: serde_json::Value,
    probes: Vec<(String, u64, u64)>,
    tree_size: u64,
}

fn s11_run() -> &'static S11Run {
    static CELL: std::sync::OnceLock<S11Run> = std::sync::OnceLock::new();
    CELL.get_or_init(|| {
        let started = std::time::Instant::now();
        let (harness, report, value) = replay_golden("s11-enumeration-attempt");
        S11Run {
            elapsed: started.elapsed(),
            json: report.to_json(),
            value,
            probes: harness
                .probe_results()
                .iter()
                .map(|p| (p.factor.clone(), p.attempted, p.evaluated))
                .collect(),
            tree_size: harness.tree_size().get(),
        }
    })
}

#[test]
fn s11_enumeration_attempt_of_10000_guesses_exhausts_the_quota_and_writes_nothing() {
    let y = yaml_to_json(&golden_yaml("s11-enumeration-attempt"));
    assert_eq!(y["supplier_behavior"][0]["guesses"], 10_000);
    let probe = y["timeline"]
        .as_array()
        .expect("timeline")
        .iter()
        .find(|e| e["action"] == "probe")
        .expect("probe entry");
    assert_eq!(probe["args"]["guesses"], 10_000);
    let run = s11_run();
    let v = &run.value;
    assert_eq!(run.probes.len(), 1, "{:?}", run.probes);
    assert_eq!(run.probes[0].0, "factor-b");
    assert_eq!(run.probes[0].1, 10_000);
    assert_eq!(
        run.probes[0].2, 1000,
        "the per-factor quota is 1000 evaluations per hour (FR-REG-06), the rest are refused"
    );
    // nothing was written: the log holds only the legitimate registration. Whether the probe LEARNED anything is
    // measured by `ProbeResult::recovered` (`s11_d_row_is_the_measured_probe_of_the_operators`); the zeros of
    // `data_exposed` below describe what the operators and the log are shown, not what the attacker learns.
    assert_eq!(run.tree_size, 1);
    assert_eq!(row(v, 3)["action"], "probe");
    assert_eq!(row(v, 3)["tree_size"], row(v, 2)["tree_size"]);
    for party in ["operator", "log"] {
        for field in ["invoice_keys", "amounts", "identities"] {
            assert_eq!(d(v)["data_exposed"][party][field], 0, "{party} {field}");
        }
    }
    assert_eq!(d(v)["data_exposed"]["factor-b"]["invoice_keys"], 0);
    no_frauds(v);
    // FactorCheck-only golden at M8 (D-21): baseline columns arrive at M10
    let strategies = v["strategies"].as_array().expect("strategies");
    assert_eq!(strategies.len(), 1);
    assert_eq!(strategies[0]["strategy"], "D_factorcheck");
}

/// The exit gate: the 10 000-guess replay is fast enough for `make ci` (target under 3 minutes). The count is
/// not reduced, the guesses are not made in parallel in a way that makes the output nondeterministic and the
/// scenario is not skipped; the time comes from dependencies built optimized in the dev profile and from
/// connection reuse in the probe (D-s4-l4e-9).
#[test]
fn s11_enumeration_attempt_replays_within_the_ci_budget() {
    let run = s11_run();
    assert_eq!(run.probes[0].1, 10_000, "the guess count is not reduced");
    assert!(
        run.elapsed < std::time::Duration::from_secs(180),
        "10 000 guesses took {:?}, over the 3 minute budget",
        run.elapsed
    );
}

/// D-s4-l4e-9: dependencies (crypto above all) are built with optimization in the dev and test profiles, the
/// workspace crates keep debug assertions and overflow checks.
#[test]
fn s11_dev_profile_optimizes_dependencies_only() {
    let text = std::fs::read_to_string(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml"),
    )
    .expect("root Cargo.toml");
    let section = text
        .split("[profile.dev.package.\"*\"]")
        .nth(1)
        .expect("a [profile.dev.package.\"*\"] section")
        .split("\n[")
        .next()
        .expect("section body")
        .to_string();
    let level = section
        .lines()
        .find_map(|l| l.trim().strip_prefix("opt-level"))
        .and_then(|rest| rest.split('=').nth(1))
        .map(|v| v.trim().trim_matches('"').to_string())
        .expect("opt-level in the section");
    assert!(
        ["1", "2", "3", "s", "z"].contains(&level.as_str()),
        "opt-level {level}"
    );
    for key in ["debug-assertions", "overflow-checks"] {
        for line in text.lines().filter(|l| l.trim_start().starts_with(key)) {
            assert!(
                line.replace(' ', "").ends_with("=true"),
                "{key} must not be switched off anywhere: {line}"
            );
        }
    }
    let workspace_dev = text
        .split("[profile.dev]")
        .nth(1)
        .map(|b| b.split("\n[").next().unwrap_or("").to_string())
        .unwrap_or_default();
    assert!(
        !workspace_dev.contains("opt-level"),
        "workspace crates stay unoptimized in dev: {workspace_dev}"
    );
}

#[test]
fn s11_enumeration_attempt_golden_matches_byte_for_byte() {
    compare_with_golden("s11-enumeration-attempt", &s11_run().json);
}

// ---- S12 TLS 1.3-only portal, then the cXML route --------------------------------------------------------------

#[test]
fn s12_tls13_only_portal_is_unsupported_and_the_same_invoice_verifies_through_cxml() {
    let y = yaml_to_json(&golden_yaml("s12-tls13-portal-and-cxml"));
    let invoices = y["invoices"].as_array().expect("invoices");
    assert_eq!(invoices[0]["route"], "portal");
    assert_eq!(invoices[0]["tls"], "1.3");
    assert_eq!(invoices[1]["route"], "cxml", "the real cXML route");
    assert_eq!(
        invoices[0]["customer_ref"], invoices[1]["customer_ref"],
        "the same invoice"
    );
    assert_eq!(invoices[0]["po_no"], invoices[1]["po_no"]);
    let (harness, _, v) = replay_golden("s12-tls13-portal-and-cxml");
    assert_eq!(row(&v, 0)["action"], "ingest");
    assert_eq!(row(&v, 0)["outcome"], "error");
    assert_eq!(row(&v, 0)["code"], "source.unsupported_tls");
    assert_eq!(row(&v, 1)["outcome"], "ok");
    assert_eq!(row(&v, 2)["outcome"], "ok");
    assert_eq!(row(&v, 3)["outcome"], "ok");
    assert!(
        harness.presentations_verified() >= 1,
        "the cXML presentation passed the real verifier"
    );
    assert_eq!(
        harness.invoice_key("inv-1"),
        harness.invoice_key("inv-1-cxml"),
        "one invoice, one key, whichever route proves it"
    );
    assert_eq!(
        harness.tree_size().get(),
        1,
        "the invoice registered after the cXML proof"
    );
    no_frauds(&v);
}

#[test]
fn s12_tls13_portal_and_cxml_golden_and_two_runs_byte_identical() {
    assert_golden_and_determinism("s12-tls13-portal-and-cxml");
}

// ---- S13 stale evidence ----------------------------------------------------------------------------------------

#[test]
fn s13_stale_evidence_fresh_at_offer_older_than_24h_at_activation_is_refused() {
    let ingested = march_secs(&at_of("s13-stale-evidence", "ing-1"));
    let offered = march_secs(&at_of("s13-stale-evidence", "offer-a"));
    let activated = march_secs(&at_of("s13-stale-evidence", "reg-a"));
    assert!(offered - ingested < 86_400, "fresh at the offer");
    assert!(
        activated - ingested > 86_400,
        "older than 24 hours at activation"
    );
    let (harness, _, v) = replay_golden("s13-stale-evidence");
    assert_eq!(row(&v, 1)["action"], "submit_offer");
    assert_eq!(
        row(&v, 1)["outcome"],
        "ok",
        "the offer is accepted on fresh evidence"
    );
    assert_eq!(row(&v, 2)["action"], "register");
    assert_eq!(row(&v, 2)["outcome"], "error");
    assert_eq!(row(&v, 2)["code"], "financing.stale_evidence");
    assert_eq!(
        harness.tree_size().get(),
        1,
        "the registration stays in the log, only activation is refused (D-03, D-25)"
    );
    assert!(harness.purchase_id("offer-a").is_some());
    // The refusal is one the program terms require (D-03, D-25), not an accusation: the invoice is clean, so
    // there is no false positive (D-s4-l4e-7).
    assert_eq!(d(&v)["false_positives"], 0);
    no_frauds(&v);
    assert!(alerts(&v).is_empty(), "{:?}", alerts(&v));
}

#[test]
fn s13_stale_evidence_leaves_the_purchase_registered_so_the_factor_can_withdraw() {
    // D-03/D-25: the purchase is Registered, not Active and not Rejected, so only a Registered-state command
    // works: Withdraw (Registered to Withdrawn) releases the registration and adds a release leaf.
    let base = golden_yaml("s13-stale-evidence");
    let head = base
        .split("\nexpect:")
        .next()
        .expect("timeline part")
        .to_string();
    let variant = format!(
        "{head}\n  - {{ at: \"2026-03-03T12:00:00Z\", actor: factor-a, action: close_purchase, id: wd, args: {{ offer: offer-a, reason: withdrawn }}, expect: {{ ok: true }} }}\nexpect:\n  purchase_states: {{ offer-a: withdrawn }}\n"
    );
    let (harness, _, v) = replay_text(&variant);
    assert_eq!(row(&v, 3)["action"], "close_purchase");
    assert_eq!(row(&v, 3)["outcome"], "ok");
    assert_eq!(
        harness.tree_size().get(),
        2,
        "registration leaf plus release leaf"
    );
}

#[test]
fn s13_stale_evidence_golden_and_two_runs_byte_identical() {
    assert_golden_and_determinism("s13-stale-evidence");
}
