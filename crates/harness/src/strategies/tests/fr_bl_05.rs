//! FR-BL-05 (and the FR-BL-06 input rules the strategies must honour): every strategy reports the FR-SCN-03 metrics
//! plus money advanced before detection; A, B and C are deterministic, independent of input order and consistent
//! with each other. Property tests use a fixed seed (NFR-02).

use super::common::*;
use crate::report::StrategyReport;
use crate::scenario::Scenario;
use crate::strategies::{a, b, c};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

fn reports(s: &Scenario) -> Vec<StrategyReport> {
    vec![
        a::run(s).expect("a").report,
        b::run(s).expect("b").report,
        c::run(s).expect("c").report,
    ]
}

fn check_shape(r: &StrategyReport, what: &str) {
    assert!(r.money_against_bad_minor >= 0, "{what}");
    assert!(r.money_before_detection_minor >= 0, "{what}");
    assert!(
        r.money_before_detection_minor <= r.money_against_bad_minor,
        "{what}"
    );
    for f in &r.frauds {
        assert!(f.detected <= f.injected, "{what}");
    }
    let detected: u64 = r.frauds.iter().map(|f| f.detected).sum();
    let listed = r
        .detections
        .iter()
        .filter(|d| d.point != "undetected")
        .count() as u64;
    assert_eq!(detected, listed, "{what}");
    let injected: u64 = r.frauds.iter().map(|f| f.injected).sum();
    assert_eq!(injected, r.detections.len() as u64, "{what}");
    assert!(
        r.detections.windows(2).all(|w| w[0] < w[1]),
        "{what}: sorted"
    );
    for d in &r.detections {
        assert!(
            [
                "before_funding",
                "at_reconciliation",
                "after_default",
                "undetected"
            ]
            .contains(&d.point),
            "{what}: {}",
            d.point
        );
    }
    for party in ["supplier", "operator", "log"] {
        assert!(r.data_exposed.contains_key(party), "{what}: {party}");
    }
    assert!(r.alerts.is_empty(), "{what}: baselines raise no alerts");
}

#[test]
fn fr_bl_05_strategy_names_and_order() {
    let s = load_file("st01-happy-path");
    let names: Vec<&str> = reports(&s).iter().map(|r| r.name).collect();
    assert_eq!(
        names,
        ["A_spreadsheet", "B_salted_hash", "C_central_registry"]
    );
}

#[test]
fn fr_bl_05_metrics_are_well_formed_on_every_self_test_scenario() {
    for name in SELF_TEST_FILES {
        for r in reports(&load_file(name)) {
            check_shape(&r, &format!("{name} {}", r.name));
        }
    }
}

#[test]
fn fr_bl_05_every_strategy_injects_the_same_frauds() {
    for name in SELF_TEST_FILES {
        let rs = reports(&load_file(name));
        let injected =
            |r: &StrategyReport| -> Vec<u64> { r.frauds.iter().map(|f| f.injected).collect() };
        let subjects = |r: &StrategyReport| -> Vec<(&'static str, String)> {
            r.detections
                .iter()
                .map(|d| (d.fraud, d.subject.clone()))
                .collect()
        };
        assert_eq!(injected(&rs[0]), injected(&rs[1]), "{name}");
        assert_eq!(injected(&rs[0]), injected(&rs[2]), "{name}");
        assert_eq!(subjects(&rs[0]), subjects(&rs[1]), "{name}");
        assert_eq!(subjects(&rs[0]), subjects(&rs[2]), "{name}");
    }
}

#[test]
fn fr_bl_05_money_before_detection_is_reported_and_equals_bad_money_when_nothing_is_stopped() {
    // st05: F4 on inv-1 (80000) and F3 on inv-2 (40000), nothing blocks them in A, B or C: 120000 each, all
    // advanced before detection (no audit inside the horizon, no reconciliation).
    for r in reports(&load_file("st05-bad-money")) {
        assert_eq!(r.money_against_bad_minor, 120_000, "{}", r.name);
        assert_eq!(r.money_before_detection_minor, 120_000, "{}", r.name);
    }
}

#[test]
fn fr_bl_05_runs_are_deterministic_on_every_self_test_scenario() {
    for name in SELF_TEST_FILES {
        let s = load_file(name);
        assert_eq!(a::run(&s).expect("a"), a::run(&s).expect("a"), "{name}");
        assert_eq!(b::run(&s).expect("b"), b::run(&s).expect("b"), "{name}");
        assert_eq!(c::run(&s).expect("c"), c::run(&s).expect("c"), "{name}");
    }
}

#[test]
fn fr_bl_05_baselines_are_blind_where_factorcheck_is_not() {
    // The comparison the baselines exist for, on w02 (F3) and w01 (F4): none of A, B, C detects them inside the
    // scenario horizon.
    for name in ["w01-f4-divert", "w02-f3-dilute", "w03-f4-early-repayment"] {
        for r in reports(&load_file(name)) {
            assert_eq!(r.detections[0].point, "undetected", "{name} {}", r.name);
        }
    }
}

// ---- property tests ----------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct Case {
    /// (kind, event day) per invoice: 0 clean, 1 inflate, 2 dilute, 3 divert, 4 double sale.
    invoices: Vec<(u8, u32)>,
    tick_day: Option<u32>,
}

fn case_strategy() -> impl Strategy<Value = Case> {
    (
        prop::collection::vec((0u8..5, 3u32..28), 1..7),
        prop::option::of(1u32..28),
    )
        .prop_map(|(invoices, tick_day)| Case { invoices, tick_day })
}

fn scenario_of(case: &Case, reversed: bool) -> Scenario {
    let mut invoices = Vec::new();
    let mut behaviors = Vec::new();
    let mut entries: Vec<(String, String)> = Vec::new();
    for (i, (kind, day)) in case.invoices.iter().enumerate() {
        let n = i as u32 + 1;
        let handle = format!("inv-{n}");
        invoices.push(inv(n));
        let (face, adv) = if *kind == 1 {
            (120_000, 96_000)
        } else {
            (100_000, 80_000)
        };
        let offer_a = format!("offer-a{n}");
        let at_submit = format!("2026-03-02T10:{n:02}:00Z");
        let at_register = format!("2026-03-02T11:{n:02}:00Z");
        entries.push((
            at_submit.clone(),
            submit(&at_submit, "factor-a", &offer_a, &handle, face, adv),
        ));
        entries.push((
            at_register.clone(),
            register(&at_register, "factor-a", &format!("reg-a{n}"), &offer_a),
        ));
        let date = format!("2026-03-{day:02}");
        let at_event = format!("{date}T10:00:00Z");
        match kind {
            1 => behaviors.push(format!(
                "{{ kind: inflate, invoice: {handle}, claimed_minor: \"120000\" }}"
            )),
            2 => {
                behaviors.push(format!(
                    "{{ kind: dilute, invoice: {handle}, credit_minor: \"20000\" }}"
                ));
                entries.push((
                    at_event.clone(),
                    customer_event(&at_event, &handle, "credit", 20_000, &date),
                ));
            }
            3 => {
                behaviors.push(format!("{{ kind: divert_collections, invoice: {handle} }}"));
                entries.push((
                    at_event.clone(),
                    customer_event(&at_event, &handle, "pay", 100_000, &date),
                ));
            }
            4 => {
                behaviors.push(format!(
                    "{{ kind: double_sale, invoice: {handle}, factors: [factor-a, factor-b] }}"
                ));
                let offer_b = format!("offer-b{n}");
                let sb = format!("2026-03-02T10:{:02}:00Z", 20 + n);
                let rb = format!("2026-03-02T12:{n:02}:00Z");
                entries.push((
                    sb.clone(),
                    submit(&sb, "factor-b", &offer_b, &handle, 100_000, 70_000),
                ));
                entries.push((
                    rb.clone(),
                    register(&rb, "factor-b", &format!("reg-b{n}"), &offer_b),
                ));
            }
            _ => {}
        }
    }
    if let Some(d) = case.tick_day {
        let at = format!("2026-05-{d:02}T00:00:00Z");
        entries.push((at.clone(), tick(&at)));
    }
    entries.sort_by(|x, y| x.0.cmp(&y.0));
    let timeline: Vec<String> = entries.into_iter().map(|(_, l)| l).collect();
    if reversed {
        invoices.reverse();
        behaviors.reverse();
    }
    build("prop-case", &invoices, &behaviors, &timeline)
}

/// Bad money expected from A (funds everything as claimed) and from B and C (the duplicate is refused):
/// inflate 96000, dilute 80000, divert 80000, double sale 70000 (second offer) in A, 0 in B and C.
fn expected_bad(case: &Case) -> (i128, i128) {
    let mut a_total = 0;
    let mut bc_total = 0;
    for (kind, _) in &case.invoices {
        let (x, y) = match kind {
            1 => (96_000, 96_000),
            2 | 3 => (80_000, 80_000),
            4 => (70_000, 0),
            _ => (0, 0),
        };
        a_total += x;
        bc_total += y;
    }
    (a_total, bc_total)
}

fn runner() -> TestRunner {
    TestRunner::new_with_rng(
        Config {
            cases: 24,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[7u8; 32]),
    )
}

#[test]
fn fr_bl_05_property_metrics_are_sane_and_match_the_model() {
    runner()
        .run(&case_strategy(), |case| {
            let s = scenario_of(&case, false);
            let (bad_a, bad_bc) = expected_bad(&case);
            let doubles = case.invoices.iter().filter(|(k, _)| *k == 4).count() as u64;
            let ra = a::run(&s).expect("a").report;
            let rb = b::run(&s).expect("b").report;
            let rc = c::run(&s).expect("c").report;
            for r in [&ra, &rb, &rc] {
                check_shape(r, r.name);
                prop_assert_eq!(r.false_positives, 0);
            }
            prop_assert_eq!(ra.money_against_bad_minor, bad_a);
            prop_assert_eq!(rb.money_against_bad_minor, bad_bc);
            prop_assert_eq!(rc.money_against_bad_minor, bad_bc);
            prop_assert_eq!((ra.frauds[1].injected, ra.frauds[1].detected), (doubles, 0));
            prop_assert_eq!(
                (rb.frauds[1].injected, rb.frauds[1].detected),
                (doubles, doubles)
            );
            prop_assert_eq!(
                (rc.frauds[1].injected, rc.frauds[1].detected),
                (doubles, doubles)
            );
            Ok(())
        })
        .expect("property");
}

#[test]
fn fr_bl_05_property_runs_are_deterministic_and_independent_of_input_order() {
    runner()
        .run(&case_strategy(), |case| {
            let s = scenario_of(&case, false);
            let reversed = scenario_of(&case, true);
            let (ra, rb, rc) = (
                a::run(&s).expect("a"),
                b::run(&s).expect("b"),
                c::run(&s).expect("c"),
            );
            prop_assert_eq!(&ra, &a::run(&s).expect("a"));
            prop_assert_eq!(&rb, &b::run(&s).expect("b"));
            prop_assert_eq!(&rc, &c::run(&s).expect("c"));
            prop_assert_eq!(&ra, &a::run(&reversed).expect("a"));
            prop_assert_eq!(&rb, &b::run(&reversed).expect("b"));
            prop_assert_eq!(&rc, &c::run(&reversed).expect("c"));
            Ok(())
        })
        .expect("property");
}

#[test]
fn fr_bl_05_property_audit_sample_matches_the_rule() {
    runner()
        .run(&case_strategy(), |case| {
            let s = scenario_of(&case, false);
            let run = a::run(&s).expect("a");
            let n = case.invoices.len() as u64;
            prop_assert_eq!(run.extras.funded_invoices, n);
            prop_assert_eq!(run.extras.sample_size, (n * 5).div_ceil(100).max(1));
            let handles: Vec<String> = (1..=n).map(|i| format!("inv-{i}")).collect();
            let want = expected_sample(&handles, run.extras.sample_size as usize);
            let got: Vec<String> = run
                .extras
                .audits
                .iter()
                .map(|x| x.invoice.clone())
                .collect();
            prop_assert_eq!(got, want);
            Ok(())
        })
        .expect("property");
}

#[test]
fn fr_bl_05_property_enumeration_rate_is_within_bounds() {
    runner()
        .run(&case_strategy(), |case| {
            let run = b::run(&scenario_of(&case, false)).expect("b");
            let e = &run.extras.enumeration;
            prop_assert!(e.recovered <= e.victims);
            prop_assert!(e.success_bp <= 10_000);
            prop_assert_eq!(
                e.success_bp,
                (10_000 * e.recovered).checked_div(e.victims).unwrap_or(0)
            );
            Ok(())
        })
        .expect("property");
}

#[test]
fn fr_bl_05_property_operator_records_match_the_attempts() {
    runner()
        .run(&case_strategy(), |case| {
            let run = c::run(&scenario_of(&case, false)).expect("c");
            let attempts: u64 = case
                .invoices
                .iter()
                .map(|(k, _)| if *k == 4 { 2 } else { 1 })
                .sum();
            prop_assert_eq!(run.extras.records_visible_to_non_owner, attempts);
            Ok(())
        })
        .expect("property");
}
