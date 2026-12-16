//! FR-BL-05, FR-BL-06 (lane L6d): the audit odds of strategy A in the supplementary scenario, computed exactly
//! with integers over ALL possible samples of the sampled size and the same `audit_sees` rule (D-s6-l6a-5).
//!
//! The oracle here enumerates every k-subset of the funded invoices and counts, per sample, the injected frauds
//! whose subject is in the sample and whose audit (first funding + 30 days, inside the run horizon) sees them.
//! For x01 that is C(22, 2) = 231 samples; the 6 audit-visible frauds are inv-15, inv-18, inv-19, inv-20, inv-21
//! and inv-22 (a double sale is not visible to an audit), so 120 samples (the pairs of the other 16 invoices)
//! find nothing, 111 find at least one (4805 basis points) and the expected number found is 6 * 2 / 22 = 6/11
//! (681 basis points of the 8 injected frauds, integer division).
//!
//! Required sentences in the supplementary section:
//!   "an audit could see S of F injected frauds"
//!   "of the T possible samples of K of N invoices, W find at least one fraud (BP basis points)"
//!   "the expected number found is NUM/DEN (BP2 basis points of the F injected frauds)" (fraction in lowest terms)

use super::common::*;
use crate::scenario::{Action, Behavior, CustomerEvent};
use crate::strategies::{a, fraud_of, Model};
use regex::Regex;
use std::collections::BTreeMap;

fn gcd(a: u64, b: u64) -> u64 {
    if b == 0 {
        a
    } else {
        gcd(b, a % b)
    }
}

/// `audit_sees` of strategy A, restated from D-s6-l6a-5 (an independent copy).
fn sees(model: &Model<'_>, behavior: &Behavior, subject: &str, at_ms: i64) -> bool {
    let entries = || {
        model
            .scenario
            .timeline
            .iter()
            .filter(move |e| e.at.millis() <= at_ms)
    };
    match behavior {
        Behavior::Inflate { .. } | Behavior::Fabricate { .. } => true,
        Behavior::Dilute { .. } => entries().any(|e| {
            matches!(&e.action, Action::CustomerEvent { invoice, event: CustomerEvent::Credit, .. } if invoice == subject)
        }),
        Behavior::Divert { .. } => entries().any(|e| {
            matches!(&e.action, Action::CustomerEvent { invoice, event: CustomerEvent::Pay | CustomerEvent::PartialPay, .. } if invoice == subject)
        }),
        Behavior::RepayFromNewMoney { .. } => entries().any(|e| match &e.action {
            Action::RecordReceipt { offer, .. } => model
                .attempts
                .iter()
                .any(|x| x.offer == *offer && x.invoice == subject),
            _ => false,
        }),
        Behavior::DoubleSale { .. } | Behavior::Renumber { .. } | Behavior::Enumerate => false,
    }
}

struct Odds {
    invoices: u64,
    sample: u64,
    injected: u64,
    visible: u64,
    samples: u64,
    with_catch: u64,
    found_sum: u64,
}

fn oracle(id: &str) -> Odds {
    let scenario = load(id);
    let model = Model::new(&scenario).expect("model");
    let mut first: BTreeMap<&str, i64> = BTreeMap::new();
    for x in &model.attempts {
        first.entry(x.invoice.as_str()).or_insert(x.at.millis());
    }
    let handles: Vec<&str> = first.keys().copied().collect();
    let n = handles.len() as u64;
    let k = (n * 5).div_ceil(100).max(1);
    // visible[i]: number of audit-visible injected frauds whose subject is handle i
    let lag = 30 * 86_400_000;
    let mut visible = vec![0u64; handles.len()];
    let mut injected = 0;
    let mut visible_total = 0;
    for b in &scenario.behaviors {
        let Some((_, subject)) = fraud_of(b) else {
            continue;
        };
        injected += 1;
        let Some(i) = handles.iter().position(|h| *h == subject) else {
            continue;
        };
        let at = first[subject] + lag;
        if at <= model.horizon.millis() && sees(&model, b, subject, at) {
            visible[i] += 1;
            visible_total += 1;
        }
    }
    assert_eq!(k, 2, "this oracle enumerates pairs");
    let (mut samples, mut with_catch, mut found_sum) = (0, 0, 0);
    for i in 0..handles.len() {
        for j in i + 1..handles.len() {
            samples += 1;
            let found = visible[i] + visible[j];
            if found > 0 {
                with_catch += 1;
            }
            found_sum += found;
        }
    }
    Odds {
        invoices: n,
        sample: k,
        injected,
        visible: visible_total,
        samples,
        with_catch,
        found_sum,
    }
}

fn supp_lines() -> String {
    section(&report_md(), "Supplementary: long horizon").join("\n")
}

fn ints(text: &str, pattern: &str) -> Vec<u64> {
    let re = Regex::new(pattern).expect("pattern");
    let c = re.captures(text).unwrap_or_else(|| {
        panic!("the supplementary section has no sentence matching `{pattern}`")
    });
    c.iter()
        .skip(1)
        .map(|m| m.expect("group").as_str().parse().expect("integer"))
        .collect()
}

#[test]
fn fr_bl_05_oracle_matches_the_hand_computation_for_x01() {
    let o = oracle(SUPP_ID);
    assert_eq!((o.invoices, o.sample, o.injected), (22, 2, 8));
    assert_eq!(o.visible, 6);
    assert_eq!(o.samples, 231);
    assert_eq!(o.with_catch, 111);
    assert_eq!(
        o.found_sum,
        6 * 21,
        "each invoice is in 21 of the 231 pairs"
    );
    let run = a::run(&load(SUPP_ID)).expect("A runs");
    assert_eq!(
        (run.extras.funded_invoices, run.extras.sample_size),
        (o.invoices, o.sample),
        "same population and sample size as strategy A's own sample"
    );
}

#[test]
fn fr_bl_05_report_states_how_many_injected_frauds_an_audit_could_see() {
    let o = oracle(SUPP_ID);
    let got = ints(
        &supp_lines(),
        r"an audit could see (\d+) of (\d+) injected frauds",
    );
    assert_eq!(got, vec![o.visible, o.injected]);
}

#[test]
fn fr_bl_05_report_states_the_share_of_samples_that_find_at_least_one_fraud() {
    let o = oracle(SUPP_ID);
    let got = ints(
        &supp_lines(),
        r"of the (\d+) possible samples of (\d+) of (\d+) invoices, (\d+) find at least one fraud \((\d+) basis points\)",
    );
    assert_eq!(
        got,
        vec![
            o.samples,
            o.sample,
            o.invoices,
            o.with_catch,
            10_000 * o.with_catch / o.samples
        ]
    );
    assert_eq!(got[4], 4805);
}

#[test]
fn fr_bl_05_report_states_the_expected_number_found_as_a_fraction_and_in_basis_points() {
    let o = oracle(SUPP_ID);
    let g = gcd(o.found_sum, o.samples);
    let (num, den) = (o.found_sum / g, o.samples / g);
    let got = ints(
        &supp_lines(),
        r"the expected number found is (\d+)/(\d+) \((\d+) basis points of the (\d+) injected frauds\)",
    );
    assert_eq!(
        got,
        vec![num, den, 10_000 * num / (den * o.injected), o.injected]
    );
    assert_eq!((got[0], got[1], got[2]), (6, 11, 681));
}

#[test]
fn fr_bl_05_the_scenario_and_the_audit_seed_are_not_changed_to_get_a_wanted_result() {
    // Strategy A's one deterministic sample is still the reported one (2 of 22, nothing detected).
    let run = a::run(&load(SUPP_ID)).expect("A runs");
    let found: u64 = run.report.frauds.iter().map(|f| f.detected).sum();
    assert_eq!(run.extras.audits.len(), 2);
    assert_eq!(
        found, 0,
        "the sample of the pinned seed finds no fraud (D-s6-l6a-3)"
    );
    let md = report_md();
    assert!(
        md.contains("A_spreadsheet: 0 of 8 injected frauds detected"),
        "the observed result stays in the report next to the odds"
    );
}
