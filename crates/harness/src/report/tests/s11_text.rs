//! S11, FR-BL-02 (lane L6d): the scenario 11 text says plainly, with generated numbers, that the operators' quota
//! slows guessing and does not stop it, and contrasts B (offline, unlimited, unseen) with D (online, bounded per
//! hour, counted by the operators).
//!
//! Hand-computed for scenario 11 (see `strategies/tests/fr_bl_02_shared_list.rs`): the victim key is at position
//! 5051 of 10000 candidates; the quota is 1000 evaluations per hour (D-07), so a patient single factor reaches
//! position 5051 in quota hour ceil(5051 / 1000) = 6 and the whole list takes ceil(10000 / 1000) = 10 hours; k
//! colluding factors take ceil(10000 / (1000 k)) hours; a closest-first order reaches the key at position 1.
//!
//! Required sentences (regular expressions on the section text, numbers captured and compared):
//!   "first victim key lies at position P of N candidates"
//!   "quota of Q evaluations per hour"
//!   "a patient single factor would reach it in quota hour H"
//!   "the whole list takes T hours"
//!   "with K colluding factors the whole list takes T2 hours" (K >= 2; T2 = ceil(N / (Q K)); `hour` for 1)
//!   "in a closest-first order the first victim key would be at position C"
//!   "B recovered R of V victim keys; D recovered R2 of V victim keys"

use super::common::*;
use crate::strategies::b;
use regex::Regex;

const S11: &str = "s11-enumeration-attempt";

fn text() -> String {
    section(&report_md(), "Scenario 11: enumeration attempt").join("\n")
}

fn grab(text: &str, pattern: &str) -> Vec<u64> {
    let re = Regex::new(pattern).expect("pattern");
    let c = re
        .captures(text)
        .unwrap_or_else(|| panic!("the scenario 11 text has no sentence matching `{pattern}`"));
    c.iter()
        .skip(1)
        .map(|m| m.expect("group").as_str().parse().expect("integer"))
        .collect()
}

fn ceil_div(a: u64, b: u64) -> u64 {
    a.div_ceil(b)
}

#[test]
fn s11_text_states_the_position_of_the_first_victim_key_in_the_shared_list() {
    let e = b::run(&load(S11)).expect("B runs").extras.enumeration;
    let got = grab(
        &text(),
        r"first victim key lies at position (\d+) of (\d+) candidates",
    );
    assert_eq!(got, vec![e.victim_positions[0], e.candidates_tried]);
    assert_eq!(got, vec![5051, 10_000], "hand-computed");
}

#[test]
fn s11_text_states_the_quota_and_the_hours_a_patient_single_factor_needs() {
    let t = text();
    let quota = grab(&t, r"quota of (\d+) evaluations per hour")[0];
    assert_eq!(quota, 1000);
    let hour = grab(
        &t,
        r"a patient single factor would reach it in quota hour (\d+)",
    )[0];
    assert_eq!(hour, ceil_div(5051, quota));
    assert_eq!(hour, 6);
    let whole = grab(&t, r"the whole list takes (\d+) hours")[0];
    assert_eq!(whole, ceil_div(10_000, quota));
    assert_eq!(whole, 10);
}

#[test]
fn s11_text_says_that_colluding_factors_multiply_the_rate() {
    let t = text();
    let got = grab(
        &t,
        r"with (\d+) colluding factors the whole list takes (\d+) hours?",
    );
    let (k, hours) = (got[0], got[1]);
    assert!(k >= 2, "several factors");
    assert_eq!(hours, ceil_div(10_000, 1000 * k));
    assert!(
        t.to_lowercase().contains("multipl"),
        "says plainly that colluding factors multiply the guessing rate"
    );
}

#[test]
fn s11_text_computes_the_position_in_a_closest_first_order() {
    let e = b::run(&load(S11)).expect("B runs").extras.enumeration;
    let got = grab(
        &text(),
        r"in a closest-first order the first victim key would be at position (\d+)",
    );
    assert_eq!(Some(got[0]), e.closest_first_position);
    assert_eq!(got[0], 1);
    assert!(
        text().to_lowercase().contains("far fewer"),
        "says that a closest-first attacker could need far fewer guesses"
    );
}

#[test]
fn s11_text_states_that_the_quota_slows_guessing_and_does_not_stop_it() {
    let lower = text().to_lowercase();
    assert!(lower.contains("slows"), "the quota slows guessing");
    assert!(lower.contains("does not stop"), "and does not stop it");
    assert!(
        !lower.contains("d recovered none"),
        "the zero is a measurement, not a literal"
    );
}

#[test]
fn s11_text_contrasts_b_offline_and_unseen_with_d_online_bounded_and_counted() {
    let lower = text().to_lowercase();
    for needle in [
        "offline",
        "unlimited",
        "unseen",
        "online",
        "bounded per hour",
        "counted by the operators",
    ] {
        assert!(
            lower.contains(needle),
            "scenario 11 text mentions `{needle}`"
        );
    }
}

#[test]
fn s11_text_notes_that_the_window_is_centred_on_the_suppliers_schedule() {
    let lower = text().to_lowercase();
    assert!(
        lower.contains("supplier's schedule"),
        "no invoice of its own"
    );
    assert!(lower.contains("d-s6-l6a-20"));
    assert!(
        lower.contains("generous to the attacker"),
        "generous to the attacker for B and D alike"
    );
}

#[test]
fn s11_text_reports_the_recovered_counts_of_both_strategies_as_measured() {
    let e = b::run(&load(S11)).expect("B runs").extras.enumeration;
    let p = s11_probe();
    let got = grab(
        &text(),
        r"B recovered (\d+) of (\d+) victim keys; D recovered (\d+) of (\d+) victim keys",
    );
    assert_eq!(got, vec![e.recovered, e.victims, p.recovered, p.victims]);
}
