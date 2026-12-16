//! FR-BL-06, S11 (lane L6d): small corrections of the report and golden-review text, and the check that the
//! sentence explaining why D misses F3 in x01 is tied to data.
//!
//! Expected API (new): `Harness::i8_facts() -> &[I8Fact]` with `I8Fact { run: String, customer: String,
//! outstanding_minor: i128, approved_unpaid_minor: i128 }`, one entry per `schedule_run` entry (timeline id, for
//! example `run-1`) and customer: the factor-side outstanding (sum of `max(0, advance - receipts)` over the
//! purchases the run joined) and the sum of approved-unpaid over the usable invoices of that customer, exactly
//! the two sides the enclave compares for I8 (FR-REC-05).
//!
//! The F3 sentence of the supplementary section, when D misses an F3, must read
//!   "In RUN the factor-side outstanding of CUSTOMER was OUT minor units against APPR approved unpaid"
//! with the numbers of one `I8Fact`, and say "within" the limit exactly when OUT <= APPR.

use super::common::*;
use regex::Regex;

fn docs(name: &str) -> String {
    let path = root().join("docs").join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn fr_bl_06_the_report_says_real_world_in_two_words() {
    let md = report_md();
    assert!(
        !md.contains("real-world"),
        "wrong English: `in the real-world`"
    );
    assert!(md.contains("in the real world"));
}

#[test]
fn fr_bl_06_the_golden_review_does_not_use_real_world_with_a_hyphen_either() {
    assert!(!docs("golden-review.md").contains("real-world"));
}

#[test]
fn fr_bl_06_i8_facts_agree_with_the_alerts_of_the_replay() {
    // Independent of how the numbers are computed: D raised an over_advance_detected alert exactly when some
    // run had more outstanding than approved unpaid.
    let run = supp_run();
    assert!(!run.i8.is_empty(), "one fact per run and customer");
    let runs: Vec<&str> = run.i8.iter().map(|f| f.run.as_str()).collect();
    assert!(
        runs.contains(&"run-1") && runs.contains(&"run-2"),
        "{runs:?}"
    );
    let report = serde_json::from_str::<serde_json::Value>(&run.report.to_json()).expect("json");
    let alerts = report["strategies"][0]["alerts"]
        .as_array()
        .expect("alerts");
    let raised = alerts.iter().any(|a| a["kind"] == "over_advance_detected");
    let over = run
        .i8
        .iter()
        .any(|f| f.outstanding_minor > f.approved_unpaid_minor);
    assert_eq!(raised, over, "alerts {alerts:?}, facts {:?}", run.i8);
}

#[test]
fn fr_bl_06_the_f3_sentence_of_the_supplementary_section_cites_the_outstanding_against_approved_unpaid(
) {
    let d = Summary::of(&supp_d_value());
    assert!(
        d.frauds[2].0 < d.frauds[2].1,
        "D misses an F3 in x01 (reported as it is)"
    );
    let text = section(&report_md(), "Supplementary: long horizon").join("\n");
    let re = Regex::new(
        r"In (run-\d+) the factor-side outstanding of ([\w-]+) was (\d+) minor units against (\d+) approved unpaid",
    )
    .expect("pattern");
    let c = re
        .captures(&text)
        .expect("the F3 sentence cites the outstanding and approved unpaid of a run");
    let (run, customer) = (c[1].to_string(), c[2].to_string());
    let (out, appr): (i128, i128) = (c[3].parse().expect("int"), c[4].parse().expect("int"));
    let fact = supp_run()
        .i8
        .iter()
        .find(|f| f.run == run && f.customer == customer)
        .unwrap_or_else(|| panic!("no I8 fact for {run} {customer}"));
    assert_eq!(
        (fact.outstanding_minor, fact.approved_unpaid_minor),
        (out, appr)
    );
    let sentence_end = text[c.get(0).expect("match").start()..]
        .find(". ")
        .map_or(text.len(), |i| i + c.get(0).expect("match").start());
    let sentence = &text[c.get(0).expect("match").start()..sentence_end];
    assert_eq!(
        sentence.contains("within"),
        out <= appr,
        "the claim `within the limit` is made exactly when the data supports it: {sentence}"
    );
}

#[test]
fn s11_golden_review_states_that_the_quota_slows_guessing_and_does_not_stop_it() {
    let text = docs("golden-review.md");
    let line = text
        .lines()
        .find(|l| l.starts_with("11. Enumeration attempt"))
        .expect("scenario 11 line of the golden review");
    let lower = line.to_lowercase();
    assert!(
        !lower.contains("learn nothing"),
        "the claim is wrong: {line}"
    );
    assert!(
        lower.contains("slows") && lower.contains("does not stop"),
        "{line}"
    );
    assert!(lower.contains("1 000") || lower.contains("1000"), "{line}");
}

#[test]
fn nfr_11_decision_l6c_4_says_that_l6c_7_supersedes_the_sum_of_10_supplier_runs() {
    let text = docs("decisions.md");
    let start = text.find("### D-s6-l6c-4:").expect("D-s6-l6c-4");
    let end = text[start + 1..]
        .find("\n### ")
        .map_or(text.len(), |i| start + 1 + i);
    let block = &text[start..end];
    assert!(
        block.contains("D-s6-l6c-7 supersedes") && block.contains("sum of 10 supplier runs"),
        "D-s6-l6c-4 carries the note that D-s6-l6c-7 supersedes `sum of 10 supplier runs`"
    );
}
