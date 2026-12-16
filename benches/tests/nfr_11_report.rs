//! NFR-11, D-20: the report prints, for each number, the exact result, the budget and the 2x-slack limit; the
//! exit code is non-zero exactly when a limit is exceeded; `finish` turns that into the CLI error.

use factorcheck_bench::{exit_code, finish, render_report, Measurement, Verdict};

const MS: u64 = 1_000_000;

fn m(name: &str, measured: u64, budget: u64) -> Measurement {
    Measurement {
        name: name.to_string(),
        metric: "p99".to_string(),
        measured_nanos: measured,
        budget_nanos: budget,
        samples: 200,
        scale: "200 offers".to_string(),
        includes: "the whole HTTP round trip".to_string(),
        excludes: "zkTLS proving".to_string(),
        breakdown: vec![("proof_verify_per_proof_nanos".to_string(), 123_456)],
    }
}

#[test]
fn nfr_11_measurement_verdict_follows_the_budget() {
    assert_eq!(
        m("offer_to_activation", 50 * MS, 50 * MS).verdict(),
        Verdict::WithinBudget
    );
    assert_eq!(
        m("offer_to_activation", 50 * MS + 1, 50 * MS).verdict(),
        Verdict::WithinSlack
    );
    assert_eq!(
        m("offer_to_activation", 100 * MS + 1, 50 * MS).verdict(),
        Verdict::Exceeded
    );
}

#[test]
fn nfr_11_report_prints_result_budget_and_limit_for_each_number() {
    let text = render_report(&[
        m("offer_to_activation", 12_345_678, 50 * MS),
        m("log_append", 7 * MS, 5 * MS),
    ]);
    for needle in [
        "offer_to_activation",
        "log_append",
        "p99",
        "12.345678 ms",
        "50.000000 ms",
        "100.000000 ms",
        "7.000000 ms",
        "5.000000 ms",
        "10.000000 ms",
        "200 offers",
        "includes: the whole HTTP round trip",
        "excludes: zkTLS proving",
        "proof_verify_per_proof_nanos",
        "123456",
    ] {
        assert!(text.contains(needle), "missing `{needle}`:\n{text}");
    }
    assert!(text.ends_with('\n'));
}

#[test]
fn nfr_11_report_names_the_verdict_of_each_line() {
    let text = render_report(&[
        m("offer_to_activation", 10 * MS, 50 * MS),
        m("threshold_round", 30 * MS, 20 * MS),
        m("log_append", 11 * MS, 5 * MS),
    ]);
    let line = |name: &str| {
        text.lines()
            .find(|l| l.contains(name) && l.contains("budget"))
            .unwrap_or_else(|| panic!("a result line for {name}:\n{text}"))
            .to_string()
    };
    assert!(line("offer_to_activation").contains("PASS"), "{text}");
    assert!(line("threshold_round").contains("SLACK"), "{text}");
    assert!(line("log_append").contains("FAIL"), "{text}");
    let last = text.lines().rfind(|l| !l.trim().is_empty()).expect("last");
    assert!(
        last.starts_with("result:") && last.contains("FAIL"),
        "{last}"
    );
}

#[test]
fn nfr_11_a_passing_report_never_says_fail() {
    let text = render_report(&[
        m("offer_to_activation", 10 * MS, 50 * MS),
        m("threshold_round", 30 * MS, 20 * MS),
    ]);
    assert!(!text.contains("FAIL"), "{text}");
    let last = text.lines().rfind(|l| !l.trim().is_empty()).expect("last");
    assert!(
        last.starts_with("result:") && last.contains("PASS"),
        "{last}"
    );
}

#[test]
fn nfr_11_report_is_deterministic_for_the_same_measurements() {
    let ms = [m("log_append", 3 * MS, 5 * MS)];
    assert_eq!(render_report(&ms), render_report(&ms));
}

#[test]
fn nfr_11_exit_code_is_non_zero_exactly_when_a_limit_is_exceeded() {
    assert_eq!(exit_code(&[]), 0);
    assert_eq!(exit_code(&[m("log_append", 5 * MS, 5 * MS)]), 0);
    assert_eq!(
        exit_code(&[m("log_append", 10 * MS, 5 * MS)]),
        0,
        "at the limit"
    );
    assert_eq!(exit_code(&[m("log_append", 10 * MS + 1, 5 * MS)]), 1);
    assert_eq!(
        exit_code(&[
            m("offer_to_activation", MS, 50 * MS),
            m("log_append", 11 * MS, 5 * MS),
        ]),
        1,
        "one exceeded number fails the run"
    );
}

#[test]
fn nfr_11_finish_returns_the_report_or_a_limit_error_carrying_it() {
    let ok = [m("log_append", 3 * MS, 5 * MS)];
    assert_eq!(finish(&ok).expect("within limits"), render_report(&ok));
    let bad = [m("log_append", 11 * MS, 5 * MS)];
    let err = finish(&bad).expect_err("limit exceeded");
    assert_eq!(err.code, "bench.limit_exceeded");
    assert_eq!(err.message, render_report(&bad));
}
