//! NFR-11, D-20: percentile calculation, exact millisecond text, budgets and the 2x-slack decision at the limit.
//! No floats (NFR-03). Fixed seed for the property test (NFR-02).

use factorcheck_bench::{
    budget_nanos, format_millis, judge, limit_nanos, percentile, suite_names, Verdict,
};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

const MS: u64 = 1_000_000;

#[test]
fn nfr_11_percentile_is_nearest_rank_on_a_table() {
    let hundred: Vec<u64> = (1..=100).rev().collect(); // unsorted on purpose
    let ten: Vec<u64> = (1..=10).collect();
    let thousand: Vec<u64> = (1..=1000).collect();
    let table: Vec<(&[u64], u32, Option<u64>)> = vec![
        (&[], 99, None),
        (&[5], 99, Some(5)),
        (&[5], 1, Some(5)),
        (&hundred, 99, Some(99)),
        (&hundred, 50, Some(50)),
        (&hundred, 100, Some(100)),
        (&hundred, 1, Some(1)),
        (&ten, 99, Some(10)),
        (&ten, 90, Some(9)),
        (&ten, 91, Some(10)),
        (&thousand, 99, Some(990)),
        (&[3, 1, 2], 50, Some(2)),
        (&[7, 7, 7, 7], 99, Some(7)),
        (&ten, 0, None),
        (&ten, 101, None),
    ];
    for (samples, pct, expected) in table {
        assert_eq!(
            percentile(samples, pct),
            expected,
            "p{pct} of {} samples",
            samples.len()
        );
    }
}

#[test]
fn nfr_11_percentile_does_not_need_sorted_input_and_does_not_mutate_it() {
    let samples = vec![9, 1, 8, 2, 7, 3];
    let copy = samples.clone();
    let sorted = {
        let mut s = samples.clone();
        s.sort_unstable();
        s
    };
    assert_eq!(percentile(&samples, 99), percentile(&sorted, 99));
    assert_eq!(samples, copy);
}

#[test]
fn nfr_11_percentile_property_matches_a_sorted_reference_and_is_monotone() {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 512,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[11; 32]),
    );
    let strategy = (
        proptest::collection::vec(0u64..10_000_000, 1..300),
        1u32..=100,
    );
    runner
        .run(&strategy, |(samples, pct)| {
            let mut sorted = samples.clone();
            sorted.sort_unstable();
            let n = sorted.len() as u64;
            let rank = (u64::from(pct) * n).div_ceil(100).max(1);
            let reference = sorted[usize::try_from(rank - 1).expect("index")];
            let got = percentile(&samples, pct).expect("some");
            prop_assert_eq!(got, reference);
            prop_assert!(got >= sorted[0] && got <= sorted[sorted.len() - 1]);
            if pct < 100 {
                prop_assert!(percentile(&samples, pct + 1).expect("some") >= got);
            }
            Ok(())
        })
        .expect("percentile property");
}

#[test]
fn nfr_11_millisecond_text_is_exact_integer_arithmetic() {
    assert_eq!(format_millis(12_345_678), "12.345678 ms");
    assert_eq!(format_millis(50 * MS), "50.000000 ms");
    assert_eq!(format_millis(0), "0.000000 ms");
    assert_eq!(format_millis(1), "0.000001 ms");
    assert_eq!(format_millis(999_999), "0.999999 ms");
    assert_eq!(format_millis(10_000 * MS), "10000.000000 ms");
    let widest = format_millis(u64::MAX);
    assert!(widest.ends_with(" ms") && widest.contains('.'), "{widest}");
}

#[test]
fn nfr_11_the_four_suites_carry_the_nfr_11_budgets() {
    assert_eq!(
        suite_names(),
        [
            "offer_to_activation",
            "threshold_round",
            "log_append",
            "reconciliation"
        ]
    );
    assert_eq!(budget_nanos("offer_to_activation"), Some(50 * MS));
    assert_eq!(budget_nanos("threshold_round"), Some(20 * MS));
    assert_eq!(budget_nanos("log_append"), Some(5 * MS));
    assert_eq!(budget_nanos("reconciliation"), Some(10_000 * MS));
    assert_eq!(budget_nanos("nope"), None);
}

#[test]
fn nfr_11_the_limit_is_twice_the_budget_and_saturates() {
    assert_eq!(limit_nanos(50 * MS), 100 * MS);
    assert_eq!(limit_nanos(0), 0);
    assert_eq!(limit_nanos(u64::MAX), u64::MAX);
    assert_eq!(limit_nanos(u64::MAX / 2 + 1), u64::MAX);
}

#[test]
fn nfr_11_judge_decides_at_the_budget_and_at_the_limit() {
    let budget = 50 * MS;
    let limit = 100 * MS;
    assert_eq!(judge(0, budget), Verdict::WithinBudget);
    assert_eq!(judge(budget - 1, budget), Verdict::WithinBudget);
    assert_eq!(judge(budget, budget), Verdict::WithinBudget);
    assert_eq!(judge(budget + 1, budget), Verdict::WithinSlack);
    assert_eq!(judge(limit - 1, budget), Verdict::WithinSlack);
    assert_eq!(
        judge(limit, budget),
        Verdict::WithinSlack,
        "exactly at the 2x limit is not exceeding it"
    );
    assert_eq!(judge(limit + 1, budget), Verdict::Exceeded);
    assert_eq!(judge(u64::MAX, budget), Verdict::Exceeded);
    assert_eq!(judge(u64::MAX, u64::MAX), Verdict::WithinBudget);
}
