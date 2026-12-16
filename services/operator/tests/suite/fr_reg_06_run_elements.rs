//! FR-REG-06 and FR-REG-05 `[AMENDED D-43]`, run principal (D-s4-l4e-5): one signed run intent authorizes up to
//! `declared_invoices` evaluations, one per distinct blinded element. The replay cache of a run is keyed by
//! (run, nonce, blinded element): an identical repeat returns the cached evaluation and counts once, a new
//! element counts one unit against the declared quota and is refused beyond it. The factor principal is
//! unchanged (one nonce, one element). A run's total never exceeds the smallest `declared_invoices` any valid
//! intent for the run has stated. A token holder can therefore use at most the declared number of evaluations.

use crate::common::*;
use factorcheck_ports::{BlindedElement, OprfOperator, PortError};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

fn op() -> (TestOperator, TestClock) {
    let r = rig(71, config);
    let clock = r.clock.clone();
    (r.operators.into_iter().next().expect("operator"), clock)
}

fn b(n: u8) -> BlindedElement {
    blind(&[n], &mut DetRng::new(u64::from(n))).1
}

// ---- one intent, several elements --------------------------------------------------------------------------------

#[test]
fn fr_reg_06_one_run_intent_evaluates_one_distinct_element_per_declared_invoice() {
    let (op, _) = op();
    let token = enclave_intent(1, 3, T0 + 5 * MINUTE, 1);
    for n in 1..=3 {
        let input = [n];
        let (client, blinded) = blind(&input, &mut DetRng::new(u64::from(n)));
        let out = op
            .evaluate_for_run(&token, &blinded)
            .unwrap_or_else(|e| panic!("element {n} of 3 under one nonce: {e:?}"));
        verify_against_share_key(&op, &input, &client, &out).expect("DLEQ proof verifies");
    }
    assert_eq!(op.run_usage(&run_id(1)), 3);
    assert_eq!(
        op.evaluate_for_run(&token, &b(4)),
        Err(PortError::RateLimited),
        "a fourth element exceeds the declared 3"
    );
    assert_eq!(op.run_usage(&run_id(1)), 3);
}

#[test]
fn fr_reg_06_an_identical_repeat_under_one_run_intent_returns_the_cached_evaluation_and_counts_once(
) {
    let (op, _) = op();
    let token = enclave_intent(1, 2, T0 + 5 * MINUTE, 1);
    let first = op.evaluate_for_run(&token, &b(1)).expect("first");
    let second = op.evaluate_for_run(&token, &b(2)).expect("second element");
    assert_eq!(op.run_usage(&run_id(1)), 2);
    // Repeats of either element are free and return exactly what was returned, even at the limit.
    assert_eq!(op.evaluate_for_run(&token, &b(1)).expect("repeat 1"), first);
    assert_eq!(
        op.evaluate_for_run(&token, &b(2)).expect("repeat 2"),
        second
    );
    assert_eq!(op.evaluate_for_run(&token, &b(1)).expect("repeat 1"), first);
    assert_eq!(op.run_usage(&run_id(1)), 2, "repeats count nothing");
    assert_eq!(
        op.evaluate_for_run(&token, &b(3)),
        Err(PortError::RateLimited)
    );
}

#[test]
fn fr_reg_05_a_run_nonce_may_carry_several_elements_but_the_factor_nonce_still_carries_one() {
    let (op, _) = op();
    // Factor principal, unchanged: one nonce, one element; another element under it is rejected.
    let f = intent(1, 1, T0 + 5 * MINUTE, 1);
    let first = op.evaluate(&f, &b(1)).expect("first");
    assert_eq!(op.evaluate(&f, &b(1)).expect("replay"), first);
    assert_eq!(op.evaluate(&f, &b(2)), Err(PortError::IntentRejected));
    assert_eq!(op.usage(&factor(1)), 1);
    // Run principal: the same shape is accepted as a second unit (D-s4-l4e-5).
    let token = enclave_intent(1, 2, T0 + 5 * MINUTE, 1);
    op.evaluate_for_run(&token, &b(1)).expect("first");
    op.evaluate_for_run(&token, &b(2))
        .expect("a second element under the same run nonce");
    assert_eq!(op.run_usage(&run_id(1)), 2);
    assert_eq!(
        op.usage(&factor(1)),
        1,
        "run units never touch a factor window"
    );
}

#[test]
fn fr_reg_05_every_other_check_still_applies_to_every_element_of_a_run_intent() {
    let (op, clock) = op();
    let token = enclave_intent(1, 3, T0 + 5 * MINUTE, 1);
    op.evaluate_for_run(&token, &b(1)).expect("first");
    // a forged declared count, a bad attestation and an expired intent are refused for new elements too
    let mut forged = token.clone();
    forged.declared_invoices = 99;
    assert_eq!(
        op.evaluate_for_run(&forged, &b(2)),
        Err(PortError::IntentRejected)
    );
    let mut unattested = token.clone();
    unattested.attestation = bad_attestation();
    assert_eq!(
        op.evaluate_for_run(&unattested, &b(2)),
        Err(PortError::IntentRejected)
    );
    clock.set(T0 + 5 * MINUTE + 1);
    assert_eq!(
        op.evaluate_for_run(&token, &b(2)),
        Err(PortError::IntentRejected),
        "expired"
    );
    assert_eq!(
        op.evaluate_for_run(&token, &b(1)),
        Err(PortError::IntentRejected),
        "an expired intent does not even replay its cache"
    );
    assert_eq!(op.run_usage(&run_id(1)), 1);
}

// ---- the declared count bounds the run, whatever intents are presented ---------------------------------------------

#[test]
fn fr_reg_06_a_second_intent_for_the_same_run_cannot_raise_the_total() {
    let (op, _) = op();
    let small = enclave_intent(1, 2, T0 + 5 * MINUTE, 1);
    let large = enclave_intent(1, 5, T0 + 5 * MINUTE, 2);
    op.evaluate_for_run(&small, &b(1)).expect("1 of 2");
    op.evaluate_for_run(&large, &b(2)).expect("2 of 2 (min 2)");
    assert_eq!(
        op.evaluate_for_run(&large, &b(3)),
        Err(PortError::RateLimited),
        "the larger declaration of a second intent does not lift the smaller one"
    );
    assert_eq!(
        op.evaluate_for_run(&small, &b(4)),
        Err(PortError::RateLimited)
    );
    assert_eq!(op.run_usage(&run_id(1)), 2);
}

#[test]
fn fr_reg_06_a_large_intent_used_first_is_cut_down_by_a_later_smaller_one() {
    let (op, _) = op();
    let large = enclave_intent(1, 5, T0 + 5 * MINUTE, 1);
    let small = enclave_intent(1, 2, T0 + 5 * MINUTE, 2);
    op.evaluate_for_run(&large, &b(1)).expect("1");
    op.evaluate_for_run(&large, &b(2)).expect("2");
    op.evaluate_for_run(&large, &b(3))
        .expect("3, before the smaller intent is seen");
    assert_eq!(
        op.evaluate_for_run(&small, &b(4)),
        Err(PortError::RateLimited),
        "the smallest declaration seen applies from then on"
    );
    assert_eq!(
        op.evaluate_for_run(&large, &b(5)),
        Err(PortError::RateLimited),
        "and it applies to the large intent as well"
    );
    assert_eq!(op.run_usage(&run_id(1)), 3);
}

#[test]
fn fr_reg_06_an_intent_that_fails_validation_never_lowers_a_runs_limit() {
    let (op, _) = op();
    let good = enclave_intent(1, 3, T0 + 5 * MINUTE, 1);
    op.evaluate_for_run(&good, &b(1)).expect("1");
    let mut forged = enclave_intent(1, 1, T0 + 5 * MINUTE, 2);
    forged.signature = good.signature; // breaks the signature
    assert_eq!(
        op.evaluate_for_run(&forged, &b(9)),
        Err(PortError::IntentRejected)
    );
    op.evaluate_for_run(&good, &b(2)).expect("2");
    op.evaluate_for_run(&good, &b(3)).expect("3");
    assert_eq!(
        op.evaluate_for_run(&good, &b(4)),
        Err(PortError::RateLimited)
    );
    assert_eq!(op.run_usage(&run_id(1)), 3);
}

#[test]
fn fr_reg_06_a_token_holder_can_use_at_most_the_declared_number_of_evaluations() {
    // D-43: the holder of one signed token cannot evaluate more than declared by changing nonce or element.
    let (op, _) = op();
    let token = enclave_intent(1, 4, T0 + 5 * MINUTE, 1);
    let mut accepted = 0;
    for n in 0..40u8 {
        if op.evaluate_for_run(&token, &b(n)).is_ok() {
            accepted += 1;
        }
    }
    assert_eq!(accepted, 4);
    assert_eq!(op.run_usage(&run_id(1)), 4);
}

#[test]
fn fr_reg_06_runs_with_several_elements_are_independent_of_each_other() {
    let (op, _) = op();
    let a = enclave_intent(1, 2, T0 + 5 * MINUTE, 1);
    let c = enclave_intent(2, 2, T0 + 5 * MINUTE, 1);
    op.evaluate_for_run(&a, &b(1)).expect("a1");
    op.evaluate_for_run(&a, &b(2)).expect("a2");
    op.evaluate_for_run(&c, &b(1))
        .expect("the same element and nonce in another run");
    op.evaluate_for_run(&c, &b(2)).expect("c2");
    assert_eq!(op.run_usage(&run_id(1)), 2);
    assert_eq!(op.run_usage(&run_id(2)), 2);
}

// ---- properties -------------------------------------------------------------------------------------------------------

fn runner(seed: u8, cases: u32) -> TestRunner {
    TestRunner::new_with_rng(
        Config {
            cases,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[seed; 32]),
    )
}

#[test]
fn fr_reg_06_property_a_run_of_one_to_twenty_invoices_evaluates_each_once_and_no_more() {
    runner(91, 20)
        .run(&(1u32..=20), |n| {
            let (op, _) = op();
            let token = enclave_intent(1, n, T0 + 5 * MINUTE, 1);
            for i in 0..n {
                let index = u8::try_from(i).expect("small");
                prop_assert!(
                    op.evaluate_for_run(&token, &b(index)).is_ok(),
                    "element {} of {}",
                    i + 1,
                    n
                );
            }
            // every element repeats for free
            for i in 0..n {
                let index = u8::try_from(i).expect("small");
                prop_assert!(op.evaluate_for_run(&token, &b(index)).is_ok());
            }
            prop_assert_eq!(op.run_usage(&run_id(1)), n);
            prop_assert_eq!(
                op.evaluate_for_run(&token, &b(200)),
                Err(PortError::RateLimited)
            );
            prop_assert_eq!(op.run_usage(&run_id(1)), n);
            Ok(())
        })
        .expect("property holds");
}

#[test]
fn fr_reg_06_property_a_runs_total_never_passes_the_smallest_declaration_seen_when_it_grew() {
    // Random sequences of valid intents (declared count, nonce) and elements for one run. Whenever the total
    // grows, it grows by exactly one and stays within the smallest declared count of the intents seen so far
    // (this one included); it never shrinks.
    runner(92, 24)
        .run(
            &proptest::collection::vec((1u32..=6, 1u8..=4, 0u8..=9), 1..40),
            |ops| {
                let (op, _) = op();
                let mut smallest = u32::MAX;
                let mut before = 0;
                for (declared, nonce_n, element) in ops {
                    let token = enclave_intent(1, declared, T0 + 5 * MINUTE, nonce_n);
                    smallest = smallest.min(declared);
                    let _ = op.evaluate_for_run(&token, &b(element));
                    let after = op.run_usage(&run_id(1));
                    prop_assert!(after >= before, "the total never shrinks");
                    prop_assert!(after <= before + 1, "one evaluation counts one unit");
                    if after > before {
                        prop_assert!(
                            after <= smallest,
                            "total {} after a new unit, smallest declared {}",
                            after,
                            smallest
                        );
                    }
                    before = after;
                }
                Ok(())
            },
        )
        .expect("property holds");
}
