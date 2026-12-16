//! FR-REG-05 (lane L6d): the replay cache forgets a request exactly when its intent expires. An entry whose expiry
//! is exactly `now` is forgotten, one whose expiry is `now + 1 ms` is still remembered, and several entries with
//! the same expiry are all forgotten together. A mutation of the boundary survived the earlier tests.
//!
//! Observable through the nonce rule (a repeated nonce with another element is rejected while the entry is
//! remembered) and through the run counter (a repeat of a remembered element is a free cache hit, a repeat of a
//! forgotten one is evaluated and counted again).

use crate::common::*;
use factorcheck_ports::{BlindedElement, OprfOperator, PortError};

fn element(n: u32) -> BlindedElement {
    blind(&n.to_le_bytes(), &mut DetRng::new(u64::from(n) + 1)).1
}

fn operator() -> (TestOperator, TestClock) {
    let r = rig(91, config);
    let clock = r.clock.clone();
    (r.operators.into_iter().next().expect("operator"), clock)
}

const EXPIRY: i64 = T0 + 5 * MINUTE;

/// Is the factor-path entry `(nonce, element 1)` remembered at `now`? A later intent with the same nonce and
/// another element is rejected exactly while it is.
fn factor_entry_remembered(now: i64) -> bool {
    let (op, clock) = operator();
    op.evaluate(&intent(1, 1, EXPIRY, 1), &element(1))
        .expect("first");
    clock.set(now);
    let later = intent(1, 1, now + 5 * MINUTE, 1);
    match op.evaluate(&later, &element(2)) {
        Err(PortError::IntentRejected) => true,
        Ok(_) => false,
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn fr_reg_05_replay_entry_with_expiry_exactly_now_is_forgotten() {
    assert!(!factor_entry_remembered(EXPIRY), "expiry == now: forgotten");
}

#[test]
fn fr_reg_05_replay_entry_with_expiry_one_millisecond_after_now_is_still_remembered() {
    assert!(factor_entry_remembered(EXPIRY - 1), "expiry == now + 1 ms");
}

#[test]
fn fr_reg_05_replay_entry_is_forgotten_after_its_expiry_and_remembered_long_before() {
    assert!(factor_entry_remembered(T0 + 1));
    assert!(!factor_entry_remembered(EXPIRY + 1));
}

/// Run path: usage after repeating elements 0 and 1 with a renewed token at `now` (first evaluated at `T0`).
fn run_usage_after_repeat(now: i64) -> u32 {
    let (op, clock) = operator();
    let token = enclave_intent(1, 10, EXPIRY, 1);
    for n in 0..2 {
        op.evaluate_for_run(&token, &element(n)).expect("fresh");
    }
    assert_eq!(op.run_usage(&run_id(1)), 2);
    clock.set(now);
    let renewed = enclave_intent(1, 10, now + 5 * MINUTE, 1);
    for n in 0..2 {
        op.evaluate_for_run(&renewed, &element(n)).expect("repeat");
    }
    op.run_usage(&run_id(1))
}

#[test]
fn fr_reg_05_two_run_entries_with_equal_expiry_are_both_remembered_one_millisecond_before_it() {
    assert_eq!(
        run_usage_after_repeat(EXPIRY - 1),
        2,
        "both cached: no new count"
    );
}

#[test]
fn fr_reg_05_two_run_entries_with_equal_expiry_are_both_forgotten_at_it() {
    assert_eq!(
        run_usage_after_repeat(EXPIRY),
        4,
        "both evaluated and counted again: neither survives its expiry"
    );
}

#[test]
fn fr_reg_05_entries_with_different_expiries_are_forgotten_one_by_one() {
    let (op, clock) = operator();
    let early = enclave_intent(1, 10, T0 + 2 * MINUTE, 1);
    let late = enclave_intent(1, 10, T0 + 4 * MINUTE, 2);
    op.evaluate_for_run(&early, &element(0)).expect("early");
    op.evaluate_for_run(&late, &element(1)).expect("late");
    assert_eq!(op.run_usage(&run_id(1)), 2);
    clock.set(T0 + 2 * MINUTE);
    // The early entry is forgotten at its expiry, the late one is not.
    let renewed_early = enclave_intent(1, 10, T0 + 6 * MINUTE, 1);
    let renewed_late = enclave_intent(1, 10, T0 + 6 * MINUTE, 2);
    op.evaluate_for_run(&renewed_late, &element(1))
        .expect("cached");
    assert_eq!(op.run_usage(&run_id(1)), 2, "the late entry is a cache hit");
    op.evaluate_for_run(&renewed_early, &element(0))
        .expect("evaluated again");
    assert_eq!(op.run_usage(&run_id(1)), 3, "the early entry was forgotten");
}

#[test]
fn fr_reg_05_two_factor_entries_with_equal_expiry_are_forgotten_together() {
    let (op, clock) = operator();
    op.evaluate(&intent(1, 1, EXPIRY, 1), &element(1))
        .expect("first");
    op.evaluate(&intent(1, 2, EXPIRY, 2), &element(2))
        .expect("second");
    clock.set(EXPIRY - 1);
    for (nonce, other) in [(1u8, 5u32), (2, 6)] {
        assert_eq!(
            op.evaluate(&intent(1, 3, EXPIRY + MINUTE, nonce), &element(other)),
            Err(PortError::IntentRejected),
            "nonce {nonce} still bound one millisecond before the expiry"
        );
    }
    clock.set(EXPIRY);
    for (nonce, other) in [(1u8, 5u32), (2, 6)] {
        op.evaluate(&intent(1, 3, EXPIRY + MINUTE, nonce), &element(other))
            .unwrap_or_else(|e| panic!("nonce {nonce} must be free at the expiry: {e:?}"));
    }
}
