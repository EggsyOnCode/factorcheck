//! NFR-11 (lane L6c): the replay cache must not make an evaluation cost grow with the number of remembered
//! requests (a run of 100 000 invoices fills the cache with 100 000 entries; scanning all of them on every
//! evaluation is quadratic). Behaviour is unchanged by any fix: replay, expiry and quota are pinned here too.

use crate::common::*;
use factorcheck_ports::{BlindedElement, OprfOperator, PortError};
use std::time::{Duration, Instant};

fn element(n: u32) -> BlindedElement {
    blind(&n.to_le_bytes(), &mut DetRng::new(u64::from(n) + 1)).1
}

fn operator() -> (TestOperator, TestClock) {
    let r = rig(81, config);
    let clock = r.clock.clone();
    (r.operators.into_iter().next().expect("operator"), clock)
}

/// Time of `replays` cached repeats over the first elements of an operator that remembers `entries` requests.
/// Smallest of three rounds, to be robust against a loaded machine.
fn replay_time(entries: u32, replays: u32) -> Duration {
    let (op, _) = operator();
    let token = enclave_intent(1, entries, T0 + 5 * MINUTE, 1);
    let elements: Vec<BlindedElement> = (0..entries).map(element).collect();
    for e in &elements {
        op.evaluate_for_run(&token, e).expect("fresh evaluation");
    }
    let mut best = Duration::MAX;
    for _ in 0..3 {
        let started = Instant::now();
        for i in 0..replays {
            let e = &elements[(i % entries.min(50)) as usize];
            op.evaluate_for_run(&token, e).expect("cached repeat");
        }
        best = best.min(started.elapsed());
    }
    best
}

#[test]
fn nfr_11_a_cached_repeat_costs_the_same_with_10_000_remembered_requests_as_with_10() {
    let small = replay_time(10, 2_000);
    let large = replay_time(10_000, 2_000);
    assert!(
        large.as_nanos() * 2 < small.as_nanos() * 5,
        "a repeat took {large:?} per 2000 with 10 000 cached requests against {small:?} with 10: \
         the replay cache is scanned in full on every evaluation"
    );
}

#[test]
fn nfr_11_expired_entries_are_forgotten_so_the_nonce_can_carry_another_element() {
    let (op, clock) = operator();
    let first = intent(1, 1, T0 + MINUTE, 1);
    op.evaluate(&first, &element(1)).expect("first");
    assert_eq!(
        op.evaluate(&first, &element(2)),
        Err(PortError::IntentRejected),
        "inside the expiry the nonce is bound to its element"
    );
    clock.set(T0 + 2 * MINUTE);
    let later = intent(1, 1, T0 + 3 * MINUTE, 1);
    op.evaluate(&later, &element(2))
        .expect("after the expiry the old entry no longer binds the nonce");
}

#[test]
fn nfr_11_run_entries_expire_and_a_repeat_after_expiry_is_a_new_counted_unit() {
    let (op, clock) = operator();
    let token = enclave_intent(1, 10, T0 + 5 * MINUTE, 1);
    let firsts: Vec<_> = (0..3)
        .map(|n| op.evaluate_for_run(&token, &element(n)).expect("fresh"))
        .collect();
    assert_eq!(op.run_usage(&run_id(1)), 3);
    // Inside the expiry a repeat is free and identical.
    for (n, first) in firsts.iter().enumerate() {
        assert_eq!(
            &op.evaluate_for_run(&token, &element(n as u32))
                .expect("repeat"),
            first
        );
    }
    assert_eq!(op.run_usage(&run_id(1)), 3);
    // After the expiry the cache has forgotten them: a repeat under a new token is evaluated and counted again.
    clock.set(T0 + 6 * MINUTE);
    let renewed = enclave_intent(1, 10, T0 + 12 * MINUTE, 1);
    for n in 0..3 {
        op.evaluate_for_run(&renewed, &element(n))
            .expect("evaluated again");
    }
    assert_eq!(op.run_usage(&run_id(1)), 6);
}

#[test]
fn nfr_11_the_run_quota_still_refuses_the_element_beyond_the_declared_count() {
    let (op, _) = operator();
    let token = enclave_intent(1, 5, T0 + 5 * MINUTE, 1);
    for n in 0..5 {
        op.evaluate_for_run(&token, &element(n))
            .expect("within quota");
    }
    assert_eq!(
        op.evaluate_for_run(&token, &element(5)),
        Err(PortError::RateLimited)
    );
    op.evaluate_for_run(&token, &element(4))
        .expect("a cached repeat at the limit");
    assert_eq!(op.run_usage(&run_id(1)), 5);
}
