//! FR-REG-06 (D-07): per-factor evaluation rate limit, sliding 1 h in-memory window per operator, default
//! 1 000 per hour, configurable; counts are observable, inputs are never logged.

use crate::common::*;
use factorcheck_operator::OperatorConfig;
use factorcheck_ports::{BlindedElement, OprfOperator, PortError};

fn limited(max: u32) -> (TestOperator, TestClock) {
    let r = rig(41, || OperatorConfig {
        rate_limit_max: max,
        ..config()
    });
    let clock = r.clock.clone();
    (r.operators.into_iter().next().expect("operator"), clock)
}

fn b(n: u8) -> BlindedElement {
    blind(&[n], &mut DetRng::new(u64::from(n))).1
}

/// Evaluates factor `f` with a fresh nonce `nonce_n`; the intent expires 5 minutes after the current clock.
fn eval(op: &TestOperator, clock: &TestClock, f: u8, nonce_n: u8) -> Result<(), PortError> {
    op.evaluate(
        &intent(f, 1, clock.millis() + 5 * MINUTE, nonce_n),
        &b(nonce_n),
    )
    .map(|_| ())
}

#[test]
fn fr_reg_06_default_limit_is_one_thousand_per_hour() {
    let c = config();
    assert_eq!((c.rate_limit_max, c.rate_limit_window_secs), (1000, 3600));
}

#[test]
fn fr_reg_06_evaluations_over_the_limit_are_rate_limited() {
    let (op, clock) = limited(3);
    for n in 1..=3 {
        eval(&op, &clock, 1, n).expect("within quota");
    }
    let err = eval(&op, &clock, 1, 4).expect_err("fourth");
    assert_eq!(err, PortError::RateLimited);
    assert_eq!(err.code(), "port.rate_limited");
}

#[test]
fn fr_reg_06_the_limit_applies_per_factor() {
    let (op, clock) = limited(2);
    eval(&op, &clock, 1, 1).expect("f1 a");
    eval(&op, &clock, 1, 2).expect("f1 b");
    assert_eq!(eval(&op, &clock, 1, 3), Err(PortError::RateLimited));
    eval(&op, &clock, 2, 1).expect("factor 2 has its own quota");
    eval(&op, &clock, 3, 1).expect("factor 3 has its own quota");
}

#[test]
fn fr_reg_06_window_slides_one_unit_frees_as_each_evaluation_ages_out() {
    let (op, clock) = limited(3);
    eval(&op, &clock, 1, 1).expect("t0");
    clock.set(T0 + 30 * MINUTE);
    eval(&op, &clock, 1, 2).expect("t0+30m");
    clock.set(T0 + 40 * MINUTE);
    eval(&op, &clock, 1, 3).expect("t0+40m");

    clock.set(T0 + HOUR - 1);
    assert_eq!(
        eval(&op, &clock, 1, 4),
        Err(PortError::RateLimited),
        "the t0 unit is still inside the window"
    );

    clock.set(T0 + HOUR);
    eval(&op, &clock, 1, 5).expect("the t0 unit aged out exactly one hour later");
    assert_eq!(
        eval(&op, &clock, 1, 6),
        Err(PortError::RateLimited),
        "only one unit freed"
    );

    clock.set(T0 + 90 * MINUTE + 1);
    eval(&op, &clock, 1, 7).expect("the t0+30m unit aged out");
}

#[test]
fn fr_reg_06_refused_evaluations_do_not_count_against_the_quota() {
    let (op, clock) = limited(1);
    eval(&op, &clock, 1, 1).expect("t0");
    clock.set(T0 + 10 * MINUTE);
    for n in 2..8 {
        assert_eq!(eval(&op, &clock, 1, n), Err(PortError::RateLimited));
    }
    clock.set(T0 + HOUR);
    eval(&op, &clock, 1, 9).expect("refusals did not extend the window");
}

#[test]
fn fr_reg_06_rejected_intents_do_not_consume_quota() {
    let (op, clock) = limited(1);
    for n in 1..6 {
        let mut bad = intent(1, 1, T0 + MINUTE, n);
        bad.purchase_id = purchase(99);
        assert_eq!(op.evaluate(&bad, &b(n)), Err(PortError::IntentRejected));
    }
    eval(&op, &clock, 1, 9).expect("the quota is untouched");
}

#[test]
fn fr_reg_06_a_replayed_request_counts_once() {
    let (op, clock) = limited(1);
    let token = intent(1, 1, T0 + 5 * MINUTE, 1);
    op.evaluate(&token, &b(1)).expect("first");
    op.evaluate(&token, &b(1)).expect("replay is free");
    assert_eq!(op.usage(&factor(1)), 1);
    assert_eq!(
        eval(&op, &clock, 1, 2),
        Err(PortError::RateLimited),
        "a new request is over quota"
    );
}

#[test]
fn fr_reg_06_usage_counts_accepted_evaluations_in_the_window() {
    let (op, clock) = limited(10);
    assert_eq!(op.usage(&factor(1)), 0);
    eval(&op, &clock, 1, 1).expect("a");
    eval(&op, &clock, 1, 2).expect("b");
    eval(&op, &clock, 2, 1).expect("other factor");
    assert_eq!(op.usage(&factor(1)), 2);
    assert_eq!(op.usage(&factor(2)), 1);
    clock.set(T0 + HOUR);
    assert_eq!(op.usage(&factor(1)), 0, "aged out of the window");
}

#[test]
fn fr_reg_06_quota_is_in_memory_and_resets_on_restart() {
    let (op, clock) = limited(1);
    eval(&op, &clock, 1, 1).expect("uses the quota");
    assert_eq!(eval(&op, &clock, 1, 2), Err(PortError::RateLimited));
    drop(op);
    let (restarted, clock2) = limited(1);
    eval(&restarted, &clock2, 1, 2).expect("a restarted operator starts with an empty window");
}

#[test]
fn fr_reg_06_window_length_is_configurable() {
    let r = rig(42, || OperatorConfig {
        rate_limit_max: 1,
        rate_limit_window_secs: 60,
        ..config()
    });
    let clock = r.clock.clone();
    let op = r.operators.into_iter().next().expect("operator");
    eval(&op, &clock, 1, 1).expect("first");
    clock.set(T0 + MINUTE - 1);
    assert_eq!(eval(&op, &clock, 1, 2), Err(PortError::RateLimited));
    clock.set(T0 + MINUTE);
    eval(&op, &clock, 1, 3).expect("a 60 s window has passed");
}

#[test]
fn fr_reg_06_enumeration_probe_beyond_the_limit_learns_nothing_more() {
    // A factor probing guessed references: after `max` evaluations every further probe is refused.
    let (op, clock) = limited(5);
    let outcomes: Vec<_> = (1..=20u8).map(|n| eval(&op, &clock, 1, n)).collect();
    assert_eq!(outcomes.iter().filter(|o| o.is_ok()).count(), 5);
    assert!(outcomes[5..]
        .iter()
        .all(|o| *o == Err(PortError::RateLimited)));
}
