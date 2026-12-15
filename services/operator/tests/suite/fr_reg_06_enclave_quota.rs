//! FR-REG-06 `[AMENDED D-43]`: for an enclave run the quota is the number of invoices declared for the run,
//! replacing the per-factor hourly limit.

use crate::common::*;
use factorcheck_operator::OperatorConfig;
use factorcheck_ports::{BlindedElement, OprfOperator, PortError};

fn op_with_hourly(max: u32) -> (TestOperator, TestClock) {
    let r = rig(61, || OperatorConfig {
        rate_limit_max: max,
        ..config()
    });
    let clock = r.clock.clone();
    (r.operators.into_iter().next().expect("operator"), clock)
}

fn b(n: u8) -> BlindedElement {
    blind(&[n], &mut DetRng::new(u64::from(n))).1
}

fn run_eval(op: &TestOperator, run_n: u8, declared: u32, nonce_n: u8) -> Result<(), PortError> {
    op.evaluate_for_run(
        &enclave_intent(run_n, declared, T0 + 5 * MINUTE, nonce_n),
        &b(nonce_n),
    )
    .map(|_| ())
}

#[test]
fn fr_reg_06_run_quota_is_the_declared_invoice_count() {
    let (op, _) = op_with_hourly(1000);
    run_eval(&op, 1, 2, 1).expect("1 of 2");
    run_eval(&op, 1, 2, 2).expect("2 of 2");
    let err = run_eval(&op, 1, 2, 3).expect_err("third");
    assert_eq!(err, PortError::RateLimited);
    assert_eq!(err.code(), "port.rate_limited");
}

#[test]
fn fr_reg_06_the_per_factor_hourly_limit_does_not_apply_to_runs() {
    let (op, _) = op_with_hourly(1);
    for n in 1..=5 {
        run_eval(&op, 1, 5, n)
            .unwrap_or_else(|e| panic!("evaluation {n} of a 5-invoice run: {e:?}"));
    }
    assert_eq!(run_eval(&op, 1, 5, 6), Err(PortError::RateLimited));
}

#[test]
fn fr_reg_06_runs_have_independent_quotas() {
    let (op, _) = op_with_hourly(1000);
    run_eval(&op, 1, 1, 1).expect("run 1");
    assert_eq!(run_eval(&op, 1, 1, 2), Err(PortError::RateLimited));
    run_eval(&op, 2, 1, 3).expect("run 2 is unaffected");
}

#[test]
fn fr_reg_06_a_run_declaring_zero_invoices_gets_no_evaluations() {
    let (op, _) = op_with_hourly(1000);
    assert_eq!(run_eval(&op, 1, 0, 1), Err(PortError::RateLimited));
}

#[test]
fn fr_reg_06_a_replayed_run_request_counts_once() {
    let (op, _) = op_with_hourly(1000);
    let token = enclave_intent(1, 1, T0 + 5 * MINUTE, 1);
    op.evaluate_for_run(&token, &b(1)).expect("first");
    op.evaluate_for_run(&token, &b(1)).expect("replay is free");
    assert_eq!(op.run_usage(&run_id(1)), 1);
    assert_eq!(run_eval(&op, 1, 1, 2), Err(PortError::RateLimited));
}

#[test]
fn fr_reg_06_refused_and_rejected_run_requests_do_not_count() {
    let (op, _) = op_with_hourly(1000);
    let mut bad = enclave_intent(1, 2, T0 + 5 * MINUTE, 1);
    bad.declared_invoices = 5; // breaks the signature
    assert_eq!(
        op.evaluate_for_run(&bad, &b(1)),
        Err(PortError::IntentRejected)
    );
    assert_eq!(op.run_usage(&run_id(1)), 0);
    run_eval(&op, 1, 2, 2).expect("1");
    run_eval(&op, 1, 2, 3).expect("2");
    for n in 4..8 {
        assert_eq!(run_eval(&op, 1, 2, n), Err(PortError::RateLimited));
    }
    assert_eq!(op.run_usage(&run_id(1)), 2);
}

#[test]
fn fr_reg_06_run_usage_does_not_touch_factor_usage() {
    let (op, _) = op_with_hourly(1000);
    run_eval(&op, 1, 3, 1).expect("run");
    assert_eq!(op.usage(&factor(1)), 0);
    assert_eq!(op.run_usage(&run_id(1)), 1);
}
