//! I10 (FR-REC-05, FR-REC-06; D-01, D-s3-l3c-2): per customer, `opening + sum(approved) - sum(paid) -
//! sum(credited)` over usable invoices must equal `closing` within `roll_forward_tolerance` (absolute
//! difference, inclusive). A break gives the supplier a SupplierNotice of kind RollForwardBreakDetected and every
//! factor with a purchase on that customer a RollForwardBreak, both with bucket
//! `ceil(difference * 10000 / closing)` (zero closing gives the top bucket).

use crate::common::*;
use factorcheck_domain::reconciliation::{AlertContent, AlertKind, RunOutput};

/// Customer 1: opening 1000, invoice 1 approved 500 (computed closing 1500), the given closing and tolerance;
/// factor 1 holds invoice 1 at 500 outstanding, factor 2 holds only a purchase on customer 2.
fn run_closing(closing: i128, tolerance: i128) -> Vec<RunOutput> {
    let s = supplier(vec![
        section(1, 1000, closing, vec![invoice(1, 500)]),
        balanced(2, vec![invoice(2, 100)]),
    ]);
    let f1 = factor(1, vec![purchase(1, 1, 500, 500)]);
    let f2 = factor(2, vec![purchase(2, 2, 100, 100)]);
    let mut p = params();
    p.roll_forward_tolerance = usd(tolerance);
    run(&p, 2, &s, &[f1, f2]).expect("evaluate")
}

fn assert_break(out: &[RunOutput], bucket: u8) {
    match single_alert(out, 1) {
        AlertContent::RollForwardBreak {
            customer,
            bucket: b,
        } => {
            assert_eq!(*customer, pseudo(1));
            assert_bucket(b, bucket);
        }
        other => panic!("{other:?}"),
    }
    match single_alert(out, SUPPLIER) {
        AlertContent::SupplierNotice {
            kind,
            customer,
            bucket: b,
        } => {
            assert_eq!(*kind, AlertKind::RollForwardBreakDetected);
            assert_eq!(*customer, pseudo(1));
            assert_bucket(&b.expect("bucket"), bucket);
        }
        other => panic!("{other:?}"),
    }
    assert!(
        alerts_of(out, 2).is_empty(),
        "unaffected factor is not told"
    );
}

#[test]
fn i10_conserved_roll_forward_raises_nothing() {
    assert_no_alerts(&run_closing(1500, 0));
}

#[test]
fn i10_closing_below_the_computed_value_is_a_break() {
    // computed 1500, closing 1300: difference 200, ceil(200 * 10000 / 1300) = 1539 bp -> bucket 1
    assert_break(&run_closing(1300, 0), 1);
}

#[test]
fn i10_closing_above_the_computed_value_is_a_break_too() {
    // computed 1500, closing 1700: difference 200, ceil(200 * 10000 / 1700) = 1177 bp -> bucket 1
    assert_break(&run_closing(1700, 0), 1);
}

#[test]
fn i10_difference_equal_to_the_tolerance_is_not_a_break() {
    assert_no_alerts(&run_closing(1400, 100));
    assert_no_alerts(&run_closing(1600, 100));
}

#[test]
fn i10_difference_one_above_the_tolerance_is_a_break() {
    // difference 101 on closing 1399: ceil(101 * 10000 / 1399) = 722 bp -> bucket 1
    assert_break(&run_closing(1399, 100), 1);
}

#[test]
fn i10_zero_closing_gives_the_top_bucket() {
    assert_break(&run_closing(0, 0), 3);
}

#[test]
fn i10_paid_and_credited_amounts_reduce_the_computed_closing() {
    // opening 0, approved 1000, paid 300 (Approved status keeps I9 out), credited 200: closing must be 500
    let mut inv = invoice(1, 1000);
    inv.paid = usd(300);
    let inv = with_credit(inv, 200);
    let s = supplier(vec![section(1, 0, 500, vec![inv.clone()])]);
    assert_no_alerts(&run_ok(1, &s, &[]));
    let s = supplier(vec![section(1, 0, 600, vec![inv])]);
    let out = run_ok(1, &s, &[]);
    assert!(matches!(
        single_alert(&out, SUPPLIER),
        AlertContent::SupplierNotice {
            kind: AlertKind::RollForwardBreakDetected,
            ..
        }
    ));
}

#[test]
fn i10_without_factor_purchases_only_the_supplier_is_told() {
    let s = supplier(vec![section(1, 0, 7, vec![invoice(1, 500)])]);
    let out = run_ok(1, &s, &[factor(1, vec![])]);
    assert!(alerts_of(&out, 1).is_empty());
    assert!(matches!(
        single_alert(&out, SUPPLIER),
        AlertContent::SupplierNotice { .. }
    ));
}

#[test]
fn i10_is_evaluated_per_customer() {
    // customer 1 breaks, customer 2 is conserved: one notice only, for customer 1
    let out = run_closing(1300, 0);
    let notices: Vec<_> = alerts_of(&out, SUPPLIER).iter().collect();
    assert_eq!(notices.len(), 1, "{notices:?}");
}
