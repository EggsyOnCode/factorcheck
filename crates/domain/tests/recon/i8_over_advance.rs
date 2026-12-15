//! I8 (FR-REC-05, FR-REC-06; D-01, D-s3-l3c-2): per customer, the sum of active outstanding purchase amounts of
//! all factors must not exceed the customer's approved-unpaid amount (`approved - paid - credited`, floored at
//! zero, over usable invoices). A breach alerts every affected factor with its own purchase IDs and a bucketed
//! ratio `ceil(breach * 10000 / approved_unpaid)`, and the supplier with a `SupplierNotice` (D-29). A zero base
//! gives the top bucket.

use crate::common::*;
use factorcheck_domain::reconciliation::{AlertContent, AlertKind};

fn over_advance_fixture() -> (
    factorcheck_domain::reconciliation::SupplierInput,
    Vec<factorcheck_domain::reconciliation::FactorInput>,
) {
    // Customer 1: invoice 1 approved-unpaid 1000, invoice 2 approved 1000 credited 600 (400). Total 1400.
    let s = supplier(vec![balanced(
        1,
        vec![invoice(1, 1000), with_credit(invoice(2, 1000), 600)],
    )]);
    let f1 = factor(1, vec![purchase(1, 1, 1000, 1000)]);
    let f2 = factor(2, vec![purchase(2, 2, 1000, 900)]);
    (s, vec![f1, f2])
}

#[test]
fn i8_outstanding_equal_to_approved_unpaid_is_not_a_breach() {
    let s = supplier(vec![balanced(1, vec![invoice(1, 1000)])]);
    let out = run_ok(1, &s, &[factor(1, vec![purchase(1, 1, 1000, 1000)])]);
    assert_no_alerts(&out);
}

#[test]
fn i8_over_advance_alerts_each_affected_factor_and_the_supplier() {
    let (s, factors) = over_advance_fixture();
    let out = run_ok(2, &s, &factors);
    // breach 1900 - 1400 = 500; ceil(500 * 10000 / 1400) = 3572 bp -> bucket 2
    assert_eq!(bucket_index(3572), 2);
    for (who_n, purchase_n) in [(1, 1), (2, 2)] {
        match single_alert(&out, who_n) {
            AlertContent::OverAdvance {
                customer,
                purchase_ids,
                bucket,
            } => {
                assert_eq!(*customer, pseudo(1));
                assert_eq!(purchase_ids, &vec![pid(purchase_n)]);
                assert_bucket(bucket, 2);
            }
            other => panic!("factor {who_n}: {other:?}"),
        }
    }
    match single_alert(&out, SUPPLIER) {
        AlertContent::SupplierNotice {
            kind,
            customer,
            bucket,
        } => {
            assert_eq!(*kind, AlertKind::OverAdvanceDetected);
            assert_eq!(*customer, pseudo(1));
            assert_bucket(&bucket.expect("bucket"), 2);
        }
        other => panic!("supplier: {other:?}"),
    }
}

#[test]
fn i8_ratio_equal_to_a_bucket_bound_stays_in_the_lower_bucket() {
    // approved-unpaid 10 000, outstanding 10 500: ratio exactly 500 bp -> bucket 0 (inclusive upper bound)
    let s = supplier(vec![balanced(1, vec![invoice(1, 10_000)])]);
    let out = run_ok(1, &s, &[factor(1, vec![purchase(1, 1, 10_000, 10_500)])]);
    match single_alert(&out, 1) {
        AlertContent::OverAdvance { bucket, .. } => assert_bucket(bucket, 0),
        other => panic!("{other:?}"),
    }
}

#[test]
fn i8_ratio_just_above_a_bucket_bound_moves_to_the_next_bucket() {
    // breach 1 on 10 000 would be 1 bp; breach 501 gives 501 bp -> bucket 1, and 5001 bp -> top bucket
    let s = supplier(vec![balanced(1, vec![invoice(1, 10_000)])]);
    let out = run_ok(1, &s, &[factor(1, vec![purchase(1, 1, 10_000, 10_501)])]);
    match single_alert(&out, 1) {
        AlertContent::OverAdvance { bucket, .. } => assert_bucket(bucket, 1),
        other => panic!("{other:?}"),
    }
    let out = run_ok(1, &s, &[factor(1, vec![purchase(1, 1, 10_000, 15_001)])]);
    match single_alert(&out, 1) {
        AlertContent::OverAdvance { bucket, .. } => assert_bucket(bucket, 3),
        other => panic!("{other:?}"),
    }
}

#[test]
fn i8_fractional_ratio_rounds_up_not_down() {
    // base 3, breach 1: 3333.33 bp rounds up to 3334 -> bucket 2; base 20_000 breach 10_001: 5000.5 -> 5001 -> bucket 3
    let s = supplier(vec![balanced(1, vec![invoice(1, 3)])]);
    let out = run_ok(1, &s, &[factor(1, vec![purchase(1, 1, 3, 4)])]);
    match single_alert(&out, 1) {
        AlertContent::OverAdvance { bucket, .. } => assert_bucket(bucket, 2),
        other => panic!("{other:?}"),
    }
    let s = supplier(vec![balanced(1, vec![invoice(1, 20_000)])]);
    let out = run_ok(1, &s, &[factor(1, vec![purchase(1, 1, 20_000, 30_001)])]);
    match single_alert(&out, 1) {
        AlertContent::OverAdvance { bucket, .. } => assert_bucket(bucket, 3),
        other => panic!("{other:?}"),
    }
}

#[test]
fn i8_zero_approved_unpaid_gives_the_top_bucket() {
    // approved 1000 fully paid on the customer side but still Approved: approved-unpaid 0
    let mut inv = invoice(1, 1000);
    inv.paid = usd(1000);
    let s = supplier(vec![balanced(1, vec![inv])]);
    let out = run_ok(1, &s, &[factor(1, vec![purchase(1, 1, 1000, 100)])]);
    match single_alert(&out, 1) {
        AlertContent::OverAdvance { bucket, .. } => assert_bucket(bucket, 3),
        other => panic!("{other:?}"),
    }
}

#[test]
fn s06_credit_notes_push_approved_unpaid_below_outstanding() {
    // approved 1000, credit note 400: approved-unpaid 600, outstanding 1000, breach 400, 6667 bp -> top bucket
    let s = supplier(vec![balanced(1, vec![with_credit(invoice(1, 1000), 400)])]);
    let out = run_ok(1, &s, &[factor(1, vec![purchase(1, 1, 1000, 1000)])]);
    match single_alert(&out, 1) {
        AlertContent::OverAdvance {
            customer,
            purchase_ids,
            bucket,
        } => {
            assert_eq!(*customer, pseudo(1));
            assert_eq!(purchase_ids, &vec![pid(1)]);
            assert_bucket(bucket, 3);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn i8_approved_unpaid_subtracts_paid_amounts() {
    // approved 1000, customer paid 400 (status Approved so I9 stays out of it): approved-unpaid 600
    let mut inv = invoice(1, 1000);
    inv.paid = usd(400);
    let s = supplier(vec![balanced(1, vec![inv])]);
    let out = run_ok(1, &s, &[factor(1, vec![purchase(1, 1, 1000, 601)])]);
    assert!(matches!(
        single_alert(&out, 1),
        AlertContent::OverAdvance { .. }
    ));
    let out = run_ok(1, &s, &[factor(1, vec![purchase(1, 1, 1000, 600)])]);
    assert_no_alerts(&out);
}

#[test]
fn i8_invoice_without_an_approved_amount_attests_nothing() {
    let mut inv = invoice(1, 1000);
    inv.approved = None;
    let s = supplier(vec![balanced(1, vec![inv])]);
    let out = run_ok(1, &s, &[factor(1, vec![purchase(1, 1, 1000, 1)])]);
    match single_alert(&out, 1) {
        AlertContent::OverAdvance { bucket, .. } => assert_bucket(bucket, 3),
        other => panic!("{other:?}"),
    }
}

#[test]
fn i8_only_affected_factors_are_alerted_and_others_get_nothing() {
    // customer 1 over-advanced by factor 1; factor 3 only holds customer 2 (fine)
    let s = supplier(vec![
        balanced(1, vec![invoice(1, 100)]),
        balanced(2, vec![invoice(2, 100)]),
    ]);
    let f1 = factor(1, vec![purchase(1, 1, 100, 200)]);
    let f3 = factor(3, vec![purchase(3, 2, 100, 100)]);
    let out = run_ok(2, &s, &[f1, f3]);
    assert!(matches!(
        single_alert(&out, 1),
        AlertContent::OverAdvance { .. }
    ));
    assert!(alerts_of(&out, 3).is_empty());
}

#[test]
fn i8_each_factor_sees_only_its_own_purchase_ids_in_ascending_order() {
    // customer 1: invoices 1, 2, 3 (100 each); factor 1 holds purchases 9 and 3, factor 2 holds purchase 5
    let s = supplier(vec![balanced(
        1,
        vec![invoice(1, 100), invoice(2, 100), invoice(3, 100)],
    )]);
    let f1 = factor(1, vec![purchase(9, 1, 100, 150), purchase(3, 2, 100, 100)]);
    let f2 = factor(2, vec![purchase(5, 3, 100, 100)]);
    let out = run_ok(3, &s, &[f1, f2]);
    match single_alert(&out, 1) {
        AlertContent::OverAdvance { purchase_ids, .. } => {
            assert_eq!(purchase_ids, &vec![pid(3), pid(9)]);
        }
        other => panic!("{other:?}"),
    }
    match single_alert(&out, 2) {
        AlertContent::OverAdvance { purchase_ids, .. } => {
            assert_eq!(purchase_ids, &vec![pid(5)]);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn i8_is_evaluated_per_customer_not_across_customers() {
    // customer 1 has slack 500, customer 2 is over by 100: no netting between customers
    let s = supplier(vec![
        balanced(1, vec![invoice(1, 1000)]),
        balanced(2, vec![invoice(2, 100)]),
    ]);
    let f1 = factor(1, vec![purchase(1, 1, 1000, 500)]);
    let f2 = factor(2, vec![purchase(2, 2, 100, 200)]);
    let out = run_ok(2, &s, &[f1, f2]);
    assert!(alerts_of(&out, 1).is_empty());
    match single_alert(&out, 2) {
        AlertContent::OverAdvance { customer, .. } => assert_eq!(*customer, pseudo(2)),
        other => panic!("{other:?}"),
    }
}
