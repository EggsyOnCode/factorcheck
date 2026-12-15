//! FR-REC-08 and S08 (D-s3-l3c-2): a receipt at a factor for an invoice whose customer-side payment state is
//! NotPaid raises EarlyRepaymentFlag to that factor (purchase IDs of its purchases with receipts) and a
//! SupplierNotice without bucket to the supplier. State Unknown gives RemittanceUnknown instead, state Paid
//! gives no flag.

use crate::common::*;
use factorcheck_domain::reconciliation::{AlertContent, AlertKind};
use factorcheck_domain::shared::InvoiceStatus;

#[test]
fn s08_repayment_from_new_money_raises_an_early_repayment_flag() {
    let s = supplier(vec![balanced(1, vec![invoice(1, 1000)])]);
    let f = factor(
        1,
        vec![with_receipts(
            purchase(1, 1, 1000, 1000),
            vec![receipt(date(2026, 3, 10), 400)],
        )],
    );
    let out = run_ok(1, &s, &[f]);
    match single_alert(&out, 1) {
        AlertContent::EarlyRepayment {
            customer,
            purchase_ids,
        } => {
            assert_eq!(*customer, pseudo(1));
            assert_eq!(purchase_ids, &vec![pid(1)]);
        }
        other => panic!("{other:?}"),
    }
    match single_alert(&out, SUPPLIER) {
        AlertContent::SupplierNotice {
            kind,
            customer,
            bucket,
        } => {
            assert_eq!(*kind, AlertKind::EarlyRepaymentFlag);
            assert_eq!(*customer, pseudo(1));
            assert!(bucket.is_none());
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn fr_rec_08_every_not_paid_status_counts() {
    for status in [
        InvoiceStatus::Received,
        InvoiceStatus::Approved,
        InvoiceStatus::Scheduled,
        InvoiceStatus::Rejected,
        InvoiceStatus::Credited,
    ] {
        let s = supplier(vec![balanced(
            1,
            vec![with_status(invoice(1, 1000), status)],
        )]);
        let f = factor(
            1,
            vec![with_receipts(
                purchase(1, 1, 1000, 1000),
                vec![receipt(date(2026, 3, 10), 1)],
            )],
        );
        let out = run_ok(1, &s, &[f]);
        assert!(
            alerts_of(&out, 1)
                .iter()
                .any(|a| matches!(a, AlertContent::EarlyRepayment { .. })),
            "{status:?}: {:?}",
            alerts_of(&out, 1)
        );
    }
}

#[test]
fn fr_rec_08_no_flag_when_the_customer_has_paid() {
    let s = supplier(vec![balanced(
        1,
        vec![paid_invoice(1, 1000, 1000, date(2026, 3, 2))],
    )]);
    let f = factor(
        1,
        vec![with_receipts(
            purchase(1, 1, 1000, 0),
            vec![receipt(date(2026, 3, 4), 1000)],
        )],
    );
    assert_no_alerts(&run_ok(1, &s, &[f]));
}

#[test]
fn fr_rec_08_no_flag_without_a_receipt() {
    let s = supplier(vec![balanced(1, vec![invoice(1, 1000)])]);
    assert_no_alerts(&run_ok(
        1,
        &s,
        &[factor(1, vec![purchase(1, 1, 1000, 1000)])],
    ));
}

#[test]
fn fr_rec_08_a_zero_amount_receipt_is_not_a_repayment() {
    let s = supplier(vec![balanced(1, vec![invoice(1, 1000)])]);
    let f = factor(
        1,
        vec![with_receipts(
            purchase(1, 1, 1000, 1000),
            vec![receipt(date(2026, 3, 10), 0)],
        )],
    );
    assert_no_alerts(&run_ok(1, &s, &[f]));
}

#[test]
fn fr_rec_08_unknown_payment_state_reports_unknown_instead_of_a_flag() {
    let s = supplier(vec![balanced(
        1,
        vec![with_status(invoice(1, 1000), InvoiceStatus::Unknown)],
    )]);
    let f = factor(
        1,
        vec![with_receipts(
            purchase(1, 1, 1000, 1000),
            vec![receipt(date(2026, 3, 10), 400)],
        )],
    );
    let out = run_ok(1, &s, &[f]);
    assert!(matches!(
        single_alert(&out, 1),
        AlertContent::RemittanceUnknown { .. }
    ));
}

#[test]
fn fr_rec_08_only_the_factor_that_received_the_repayment_is_flagged() {
    let s = supplier(vec![balanced(1, vec![invoice(1, 1000), invoice(2, 1000)])]);
    let f1 = factor(
        1,
        vec![with_receipts(
            purchase(1, 1, 1000, 1000),
            vec![receipt(date(2026, 3, 10), 400)],
        )],
    );
    let f2 = factor(2, vec![purchase(2, 2, 1000, 1000)]);
    let out = run_ok(2, &s, &[f1, f2]);
    assert!(matches!(
        single_alert(&out, 1),
        AlertContent::EarlyRepayment { .. }
    ));
    assert!(alerts_of(&out, 2).is_empty());
}
