//! FR-REC-07 and S09 (D-11, D-47, FR-SRC-04; D-s3-l3c-2): a remittance check whose payment state is Unknown
//! reports Unknown to the owning factor (RemittanceUnknown) and a SupplierNotice without bucket to the
//! supplier, never a RemittanceBreak. The invoice's `paid_status_reported` is true when at least one USABLE
//! evidence item (verified, grade at least the minimum) reports payment.

use crate::common::*;
use factorcheck_domain::reconciliation::{AlertContent, AlertKind, RunOutput};
use factorcheck_domain::shared::InvoiceStatus;

fn no_break_anywhere(out: &[RunOutput]) {
    for o in out {
        for a in &o.alerts {
            assert!(
                !matches!(a, AlertContent::RemittanceBreak { .. })
                    && !matches!(
                        a,
                        AlertContent::SupplierNotice {
                            kind: AlertKind::RemittanceBreakDetected,
                            ..
                        }
                    ),
                "{:?}: {a:?}",
                o.recipient
            );
        }
    }
}

fn assert_unknown_reported(out: &[RunOutput]) {
    match single_alert(out, 1) {
        AlertContent::RemittanceUnknown {
            customer,
            purchase_ids,
        } => {
            assert_eq!(*customer, pseudo(1));
            assert_eq!(purchase_ids, &vec![pid(1)]);
        }
        other => panic!("{other:?}"),
    }
    match single_alert(out, SUPPLIER) {
        AlertContent::SupplierNotice {
            kind,
            customer,
            bucket,
        } => {
            assert_eq!(*kind, AlertKind::RemittanceUnknown);
            assert_eq!(*customer, pseudo(1));
            assert!(bucket.is_none());
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn fr_rec_07_unknown_status_reports_unknown_and_never_a_break() {
    let s = supplier(vec![balanced(
        1,
        vec![with_status(invoice(1, 1000), InvoiceStatus::Unknown)],
    )]);
    let out = run_ok(1, &s, &[factor(1, vec![purchase(1, 1, 1000, 1000)])]);
    no_break_anywhere(&out);
    assert_unknown_reported(&out);
}

#[test]
fn s09_missing_paid_status_from_an_unreporting_source_gives_unknown_not_a_false_break() {
    // cXML-style source: status Approved, paid_status_reported false; the customer actually paid but the
    // source never says so, the factor holds no receipts
    let inv = with_evidence(invoice(1, 1000), vec![evidence(b"A", false)]);
    let s = supplier(vec![balanced(1, vec![inv])]);
    let out = run_ok(1, &s, &[factor(1, vec![purchase(1, 1, 1000, 1000)])]);
    no_break_anywhere(&out);
    assert_unknown_reported(&out);
}

#[test]
fn fr_rec_07_reported_source_with_a_not_paid_status_yields_no_alert() {
    let s = supplier(vec![balanced(1, vec![invoice(1, 1000)])]);
    let out = run_ok(1, &s, &[factor(1, vec![purchase(1, 1, 1000, 1000)])]);
    assert_no_alerts(&out);
}

#[test]
fn fr_rec_07_a_paid_status_from_an_unreporting_source_is_still_checked() {
    let inv = with_evidence(
        paid_invoice(1, 1000, 1000, date(2026, 3, 2)),
        vec![evidence(b"A", false)],
    );
    let s = supplier(vec![balanced(1, vec![inv])]);
    let out = run_ok(1, &s, &[factor(1, vec![purchase(1, 1, 1000, 0)])]);
    assert!(matches!(
        single_alert(&out, 1),
        AlertContent::RemittanceBreak { .. }
    ));
}

#[test]
fn fr_rec_07_reporting_counts_only_usable_evidence() {
    // the item that reports payment is grade C (below the minimum A), the grade A item does not report
    let inv = with_evidence(
        invoice(1, 1000),
        vec![evidence(b"C", true), evidence(b"A", false)],
    );
    let s = supplier(vec![balanced(1, vec![inv])]);
    let out = run_ok(1, &s, &[factor(1, vec![purchase(1, 1, 1000, 1000)])]);
    assert_unknown_reported(&out);
}

#[test]
fn fr_rec_07_one_reporting_usable_item_is_enough() {
    let inv = with_evidence(
        invoice(1, 1000),
        vec![evidence(b"A", false), evidence(b"A", true)],
    );
    let s = supplier(vec![balanced(1, vec![inv])]);
    let out = run_ok(1, &s, &[factor(1, vec![purchase(1, 1, 1000, 1000)])]);
    assert_no_alerts(&out);
}
