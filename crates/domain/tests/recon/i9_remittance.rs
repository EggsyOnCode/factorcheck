//! I9 (FR-REC-05, FR-REC-06, S07; D-01, D-11, D-s3-l3c-2): for an invoice whose customer-side payment state is
//! Paid (status Paid or PartiallyPaid), the owning factor's receipts inside the remittance window must cover
//! the attributable paid amount `ceil(paid * face / approved)`. The window runs from the customer paid date
//! (inclusive) to `remittance_window_business_days` business days later (inclusive), weekends and the given
//! holidays skipped. A shortfall raises RemittanceBreak with bucket `ceil(shortfall * 10000 / attributable)`.
//! The check only applies once the window end is on or before the period end (D-s3-l3c-2).
//!
//! 2026-03-02 is a Monday; 2026-03-07 is a Saturday. The purchases below keep `outstanding` at 0 so I8 stays
//! out of the way; `s07_...` keeps the realistic outstanding and only asserts the break.

use crate::common::*;
use factorcheck_domain::reconciliation::{AlertContent, AlertKind, ReceiptEntry, RunOutput};
use factorcheck_domain::shared::{Date, InvoiceStatus};

/// Invoice 1 approved 1000 and fully paid on `paid_date`; purchase 1 (face 1000) with `receipts`.
fn run_paid(paid_date: Date, receipts: Vec<ReceiptEntry>, holidays: Vec<Date>) -> Vec<RunOutput> {
    let s = supplier(vec![balanced(
        1,
        vec![paid_invoice(1, 1000, 1000, paid_date)],
    )]);
    let f = factor(1, vec![with_receipts(purchase(1, 1, 1000, 0), receipts)]);
    let mut p = params();
    p.holidays = holidays;
    run(&p, 1, &s, &[f]).expect("evaluate")
}

fn assert_break(out: &[RunOutput], bucket: u8) {
    match single_alert(out, 1) {
        AlertContent::RemittanceBreak {
            customer,
            purchase_ids,
            bucket: b,
        } => {
            assert_eq!(*customer, pseudo(1));
            assert_eq!(purchase_ids, &vec![pid(1)]);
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
            assert_eq!(*kind, AlertKind::RemittanceBreakDetected);
            assert_eq!(*customer, pseudo(1));
            assert_bucket(&b.expect("bucket"), bucket);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn i9_receipts_covering_the_paid_amount_inside_the_window_give_no_alert() {
    let out = run_paid(
        date(2026, 3, 2),
        vec![receipt(date(2026, 3, 5), 1000)],
        vec![],
    );
    assert_no_alerts(&out);
}

#[test]
fn i9_receipts_are_summed_across_entries() {
    let r = vec![
        receipt(date(2026, 3, 3), 400),
        receipt(date(2026, 3, 6), 600),
    ];
    assert_no_alerts(&run_paid(date(2026, 3, 2), r, vec![]));
}

#[test]
fn i9_a_shortfall_raises_a_break_with_the_bucketed_ratio() {
    // received 600 of 1000: shortfall 400, ratio 4000 bp -> bucket 2
    let out = run_paid(
        date(2026, 3, 2),
        vec![receipt(date(2026, 3, 5), 600)],
        vec![],
    );
    assert_break(&out, 2);
}

#[test]
fn s07_diverted_collections_raise_a_remittance_break_after_five_business_days() {
    // the factor never received anything and its outstanding is still the full face
    let s = supplier(vec![balanced(
        1,
        vec![paid_invoice(1, 1000, 1000, date(2026, 3, 2))],
    )]);
    let f = factor(1, vec![purchase(1, 1, 1000, 1000)]);
    let out = run_ok(1, &s, &[f]);
    assert!(
        alerts_of(&out, 1).iter().any(|a| matches!(
            a,
            AlertContent::RemittanceBreak { bucket, .. } if bucket.index() == 3
        )),
        "{:?}",
        alerts_of(&out, 1)
    );
    assert!(alerts_of(&out, SUPPLIER).iter().any(|a| matches!(
        a,
        AlertContent::SupplierNotice {
            kind: AlertKind::RemittanceBreakDetected,
            ..
        }
    )));
}

#[test]
fn i9_window_end_is_the_fifth_business_day_inclusive() {
    // paid Monday 2026-03-02: business days Tue 3, Wed 4, Thu 5, Fri 6, Mon 9 -> window ends Monday 9
    let on_end = vec![receipt(date(2026, 3, 9), 1000)];
    assert_no_alerts(&run_paid(date(2026, 3, 2), on_end, vec![]));
    let after_end = vec![receipt(date(2026, 3, 10), 1000)];
    assert_break(&run_paid(date(2026, 3, 2), after_end, vec![]), 3);
}

#[test]
fn i9_holidays_are_not_business_days() {
    // holiday Wednesday 2026-03-04 pushes the window end to Tuesday 10
    let holiday = vec![date(2026, 3, 4)];
    let on_end = vec![receipt(date(2026, 3, 10), 1000)];
    assert_no_alerts(&run_paid(date(2026, 3, 2), on_end, holiday.clone()));
    let after_end = vec![receipt(date(2026, 3, 11), 1000)];
    assert_break(&run_paid(date(2026, 3, 2), after_end, holiday), 3);
}

#[test]
fn i9_a_weekend_paid_date_counts_from_the_next_business_day() {
    // paid Saturday 2026-03-07: Mon 9, Tue 10, Wed 11, Thu 12, Fri 13 -> window ends Friday 13
    let on_end = vec![receipt(date(2026, 3, 13), 1000)];
    assert_no_alerts(&run_paid(date(2026, 3, 7), on_end, vec![]));
    let after_end = vec![receipt(date(2026, 3, 16), 1000)];
    assert_break(&run_paid(date(2026, 3, 7), after_end, vec![]), 3);
}

#[test]
fn i9_a_receipt_on_the_paid_date_counts_and_one_before_it_does_not() {
    let same_day = vec![receipt(date(2026, 3, 2), 1000)];
    assert_no_alerts(&run_paid(date(2026, 3, 2), same_day, vec![]));
    let day_before = vec![receipt(date(2026, 3, 1), 1000)];
    assert_break(&run_paid(date(2026, 3, 2), day_before, vec![]), 3);
}

#[test]
fn i9_the_window_length_comes_from_the_parameters() {
    let s = supplier(vec![balanced(
        1,
        vec![paid_invoice(1, 1000, 1000, date(2026, 3, 2))],
    )]);
    let f = factor(
        1,
        vec![with_receipts(
            purchase(1, 1, 1000, 0),
            vec![receipt(date(2026, 3, 6), 1000)],
        )],
    );
    let mut p = params();
    p.remittance_window_business_days = 3; // Tue 3, Wed 4, Thu 5: Friday 6 is outside
    let out = run(&p, 1, &s, std::slice::from_ref(&f)).expect("evaluate");
    assert_break(&out, 3);
    p.remittance_window_business_days = 4;
    assert_no_alerts(&run(&p, 1, &s, &[f]).expect("evaluate"));
}

#[test]
fn i9_attributable_amount_is_prorated_by_face_and_rounded_up() {
    // approved 300, customer paid 100, face 200: attributable ceil(100 * 200 / 300) = 67
    let s = supplier(vec![balanced(
        1,
        vec![paid_invoice(1, 300, 100, date(2026, 3, 2))],
    )]);
    let short = factor(
        1,
        vec![with_receipts(
            purchase(1, 1, 200, 0),
            vec![receipt(date(2026, 3, 3), 66)],
        )],
    );
    let out = run_ok(1, &s, &[short]);
    // shortfall 1 of 67: ceil(10000 / 67) = 150 bp -> bucket 0
    match single_alert(&out, 1) {
        AlertContent::RemittanceBreak { bucket, .. } => assert_bucket(bucket, 0),
        other => panic!("{other:?}"),
    }
    let enough = factor(
        1,
        vec![with_receipts(
            purchase(1, 1, 200, 0),
            vec![receipt(date(2026, 3, 3), 67)],
        )],
    );
    assert_no_alerts(&run_ok(1, &s, &[enough]));
}

#[test]
fn i9_partially_paid_is_checked_like_paid() {
    let inv = paid_invoice(1, 1000, 500, date(2026, 3, 2));
    assert_eq!(inv.status, InvoiceStatus::PartiallyPaid);
    let s = supplier(vec![balanced(1, vec![inv])]);
    let f = factor(1, vec![purchase(1, 1, 1000, 0)]);
    let out = run_ok(1, &s, &[f]);
    assert!(matches!(
        single_alert(&out, 1),
        AlertContent::RemittanceBreak { .. }
    ));
}

#[test]
fn i9_an_unpaid_invoice_is_not_checked() {
    let s = supplier(vec![balanced(1, vec![invoice(1, 1000)])]);
    let out = run_ok(1, &s, &[factor(1, vec![purchase(1, 1, 1000, 1000)])]);
    assert_no_alerts(&out);
}

#[test]
fn i9_a_window_that_has_not_elapsed_by_the_period_end_is_not_checked() {
    // paid Monday 2026-03-30: the window ends 2026-04-06, after the period end 2026-03-31
    let out = run_paid(date(2026, 3, 30), vec![], vec![]);
    assert_no_alerts(&out);
}

#[test]
fn i9_a_window_ending_exactly_on_the_period_end_is_checked() {
    // paid Tuesday 2026-03-24: Wed 25, Thu 26, Fri 27, Mon 30, Tue 31 -> window ends on the period end
    let out = run_paid(date(2026, 3, 24), vec![], vec![]);
    assert_break(&out, 3);
}

#[test]
fn i9_paid_without_a_paid_date_reports_unknown_not_a_break() {
    let mut inv = paid_invoice(1, 1000, 1000, date(2026, 3, 2));
    inv.paid_date = None;
    let s = supplier(vec![balanced(1, vec![inv])]);
    let out = run_ok(1, &s, &[factor(1, vec![purchase(1, 1, 1000, 0)])]);
    match single_alert(&out, 1) {
        AlertContent::RemittanceUnknown {
            customer,
            purchase_ids,
        } => {
            assert_eq!(*customer, pseudo(1));
            assert_eq!(purchase_ids, &vec![pid(1)]);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn i9_only_the_owning_factor_of_the_invoice_is_alerted() {
    // customer has invoices 1 (paid, diverted) and 2 (clean); factor 2 owns invoice 2 only
    let s = supplier(vec![balanced(
        1,
        vec![
            paid_invoice(1, 1000, 1000, date(2026, 3, 2)),
            invoice(2, 500),
        ],
    )]);
    let f1 = factor(1, vec![purchase(1, 1, 1000, 0)]);
    let f2 = factor(2, vec![purchase(2, 2, 500, 500)]);
    let out = run_ok(2, &s, &[f1, f2]);
    assert!(matches!(
        single_alert(&out, 1),
        AlertContent::RemittanceBreak { .. }
    ));
    assert!(alerts_of(&out, 2).is_empty());
}
