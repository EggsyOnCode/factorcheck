//! FR-REC-03 (D-44, D-s3-l3c-2): every evidence item is verified through the `EvidenceVerification` seam; only
//! items that verify with grade at least `params.min_grade` make an invoice usable. An unusable invoice (no
//! usable item, a failed verification, below-minimum grade or no evidence at all) is ignored by every check
//! (I8, I9, I10, early repayment, concentration). A failed verification is not an error of the run.

use crate::common::*;
use factorcheck_domain::reconciliation::{evaluate, AlertContent};
use factorcheck_domain::shared::EvidenceGrade;

/// A purchase of 2000 against an invoice approved 1000: an over-advance whenever the invoice is usable.
fn over_advanced(inv: factorcheck_domain::reconciliation::InvoiceEntry, closing: i128) -> bool {
    let s = supplier(vec![section(1, 0, closing, vec![inv])]);
    let out = run_ok(1, &s, &[factor(1, vec![purchase(1, 1, 2000, 2000)])]);
    alerts_of(&out, 1)
        .iter()
        .any(|a| matches!(a, AlertContent::OverAdvance { .. }))
}

/// Every alert of the run is the D-55 unmatched pair: factor 1 gets the purchase IDs below, the supplier the notice.
fn assert_only_unmatched(out: &[factorcheck_domain::reconciliation::RunOutput], purchase: u8) {
    for o in out {
        if o.recipient == who(1) {
            assert_eq!(
                o.alerts,
                vec![AlertContent::UnmatchedPurchase {
                    purchase_ids: vec![pid(purchase)]
                }]
            );
        } else if o.recipient == who(SUPPLIER) {
            assert_eq!(o.alerts, vec![AlertContent::UnmatchedSupplier]);
        } else {
            assert!(o.alerts.is_empty(), "{:?}", o.alerts);
        }
    }
}

#[test]
fn fr_rec_03_grade_a_evidence_makes_the_invoice_usable() {
    assert!(over_advanced(invoice(1, 1000), 1000));
}

#[test]
fn fr_rec_03_grade_below_the_minimum_is_ignored() {
    // minimum A: grade B and grade C items do not count; the ignored invoice also stays out of I10 (closing 0)
    for proof in [b"B", b"C"] {
        let inv = with_evidence(invoice(1, 1000), vec![evidence(proof, true)]);
        assert!(!over_advanced(inv, 0), "{proof:?}");
    }
}

#[test]
fn fr_rec_03_the_minimum_grade_comes_from_the_run_parameters() {
    let mut p = params();
    p.min_grade = EvidenceGrade::B;
    let b_inv = with_evidence(invoice(1, 1000), vec![evidence(b"B", true)]);
    let s = supplier(vec![section(1, 0, 1000, vec![b_inv])]);
    let out = run(&p, 1, &s, &[factor(1, vec![purchase(1, 1, 2000, 2000)])]).expect("evaluate");
    assert!(matches!(
        single_alert(&out, 1),
        AlertContent::OverAdvance { .. }
    ));
    let c_inv = with_evidence(invoice(1, 1000), vec![evidence(b"C", true)]);
    let s = supplier(vec![section(1, 0, 0, vec![c_inv])]);
    let out = run(&p, 1, &s, &[factor(1, vec![purchase(1, 1, 2000, 2000)])]).expect("evaluate");
    // red-fix (D-55): the purchase on the unusable invoice is reported as unmatched, nothing else
    assert_only_unmatched(&out, 1);
}

#[test]
fn fr_rec_03_a_failed_verification_ignores_the_item_without_failing_the_run() {
    let inv = with_evidence(invoice(1, 1000), vec![evidence(b"forged", true)]);
    assert!(!over_advanced(inv, 0));
}

#[test]
fn fr_rec_03_one_good_item_among_bad_ones_keeps_the_invoice() {
    let inv = with_evidence(
        invoice(1, 1000),
        vec![
            evidence(b"forged", true),
            evidence(b"C", true),
            evidence(b"A", true),
        ],
    );
    assert!(over_advanced(inv, 1000));
}

#[test]
fn fr_rec_03_an_invoice_without_evidence_is_ignored() {
    let inv = with_evidence(invoice(1, 1000), vec![]);
    assert!(!over_advanced(inv, 0));
}

#[test]
fn fr_rec_03_every_evidence_item_goes_through_the_verifier() {
    let inv1 = with_evidence(
        invoice(1, 1000),
        vec![evidence(b"A", true), evidence(b"B", true)],
    );
    let inv2 = with_evidence(invoice(2, 1000), vec![evidence(b"forged", true)]);
    let s = supplier(vec![section(1, 0, 1000, vec![inv1, inv2])]);
    let (verifier, s) = honest(&s);
    evaluate(&verifier, &params(), &tags(2), &s, &[], false).expect("evaluate");
    let calls = verifier.calls.borrow();
    assert_eq!(calls.len(), 3, "{calls:?}");
    for proof in [b"A|0".to_vec(), b"B|1".to_vec(), b"forged".to_vec()] {
        assert!(
            calls.contains(&proof),
            "{proof:?} was not verified: {calls:?}"
        );
    }
}

#[test]
fn fr_rec_03_ignored_invoices_stay_out_of_every_check() {
    // grade C invoice with a payment diverted and early receipts: nothing is raised for it
    let inv = with_evidence(
        paid_invoice(1, 1000, 1000, date(2026, 3, 2)),
        vec![evidence(b"C", true)],
    );
    let s = supplier(vec![section(1, 0, 0, vec![inv])]);
    let f = factor(
        1,
        vec![with_receipts(
            purchase(1, 1, 1000, 1000),
            vec![receipt(date(2026, 3, 3), 5)],
        )],
    );
    // red-fix (D-55): nothing is raised for the invoice, and its purchase is reported as unmatched
    assert_only_unmatched(&run_ok(1, &s, &[f]), 1);
}
