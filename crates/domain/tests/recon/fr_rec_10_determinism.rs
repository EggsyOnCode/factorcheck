//! FR-REC-10, NFR-02 (D-28): the same inputs give byte-identical results, and the order of the input lists does
//! not matter (`evaluate` is pure and returns alerts in a deterministic order, D-s3-l3c-2).

use crate::common::*;
use factorcheck_domain::reconciliation::{evaluate, FactorInput, RunOutput, SupplierInput};
use factorcheck_domain::shared::InvoiceStatus;

/// Customer 1: invoice 1 paid and diverted, invoice 2 diluted; customer 2: invoice 3 funded by two factors,
/// invoice 4 of unknown status. Three factors, receipts, evidence of several grades: many alert kinds at once.
pub fn rich_case() -> (SupplierInput, Vec<FactorInput>) {
    let inv1 = paid_invoice(1, 1000, 1000, date(2026, 3, 2));
    let inv2 = with_credit(invoice(2, 500), 100);
    let inv3 = with_evidence(
        invoice(3, 200),
        vec![evidence(b"A", true), evidence(b"C", false)],
    );
    let inv4 = with_status(invoice(4, 300), InvoiceStatus::Unknown);
    let s = supplier(vec![
        balanced(2, vec![inv4, inv3]),
        balanced(1, vec![inv2, inv1]),
    ]);
    let f1 = factor(
        1,
        vec![purchase(2, 2, 500, 500), purchase(1, 1, 1000, 1000)],
    );
    let f2 = factor(
        2,
        vec![
            with_receipts(
                purchase(3, 3, 200, 150),
                vec![
                    receipt(date(2026, 3, 10), 20),
                    receipt(date(2026, 3, 11), 5),
                ],
            ),
            purchase(4, 4, 300, 300),
        ],
    );
    let f3 = factor(3, vec![purchase(5, 3, 200, 100)]);
    (s, vec![f3, f1, f2])
}

fn eval(s: &SupplierInput, f: &[FactorInput]) -> Vec<RunOutput> {
    let (verifier, s) = honest(s);
    evaluate(&verifier, &params(), &tags(4), &s, f, true).expect("evaluate")
}

pub fn reversed(s: &SupplierInput, factors: &[FactorInput]) -> (SupplierInput, Vec<FactorInput>) {
    let mut s = s.clone();
    s.customers.reverse();
    for c in &mut s.customers {
        c.invoices.reverse();
        for inv in &mut c.invoices {
            inv.evidence.reverse();
        }
    }
    let mut fs: Vec<FactorInput> = factors.to_vec();
    fs.reverse();
    for f in &mut fs {
        f.purchases.reverse();
        for p in &mut f.purchases {
            p.receipts.reverse();
        }
    }
    (s, fs)
}

#[test]
fn fr_rec_10_the_rich_case_raises_alerts_for_every_recipient() {
    let (s, f) = rich_case();
    let out = eval(&s, &f);
    assert_eq!(out.len(), 4);
    for who_n in [1u8, 2, 3, SUPPLIER] {
        assert!(!alerts_of(&out, who_n).is_empty(), "participant {who_n}");
    }
}

#[test]
fn fr_rec_10_two_evaluations_give_identical_outputs_and_digests() {
    let (s, f) = rich_case();
    let a = eval(&s, &f);
    let b = eval(&s, &f);
    assert_eq!(a, b);
    for (x, y) in a.iter().zip(&b) {
        assert_eq!(x.to_canonical_json(), y.to_canonical_json());
        assert_eq!(x.digest(), y.digest());
    }
}

#[test]
fn fr_rec_10_input_order_does_not_change_outputs_or_digests() {
    let (s, f) = rich_case();
    let (rs, rf) = reversed(&s, &f);
    let a = eval(&s, &f);
    let b = eval(&rs, &rf);
    assert_eq!(a, b);
    for (x, y) in a.iter().zip(&b) {
        assert_eq!(x.to_canonical_json(), y.to_canonical_json());
        assert_eq!(x.digest(), y.digest());
    }
}

#[test]
fn fr_rec_10_the_simulated_flag_changes_every_digest() {
    let (s, f) = rich_case();
    let (verifier, honest_s) = honest(&s);
    let real = evaluate(&verifier, &params(), &tags(4), &honest_s, &f, false).expect("evaluate");
    let sim = eval(&s, &f);
    for (a, b) in real.iter().zip(&sim) {
        assert_eq!(a.recipient, b.recipient);
        assert_ne!(a.digest(), b.digest());
    }
}
