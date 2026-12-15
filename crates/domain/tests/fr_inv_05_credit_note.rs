//! FR-INV-05: a credit note reduces approved-unpaid and is recorded with its evidence.

use factorcheck_domain::events::EventPayload;
use factorcheck_domain::receivables::{CustomerFact, Invoice, ReceivablesError};
use factorcheck_domain::shared::{
    CustomerId, CustomerKind, Date, EvidenceGrade, EvidenceId, EvidenceRef, Instant, InvoiceKey,
    InvoiceStatus, Money, ProgramId,
};

const T0: i64 = 1_700_000_000_000;

fn ev(n: u8, grade: EvidenceGrade, t: i64) -> EvidenceRef {
    EvidenceRef {
        id: EvidenceId::from_bytes([n; 16]),
        grade,
        captured_at: Instant::from_millis(t),
    }
}

fn usd(minor: i128) -> Money {
    Money::usd(minor).expect("money")
}

fn credit(minor: i128) -> CustomerFact {
    CustomerFact::Credit {
        amount: usd(minor),
        credit_date: Date::from_ymd(2026, 3, 2).expect("date"),
    }
}

fn invoice_with_approved(minor: i128) -> Invoice {
    let mut inv = Invoice::open(
        ProgramId::from_bytes([1; 32]),
        InvoiceKey::from_bytes([2; 32]),
        CustomerId::new(CustomerKind::Ein, "123456789").expect("customer"),
        &ev(1, EvidenceGrade::A, T0),
    )
    .expect("open");
    inv.apply_customer_fact(
        CustomerFact::Amounts {
            original: Some(usd(minor)),
            approved: Some(usd(minor)),
        },
        &ev(2, EvidenceGrade::A, T0 + 10),
        Instant::from_millis(T0 + 10),
    )
    .expect("approved");
    inv
}

fn at() -> Instant {
    Instant::from_millis(T0 + 1_000)
}

#[test]
fn fr_inv_05_credit_reduces_approved_unpaid() {
    let mut inv = invoice_with_approved(10_000);
    inv.apply_customer_fact(credit(2_500), &ev(3, EvidenceGrade::A, T0 + 20), at())
        .expect("credit");
    assert_eq!(inv.approved_unpaid(at()), Ok(usd(7_500)));
}

#[test]
fn fr_inv_05_credit_is_recorded_in_snapshot_with_its_evidence() {
    let mut inv = invoice_with_approved(10_000);
    let e = ev(3, EvidenceGrade::A, T0 + 20);
    inv.apply_customer_fact(credit(2_500), &e, at())
        .expect("credit");
    let snap = inv.snapshot();
    assert_eq!(snap.credited, usd(2_500));
    assert!(snap.evidence.contains(&e.id));
    // the approved amount itself is unchanged; the credit is tracked separately.
    assert_eq!(snap.approved, Some(usd(10_000)));
}

#[test]
fn fr_inv_05_credits_accumulate() {
    let mut inv = invoice_with_approved(10_000);
    inv.apply_customer_fact(credit(1_000), &ev(3, EvidenceGrade::A, T0 + 20), at())
        .expect("c1");
    inv.apply_customer_fact(credit(2_000), &ev(4, EvidenceGrade::A, T0 + 30), at())
        .expect("c2");
    assert_eq!(inv.snapshot().credited, usd(3_000));
    assert_eq!(inv.approved_unpaid(at()), Ok(usd(7_000)));
}

#[test]
fn fr_inv_05_credit_raises_customer_fact_recorded() {
    let mut inv = invoice_with_approved(10_000);
    let e = ev(3, EvidenceGrade::A, T0 + 20);
    let events = inv
        .apply_customer_fact(credit(2_500), &e, at())
        .expect("credit");
    assert_eq!(events.len(), 1);
    match events[0].payload() {
        EventPayload::CustomerFactRecorded(p) => {
            assert_eq!(p.evidence_id, e.id);
            assert_eq!(p.grade, EvidenceGrade::A);
        }
        other => panic!("expected CustomerFactRecorded, got {other:?}"),
    }
}

#[test]
fn fr_inv_05_credit_larger_than_approved_floors_approved_unpaid_at_zero() {
    let mut inv = invoice_with_approved(1_000);
    inv.apply_customer_fact(credit(5_000), &ev(3, EvidenceGrade::A, T0 + 20), at())
        .expect("credit");
    assert_eq!(inv.approved_unpaid(at()), Ok(usd(0)));
}

#[test]
fn fr_inv_05_credit_is_allowed_after_paid_without_regression() {
    // FR-INV-06: a credit note is the permitted way to move against the order; it never errors as a regression.
    let mut inv = invoice_with_approved(10_000);
    inv.apply_customer_fact(
        CustomerFact::Status {
            status: InvoiceStatus::Paid,
            paid: Some(usd(10_000)),
            paid_date: None,
        },
        &ev(3, EvidenceGrade::A, T0 + 20),
        at(),
    )
    .expect("paid");
    let r = inv.apply_customer_fact(credit(500), &ev(4, EvidenceGrade::A, T0 + 30), at());
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(inv.snapshot().credited, usd(500));
}

#[test]
fn fr_inv_05_lower_grade_credit_is_ignored() {
    let mut inv = invoice_with_approved(10_000);
    let events = inv
        .apply_customer_fact(credit(2_500), &ev(3, EvidenceGrade::C, T0 + 20), at())
        .expect("ignored");
    assert!(events.is_empty());
    assert_eq!(inv.snapshot().credited, usd(0));
}

#[test]
fn fr_inv_05_credit_on_rejected_invoice_is_refused() {
    let mut inv = invoice_with_approved(10_000);
    inv.apply_customer_fact(
        CustomerFact::Status {
            status: InvoiceStatus::Rejected,
            paid: None,
            paid_date: None,
        },
        &ev(3, EvidenceGrade::A, T0 + 20),
        at(),
    )
    .expect("reject");
    assert_eq!(
        inv.apply_customer_fact(credit(1), &ev(4, EvidenceGrade::A, T0 + 30), at()),
        Err(ReceivablesError::InvoiceRejected)
    );
}
