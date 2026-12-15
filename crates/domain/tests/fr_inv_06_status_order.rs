//! FR-INV-06 (D-02): `InvoiceStatus::rank`, status regression refusal, Rejected terminal.

use factorcheck_domain::receivables::{CustomerFact, Invoice, ReceivablesError};
use factorcheck_domain::shared::{
    CustomerId, CustomerKind, EvidenceGrade, EvidenceId, EvidenceRef, Instant, InvoiceKey,
    InvoiceStatus, ProgramId,
};
use InvoiceStatus::{
    Approved, Credited, Paid, PartiallyPaid, Received, Rejected, Scheduled, Unknown,
};

const T0: i64 = 1_700_000_000_000;

fn ev(n: u8, grade: EvidenceGrade, t: i64) -> EvidenceRef {
    EvidenceRef {
        id: EvidenceId::from_bytes([n; 16]),
        grade,
        captured_at: Instant::from_millis(t),
    }
}

fn open() -> Invoice {
    Invoice::open(
        ProgramId::from_bytes([1; 32]),
        InvoiceKey::from_bytes([2; 32]),
        CustomerId::new(CustomerKind::Ein, "123456789").expect("customer"),
        &ev(1, EvidenceGrade::A, T0),
    )
    .expect("open")
}

fn status_fact(status: InvoiceStatus) -> CustomerFact {
    CustomerFact::Status {
        status,
        paid: None,
        paid_date: None,
    }
}

/// Invoice whose current status is `status`, reached with grade-A facts at strictly increasing times.
fn invoice_at(status: InvoiceStatus) -> Invoice {
    let mut inv = open();
    inv.apply_customer_fact(
        status_fact(status),
        &ev(2, EvidenceGrade::A, T0 + 1_000),
        Instant::from_millis(T0 + 1_000),
    )
    .expect("reach status");
    assert_eq!(inv.snapshot().status, status);
    inv
}

const ORDER: [InvoiceStatus; 6] = [Unknown, Received, Approved, Scheduled, PartiallyPaid, Paid];

#[test]
fn fr_inv_06_rank_follows_d02_order() {
    for (i, s) in ORDER.iter().enumerate() {
        assert_eq!(s.rank(), Some(i as u8), "{s:?}");
    }
}

#[test]
fn fr_inv_06_rank_is_none_for_rejected_and_credited() {
    assert_eq!(Rejected.rank(), None);
    assert_eq!(Credited.rank(), None);
}

#[test]
fn fr_inv_06_new_invoice_starts_unknown() {
    assert_eq!(open().snapshot().status, Unknown);
}

#[test]
fn fr_inv_06_every_downward_move_is_a_regression_and_leaves_state_unchanged() {
    for (hi, from) in ORDER.iter().enumerate() {
        for to in ORDER.iter().take(hi) {
            let mut inv = invoice_at(*from);
            let before = inv.snapshot();
            let r = inv.apply_customer_fact(
                status_fact(*to),
                &ev(3, EvidenceGrade::A, T0 + 2_000),
                Instant::from_millis(T0 + 2_000),
            );
            assert_eq!(
                r,
                Err(ReceivablesError::StatusRegression),
                "{from:?} -> {to:?}"
            );
            assert_eq!(inv.snapshot(), before, "{from:?} -> {to:?}");
        }
    }
}

#[test]
fn fr_inv_06_paid_to_approved_is_the_srs_example() {
    let mut inv = invoice_at(Paid);
    let err = inv
        .apply_customer_fact(
            status_fact(Approved),
            &ev(3, EvidenceGrade::A, T0 + 2_000),
            Instant::from_millis(T0 + 2_000),
        )
        .expect_err("regression");
    assert_eq!(err.code(), "receivables.status_regression");
}

#[test]
fn fr_inv_06_upward_and_same_status_moves_apply() {
    for (lo, from) in ORDER.iter().enumerate() {
        for to in ORDER.iter().skip(lo) {
            let mut inv = invoice_at(*from);
            let events = inv
                .apply_customer_fact(
                    status_fact(*to),
                    &ev(3, EvidenceGrade::A, T0 + 2_000),
                    Instant::from_millis(T0 + 2_000),
                )
                .unwrap_or_else(|e| panic!("{from:?} -> {to:?}: {e:?}"));
            assert_eq!(events.len(), 1, "{from:?} -> {to:?}");
            assert_eq!(inv.snapshot().status, *to);
        }
    }
}

#[test]
fn fr_inv_06_rejected_and_credited_are_reachable_from_any_status() {
    for from in ORDER {
        for to in [Rejected, Credited] {
            let mut inv = invoice_at(from);
            inv.apply_customer_fact(
                status_fact(to),
                &ev(3, EvidenceGrade::A, T0 + 2_000),
                Instant::from_millis(T0 + 2_000),
            )
            .unwrap_or_else(|e| panic!("{from:?} -> {to:?}: {e:?}"));
            assert_eq!(inv.snapshot().status, to);
        }
    }
}

#[test]
fn fr_inv_06_rejected_is_terminal() {
    for to in ORDER.into_iter().chain([Credited]) {
        let mut inv = invoice_at(Rejected);
        let before = inv.snapshot();
        let r = inv.apply_customer_fact(
            status_fact(to),
            &ev(3, EvidenceGrade::A, T0 + 2_000),
            Instant::from_millis(T0 + 2_000),
        );
        assert_eq!(
            r,
            Err(ReceivablesError::InvoiceRejected),
            "Rejected -> {to:?}"
        );
        assert_eq!(inv.snapshot(), before);
    }
    assert_eq!(
        ReceivablesError::InvoiceRejected.code(),
        "receivables.invoice_rejected"
    );
}

#[test]
fn fr_inv_06_regression_from_a_lower_grade_fact_is_ignored_not_an_error() {
    // D-02: a lower-grade fact is silently ignored, so it never reaches the regression check.
    let mut inv = invoice_at(Paid);
    let before = inv.snapshot();
    let events = inv
        .apply_customer_fact(
            status_fact(Approved),
            &ev(3, EvidenceGrade::B, T0 + 5_000),
            Instant::from_millis(T0 + 5_000),
        )
        .expect("ignored");
    assert!(events.is_empty());
    assert_eq!(inv.snapshot(), before);
}
