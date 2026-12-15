//! FR-INV-01 and D-02: one Invoice per (program, key) holding the latest customer-side facts and their
//! evidence IDs; grade and recency ordering of facts; `ApprovedUnpaid`; snapshot; events.

use factorcheck_domain::events::{AggregateId, EventPayload};
use factorcheck_domain::receivables::{CustomerFact, Invoice};
use factorcheck_domain::shared::{
    CustomerId, CustomerKind, Date, EvidenceGrade, EvidenceId, EvidenceRef, Instant, InvoiceKey,
    InvoiceStatus, Money, ProgramId,
};
use EvidenceGrade::{A, B, C};

const T0: i64 = 1_700_000_000_000;

fn ev(n: u8, grade: EvidenceGrade, t: i64) -> EvidenceRef {
    EvidenceRef {
        id: EvidenceId::from_bytes([n; 16]),
        grade,
        captured_at: Instant::from_millis(t),
    }
}

fn program() -> ProgramId {
    ProgramId::from_bytes([1; 32])
}
fn key() -> InvoiceKey {
    InvoiceKey::from_bytes([2; 32])
}
fn customer() -> CustomerId {
    CustomerId::new(CustomerKind::Ein, "123456789").expect("customer")
}
fn usd(minor: i128) -> Money {
    Money::usd(minor).expect("money")
}

fn open_with(e: &EvidenceRef) -> Invoice {
    Invoice::open(program(), key(), customer(), e).expect("open")
}

fn approved(minor: i128) -> CustomerFact {
    CustomerFact::Amounts {
        original: Some(usd(minor)),
        approved: Some(usd(minor)),
    }
}

fn status(s: InvoiceStatus) -> CustomerFact {
    CustomerFact::Status {
        status: s,
        paid: None,
        paid_date: None,
    }
}

fn apply(inv: &mut Invoice, fact: CustomerFact, e: &EvidenceRef) -> usize {
    inv.apply_customer_fact(fact, e, Instant::from_millis(e.captured_at.millis()))
        .expect("apply")
        .len()
}

#[test]
fn fr_inv_01_open_keeps_identity_and_starts_at_version_zero() {
    let inv = open_with(&ev(1, A, T0));
    assert_eq!(*inv.program_id(), program());
    assert_eq!(*inv.key(), key());
    assert_eq!(*inv.customer(), customer());
    assert_eq!(inv.version(), 0);
}

#[test]
fn fr_inv_01_open_snapshot_reflects_first_evidence() {
    let first = ev(1, B, T0);
    let snap = open_with(&first).snapshot();
    assert_eq!(snap.program_id, program());
    assert_eq!(snap.invoice_key, key());
    assert_eq!(snap.customer, customer());
    assert_eq!(snap.status, InvoiceStatus::Unknown);
    assert_eq!(snap.approved, None);
    assert_eq!(snap.paid, usd(0));
    assert_eq!(snap.paid_date, None);
    assert_eq!(snap.credited, usd(0));
    assert_eq!(snap.grade, B);
    assert_eq!(snap.captured_at, Instant::from_millis(T0));
    assert_eq!(snap.evidence, vec![first.id]);
}

#[test]
fn fr_inv_01_applied_fact_records_evidence_id_and_amounts() {
    let mut inv = open_with(&ev(1, A, T0));
    let e2 = ev(2, A, T0 + 10);
    assert_eq!(apply(&mut inv, approved(10_000), &e2), 1);
    let snap = inv.snapshot();
    assert_eq!(snap.approved, Some(usd(10_000)));
    assert_eq!(snap.evidence, vec![ev(1, A, 0).id, e2.id]);
    assert_eq!(snap.captured_at, Instant::from_millis(T0 + 10));
}

#[test]
fn fr_inv_01_status_fact_sets_status_paid_and_paid_date() {
    let mut inv = open_with(&ev(1, A, T0));
    apply(&mut inv, approved(10_000), &ev(2, A, T0 + 10));
    let date = Date::from_ymd(2026, 3, 1).expect("date");
    let fact = CustomerFact::Status {
        status: InvoiceStatus::PartiallyPaid,
        paid: Some(usd(4_000)),
        paid_date: Some(date),
    };
    apply(&mut inv, fact, &ev(3, A, T0 + 20));
    let snap = inv.snapshot();
    assert_eq!(snap.status, InvoiceStatus::PartiallyPaid);
    assert_eq!(snap.paid, usd(4_000));
    assert_eq!(snap.paid_date, Some(date));
}

#[test]
fn fr_inv_01_dates_fact_is_accepted_and_recorded_as_evidence() {
    let mut inv = open_with(&ev(1, A, T0));
    let fact = CustomerFact::Dates {
        invoice_date: Date::from_ymd(2026, 1, 5).expect("date"),
        due_date: Some(Date::from_ymd(2026, 2, 5).expect("date")),
    };
    let e2 = ev(2, A, T0 + 10);
    assert_eq!(apply(&mut inv, fact, &e2), 1);
    assert!(inv.snapshot().evidence.contains(&e2.id));
}

#[test]
fn fr_inv_01_amounts_none_leaves_existing_value() {
    // PROVISIONAL D-s1-l1b-3: a `None` amount does not clear a known one.
    let mut inv = open_with(&ev(1, A, T0));
    apply(&mut inv, approved(10_000), &ev(2, A, T0 + 10));
    let fact = CustomerFact::Amounts {
        original: None,
        approved: None,
    };
    apply(&mut inv, fact, &ev(3, A, T0 + 20));
    assert_eq!(inv.snapshot().approved, Some(usd(10_000)));
}

#[test]
fn fr_inv_01_applied_fact_raises_customer_fact_recorded() {
    let mut inv = open_with(&ev(1, B, T0));
    let e2 = ev(2, A, T0 + 10);
    let now = Instant::from_millis(T0 + 99);
    let events = inv
        .apply_customer_fact(status(InvoiceStatus::Approved), &e2, now)
        .expect("apply");
    assert_eq!(events.len(), 1);
    let e = &events[0];
    assert_eq!(
        *e.aggregate(),
        AggregateId::Invoice {
            program: program(),
            key: key()
        }
    );
    assert_eq!(e.occurred_at(), now);
    match e.payload() {
        EventPayload::CustomerFactRecorded(p) => {
            assert_eq!(p.program_id, program());
            assert_eq!(p.invoice_key, key());
            assert_eq!(p.evidence_id, e2.id);
            assert_eq!(p.grade, A);
            assert_eq!(p.status, InvoiceStatus::Approved);
        }
        other => panic!("expected CustomerFactRecorded, got {other:?}"),
    }
}

#[test]
fn fr_inv_01_snapshot_grade_is_highest_stored_and_never_lowers() {
    let mut inv = open_with(&ev(1, B, T0));
    apply(&mut inv, approved(5_000), &ev(2, A, T0 + 10));
    assert_eq!(inv.snapshot().grade, A);
    apply(
        &mut inv,
        status(InvoiceStatus::Received),
        &ev(3, C, T0 + 20),
    );
    assert_eq!(inv.snapshot().grade, A);
}

#[test]
fn d02_lower_grade_fact_is_silently_ignored() {
    let mut inv = open_with(&ev(1, A, T0));
    apply(&mut inv, approved(10_000), &ev(2, A, T0 + 10));
    let before = inv.snapshot();
    // even a much newer fact is ignored when its grade is lower.
    for g in [B, C] {
        let n = inv
            .apply_customer_fact(
                approved(99_999),
                &ev(3, g, T0 + 1_000_000),
                Instant::from_millis(T0 + 1_000_000),
            )
            .expect("no error");
        assert!(n.is_empty(), "grade {g:?}");
        assert_eq!(inv.snapshot(), before, "grade {g:?}");
    }
}

#[test]
fn d02_equal_grade_applies_only_if_strictly_newer() {
    let table: [(i64, bool); 4] = [(-5, false), (0, false), (1, true), (50, true)];
    for (delta, applies) in table {
        let mut inv = open_with(&ev(1, A, T0));
        apply(&mut inv, approved(10_000), &ev(2, A, T0 + 100));
        let before_evidence = inv.snapshot().evidence.len();
        let events = inv
            .apply_customer_fact(
                approved(20_000),
                &ev(3, A, T0 + 100 + delta),
                Instant::from_millis(T0 + 200),
            )
            .expect("no error");
        let snap = inv.snapshot();
        if applies {
            assert_eq!(events.len(), 1, "delta {delta}");
            assert_eq!(snap.approved, Some(usd(20_000)));
            assert_eq!(snap.evidence.len(), before_evidence + 1);
        } else {
            assert!(events.is_empty(), "delta {delta}");
            assert_eq!(snap.approved, Some(usd(10_000)));
            assert_eq!(snap.evidence.len(), before_evidence);
        }
    }
}

#[test]
fn d02_higher_grade_fact_applies_even_if_older() {
    let mut inv = open_with(&ev(1, B, T0 + 500));
    let n = apply(&mut inv, approved(7_000), &ev(2, A, T0));
    assert_eq!(n, 1);
    let snap = inv.snapshot();
    assert_eq!(snap.approved, Some(usd(7_000)));
    assert_eq!(snap.grade, A);
    // captured_at is the newest stored fact.
    assert_eq!(snap.captured_at, Instant::from_millis(T0 + 500));
}

#[test]
fn d02_ignored_fact_does_not_change_version_or_evidence() {
    let mut inv = open_with(&ev(1, A, T0));
    let v = inv.version();
    let n = inv
        .apply_customer_fact(approved(1), &ev(2, C, T0 + 5), Instant::from_millis(T0 + 5))
        .expect("ignored");
    assert!(n.is_empty());
    assert_eq!(inv.version(), v);
    assert_eq!(inv.snapshot().evidence.len(), 1);
}

#[test]
fn fr_inv_01_approved_unpaid_is_approved_minus_paid_minus_credits() {
    let mut inv = open_with(&ev(1, A, T0));
    apply(&mut inv, approved(10_000), &ev(2, A, T0 + 10));
    let at = Instant::from_millis(T0 + 1_000);
    assert_eq!(inv.approved_unpaid(at), Ok(usd(10_000)));
    let fact = CustomerFact::Status {
        status: InvoiceStatus::PartiallyPaid,
        paid: Some(usd(3_000)),
        paid_date: None,
    };
    apply(&mut inv, fact, &ev(3, A, T0 + 20));
    assert_eq!(inv.approved_unpaid(at), Ok(usd(7_000)));
    let credit = CustomerFact::Credit {
        amount: usd(2_000),
        credit_date: Date::from_ymd(2026, 3, 2).expect("date"),
    };
    apply(&mut inv, credit, &ev(4, A, T0 + 30));
    assert_eq!(inv.approved_unpaid(at), Ok(usd(5_000)));
}

#[test]
fn fr_inv_01_approved_unpaid_is_never_negative() {
    let mut inv = open_with(&ev(1, A, T0));
    apply(&mut inv, approved(1_000), &ev(2, A, T0 + 10));
    let fact = CustomerFact::Status {
        status: InvoiceStatus::Paid,
        paid: Some(usd(5_000)),
        paid_date: None,
    };
    apply(&mut inv, fact, &ev(3, A, T0 + 20));
    assert_eq!(
        inv.approved_unpaid(Instant::from_millis(T0 + 30)),
        Ok(usd(0))
    );
}

#[test]
fn fr_inv_01_approved_unpaid_without_approved_amount_is_zero() {
    // PROVISIONAL D-s1-l1b-3: no approved amount known gives zero.
    let inv = open_with(&ev(1, A, T0));
    assert_eq!(inv.approved_unpaid(Instant::from_millis(T0)), Ok(usd(0)));
}

#[test]
fn fr_inv_01_snapshot_mirrors_aggregate_identity() {
    let inv = open_with(&ev(1, A, T0));
    let snap = inv.snapshot();
    assert_eq!(snap.program_id, *inv.program_id());
    assert_eq!(snap.invoice_key, *inv.key());
    assert_eq!(snap.customer, *inv.customer());
}
