//! FR-FIN-01 to FR-FIN-08 (SRS 4.4, 5.1; D-03, D-06, D-25): the Purchase aggregate, offer checks, activation
//! gate, concentration, settlement and PurchaseClosed.
//!
//! Expected API (frozen): `Purchase::{submit, check_offer, mark_verified, reject, mark_registered, activate,
//! record_receipt, try_settle, close, outcome, state, ...}`; aggregates return events and never read a clock.
//!
//! Provisional (D-s2-l2a-1 to D-s2-l2a-6, docs/decisions.md): see the doc comments on the tests that depend on
//! them.

use factorcheck_domain::events::{
    AggregateId, Event, EventPayload, OfferSubmitted, PurchaseActivated, PurchaseClosed,
};
use factorcheck_domain::financing::{
    ActivationInputs, BookExposure, CloseReason, FinancingError, Offer, Purchase, PurchaseState,
    Receipt,
};
use factorcheck_domain::shared::{
    BasisPoints, CustomerId, CustomerKind, Date, EvidenceGrade, EvidenceId, EvidenceRef,
    FreshnessLimit, Instant, InvoiceKey, InvoiceSnapshot, InvoiceStatus, KeyEpoch, LeafIndex,
    MerkleRoot, Money, ParticipantId, ProgramId, ProgramTerms, PurchaseId, PurchaseOutcome,
    RegistrationReceipt, RejectReason, Tag, TreeSize,
};
use EvidenceGrade::{A, B, C};

const T0: i64 = 1_700_000_000_000;
const DAY_MS: i64 = 86_400_000;

fn t(offset_ms: i64) -> Instant {
    Instant::from_millis(T0 + offset_ms)
}
fn usd(minor: i128) -> Money {
    Money::usd(minor).expect("money")
}
fn program() -> ProgramId {
    ProgramId::from_bytes([1; 32])
}
fn factor() -> ParticipantId {
    ParticipantId::from_bytes([3; 16])
}
fn purchase_id() -> PurchaseId {
    PurchaseId::from_bytes([4; 16])
}
fn key() -> InvoiceKey {
    InvoiceKey::from_bytes([2; 32])
}
fn evidence_id() -> EvidenceId {
    EvidenceId::from_bytes([9; 16])
}
fn tag() -> Tag {
    Tag::new([7; 32], KeyEpoch::new(1))
}
fn receipt_for(tag: Tag, leaf: u64) -> RegistrationReceipt {
    RegistrationReceipt::from_verified(
        tag,
        LeafIndex::new(leaf),
        TreeSize::new(leaf + 1),
        MerkleRoot::from_bytes([5; 32]),
    )
}
fn receipt() -> RegistrationReceipt {
    receipt_for(tag(), 11)
}
fn bp(v: u16) -> BasisPoints {
    BasisPoints::new(v).expect("bp")
}

fn terms_with(rate: u16, concentration: u16) -> ProgramTerms {
    ProgramTerms::new(
        vec![InvoiceStatus::Approved, InvoiceStatus::Scheduled],
        A,
        bp(rate),
        bp(concentration),
        5,
        FreshnessLimit::from_secs(86_400).expect("freshness"),
        usd(0),
    )
    .expect("terms")
}
fn terms() -> ProgramTerms {
    terms_with(8000, 10_000)
}

fn invoice(status: InvoiceStatus, approved: Option<i128>, paid: i128) -> InvoiceSnapshot {
    InvoiceSnapshot {
        program_id: program(),
        invoice_key: key(),
        customer: CustomerId::new(CustomerKind::Ein, "123456789").expect("customer"),
        status,
        approved: approved.map(usd),
        paid: usd(paid),
        paid_date: if paid > 0 {
            Some(Date::from_ymd(2024, 3, 4).expect("date"))
        } else {
            None
        },
        credited: usd(0),
        grade: A,
        captured_at: t(0),
        evidence: vec![evidence_id()],
    }
}
fn good_invoice() -> InvoiceSnapshot {
    invoice(InvoiceStatus::Approved, Some(10_000), 0)
}
fn ev(grade: EvidenceGrade, captured_ms: i64) -> EvidenceRef {
    EvidenceRef {
        id: evidence_id(),
        grade,
        captured_at: t(captured_ms),
    }
}
fn offer(face: i128, advance: i128) -> Offer {
    Offer {
        purchase_id: purchase_id(),
        program_id: program(),
        factor: factor(),
        invoice_key: key(),
        face: usd(face),
        requested_advance: usd(advance),
        evidence: vec![evidence_id()],
    }
}
fn book(customer: i128, total: i128) -> BookExposure {
    BookExposure {
        customer_outstanding: usd(customer),
        factor_total_outstanding: usd(total),
    }
}
fn inputs() -> ActivationInputs {
    ActivationInputs {
        invoice: good_invoice(),
        evidence: vec![ev(A, 0)],
        terms: terms(),
        book: book(1000, 10_000),
    }
}

fn offered() -> Purchase {
    Purchase::submit(offer(10_000, 8000), t(0))
        .expect("submit")
        .0
}
fn verified() -> Purchase {
    let mut p = offered();
    p.mark_verified(t(1)).expect("verify");
    p
}
fn registered() -> Purchase {
    let mut p = verified();
    p.mark_registered(&receipt(), t(2)).expect("register");
    p
}
fn active() -> Purchase {
    let mut p = registered();
    p.activate(&receipt(), &inputs(), t(3)).expect("activate");
    p
}

fn closed(events: &[Event]) -> PurchaseClosed {
    assert_eq!(events.len(), 1, "exactly one event: {events:?}");
    match events[0].payload() {
        EventPayload::PurchaseClosed(c) => c.clone(),
        other => panic!("expected PurchaseClosed, got {other:?}"),
    }
}

// ---- FR-FIN-01 ---------------------------------------------------------------------------------------

#[test]
fn fr_fin_01_submit_creates_offered_purchase_with_all_fields() {
    let (p, _) = Purchase::submit(offer(10_000, 8000), t(0)).expect("submit");
    assert_eq!(p.state(), PurchaseState::Offered);
    assert_eq!(p.id(), &purchase_id());
    assert_eq!(p.program_id(), &program());
    assert_eq!(p.factor(), &factor());
    assert_eq!(p.invoice_key(), &key());
    assert_eq!(p.face(), usd(10_000));
    assert_eq!(p.advance(), usd(8000));
    assert_eq!(p.evidence(), &[evidence_id()]);
    assert_eq!(p.reject_reason(), None);
    assert_eq!(p.tag(), None);
    assert_eq!(p.registration(), None);
    assert!(p.receipts().is_empty());
    assert_eq!(p.version(), 0);
    assert_eq!(p.outcome(), None);
}

#[test]
fn fr_fin_01_submit_raises_exactly_one_offer_submitted_without_the_invoice_key() {
    let (p, events) = Purchase::submit(offer(10_000, 8000), t(5)).expect("submit");
    assert_eq!(events.len(), 1);
    let e = &events[0];
    assert_eq!(e.aggregate(), &AggregateId::Purchase(*p.id()));
    assert_eq!(e.occurred_at(), t(5));
    assert_eq!(
        e.payload(),
        &EventPayload::OfferSubmitted(OfferSubmitted {
            purchase_id: purchase_id(),
            program_id: program(),
            factor: factor(),
            evidence_ids: vec![evidence_id()],
        })
    );
    let dump = format!("{events:?}");
    assert!(!dump.contains("InvoiceKey"), "key must not appear: {dump}");
}

#[test]
fn fr_fin_01_submit_is_deterministic_and_reads_no_clock() {
    let a = Purchase::submit(offer(10_000, 8000), t(5)).expect("a");
    let b = Purchase::submit(offer(10_000, 8000), t(5)).expect("b");
    assert_eq!(a, b);
    let c = Purchase::submit(offer(10_000, 8000), t(6)).expect("c");
    assert_eq!(c.1[0].occurred_at(), t(6));
}

#[test]
fn fr_fin_01_submit_keeps_evidence_order_and_allows_several_items() {
    let mut o = offer(10_000, 8000);
    o.evidence = vec![
        EvidenceId::from_bytes([3; 16]),
        EvidenceId::from_bytes([1; 16]),
    ];
    let (p, events) = Purchase::submit(o.clone(), t(0)).expect("submit");
    assert_eq!(p.evidence(), o.evidence.as_slice());
    match events[0].payload() {
        EventPayload::OfferSubmitted(s) => assert_eq!(s.evidence_ids, o.evidence),
        other => panic!("unexpected {other:?}"),
    }
}

// ---- FR-FIN-02 ---------------------------------------------------------------------------------------

#[test]
fn fr_fin_02_evidence_ok_moves_offered_to_verified() {
    let mut p = offered();
    p.mark_verified(t(1)).expect("verify");
    assert_eq!(p.state(), PurchaseState::Verified);
    assert_eq!(p.outcome(), None);
}

#[test]
fn fr_fin_02_evidence_failure_rejects_with_stored_reason() {
    for reason in [RejectReason::EvidenceFailed, RejectReason::EvidenceStale] {
        let mut p = offered();
        let events = p.reject(reason, t(1)).expect("reject");
        assert_eq!(p.state(), PurchaseState::Rejected);
        assert_eq!(p.reject_reason(), Some(reason));
        let c = closed(&events);
        assert_eq!(c.outcome, PurchaseOutcome::Rejected);
        assert_eq!(c.reject_reason, Some(reason));
        assert_eq!(c.registration, None);
        assert_eq!(c.purchase_id, purchase_id());
        assert_eq!(c.program_id, program());
    }
}

#[test]
fn fr_fin_02_a_rejected_purchase_cannot_be_verified_or_rejected_again() {
    let mut p = offered();
    p.reject(RejectReason::EvidenceFailed, t(1))
        .expect("reject");
    let snapshot = p.clone();
    assert_eq!(
        p.mark_verified(t(2)),
        Err(FinancingError::InvalidTransition)
    );
    assert_eq!(
        p.reject(RejectReason::EvidenceStale, t(2)),
        Err(FinancingError::InvalidTransition)
    );
    assert_eq!(p, snapshot);
}

#[test]
fn fr_fin_02_duplicate_tag_rejection_from_verified_has_no_registration() {
    let mut p = verified();
    let events = p.reject(RejectReason::DuplicateTag, t(2)).expect("reject");
    assert_eq!(p.state(), PurchaseState::Rejected);
    assert_eq!(p.registration(), None);
    let c = closed(&events);
    assert_eq!(c.reject_reason, Some(RejectReason::DuplicateTag));
    assert_eq!(c.registration, None);
}

// ---- FR-FIN-03 ---------------------------------------------------------------------------------------

#[test]
fn fr_fin_03_face_above_approved_is_amount_mismatch() {
    let p = Purchase::submit(offer(10_001, 8000), t(0))
        .expect("submit")
        .0;
    let err = p
        .check_offer(&good_invoice(), &[ev(A, 0)], &terms(), t(1))
        .expect_err("mismatch");
    assert_eq!(err, FinancingError::AmountMismatch);
    assert_eq!(err.code(), "financing.amount_mismatch");
    assert_eq!(err.reject_reason(), Some(RejectReason::AmountMismatch));
}

#[test]
fn fr_fin_03_face_equal_to_approved_passes_and_check_offer_does_not_mutate() {
    let p = offered();
    let before = p.clone();
    p.check_offer(&good_invoice(), &[ev(A, 0)], &terms(), t(1))
        .expect("ok");
    assert_eq!(p, before);
}

#[test]
fn fr_fin_03_unknown_approved_amount_is_amount_mismatch() {
    let p = offered();
    let inv = invoice(InvoiceStatus::Approved, None, 0);
    assert_eq!(
        p.check_offer(&inv, &[ev(A, 0)], &terms(), t(1)),
        Err(FinancingError::AmountMismatch)
    );
}

#[test]
fn fr_fin_03_status_outside_program_terms_is_ineligible_status() {
    let p = offered();
    for s in [
        InvoiceStatus::Unknown,
        InvoiceStatus::Received,
        InvoiceStatus::PartiallyPaid,
        InvoiceStatus::Paid,
        InvoiceStatus::Rejected,
        InvoiceStatus::Credited,
    ] {
        let inv = invoice(s, Some(10_000), 0);
        let err = p
            .check_offer(&inv, &[ev(A, 0)], &terms(), t(1))
            .expect_err("ineligible");
        assert_eq!(err, FinancingError::IneligibleStatus, "{s:?}");
        assert_eq!(err.reject_reason(), Some(RejectReason::IneligibleStatus));
    }
    for s in [InvoiceStatus::Approved, InvoiceStatus::Scheduled] {
        let inv = invoice(s, Some(10_000), 0);
        p.check_offer(&inv, &[ev(A, 0)], &terms(), t(1))
            .unwrap_or_else(|e| panic!("{s:?} must be eligible: {e:?}"));
    }
}

#[test]
fn fr_fin_03_amount_mismatch_is_checked_before_status() {
    // D-s2-l2a-3: check order is amount, status, grade, advance.
    let p = Purchase::submit(offer(20_000, 8000), t(0))
        .expect("submit")
        .0;
    let inv = invoice(InvoiceStatus::Paid, Some(10_000), 0);
    assert_eq!(
        p.check_offer(&inv, &[ev(C, 0)], &terms(), t(1)),
        Err(FinancingError::AmountMismatch)
    );
}

#[test]
fn fr_fin_03_status_is_checked_before_grade_and_grade_before_advance() {
    let p = Purchase::submit(offer(10_000, 9000), t(0))
        .expect("submit")
        .0;
    let inv = invoice(InvoiceStatus::Paid, Some(10_000), 0);
    assert_eq!(
        p.check_offer(&inv, &[ev(C, 0)], &terms(), t(1)),
        Err(FinancingError::IneligibleStatus)
    );
    assert_eq!(
        p.check_offer(&good_invoice(), &[ev(C, 0)], &terms(), t(1)),
        Err(FinancingError::GradeBelowMinimum)
    );
    assert_eq!(
        p.check_offer(&good_invoice(), &[ev(A, 0)], &terms(), t(1)),
        Err(FinancingError::AdvanceExceedsRate)
    );
}

#[test]
fn fr_fin_03_grade_below_minimum_at_offer_is_rejectable_with_reason() {
    // D-s2-l2a-1: the gate reads the supplied evidence list; one item at or above the minimum is enough.
    let p = offered();
    for g in [B, C] {
        let err = p
            .check_offer(&good_invoice(), &[ev(g, 0)], &terms(), t(1))
            .expect_err("grade");
        assert_eq!(err, FinancingError::GradeBelowMinimum);
        assert_eq!(err.reject_reason(), Some(RejectReason::GradeBelowMinimum));
    }
    p.check_offer(&good_invoice(), &[ev(C, 0), ev(A, 0)], &terms(), t(1))
        .expect("one A item suffices");
}

#[test]
fn fr_fin_03_rejected_offer_is_stored_as_rejected_with_reason_then_closed() {
    // D-06: the Purchase is created, then moved to Rejected with a stored reason code.
    for (face, status, want_err, want_reason) in [
        (
            20_000,
            InvoiceStatus::Approved,
            FinancingError::AmountMismatch,
            RejectReason::AmountMismatch,
        ),
        (
            10_000,
            InvoiceStatus::Received,
            FinancingError::IneligibleStatus,
            RejectReason::IneligibleStatus,
        ),
    ] {
        let (mut p, submitted) = Purchase::submit(offer(face, 1000), t(0)).expect("submit");
        assert_eq!(submitted.len(), 1);
        let inv = invoice(status, Some(10_000), 0);
        let err = p
            .check_offer(&inv, &[ev(A, 0)], &terms(), t(1))
            .expect_err("rejection");
        assert_eq!(err, want_err);
        let reason = err.reject_reason().expect("reason");
        assert_eq!(reason, want_reason);
        let events = p.reject(reason, t(1)).expect("reject");
        assert_eq!(p.state(), PurchaseState::Rejected);
        assert_eq!(p.reject_reason(), Some(want_reason));
        assert_eq!(closed(&events).reject_reason, Some(want_reason));
    }
}

// ---- FR-FIN-05 ---------------------------------------------------------------------------------------

#[test]
fn fr_fin_05_advance_equal_to_face_times_rate_rounded_down_passes() {
    // 10_001 * 8000 / 10_000 = 8000.8 -> 8000.
    let p = Purchase::submit(offer(10_001, 8000), t(0))
        .expect("submit")
        .0;
    let inv = invoice(InvoiceStatus::Approved, Some(10_001), 0);
    p.check_offer(&inv, &[ev(A, 0)], &terms(), t(1))
        .expect("at limit");
    assert_eq!(p.advance(), usd(8000));
}

#[test]
fn fr_fin_05_advance_one_cent_over_the_rounded_down_limit_is_rejected() {
    let p = Purchase::submit(offer(10_001, 8001), t(0))
        .expect("submit")
        .0;
    let inv = invoice(InvoiceStatus::Approved, Some(10_001), 0);
    let err = p
        .check_offer(&inv, &[ev(A, 0)], &terms(), t(1))
        .expect_err("over");
    assert_eq!(err, FinancingError::AdvanceExceedsRate);
    assert_eq!(err.code(), "financing.advance_exceeds_rate");
    assert_eq!(err.reject_reason(), None);
}

#[test]
fn fr_fin_05_full_rate_allows_advance_equal_to_face_and_no_more() {
    let t100 = terms_with(10_000, 10_000);
    let ok = Purchase::submit(offer(10_000, 10_000), t(0)).expect("s").0;
    ok.check_offer(&good_invoice(), &[ev(A, 0)], &t100, t(1))
        .expect("100%");
    let over = Purchase::submit(offer(10_000, 10_001), t(0)).expect("s").0;
    assert_eq!(
        over.check_offer(&good_invoice(), &[ev(A, 0)], &t100, t(1)),
        Err(FinancingError::AdvanceExceedsRate)
    );
}

#[test]
fn fr_fin_05_zero_rate_allows_only_a_zero_advance() {
    let t0 = terms_with(0, 10_000);
    let ok = Purchase::submit(offer(10_000, 0), t(0)).expect("s").0;
    ok.check_offer(&good_invoice(), &[ev(A, 0)], &t0, t(1))
        .expect("zero");
    let over = Purchase::submit(offer(10_000, 1), t(0)).expect("s").0;
    assert_eq!(
        over.check_offer(&good_invoice(), &[ev(A, 0)], &t0, t(1)),
        Err(FinancingError::AdvanceExceedsRate)
    );
}

#[test]
fn fr_fin_05_table_of_face_rate_advance_limits() {
    // (face, rate bp, max advance) with the max = floor(face * rate / 10_000).
    let rows: [(i128, u16, i128); 8] = [
        (10_000, 8000, 8000),
        (9_999, 8000, 7999),
        (1, 8000, 0),
        (3, 3333, 0),
        (7, 3333, 2),
        (927_125, 8500, 788_056),
        (100, 1, 0),
        (1_000_000_000_000_000_000, 7500, 750_000_000_000_000_000),
    ];
    for (face, rate, max) in rows {
        let tm = terms_with(rate, 10_000);
        let inv = invoice(InvoiceStatus::Approved, Some(face), 0);
        let at = Purchase::submit(offer(face, max), t(0)).expect("s").0;
        at.check_offer(&inv, &[ev(A, 0)], &tm, t(1))
            .unwrap_or_else(|e| panic!("{face} {rate}: {e:?}"));
        let over = Purchase::submit(offer(face, max + 1), t(0)).expect("s").0;
        assert_eq!(
            over.check_offer(&inv, &[ev(A, 0)], &tm, t(1)),
            Err(FinancingError::AdvanceExceedsRate),
            "{face} {rate}"
        );
    }
}

// ---- FR-FIN-04 activation ----------------------------------------------------------------------------

#[test]
fn fr_fin_04_mark_registered_stores_tag_and_leaf_and_moves_to_registered() {
    let mut p = verified();
    p.mark_registered(&receipt(), t(2)).expect("register");
    assert_eq!(p.state(), PurchaseState::Registered);
    assert_eq!(p.tag(), Some(&tag()));
    assert_eq!(p.registration(), Some(LeafIndex::new(11)));
    assert_eq!(p.outcome(), None);
}

#[test]
fn fr_fin_04_activate_moves_registered_to_active_and_raises_purchase_activated() {
    let mut p = registered();
    let events = p.activate(&receipt(), &inputs(), t(3)).expect("activate");
    assert_eq!(p.state(), PurchaseState::Active);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].aggregate(), &AggregateId::Purchase(purchase_id()));
    assert_eq!(events[0].occurred_at(), t(3));
    assert_eq!(
        events[0].payload(),
        &EventPayload::PurchaseActivated(PurchaseActivated {
            purchase_id: purchase_id(),
            program_id: program(),
            factor: factor(),
            tag: tag(),
            face: usd(10_000),
            advance: usd(8000),
        })
    );
}

#[test]
fn fr_fin_04_stale_evidence_returns_stale_evidence_and_leaves_purchase_registered() {
    // Scenario 13, D-03, D-25.
    let mut p = registered();
    let before = p.clone();
    let mut inp = inputs();
    inp.evidence = vec![ev(A, 0)];
    let now = t(DAY_MS + 1);
    let err = p.activate(&receipt(), &inp, now).expect_err("stale");
    assert_eq!(err, FinancingError::StaleEvidence);
    assert_eq!(err.code(), "financing.stale_evidence");
    assert_eq!(err.reject_reason(), None);
    assert_eq!(p.state(), PurchaseState::Registered);
    assert_eq!(p, before);
}

#[test]
fn fr_fin_04_evidence_exactly_at_the_freshness_limit_is_fresh() {
    let mut p = registered();
    p.activate(&receipt(), &inputs(), t(DAY_MS))
        .expect("age == limit");
    assert_eq!(p.state(), PurchaseState::Active);
}

#[test]
fn fr_fin_04_stale_purchase_activates_after_the_supplier_refreshes_evidence() {
    // D-25: while Registered the supplier refreshes the evidence and activation is re-run.
    let mut p = registered();
    let now = t(2 * DAY_MS);
    let mut stale = inputs();
    stale.evidence = vec![ev(A, 0)];
    assert_eq!(
        p.activate(&receipt(), &stale, now),
        Err(FinancingError::StaleEvidence)
    );
    let mut fresh = inputs();
    fresh.evidence = vec![ev(A, 2 * DAY_MS - 1000)];
    p.activate(&receipt(), &fresh, now).expect("refreshed");
    assert_eq!(p.state(), PurchaseState::Active);
}

#[test]
fn fr_fin_04_stale_purchase_can_be_withdrawn_and_releases_its_registration() {
    // D-25: or the factor withdraws, releasing the registration.
    let mut p = registered();
    let mut stale = inputs();
    stale.evidence = vec![ev(A, 0)];
    assert_eq!(
        p.activate(&receipt(), &stale, t(3 * DAY_MS)),
        Err(FinancingError::StaleEvidence)
    );
    let events = p
        .close(CloseReason::Withdrawn, t(3 * DAY_MS))
        .expect("withdraw");
    assert_eq!(p.state(), PurchaseState::Withdrawn);
    let c = closed(&events);
    assert_eq!(c.outcome, PurchaseOutcome::Withdrawn);
    assert_eq!(c.registration, Some(LeafIndex::new(11)));
}

#[test]
fn fr_fin_04_i2_grade_below_minimum_blocks_activation() {
    for g in [B, C] {
        let mut p = registered();
        let mut inp = inputs();
        inp.evidence = vec![ev(g, 0)];
        assert_eq!(
            p.activate(&receipt(), &inp, t(3)),
            Err(FinancingError::GradeBelowMinimum),
            "{g:?}"
        );
        assert_eq!(p.state(), PurchaseState::Registered);
    }
}

#[test]
fn fr_fin_04_i2_status_outside_eligible_set_blocks_activation() {
    for s in [
        InvoiceStatus::Received,
        InvoiceStatus::Paid,
        InvoiceStatus::Credited,
    ] {
        let mut p = registered();
        let mut inp = inputs();
        inp.invoice = invoice(s, Some(10_000), 0);
        assert_eq!(
            p.activate(&receipt(), &inp, t(3)),
            Err(FinancingError::IneligibleStatus),
            "{s:?}"
        );
        assert_eq!(p.state(), PurchaseState::Registered);
    }
}

#[test]
fn fr_fin_04_i2_approved_below_face_or_unknown_blocks_activation() {
    for approved in [Some(9_999), None] {
        let mut p = registered();
        let mut inp = inputs();
        inp.invoice = invoice(InvoiceStatus::Approved, approved, 0);
        assert_eq!(
            p.activate(&receipt(), &inp, t(3)),
            Err(FinancingError::AmountMismatch),
            "{approved:?}"
        );
        assert_eq!(p.state(), PurchaseState::Registered);
    }
}

#[test]
fn fr_fin_04_i3_receipt_for_another_tag_or_leaf_blocks_activation() {
    let other_tag = Tag::new([8; 32], KeyEpoch::new(1));
    for bad in [receipt_for(other_tag, 11), receipt_for(tag(), 12)] {
        let mut p = registered();
        assert_eq!(
            p.activate(&bad, &inputs(), t(3)),
            Err(FinancingError::RegistrationMismatch)
        );
        assert_eq!(p.state(), PurchaseState::Registered);
    }
}

#[test]
fn fr_fin_04_i2_is_enforced_before_i3() {
    // Both fail: the I2 error wins, in that order (FR-FIN-04).
    let other = receipt_for(Tag::new([8; 32], KeyEpoch::new(1)), 12);
    let mut grade = inputs();
    grade.evidence = vec![ev(C, 0)];
    let mut p = registered();
    assert_eq!(
        p.activate(&other, &grade, t(3)),
        Err(FinancingError::GradeBelowMinimum)
    );
    let mut stale = inputs();
    stale.evidence = vec![ev(A, 0)];
    assert_eq!(
        p.activate(&other, &stale, t(2 * DAY_MS)),
        Err(FinancingError::StaleEvidence)
    );
    assert_eq!(
        p.activate(&other, &inputs(), t(3)),
        Err(FinancingError::RegistrationMismatch)
    );
}

#[test]
fn fr_fin_04_one_fresh_item_of_sufficient_grade_is_enough() {
    // D-s2-l2a-1: the gate needs one item that is both at or above the minimum grade and fresh.
    let mut p = registered();
    let mut inp = inputs();
    inp.evidence = vec![ev(A, 0), ev(C, 2 * DAY_MS - 10)];
    assert_eq!(
        p.activate(&receipt(), &inp, t(2 * DAY_MS)),
        Err(FinancingError::StaleEvidence),
        "the A item is stale and the fresh item is grade C"
    );
    inp.evidence = vec![ev(A, 2 * DAY_MS - 10), ev(C, 0)];
    p.activate(&receipt(), &inp, t(2 * DAY_MS))
        .expect("fresh A");
}

#[test]
fn fr_fin_04_activation_with_no_evidence_is_refused() {
    let mut p = registered();
    let mut inp = inputs();
    inp.evidence = vec![];
    assert!(p.activate(&receipt(), &inp, t(3)).is_err());
    assert_eq!(p.state(), PurchaseState::Registered);
}

#[test]
fn fr_fin_04_activate_is_deterministic() {
    let run = || {
        let mut p = registered();
        let events = p.activate(&receipt(), &inputs(), t(3)).expect("activate");
        (p, events)
    };
    assert_eq!(run(), run());
}

// ---- FR-FIN-06 concentration -------------------------------------------------------------------------

fn activate_with_book(
    customer: i128,
    total: i128,
    limit: u16,
) -> Result<PurchaseState, FinancingError> {
    let mut p = registered();
    let mut inp = inputs();
    inp.terms = terms_with(8000, limit);
    inp.book = book(customer, total);
    p.activate(&receipt(), &inp, t(3))?;
    Ok(p.state())
}

#[test]
fn fr_fin_06_concentration_exactly_at_the_default_limit_of_2500_bp_passes() {
    assert_eq!(
        activate_with_book(2500, 10_000, 2500),
        Ok(PurchaseState::Active)
    );
}

#[test]
fn fr_fin_06_concentration_one_cent_over_the_limit_is_rejected_and_stays_registered() {
    let mut p = registered();
    let mut inp = inputs();
    inp.terms = terms_with(8000, 2500);
    inp.book = book(2501, 10_000);
    let err = p.activate(&receipt(), &inp, t(3)).expect_err("over");
    assert_eq!(err, FinancingError::ConcentrationExceeded);
    assert_eq!(err.code(), "financing.concentration_exceeded");
    assert_eq!(p.state(), PurchaseState::Registered);
}

#[test]
fn fr_fin_06_concentration_ratio_is_rounded_up_in_favor_of_detection() {
    // D-s2-l2a-2: ceil(250_001 * 10_000 / 1_000_000) = 2501 bp > 2500 (floor would give 2500).
    assert_eq!(
        activate_with_book(250_001, 1_000_000, 2500),
        Err(FinancingError::ConcentrationExceeded)
    );
    assert_eq!(
        activate_with_book(250_000, 1_000_000, 2500),
        Ok(PurchaseState::Active)
    );
}

#[test]
fn fr_fin_06_table_of_limits() {
    let rows: [(i128, i128, u16, bool); 7] = [
        (10_000, 10_000, 10_000, true),
        (10_000, 10_000, 9_999, false),
        (1, 3, 3333, false),
        (1, 3, 3334, true),
        (0, 10_000, 0, true),
        (1, 10_000, 0, false),
        (5_000, 10_000, 5_000, true),
    ];
    for (c, total, limit, ok) in rows {
        assert_eq!(
            activate_with_book(c, total, limit).is_ok(),
            ok,
            "{c}/{total} limit {limit}"
        );
    }
}

#[test]
fn fr_fin_06_is_checked_against_the_given_factor_book_only() {
    // The book in ActivationInputs is that factor's own; a large program total elsewhere does not matter.
    assert_eq!(
        activate_with_book(2000, 10_000, 2500),
        Ok(PurchaseState::Active)
    );
}

// ---- FR-FIN-07 settlement and recorded outcomes ------------------------------------------------------

fn paid_invoice(paid: i128, approved: i128) -> InvoiceSnapshot {
    invoice(InvoiceStatus::Paid, Some(approved), paid)
}
fn date(d: u8) -> Date {
    Date::from_ymd(2024, 3, d).expect("date")
}

#[test]
fn fr_fin_07_record_receipt_appends_receipts_in_order() {
    let mut p = active();
    p.record_receipt(date(5), usd(3000), t(10)).expect("r1");
    p.record_receipt(date(6), usd(1000), t(11)).expect("r2");
    assert_eq!(
        p.receipts(),
        &[
            Receipt {
                date: date(5),
                amount: usd(3000)
            },
            Receipt {
                date: date(6),
                amount: usd(1000)
            },
        ]
    );
    assert_eq!(p.state(), PurchaseState::Active);
}

#[test]
fn fr_fin_07_paid_with_receipts_covering_attributable_settles() {
    let mut p = active();
    p.record_receipt(date(5), usd(10_000), t(10)).expect("r");
    let events = p
        .try_settle(&paid_invoice(10_000, 10_000), t(11))
        .expect("settle");
    assert_eq!(p.state(), PurchaseState::Settled);
    assert_eq!(p.outcome(), Some(PurchaseOutcome::Settled));
    let c = closed(&events);
    assert_eq!(c.outcome, PurchaseOutcome::Settled);
    assert_eq!(c.reject_reason, None);
    assert_eq!(c.registration, Some(LeafIndex::new(11)));
}

#[test]
fn fr_fin_07_receipts_summed_across_several_receipts_settle() {
    let mut p = active();
    for (d, a) in [(5, 4000), (6, 3000), (7, 3000)] {
        p.record_receipt(date(d), usd(a), t(10)).expect("r");
    }
    p.try_settle(&paid_invoice(10_000, 10_000), t(11))
        .expect("settle");
    assert_eq!(p.state(), PurchaseState::Settled);
}

#[test]
fn fr_fin_07_receipts_one_cent_short_do_not_settle() {
    let mut p = active();
    p.record_receipt(date(5), usd(9_999), t(10)).expect("r");
    let before = p.clone();
    let err = p
        .try_settle(&paid_invoice(10_000, 10_000), t(11))
        .expect_err("short");
    assert_eq!(err, FinancingError::NotSettleable);
    assert_eq!(err.code(), "financing.not_settleable");
    assert_eq!(p, before);
    assert_eq!(p.state(), PurchaseState::Active);
}

#[test]
fn fr_fin_07_partial_payment_does_not_settle_even_with_full_receipts() {
    let mut p = active();
    p.record_receipt(date(5), usd(10_000), t(10)).expect("r");
    let inv = invoice(InvoiceStatus::PartiallyPaid, Some(10_000), 4_000);
    assert_eq!(
        p.try_settle(&inv, t(11)),
        Err(FinancingError::NotSettleable)
    );
    assert_eq!(p.state(), PurchaseState::Active);
}

#[test]
fn fr_fin_07_non_paid_statuses_do_not_settle() {
    for s in [
        InvoiceStatus::Unknown,
        InvoiceStatus::Approved,
        InvoiceStatus::Scheduled,
        InvoiceStatus::Credited,
        InvoiceStatus::Rejected,
    ] {
        let mut p = active();
        p.record_receipt(date(5), usd(10_000), t(10)).expect("r");
        let inv = invoice(s, Some(10_000), 10_000);
        assert_eq!(
            p.try_settle(&inv, t(11)),
            Err(FinancingError::NotSettleable),
            "{s:?}"
        );
    }
}

#[test]
fn fr_fin_07_no_receipts_does_not_settle() {
    let mut p = active();
    assert_eq!(
        p.try_settle(&paid_invoice(10_000, 10_000), t(11)),
        Err(FinancingError::NotSettleable)
    );
}

#[test]
fn fr_fin_07_attributable_is_prorated_by_face_over_approved() {
    // face 10_000 of an approved 20_000 invoice, customer paid 20_000: attributable 10_000.
    let mut p = active();
    p.record_receipt(date(5), usd(9_999), t(10)).expect("r");
    let inv = paid_invoice(20_000, 20_000);
    assert_eq!(
        p.try_settle(&inv, t(11)),
        Err(FinancingError::NotSettleable)
    );
    p.record_receipt(date(6), usd(1), t(11)).expect("r");
    p.try_settle(&inv, t(12)).expect("settle at attributable");
    assert_eq!(p.state(), PurchaseState::Settled);
}

#[test]
fn fr_fin_07_attributable_factor_side_is_rounded_up() {
    // paid 1001, face 10_000, approved 20_000: 1001 * 10_000 / 20_000 = 500.5 -> 501.
    let mut p = active();
    p.record_receipt(date(5), usd(500), t(10)).expect("r");
    let inv = paid_invoice(1001, 20_000);
    assert_eq!(
        p.try_settle(&inv, t(11)),
        Err(FinancingError::NotSettleable)
    );
    p.record_receipt(date(6), usd(1), t(11)).expect("r");
    p.try_settle(&inv, t(12)).expect("501 covers");
}

#[test]
fn fr_fin_07_repurchase_and_default_use_close_from_active() {
    for (reason, outcome, state) in [
        (
            CloseReason::Repurchased,
            PurchaseOutcome::Repurchased,
            PurchaseState::Repurchased,
        ),
        (
            CloseReason::Defaulted,
            PurchaseOutcome::Defaulted,
            PurchaseState::Defaulted,
        ),
    ] {
        let mut p = active();
        let events = p.close(reason, t(20)).expect("close");
        assert_eq!(p.state(), state);
        assert_eq!(p.outcome(), Some(outcome));
        let c = closed(&events);
        assert_eq!(c.outcome, outcome);
        assert_eq!(c.registration, Some(LeafIndex::new(11)));
        assert_eq!(c.reject_reason, None);
    }
}

#[test]
fn fr_fin_07_repurchase_and_default_are_not_allowed_before_activation() {
    for build in [offered, verified, registered] {
        for reason in [CloseReason::Repurchased, CloseReason::Defaulted] {
            let mut p = build();
            let before = p.clone();
            assert_eq!(
                p.close(reason, t(20)),
                Err(FinancingError::InvalidTransition)
            );
            assert_eq!(p, before);
        }
    }
}

#[test]
fn fr_fin_07_withdraw_is_only_allowed_from_registered() {
    let mut p = registered();
    p.close(CloseReason::Withdrawn, t(20)).expect("withdraw");
    assert_eq!(p.state(), PurchaseState::Withdrawn);
    for build in [offered, verified, active] {
        let mut q = build();
        assert_eq!(
            q.close(CloseReason::Withdrawn, t(20)),
            Err(FinancingError::InvalidTransition)
        );
    }
}

// ---- FR-FIN-08 PurchaseClosed on every terminal transition -------------------------------------------

#[test]
fn fr_fin_08_every_terminal_transition_raises_purchase_closed_with_its_outcome() {
    type Case = (
        &'static str,
        fn() -> (Purchase, Vec<Event>),
        PurchaseOutcome,
        Option<u64>,
    );
    let cases: [Case; 5] = [
        (
            "rejected",
            || {
                let mut p = offered();
                let e = p
                    .reject(RejectReason::EvidenceFailed, t(9))
                    .expect("reject");
                (p, e)
            },
            PurchaseOutcome::Rejected,
            None,
        ),
        (
            "withdrawn",
            || {
                let mut p = registered();
                let e = p.close(CloseReason::Withdrawn, t(9)).expect("close");
                (p, e)
            },
            PurchaseOutcome::Withdrawn,
            Some(11),
        ),
        (
            "repurchased",
            || {
                let mut p = active();
                let e = p.close(CloseReason::Repurchased, t(9)).expect("close");
                (p, e)
            },
            PurchaseOutcome::Repurchased,
            Some(11),
        ),
        (
            "defaulted",
            || {
                let mut p = active();
                let e = p.close(CloseReason::Defaulted, t(9)).expect("close");
                (p, e)
            },
            PurchaseOutcome::Defaulted,
            Some(11),
        ),
        (
            "settled",
            || {
                let mut p = active();
                p.record_receipt(date(5), usd(10_000), t(8)).expect("r");
                let e = p
                    .try_settle(&paid_invoice(10_000, 10_000), t(9))
                    .expect("settle");
                (p, e)
            },
            PurchaseOutcome::Settled,
            Some(11),
        ),
    ];
    for (name, run, outcome, leaf) in cases {
        let (p, events) = run();
        let c = closed(&events);
        assert_eq!(c.outcome, outcome, "{name}");
        assert_eq!(c.registration, leaf.map(LeafIndex::new), "{name}");
        assert_eq!(c.purchase_id, purchase_id(), "{name}");
        assert_eq!(c.program_id, program(), "{name}");
        assert_eq!(events[0].occurred_at(), t(9), "{name}");
        assert_eq!(
            events[0].aggregate(),
            &AggregateId::Purchase(purchase_id()),
            "{name}"
        );
        assert_eq!(p.outcome(), Some(outcome), "{name}");
    }
}

#[test]
fn fr_fin_08_rejected_purchase_without_registration_still_raises_purchase_closed() {
    // D-03: raised with registration None; the registry handler is a no-op.
    let mut p = verified();
    let events = p.reject(RejectReason::DuplicateTag, t(5)).expect("reject");
    let c = closed(&events);
    assert_eq!(c.registration, None);
    assert_eq!(c.outcome, PurchaseOutcome::Rejected);
}

#[test]
fn fr_fin_08_non_terminal_transitions_raise_no_purchase_closed() {
    let mut p = offered();
    let mut all: Vec<Event> = Vec::new();
    all.extend(p.mark_verified(t(1)).expect("v"));
    all.extend(p.mark_registered(&receipt(), t(2)).expect("r"));
    all.extend(p.activate(&receipt(), &inputs(), t(3)).expect("a"));
    all.extend(p.record_receipt(date(5), usd(1), t(4)).expect("rc"));
    assert!(
        all.iter()
            .all(|e| !matches!(e.payload(), EventPayload::PurchaseClosed(_))),
        "{all:?}"
    );
}

#[test]
fn fr_fin_08_outcome_is_none_while_live_and_some_once_terminal() {
    assert_eq!(offered().outcome(), None);
    assert_eq!(verified().outcome(), None);
    assert_eq!(registered().outcome(), None);
    assert_eq!(active().outcome(), None);
}

// ---- SRS 5.1 / D-03 transition matrix ----------------------------------------------------------------

fn active_with_receipt() -> Purchase {
    let mut p = active();
    p.record_receipt(date(5), usd(10_000), t(4))
        .expect("receipt");
    p
}
fn rejected() -> Purchase {
    let mut p = offered();
    p.reject(RejectReason::EvidenceFailed, t(1))
        .expect("reject");
    p
}
fn withdrawn() -> Purchase {
    let mut p = registered();
    p.close(CloseReason::Withdrawn, t(5)).expect("withdraw");
    p
}
fn repurchased() -> Purchase {
    let mut p = active_with_receipt();
    p.close(CloseReason::Repurchased, t(5)).expect("repurchase");
    p
}
fn defaulted() -> Purchase {
    let mut p = active_with_receipt();
    p.close(CloseReason::Defaulted, t(5)).expect("default");
    p
}
fn settled() -> Purchase {
    let mut p = active_with_receipt();
    p.try_settle(&paid_invoice(10_000, 10_000), t(5))
        .expect("settle");
    p
}

type Op = fn(&mut Purchase) -> Result<Vec<Event>, FinancingError>;
type StateCase = (&'static str, PurchaseState, fn() -> Purchase);
type OpCase = (&'static str, Op, PurchaseState, PurchaseState);

#[test]
fn srs_5_1_d03_transition_matrix_allows_exactly_the_documented_edges() {
    let states: [StateCase; 9] = [
        ("offered", PurchaseState::Offered, offered),
        ("verified", PurchaseState::Verified, verified),
        ("registered", PurchaseState::Registered, registered),
        ("active", PurchaseState::Active, active_with_receipt),
        ("rejected", PurchaseState::Rejected, rejected),
        ("withdrawn", PurchaseState::Withdrawn, withdrawn),
        ("repurchased", PurchaseState::Repurchased, repurchased),
        ("defaulted", PurchaseState::Defaulted, defaulted),
        ("settled", PurchaseState::Settled, settled),
    ];
    // (name, operation, allowed from, state after)
    let ops: [OpCase; 9] = [
        (
            "mark_verified",
            |p| p.mark_verified(t(50)),
            PurchaseState::Offered,
            PurchaseState::Verified,
        ),
        (
            "reject",
            |p| p.reject(RejectReason::EvidenceFailed, t(50)),
            PurchaseState::Offered,
            PurchaseState::Rejected,
        ),
        (
            "mark_registered",
            |p| p.mark_registered(&receipt(), t(50)),
            PurchaseState::Verified,
            PurchaseState::Registered,
        ),
        (
            "activate",
            |p| p.activate(&receipt(), &inputs(), t(50)),
            PurchaseState::Registered,
            PurchaseState::Active,
        ),
        (
            "record_receipt",
            |p| p.record_receipt(date(9), usd(1), t(50)),
            PurchaseState::Active,
            PurchaseState::Active,
        ),
        (
            "try_settle",
            |p| p.try_settle(&paid_invoice(10_000, 10_000), t(50)),
            PurchaseState::Active,
            PurchaseState::Settled,
        ),
        (
            "close_withdrawn",
            |p| p.close(CloseReason::Withdrawn, t(50)),
            PurchaseState::Registered,
            PurchaseState::Withdrawn,
        ),
        (
            "close_repurchased",
            |p| p.close(CloseReason::Repurchased, t(50)),
            PurchaseState::Active,
            PurchaseState::Repurchased,
        ),
        (
            "close_defaulted",
            |p| p.close(CloseReason::Defaulted, t(50)),
            PurchaseState::Active,
            PurchaseState::Defaulted,
        ),
    ];
    for (sname, state, build) in states {
        for (oname, op, allowed_from, after) in ops {
            let mut p = build();
            assert_eq!(p.state(), state, "builder {sname}");
            let before = p.clone();
            let allowed =
                state == allowed_from || (oname == "reject" && state == PurchaseState::Verified);
            let result = op(&mut p);
            if allowed {
                result.unwrap_or_else(|e| panic!("{oname} from {sname} must succeed: {e:?}"));
                assert_eq!(p.state(), after, "{oname} from {sname}");
            } else {
                assert_eq!(
                    result,
                    Err(FinancingError::InvalidTransition),
                    "{oname} from {sname}"
                );
                assert_eq!(p, before, "{oname} from {sname} must change nothing");
            }
        }
    }
}

#[test]
fn srs_5_1_terminal_states_have_an_outcome_and_live_states_do_not() {
    let terminal: [(Purchase, PurchaseOutcome); 5] = [
        (rejected(), PurchaseOutcome::Rejected),
        (withdrawn(), PurchaseOutcome::Withdrawn),
        (repurchased(), PurchaseOutcome::Repurchased),
        (defaulted(), PurchaseOutcome::Defaulted),
        (settled(), PurchaseOutcome::Settled),
    ];
    for (p, outcome) in terminal {
        assert_eq!(p.outcome(), Some(outcome), "{:?}", p.state());
    }
}

#[test]
fn srs_5_1_error_codes_for_invalid_transition_and_wrapped_errors_are_stable() {
    assert_eq!(
        FinancingError::InvalidTransition.code(),
        "financing.invalid_transition"
    );
    let mut p = offered();
    let err = p
        .activate(&receipt(), &inputs(), t(1))
        .expect_err("offered");
    assert_eq!(err.code(), "financing.invalid_transition");
}
