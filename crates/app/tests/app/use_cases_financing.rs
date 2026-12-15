//! Financing use cases: offers, funding gate through `register`, receipts, close, status (FR-FIN-01 to
//! FR-FIN-08, NFR-09; D-03, D-06, D-25, D-s4-l4a-3, D-s4-l4a-4).

use super::common::*;
use factorcheck_app::*;
use factorcheck_domain::events::EventPayload;
use factorcheck_domain::financing::FinancingError;
use factorcheck_domain::financing::{CloseReason, PurchaseState};
use factorcheck_domain::shared::{
    Date, EvidenceId, InvoiceStatus, LeafIndex, LeafType, PurchaseId, PurchaseOutcome, RejectReason,
};
use factorcheck_ports::{AppError, VerifyError};

#[test]
fn fr_fin_01_submit_offer_returns_the_derived_purchase_id_and_a_verified_purchase() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    let key = format!("offer-1-{}", w.f1.id.to_hex());
    assert_eq!(
        id,
        w.purchase_id(&key),
        "PurchaseId = H(purchase, program || actor || idempotency key) (D-49.2)"
    );
    let view = w.status(&w.f1, id).expect("status");
    assert_eq!(
        view.state,
        PurchaseState::Verified,
        "evidence ok moves Offered to Verified (SRS 5.1)"
    );
    assert_eq!(view.face, usd(FACE_MINOR));
    assert_eq!(view.advance, usd(ADVANCE_MINOR));
    assert_eq!(view.factor, w.f1.id);
    assert_eq!(view.program_id, w.program);
    assert_eq!(view.tag, None);
    assert_eq!(view.registration, None);
    assert_eq!(view.reject_reason, None);
    assert!(w.event_names().contains(&"OfferSubmitted"));
}

#[test]
fn fr_fin_01_only_the_supplier_may_submit_an_offer() {
    let w = World::new();
    let evidence = w.ingest_invoice(1);
    let mut cmd = w.offer_cmd("o", &w.f2, 1, evidence);
    cmd.actor = w.f1.id;
    assert_eq!(code(&w.app.submit_offer(cmd)), "app.forbidden");
}

#[test]
fn fr_fin_01_an_offer_must_address_a_factor_member_of_the_program() {
    let w = World::new();
    let evidence = w.ingest_invoice(1);
    let mut cmd = w.offer_cmd("o", &w.f1, 1, evidence);
    cmd.factor = w.supplier.id;
    assert_eq!(code(&w.app.submit_offer(cmd)), "app.invalid_request");
}

#[test]
fn fr_fin_01_an_offer_with_unknown_evidence_is_not_found_and_creates_nothing() {
    let w = World::new();
    let cmd = w.offer_cmd("o", &w.f1, 1, vec![EvidenceId::from_bytes([0x77; 16])]);
    assert_eq!(code(&w.app.submit_offer(cmd)), "app.not_found");
    assert!(w.purchase(w.purchase_id("o")).is_none());
}

#[test]
fn fr_fin_02_failed_evidence_verification_at_offer_rejects_the_purchase() {
    let w = World::new();
    let evidence = w.ingest_invoice(1);
    w.verifier.fail_with(Some(VerifyError::SignatureInvalid));
    let result = w.app.submit_offer(w.offer_cmd("o", &w.f1, 1, evidence));
    assert_eq!(result, Err(AppError::Verify(VerifyError::SignatureInvalid)));
    let view = w
        .status(&w.f1, w.purchase_id("o"))
        .expect("purchase exists");
    assert_eq!(view.state, PurchaseState::Rejected);
    assert_eq!(view.reject_reason, Some(RejectReason::EvidenceFailed));
}

#[test]
fn fr_fin_03_face_above_approved_creates_the_purchase_then_rejects_it_with_a_stored_reason() {
    let w = World::new();
    let evidence = w.ingest_invoice(1);
    let mut cmd = w.offer_cmd("o", &w.f1, 1, evidence);
    cmd.face = usd(APPROVED_MINOR + 1);
    cmd.requested_advance = usd(1);
    let result = w.app.submit_offer(cmd);
    assert_eq!(
        result,
        Err(AppError::Financing(FinancingError::AmountMismatch))
    );
    let view = w
        .status(&w.f1, w.purchase_id("o"))
        .expect("D-06: the purchase exists");
    assert_eq!(view.state, PurchaseState::Rejected);
    assert_eq!(view.reject_reason, Some(RejectReason::AmountMismatch));
    assert_eq!(w.tree_size(), 0, "a rejected offer never touches the log");
    assert!(w.events().iter().any(|e| matches!(
        e.payload(),
        EventPayload::PurchaseClosed(c) if c.outcome == PurchaseOutcome::Rejected && c.registration.is_none()
    )), "FR-FIN-08: PurchaseClosed is raised for a rejected purchase with no registration");
}

#[test]
fn fr_fin_03_status_outside_program_terms_is_ineligible() {
    let w = World::new();
    let evidence =
        w.ingest_invoice_with(1, InvoiceStatus::Received, None, w.clock.millis() - HOUR_MS);
    let result = w.app.submit_offer(w.offer_cmd("o", &w.f1, 1, evidence));
    assert_eq!(
        result,
        Err(AppError::Financing(FinancingError::IneligibleStatus))
    );
    let view = w.status(&w.f1, w.purchase_id("o")).expect("status");
    assert_eq!(view.reject_reason, Some(RejectReason::IneligibleStatus));
}

#[test]
fn fr_fin_05_advance_above_face_times_rate_is_refused_without_creating_a_purchase() {
    let w = World::new();
    let evidence = w.ingest_invoice(1);
    let mut cmd = w.offer_cmd("o", &w.f1, 1, evidence);
    cmd.requested_advance = usd(ADVANCE_MINOR + 1);
    let result = w.app.submit_offer(cmd);
    assert_eq!(
        result,
        Err(AppError::Financing(FinancingError::AdvanceExceedsRate))
    );
    assert!(
        w.purchase(w.purchase_id("o")).is_none(),
        "no RejectReason exists for it (D-s4-l4a-3): nothing is persisted"
    );
    assert!(!w.event_names().contains(&"OfferSubmitted"));
}

#[test]
fn nfr_09_purchase_status_is_visible_to_the_owning_factor_and_the_supplier_only() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    assert!(w.status(&w.f1, id).is_ok());
    assert!(w.status(&w.supplier, id).is_ok());
    assert_eq!(
        code(&w.status(&w.f2, id)),
        "app.forbidden",
        "a factor sees only its own purchases (NFR-09)"
    );
    assert_eq!(
        code(&w.status(&w.f1, PurchaseId::from_bytes([5; 16]))),
        "app.not_found"
    );
}

#[test]
fn fr_fin_04_register_activates_a_purchase_whose_gates_hold() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    let receipt = w.register(&w.f1, id, tag(1), "r1").expect("register");
    let view = w.status(&w.f1, id).expect("status");
    assert_eq!(
        view.state,
        PurchaseState::Active,
        "Verified, Registered and Activate happen in the funding flow (D-16 b)"
    );
    assert_eq!(view.tag, Some(tag(1)));
    assert_eq!(view.registration, Some(receipt.leaf_index()));
    assert!(w
        .events()
        .iter()
        .any(|e| matches!(e.payload(), EventPayload::PurchaseActivated(a) if a.purchase_id == id)));
}

#[test]
fn fr_fin_04_stale_evidence_at_activation_leaves_the_purchase_registered_with_its_leaf() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    w.clock.advance_secs(24 * 3600);
    let result = w.register(&w.f1, id, tag(1), "r1");
    assert_eq!(
        result,
        Err(AppError::Financing(FinancingError::StaleEvidence)),
        "scenario 13, D-03"
    );
    let view = w.status(&w.f1, id).expect("status");
    assert_eq!(
        view.state,
        PurchaseState::Registered,
        "not Rejected, not Active (D-03, D-25)"
    );
    assert_eq!(view.tag, Some(tag(1)));
    assert_eq!(view.registration, Some(LeafIndex::new(0)));
    assert_eq!(
        w.tree_size(),
        1,
        "the registration stays and blocks the tag (D-25, accepted risk)"
    );
    assert_eq!(
        w.metrics
            .counter(factorcheck_ports::Metric::PurchasesActivated, &[]),
        0
    );
}

#[test]
fn fr_fin_06_concentration_over_the_limit_keeps_the_purchase_registered() {
    let w = World::with(terms_with(2500), factorcheck_config::Config::default());
    let id = w.offered(1, &w.f1);
    let result = w.register(&w.f1, id, tag(1), "r1");
    assert_eq!(
        result,
        Err(AppError::Financing(FinancingError::ConcentrationExceeded))
    );
    assert_eq!(
        w.status(&w.f1, id).expect("status").state,
        PurchaseState::Registered
    );
}

#[test]
fn fr_fin_07_record_receipt_requires_the_owning_factor_and_an_active_purchase() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    let date = Date::from_ymd(2025, 10, 25).expect("date");
    let receipt = |who: &Actor, key: &str| {
        w.app.record_receipt(RecordReceipt {
            idempotency_key: key.to_string(),
            actor: who.id,
            purchase_id: id,
            date,
            amount: usd(1000),
        })
    };
    assert_eq!(
        code(&receipt(&w.f1, "rc0")),
        "financing.invalid_transition",
        "Verified purchases take no receipts"
    );
    w.register(&w.f1, id, tag(1), "r1").expect("register");
    assert_eq!(code(&receipt(&w.f2, "rc1")), "app.forbidden");
    receipt(&w.f1, "rc2").expect("owner records");
    let stored = w.purchase(id).expect("purchase");
    assert_eq!(stored.receipts().len(), 1);
    assert_eq!(stored.receipts()[0].amount, usd(1000));
}

fn paid_world() -> (World, PurchaseId) {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    w.register(&w.f1, id, tag(1), "r1").expect("register");
    (w, id)
}

fn receive(w: &World, id: PurchaseId, amount: i128, key: &str) {
    w.app
        .record_receipt(RecordReceipt {
            idempotency_key: key.to_string(),
            actor: w.f1.id,
            purchase_id: id,
            date: Date::from_ymd(2025, 10, 25).expect("date"),
            amount: usd(amount),
        })
        .expect("receipt");
}

#[test]
fn fr_fin_07_tick_settles_when_the_customer_paid_and_receipts_cover_the_attributable_amount() {
    let (w, id) = paid_world();
    let ids = w.ingest_invoice_with(
        1,
        InvoiceStatus::Paid,
        Some(APPROVED_MINOR),
        w.clock.millis() - HOUR_MS / 2,
    );
    for r in w.verify_ids(&ids) {
        r.expect("verify");
    }
    receive(&w, id, FACE_MINOR, "rc");
    assert_eq!(
        w.status(&w.f1, id).expect("status").state,
        PurchaseState::Active,
        "settlement is system-driven, on the tick (D-s4-l4a-4)"
    );
    w.tick().expect("tick");
    assert_eq!(
        w.status(&w.f1, id).expect("status").state,
        PurchaseState::Settled
    );
    let closed = w.events().into_iter().any(|e| matches!(e.payload(), EventPayload::PurchaseClosed(c) if c.outcome == PurchaseOutcome::Settled));
    assert!(
        closed,
        "FR-FIN-08: every terminal transition raises PurchaseClosed"
    );
    assert_eq!(
        w.tree_size(),
        2,
        "settlement releases the registration with a release leaf"
    );
    let leaves = w.leaves();
    assert_eq!(leaves[1].leaf_type(), LeafType::Release);
    assert_eq!(leaves[1].ref_index(), LeafIndex::new(0));
}

#[test]
fn fr_fin_07_a_partial_receipt_does_not_settle() {
    let (w, id) = paid_world();
    w.ingest_invoice_with(
        1,
        InvoiceStatus::Paid,
        Some(APPROVED_MINOR),
        w.clock.millis() - HOUR_MS / 2,
    );
    receive(&w, id, FACE_MINOR - 1, "rc");
    w.tick().expect("tick");
    assert_eq!(
        w.status(&w.f1, id).expect("status").state,
        PurchaseState::Active
    );
    assert_eq!(w.tree_size(), 1);
}

#[test]
fn fr_fin_07_receipts_alone_do_not_settle_without_customer_paid_evidence() {
    let (w, id) = paid_world();
    receive(&w, id, FACE_MINOR, "rc");
    w.tick().expect("tick");
    assert_eq!(
        w.status(&w.f1, id).expect("status").state,
        PurchaseState::Active
    );
}

#[test]
fn fr_fin_08_withdraw_from_registered_releases_the_registration_and_frees_the_tag() {
    let w = World::new();
    let first = w.offered(1, &w.f1);
    w.clock.advance_secs(24 * 3600);
    assert!(
        w.register(&w.f1, first, tag(1), "r1").is_err(),
        "stale: stays Registered"
    );
    w.close(&w.f1, first, CloseReason::Withdrawn, "c1")
        .expect("withdraw");
    assert_eq!(
        w.status(&w.f1, first).expect("status").state,
        PurchaseState::Withdrawn
    );
    let leaves = w.leaves();
    assert_eq!(leaves.len(), 2);
    assert_eq!(leaves[1].leaf_type(), LeafType::Release);
    assert_eq!(leaves[1].ref_index(), LeafIndex::new(0));
    assert_eq!(
        leaves[1].tag(),
        &tag(1),
        "the release carries the registration's tag"
    );
    assert!(w.events().iter().any(|e| matches!(
        e.payload(),
        EventPayload::PurchaseClosed(c) if c.outcome == PurchaseOutcome::Withdrawn && c.registration == Some(LeafIndex::new(0))
    )));
    // I4: never re-activated, but the tag can be registered again by someone else after the release.
    let second = w.offered(2, &w.f2);
    let receipt = w
        .register(&w.f2, second, tag(1), "r2")
        .expect("tag is free again");
    assert_eq!(receipt.leaf_index(), LeafIndex::new(2));
}

#[test]
fn fr_fin_08_repurchase_and_default_close_an_active_purchase_and_release_it() {
    for (reason, state, outcome) in [
        (
            CloseReason::Repurchased,
            PurchaseState::Repurchased,
            PurchaseOutcome::Repurchased,
        ),
        (
            CloseReason::Defaulted,
            PurchaseState::Defaulted,
            PurchaseOutcome::Defaulted,
        ),
    ] {
        let (w, id) = paid_world();
        w.close(&w.f1, id, reason, "c").expect("close");
        assert_eq!(w.status(&w.f1, id).expect("status").state, state);
        assert_eq!(w.tree_size(), 2, "one release leaf");
        assert!(w.events().iter().any(
            |e| matches!(e.payload(), EventPayload::PurchaseClosed(c) if c.outcome == outcome)
        ));
    }
}

#[test]
fn fr_fin_08_close_follows_the_transition_table() {
    let (w, id) = paid_world();
    assert_eq!(
        code(&w.close(&w.f1, id, CloseReason::Withdrawn, "c1")),
        "financing.invalid_transition",
        "withdraw is allowed only from Registered (D-03)"
    );
    assert_eq!(
        code(&w.close(&w.f2, id, CloseReason::Defaulted, "c2")),
        "app.forbidden"
    );
    let w2 = World::new();
    let verified = w2.offered(1, &w2.f1);
    assert_eq!(
        code(&w2.close(&w2.f1, verified, CloseReason::Repurchased, "c3")),
        "financing.invalid_transition"
    );
    assert_eq!(w2.tree_size(), 0);
}
