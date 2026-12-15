//! NFR-08 auditability and the D-14 outbox: every state change leaves append-only stored events; events are
//! enqueued inside the unit of work and delivered after commit, in order, at least once (SRS 3.4).

use super::common::*;
use factorcheck_app::*;
use factorcheck_domain::events::{AggregateId, Event, EventPayload};
use factorcheck_domain::financing::CloseReason;
use factorcheck_domain::shared::{InvoiceStatus, PurchaseId};
use factorcheck_ports::{AppError, Metric, UnitOfWork};

fn names_for(w: &World, id: PurchaseId) -> Vec<&'static str> {
    w.store
        .run(|tx| Ok(tx.events().load_aggregate(&AggregateId::Purchase(id))?))
        .expect("events")
        .iter()
        .map(|e| e.payload().name())
        .collect()
}

#[test]
fn nfr_08_a_purchase_s_history_is_traceable_through_its_stored_events() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    w.register(&w.f1, id, tag(1), "r1").expect("register");
    w.close(&w.f1, id, CloseReason::Defaulted, "c1")
        .expect("close");
    assert_eq!(
        names_for(&w, id),
        vec!["OfferSubmitted", "PurchaseActivated", "PurchaseClosed"],
        "offer, activation and closure each appear once, in order"
    );
}

#[test]
fn nfr_08_registrations_and_releases_are_events_of_the_tag_log_aggregate() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    w.register(&w.f1, id, tag(1), "r1").expect("register");
    w.close(&w.f1, id, CloseReason::Defaulted, "c1")
        .expect("close");
    let log_events = w
        .store
        .run(|tx| {
            Ok(tx
                .events()
                .load_aggregate(&AggregateId::TagLog(w.program))?)
        })
        .expect("events");
    let appended: Vec<_> = log_events
        .iter()
        .filter_map(|e| match e.payload() {
            EventPayload::RegistrationAppended(a) => Some((
                a.leaf_type,
                a.leaf_index.get(),
                a.tree_size.get(),
                a.purchase_id,
            )),
            _ => None,
        })
        .collect();
    assert_eq!(
        appended,
        vec![
            (
                factorcheck_domain::shared::LeafType::Register,
                0,
                1,
                Some(id)
            ),
            (
                factorcheck_domain::shared::LeafType::Release,
                1,
                2,
                Some(id)
            ),
        ]
    );
}

#[test]
fn nfr_08_stored_events_are_append_only_a_later_command_never_rewrites_earlier_ones() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    let before = w.events();
    w.register(&w.f1, id, tag(1), "r1").expect("register");
    let after = w.events();
    assert!(after.len() > before.len());
    assert_eq!(
        &after[..before.len()],
        &before[..],
        "the earlier prefix is unchanged"
    );
}

#[test]
fn nfr_08_stored_event_sequence_numbers_are_consecutive() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    w.register(&w.f1, id, tag(1), "r1").expect("register");
    let seqs: Vec<u64> = w
        .store
        .run(|tx| {
            Ok(tx
                .events()
                .scan(0, 100_000)?
                .into_iter()
                .map(|(s, _)| s)
                .collect())
        })
        .expect("scan");
    assert!(!seqs.is_empty());
    assert!(seqs.windows(2).all(|p| p[1] == p[0] + 1));
}

#[test]
fn nfr_08_a_rejected_duplicate_is_auditable_as_an_event_even_though_no_leaf_exists() {
    let w = World::new();
    let a = w.offered(1, &w.f1);
    let b = w.offered(1, &w.f2);
    w.register(&w.f1, a, tag(1), "r1").expect("winner");
    let _ = w.register(&w.f2, b, tag(1), "r2");
    assert_eq!(
        names_for(&w, b),
        vec!["OfferSubmitted", "PurchaseClosed"],
        "the rejected purchase closes as Rejected"
    );
    assert_eq!(w.leaves().len(), 1);
    assert!(w.event_names().contains(&"DuplicateDetected"));
}

#[test]
fn nfr_08_system_driven_settlement_is_traceable_to_the_tick_through_an_event() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    w.register(&w.f1, id, tag(1), "r1").expect("register");
    let ids = w.ingest_invoice_with(
        1,
        InvoiceStatus::Paid,
        Some(APPROVED_MINOR),
        w.clock.millis() - HOUR_MS / 2,
    );
    for r in w.verify_ids(&ids) {
        r.expect("verify");
    }
    w.app
        .record_receipt(RecordReceipt {
            idempotency_key: "rc".to_string(),
            actor: w.f1.id,
            purchase_id: id,
            date: factorcheck_domain::shared::Date::from_ymd(2025, 10, 25).expect("date"),
            amount: usd(FACE_MINOR),
        })
        .expect("receipt");
    assert_eq!(
        names_for(&w, id),
        vec!["OfferSubmitted", "PurchaseActivated"]
    );
    w.tick().expect("tick");
    assert_eq!(
        names_for(&w, id),
        vec!["OfferSubmitted", "PurchaseActivated", "PurchaseClosed"]
    );
}

#[test]
fn nfr_08_a_failed_command_leaves_no_events_and_no_outbox_entries() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    let events = w.events().len();
    let outbox_before = w.outbox_pending();
    w.uow.inject_conflicts(4);
    assert_eq!(w.register(&w.f1, id, tag(1), "r1"), Err(AppError::Conflict));
    assert_eq!(
        w.events().len(),
        events,
        "state, events and outbox commit together or not at all"
    );
    assert_eq!(w.outbox_pending(), outbox_before);
}

#[test]
fn nfr_08_events_reach_the_publisher_after_commit_in_stored_order() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    w.register(&w.f1, id, tag(1), "r1").expect("register");
    let stored: Vec<Event> = w.events();
    assert_eq!(
        w.publisher.received(),
        stored,
        "published once each, in the order they were stored"
    );
    assert_eq!(w.outbox_pending(), 0, "delivered entries are marked");
}

#[test]
fn nfr_08_a_publisher_failure_does_not_fail_the_command_and_leaves_the_entries_pending() {
    let w = World::new();
    let evidence = w.ingest_invoice(1);
    w.publisher.fail_next(1000, false);
    let id = w
        .app
        .submit_offer(w.offer_cmd("o1", &w.f1, 1, evidence))
        .expect("the use case still succeeds (D-14)");
    assert!(
        w.outbox_pending() > 0,
        "the failed handler leaves the event pending"
    );
    assert!(w.publisher.received().is_empty());
    assert_eq!(
        w.metrics.gauge(Metric::OutboxPending),
        Some(i64::try_from(w.outbox_pending()).expect("count")),
        "the gauge tracks what is still pending"
    );
    assert_eq!(
        w.status(&w.f1, id).expect("status").state,
        factorcheck_domain::financing::PurchaseState::Verified
    );
}

#[test]
fn nfr_08_the_next_tick_retries_pending_events_in_their_original_order() {
    let w = World::new();
    let evidence = w.ingest_invoice(1);
    w.publisher.fail_next(1000, false);
    w.app
        .submit_offer(w.offer_cmd("o1", &w.f1, 1, evidence))
        .expect("offer");
    let stored = w.events();
    w.publisher.heal();
    w.tick().expect("tick");
    assert_eq!(
        w.publisher.received(),
        stored,
        "everything delivered, original order (D-14)"
    );
    assert_eq!(w.outbox_pending(), 0);
    assert_eq!(w.metrics.gauge(Metric::OutboxPending), Some(0));
}

#[test]
fn nfr_08_delivery_is_at_least_once_a_handler_that_applied_then_failed_sees_the_event_again() {
    let w = World::new();
    let evidence = w.ingest_invoice(1);
    w.publisher.fail_next(1, true);
    w.app
        .submit_offer(w.offer_cmd("o1", &w.f1, 1, evidence))
        .expect("offer");
    w.publisher.heal();
    w.tick().expect("tick");
    let stored = w.events();
    let received = w.publisher.received();
    for e in &stored {
        assert!(
            received.iter().any(|r| r.id() == e.id()),
            "every event was delivered at least once"
        );
    }
    let mut first_seen: Vec<_> = Vec::new();
    for r in &received {
        if !first_seen.iter().any(|id| id == r.id()) {
            first_seen.push(*r.id());
        }
    }
    let stored_ids: Vec<_> = stored.iter().map(|e| *e.id()).collect();
    assert_eq!(
        first_seen, stored_ids,
        "first deliveries keep the stored order; duplicates are allowed"
    );
    assert_eq!(w.outbox_pending(), 0);
}

#[test]
fn nfr_08_a_failure_blocks_later_entries_so_order_is_never_inverted() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    w.publisher.fail_next(1, false);
    w.register(&w.f1, id, tag(1), "r1").expect("register");
    let received_during = w.publisher.received();
    let stored = w.events();
    assert!(
        received_during.len() < stored.len(),
        "the failing delivery held back at least its own entry"
    );
    assert_eq!(
        &stored[..received_during.len()],
        &received_during[..],
        "what was delivered is a prefix of the stored order"
    );
    w.tick().expect("tick");
    assert_eq!(w.publisher.received(), stored);
}

#[test]
fn nfr_08_a_tick_with_nothing_to_do_succeeds_and_changes_nothing() {
    let w = World::new();
    let before = w.events().len();
    w.tick().expect("tick");
    w.tick().expect("tick");
    assert_eq!(w.events().len(), before);
    assert_eq!(w.outbox_pending(), 0);
}
