//! NFR-06: optimistic concurrency with whole-use-case retry (up to 3 retries, then `ErrConflict`) and
//! per-program serialized log appends (D-14, D-30; D-s4-l4a-4: one initial attempt plus three retries).

use super::common::*;
use factorcheck_app::*;
use factorcheck_domain::registry::{verify_inclusion, RegistryError};
use factorcheck_domain::shared::{LeafIndex, PurchaseId, TreeSize};
use factorcheck_ports::{AppError, Metric, TagLogStore};
use std::collections::BTreeSet;

#[test]
fn nfr_06_a_use_case_succeeds_after_three_injected_conflicts() {
    let w = World::new();
    let evidence = w.ingest_invoice(1);
    w.uow.inject_conflicts(3);
    let id = w
        .app
        .submit_offer(w.offer_cmd("o1", &w.f1, 1, evidence))
        .expect("the fourth attempt commits (1 attempt + 3 retries)");
    assert_eq!(id, w.purchase_id("o1"));
    assert_eq!(w.metrics.counter(Metric::ConflictRetries, &[]), 3);
    assert_eq!(w.uow.injected_left(), 0);
}

#[test]
fn nfr_06_a_fourth_conflict_fails_with_err_conflict_and_persists_nothing() {
    let w = World::new();
    let evidence = w.ingest_invoice(1);
    let events_before = w.events().len();
    w.uow.inject_conflicts(4);
    let result = w.app.submit_offer(w.offer_cmd("o1", &w.f1, 1, evidence));
    assert_eq!(result, Err(AppError::Conflict));
    assert_eq!(code(&result), "app.conflict");
    assert_eq!(
        w.metrics.counter(Metric::ConflictRetries, &[]),
        3,
        "three retries were made before giving up"
    );
    assert_eq!(w.uow.injected_left(), 0, "exactly four attempts ran");
    assert!(w.purchase(w.purchase_id("o1")).is_none());
    assert_eq!(w.events().len(), events_before);
    assert_eq!(w.outbox_pending(), 0);
}

#[test]
fn nfr_06_every_command_kind_retries_on_conflict() {
    let w = World::new();
    let evidence = w.ingest_invoice(1);
    w.uow.inject_conflicts(1);
    let id = w
        .app
        .submit_offer(w.offer_cmd("o1", &w.f1, 1, evidence))
        .expect("offer");
    w.uow.inject_conflicts(1);
    w.register(&w.f1, id, tag(1), "r1").expect("register");
    w.uow.inject_conflicts(1);
    w.close(
        &w.f1,
        id,
        factorcheck_domain::financing::CloseReason::Defaulted,
        "c1",
    )
    .expect("close");
    assert_eq!(w.metrics.counter(Metric::ConflictRetries, &[]), 3);
    assert_eq!(w.tree_size(), 2);
}

#[test]
fn nfr_06_retries_do_not_double_count_events_or_business_metrics() {
    let w = World::new();
    let evidence = w.ingest_invoice(1);
    w.uow.inject_conflicts(2);
    w.app
        .submit_offer(w.offer_cmd("o1", &w.f1, 1, evidence))
        .expect("offer");
    assert_eq!(
        w.event_names()
            .iter()
            .filter(|n| **n == "OfferSubmitted")
            .count(),
        1
    );
    assert_eq!(
        w.metrics.counter(Metric::OffersSubmitted, &[]),
        1,
        "only the committed attempt counts"
    );
}

#[test]
fn nfr_06_a_conflict_after_the_leaf_was_appended_never_writes_a_second_leaf() {
    for injected in 1..=3usize {
        let w = World::new();
        let id = w.offered(1, &w.f1);
        w.uow.inject_conflicts(injected);
        let receipt = w
            .register(&w.f1, id, tag(1), "r1")
            .expect("register survives conflicts");
        assert_eq!(
            w.tree_size(),
            1,
            "{injected} conflicts: exactly one leaf (NFR-06, NFR-07)"
        );
        assert_eq!(receipt.leaf_index(), LeafIndex::new(0));
        let proof = w
            .app
            .inclusion(w.program, receipt.leaf_index(), receipt.tree_size())
            .expect("proof");
        verify_inclusion(&w.leaves()[0], &proof, receipt.root()).expect("receipt matches the log");
    }
}

#[test]
fn nfr_06_a_conflict_after_a_duplicate_rejection_still_returns_that_rejection_once() {
    let w = World::new();
    let a = w.offered(1, &w.f1);
    let b = w.offered(1, &w.f2);
    w.register(&w.f1, a, tag(1), "r1").expect("winner");
    w.uow.inject_conflicts(2);
    let result = w.register(&w.f2, b, tag(1), "r2");
    assert_eq!(
        result,
        Err(AppError::Registry(RegistryError::DuplicateRegistration {
            winning_leaf_index: LeafIndex::new(0),
            tree_size: TreeSize::new(1),
        }))
    );
    assert_eq!(
        w.event_names()
            .iter()
            .filter(|n| **n == "DuplicateDetected")
            .count(),
        1
    );
    assert_eq!(w.metrics.counter(Metric::DuplicatesDetected, &[]), 1);
}

#[test]
fn nfr_06_exhausted_conflicts_on_register_keep_the_one_leaf_and_a_retry_reuses_it() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    w.uow.inject_conflicts(4);
    let failed = w.register(&w.f1, id, tag(1), "r1");
    assert_eq!(failed, Err(AppError::Conflict));
    assert_eq!(
        w.tree_size(),
        1,
        "the leaf is appended before the commit (D-49.3) and the log is outside the unit of work"
    );
    assert!(
        w.idempotency(&w.f1.id, "r1").is_none(),
        "a failed command stores no idempotency record"
    );
    let receipt = w
        .register(&w.f1, id, tag(1), "r1")
        .expect("the same command succeeds afterwards, not as a self-duplicate");
    assert_eq!(receipt.leaf_index(), LeafIndex::new(0));
    assert_eq!(
        w.tree_size(),
        1,
        "the retry reuses the leaf, no second one (NFR-07)"
    );
}

#[test]
fn nfr_06_log_appends_of_one_program_are_serialized_under_parallel_registers() {
    let w = World::new();
    let mut work: Vec<(factorcheck_domain::shared::ParticipantId, PurchaseId, u8)> = Vec::new();
    for n in 1..=8u32 {
        let factor = if n % 2 == 0 { &w.f1 } else { &w.f2 };
        work.push((factor.id, w.offered(n, factor), n as u8));
    }
    let mut handles = Vec::new();
    for (actor, purchase_id, n) in work {
        let app = w.app.clone();
        handles.push(std::thread::spawn(move || {
            app.register(Register {
                idempotency_key: format!("par-{n}"),
                actor,
                purchase_id,
                tag: tag(n),
            })
        }));
    }
    let receipts: Vec<_> = handles
        .into_iter()
        .map(|h| h.join().expect("thread").expect("register"))
        .collect();
    assert_eq!(w.tree_size(), 8);
    let indexes: BTreeSet<u64> = receipts.iter().map(|r| r.leaf_index().get()).collect();
    assert_eq!(
        indexes,
        (0..8).collect::<BTreeSet<u64>>(),
        "every leaf got its own consecutive index"
    );
    for r in &receipts {
        assert_eq!(
            r.tree_size().get(),
            r.leaf_index().get() + 1,
            "each append saw the size left by the previous one"
        );
        let root = w.tag_log.root_at(&w.program, r.tree_size()).expect("root");
        assert_eq!(r.root(), &root);
    }
    let audit = w.app.audit(w.program, TreeSize::new(8)).expect("audit");
    assert_eq!(audit.findings.active_registrations, 8);
}

#[test]
fn nfr_06_two_threads_registering_the_same_tag_yield_one_winner_and_one_rejection() {
    for round in 0..5u32 {
        let w = World::new();
        let a = w.offered(1, &w.f1);
        let b = w.offered(1, &w.f2);
        let (app_a, app_b) = (w.app.clone(), w.app.clone());
        let (f1, f2) = (w.f1.id, w.f2.id);
        let ha = std::thread::spawn(move || {
            app_a.register(Register {
                idempotency_key: "ra".to_string(),
                actor: f1,
                purchase_id: a,
                tag: tag(7),
            })
        });
        let hb = std::thread::spawn(move || {
            app_b.register(Register {
                idempotency_key: "rb".to_string(),
                actor: f2,
                purchase_id: b,
                tag: tag(7),
            })
        });
        let results = [ha.join().expect("thread"), hb.join().expect("thread")];
        let wins = results.iter().filter(|r| r.is_ok()).count();
        let dups = results
            .iter()
            .filter(|r| {
                matches!(
                    r,
                    Err(AppError::Registry(
                        RegistryError::DuplicateRegistration { .. }
                    ))
                )
            })
            .count();
        assert_eq!((wins, dups), (1, 1), "round {round}: results {results:?}");
        assert_eq!(
            w.tree_size(),
            1,
            "round {round}: the rejected append wrote nothing"
        );
    }
}
