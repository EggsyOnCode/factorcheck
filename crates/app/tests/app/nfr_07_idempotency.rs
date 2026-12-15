//! NFR-07 (and FR-API-03, D-30): repeating any command with the same idempotency key returns the original
//! result with no new side effects, including log appends and rejected duplicates.

use super::common::*;
use factorcheck_app::*;
use factorcheck_domain::financing::CloseReason;
use factorcheck_domain::reconciliation::RunPeriod;
use factorcheck_domain::shared::{Date, KeyEpoch, Nonce, PurchaseId, TreeSize};
use factorcheck_ports::{AppError, Metric};
use proptest::prelude::*;
use proptest::test_runner::{Config as PropConfig, RngAlgorithm, TestRng, TestRunner};
use std::sync::atomic::Ordering;

#[derive(Debug, PartialEq, Eq)]
struct Footprint {
    events: usize,
    outbox: usize,
    leaves: u64,
    signs: usize,
    proofs: usize,
    alerts: usize,
}

fn footprint(w: &World) -> Footprint {
    let signs = [&w.f1, &w.f2]
        .iter()
        .map(|f| {
            let s = f.signer.as_ref().expect("signer");
            s.leaf_calls.load(Ordering::SeqCst) + s.intent_calls.load(Ordering::SeqCst)
        })
        .sum();
    Footprint {
        events: w.events().len(),
        outbox: w.outbox_pending(),
        leaves: w.tree_size(),
        signs,
        proofs: w.proofs.len(),
        alerts: w.alert_sink.delivered().len(),
    }
}

#[test]
fn nfr_07_create_program_replay_returns_the_same_program_without_side_effects() {
    let w = World::new();
    let before = footprint(&w);
    let again = w
        .app
        .create_program(CreateProgram {
            idempotency_key: "boot-program".to_string(),
            actor: w.supplier.id,
            terms: default_terms(),
            key_epoch: KeyEpoch::new(1),
        })
        .expect("replay");
    assert_eq!(again, w.program);
    assert_eq!(footprint(&w), before);
    assert_eq!(w.metrics.counter(Metric::IdempotentReplays, &[]), 1);
}

#[test]
fn nfr_07_ingest_replay_returns_the_same_ids_and_stores_nothing_new() {
    let w = World::new();
    let first = w
        .try_ingest(
            1,
            factorcheck_domain::shared::InvoiceStatus::Approved,
            None,
            w.clock.millis() - HOUR_MS,
            "i",
        )
        .expect("first");
    let before = footprint(&w);
    w.clock.advance_secs(3600);
    let second = w
        .try_ingest(
            1,
            factorcheck_domain::shared::InvoiceStatus::Approved,
            None,
            w.clock.millis() - HOUR_MS,
            "i",
        )
        .expect("replay");
    assert_eq!(first, second);
    assert_eq!(footprint(&w), before);
}

#[test]
fn nfr_07_submit_offer_replay_returns_the_same_purchase_and_no_second_offer() {
    let w = World::new();
    let evidence = w.ingest_invoice(1);
    let cmd = w.offer_cmd("o1", &w.f1, 1, evidence);
    let first = w.app.submit_offer(cmd.clone()).expect("first");
    let before = footprint(&w);
    let second = w.app.submit_offer(cmd).expect("replay");
    assert_eq!(first, second);
    assert_eq!(footprint(&w), before);
    assert_eq!(w.metrics.counter(Metric::OffersSubmitted, &[]), 1);
    assert_eq!(w.metrics.counter(Metric::IdempotentReplays, &[]), 1);
}

#[test]
fn nfr_07_a_rejected_offer_replays_the_same_rejection() {
    let w = World::new();
    let evidence = w.ingest_invoice(1);
    let mut cmd = w.offer_cmd("o1", &w.f1, 1, evidence);
    cmd.face = usd(APPROVED_MINOR + 1);
    cmd.requested_advance = usd(1);
    let first = w.app.submit_offer(cmd.clone());
    let before = footprint(&w);
    let second = w.app.submit_offer(cmd);
    assert!(first.is_err());
    assert_eq!(first, second, "the stored rejection is returned unchanged");
    assert_eq!(footprint(&w), before);
    assert_eq!(
        w.metrics
            .counter(Metric::OfferRejections, &[("reason", "amount_mismatch")]),
        1
    );
}

#[test]
fn nfr_07_register_replay_returns_the_same_receipt_and_writes_no_second_leaf() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    let first = w.register(&w.f1, id, tag(1), "r1").expect("first");
    let before = footprint(&w);
    let second = w.register(&w.f1, id, tag(1), "r1").expect("replay");
    assert_eq!(first, second);
    assert_eq!(
        footprint(&w),
        before,
        "no new leaf, no new signature request, no new event"
    );
    assert_eq!(w.tree_size(), 1);
}

#[test]
fn nfr_07_a_replayed_rejected_duplicate_returns_the_same_rejection_and_writes_no_leaf() {
    let w = World::new();
    let a = w.offered(1, &w.f1);
    let b = w.offered(1, &w.f2);
    w.register(&w.f1, a, tag(1), "r1").expect("winner");
    let first = w.register(&w.f2, b, tag(1), "r2");
    assert_eq!(code(&first), "registry.duplicate_registration");
    let before = footprint(&w);
    let second = w.register(&w.f2, b, tag(1), "r2");
    assert_eq!(
        first, second,
        "D-30: same rejection for the same idempotency key"
    );
    assert_eq!(
        footprint(&w),
        before,
        "no leaf, no second DuplicateDetected, no second alert"
    );
    assert_eq!(w.tree_size(), 1);
    assert_eq!(w.metrics.counter(Metric::DuplicatesDetected, &[]), 1);
    assert_eq!(w.metrics.counter(Metric::IdempotentReplays, &[]), 1);
    assert_eq!(
        w.event_names()
            .iter()
            .filter(|n| **n == "DuplicateDetected")
            .count(),
        1
    );
}

#[test]
fn nfr_07_replay_returns_the_original_result_even_after_the_world_moved_on() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    let first = w.register(&w.f1, id, tag(1), "r1").expect("first");
    w.close(&w.f1, id, CloseReason::Defaulted, "c1")
        .expect("close");
    w.clock.advance_secs(40 * 86_400);
    let before = footprint(&w);
    let again = w
        .register(&w.f1, id, tag(1), "r1")
        .expect("replay after close and 40 days");
    assert_eq!(first, again);
    assert_eq!(footprint(&w), before);
}

#[test]
fn nfr_07_record_receipt_and_close_replays_have_no_new_side_effects() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    w.register(&w.f1, id, tag(1), "r1").expect("register");
    let receipt = RecordReceipt {
        idempotency_key: "rc".to_string(),
        actor: w.f1.id,
        purchase_id: id,
        date: Date::from_ymd(2025, 10, 25).expect("date"),
        amount: usd(500),
    };
    w.app.record_receipt(receipt.clone()).expect("first");
    w.app.record_receipt(receipt).expect("replay");
    assert_eq!(
        w.purchase(id).expect("purchase").receipts().len(),
        1,
        "the receipt is recorded once"
    );
    w.close(&w.f1, id, CloseReason::Repurchased, "c")
        .expect("close");
    let before = footprint(&w);
    w.close(&w.f1, id, CloseReason::Repurchased, "c")
        .expect("replay");
    assert_eq!(footprint(&w), before, "no second release leaf");
    assert_eq!(w.tree_size(), 2);
}

#[test]
fn nfr_07_open_intent_replay_returns_the_same_token_without_asking_the_signer_again() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    let cmd = OpenRegistrationIntent {
        idempotency_key: "i1".to_string(),
        actor: w.f1.id,
        purchase_id: id,
        expiry: instant(w.clock.millis() + 60_000),
        nonce: Nonce::from_bytes([7; 16]),
    };
    let first = w.app.open_intent(cmd.clone()).expect("first");
    let second = w.app.open_intent(cmd).expect("replay");
    assert_eq!(first, second);
    assert_eq!(
        w.f1.signer
            .as_ref()
            .expect("signer")
            .intent_calls
            .load(Ordering::SeqCst),
        1
    );
}

#[test]
fn nfr_07_schedule_replay_returns_the_same_run() {
    let w = World::new();
    let cmd = ScheduleRun {
        idempotency_key: "s".to_string(),
        actor: w.supplier.id,
        program_id: w.program,
        period: RunPeriod {
            start: Date::from_ymd(2025, 9, 1).expect("date"),
            end: Date::from_ymd(2025, 9, 30).expect("date"),
        },
    };
    let first = w.app.schedule(cmd.clone()).expect("first");
    let before = footprint(&w);
    assert_eq!(
        w.app.schedule(cmd).expect("replay"),
        first,
        "the replay is not rejected as a duplicate period"
    );
    assert_eq!(footprint(&w), before);
}

#[test]
fn nfr_07_the_same_key_with_a_different_request_is_a_key_reuse_error_with_no_effects() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    w.register(&w.f1, id, tag(1), "r1").expect("first");
    let before = footprint(&w);
    let other_tag = w.register(&w.f1, id, tag(2), "r1");
    assert_eq!(other_tag, Err(AppError::IdempotencyKeyReuse));
    assert_eq!(code(&other_tag), "app.idempotency_key_reuse");
    assert_eq!(footprint(&w), before);

    let evidence = w.ingest_invoice(2);
    let mut cmd = w.offer_cmd("o-reuse", &w.f1, 2, evidence);
    w.app.submit_offer(cmd.clone()).expect("first offer");
    cmd.face = usd(FACE_MINOR - 1);
    assert_eq!(w.app.submit_offer(cmd), Err(AppError::IdempotencyKeyReuse));
}

#[test]
fn nfr_07_idempotency_keys_are_scoped_per_caller() {
    let w = World::new();
    let a = w.offered(1, &w.f1);
    let b = w.offered(2, &w.f2);
    w.register(&w.f1, a, tag(1), "same-key").expect("f1");
    w.register(&w.f2, b, tag(2), "same-key")
        .expect("f2 uses the same key for its own command");
    assert_eq!(w.tree_size(), 2);
}

#[test]
fn nfr_07_the_stored_record_has_the_first_run_time_and_a_hash_that_tells_requests_apart() {
    let w = World::new();
    let a = w.offered(1, &w.f1);
    let b = w.offered(2, &w.f1);
    let at = w.clock.instant();
    w.register(&w.f1, a, tag(1), "ka").expect("a");
    w.clock.advance_secs(10);
    w.register(&w.f1, b, tag(2), "kb").expect("b");
    let ra = w.idempotency(&w.f1.id, "ka").expect("record a");
    let rb = w.idempotency(&w.f1.id, "kb").expect("record b");
    assert_eq!(ra.stored_at, at);
    assert_ne!(ra.request_hash, rb.request_hash);
    assert!(!ra.response.is_empty());
}

#[test]
fn nfr_07_transient_port_failures_are_not_stored_so_a_retry_runs_for_real() {
    let w = World::new();
    w.proofs.set_unavailable(true);
    let failed = w.try_ingest(
        1,
        factorcheck_domain::shared::InvoiceStatus::Approved,
        None,
        w.clock.millis() - HOUR_MS,
        "i",
    );
    assert_eq!(code(&failed), "port.unavailable");
    assert!(w.idempotency(&w.supplier.id, "i").is_none());
    w.proofs.set_unavailable(false);
    let ids = w
        .try_ingest(
            1,
            factorcheck_domain::shared::InvoiceStatus::Approved,
            None,
            w.clock.millis() - HOUR_MS,
            "i",
        )
        .expect("retry with the same key");
    assert_eq!(ids.len(), 2);
}

#[test]
fn nfr_07_validation_failures_do_not_consume_the_key() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    assert_eq!(code(&w.register(&w.f2, id, tag(1), "k")), "app.forbidden");
    w.register(&w.f1, id, tag(1), "k")
        .expect("the owner can still use its own key");
}

#[derive(Debug, Clone)]
struct Op {
    purchase: usize,
    tag: u8,
    replay: bool,
}

fn op_strategy() -> impl Strategy<Value = Vec<Op>> {
    prop::collection::vec(
        (0usize..4, 0u8..3, any::<bool>()).prop_map(|(purchase, tag, replay)| Op {
            purchase,
            tag,
            replay,
        }),
        1..8,
    )
}

#[test]
fn nfr_07_property_replays_never_change_outcomes_and_the_log_keeps_i4() {
    // Deterministic configuration (NFR-02): fixed seed, no persistence, 12 cases.
    let config = PropConfig {
        cases: 12,
        failure_persistence: None,
        rng_algorithm: RngAlgorithm::ChaCha,
        ..PropConfig::default()
    };
    let mut runner =
        TestRunner::new_with_rng(config, TestRng::from_seed(RngAlgorithm::ChaCha, &[7u8; 32]));
    let result = runner.run(&op_strategy(), |ops| {
        let w = World::new();
        let purchases: Vec<(PurchaseId, bool)> = (0..4u32)
            .map(|n| {
                let factor = if n % 2 == 0 { &w.f1 } else { &w.f2 };
                (w.offered(n + 1, factor), n % 2 == 0)
            })
            .collect();
        // Model: purchase state and the set of active tags.
        let mut registered = [false; 4];
        let mut active: std::collections::BTreeSet<u8> = std::collections::BTreeSet::new();
        let mut successes = 0u64;
        for (i, op) in ops.iter().enumerate() {
            let (id, is_f1) = purchases[op.purchase];
            let actor = if is_f1 { &w.f1 } else { &w.f2 };
            let key = format!("op-{i}");
            let first = w.register(actor, id, tag(op.tag + 1), &key);
            let expected_code = if registered[op.purchase] {
                Some("financing.invalid_transition")
            } else if active.contains(&op.tag) {
                registered[op.purchase] = true; // rejected purchases cannot register again either
                Some("registry.duplicate_registration")
            } else {
                registered[op.purchase] = true;
                active.insert(op.tag);
                successes += 1;
                None
            };
            match expected_code {
                None => prop_assert!(first.is_ok(), "op {i}: {first:?}"),
                Some(c) => prop_assert_eq!(
                    first.as_ref().err().map(AppError::code),
                    Some(c),
                    "op {}",
                    i
                ),
            }
            if op.replay {
                let before = w.tree_size();
                let again = w.register(actor, id, tag(op.tag + 1), &key);
                prop_assert_eq!(
                    &first,
                    &again,
                    "op {}: a replay returns the original outcome",
                    i
                );
                prop_assert_eq!(w.tree_size(), before, "op {}: a replay writes no leaf", i);
            }
        }
        prop_assert_eq!(w.tree_size(), successes);
        let audit = w
            .app
            .audit(w.program, TreeSize::new(successes))
            .expect("audit");
        prop_assert!(audit.findings.duplicate_active_tags.is_empty(), "I4");
        prop_assert_eq!(audit.findings.active_registrations, successes);
        Ok(())
    });
    result.expect("property");
}

// ---------------------------------------------------------------------------------------------------------
// D-s4-l4tight-1: an ingest idempotency key is bound to actor, program and, per record in order, source id,
// source type, method and all facts; captured_at, proof_ref and raw bytes are not part of the hash.

mod ingest_binding {
    use super::*;
    use factorcheck_domain::shared::{EvidenceMethod, InvoiceStatus, SourceId, SourceType};
    use factorcheck_ports::SourceRecord;

    fn ingest_with(
        w: &World,
        key: &str,
        records: Vec<SourceRecord>,
    ) -> Result<Vec<factorcheck_domain::shared::EvidenceId>, AppError> {
        w.app.ingest(IngestSourceRecords {
            idempotency_key: key.to_string(),
            actor: w.supplier.id,
            program_id: w.program,
            records,
        })
    }

    fn base(w: &World, n: u32) -> Vec<SourceRecord> {
        w.records(n, InvoiceStatus::Approved, None, w.clock.millis() - HOUR_MS)
    }

    #[test]
    fn nfr_07_two_different_equal_length_batches_under_one_key_are_key_reuse() {
        let w = World::new();
        let first = ingest_with(&w, "k", base(&w, 1)).expect("first");
        let before = footprint(&w);
        let second = ingest_with(&w, "k", base(&w, 2));
        assert_eq!(second, Err(AppError::IdempotencyKeyReuse));
        assert_ne!(second.as_ref().ok(), Some(&first));
        assert_eq!(footprint(&w), before, "a refused reuse has no side effect");
        // The first batch is still what the key answers.
        assert_eq!(ingest_with(&w, "k", base(&w, 1)).expect("replay"), first);
    }

    #[test]
    fn nfr_07_a_changed_status_fact_under_one_key_is_key_reuse() {
        let w = World::new();
        ingest_with(&w, "k", base(&w, 1)).expect("first");
        let other = w.records(1, InvoiceStatus::Rejected, None, w.clock.millis() - HOUR_MS);
        assert_eq!(
            ingest_with(&w, "k", other),
            Err(AppError::IdempotencyKeyReuse)
        );
    }

    #[test]
    fn nfr_07_a_changed_source_id_source_type_or_method_under_one_key_is_key_reuse() {
        type Edit = fn(&mut SourceRecord);
        let edits: [(&str, Edit); 3] = [
            ("source id", |r| {
                r.evidence.source_id = SourceId::new("portal-b").expect("source");
            }),
            ("source type", |r| {
                r.evidence.source_type = SourceType::Bank;
            }),
            ("method", |r| {
                r.evidence.method = EvidenceMethod::Unverified;
            }),
        ];
        for (what, edit) in edits {
            let w = World::new();
            ingest_with(&w, "k", base(&w, 1)).expect("first");
            let mut records = base(&w, 1);
            edit(&mut records[0]);
            w.prove_records(&records);
            assert_eq!(
                ingest_with(&w, "k", records),
                Err(AppError::IdempotencyKeyReuse),
                "{what}"
            );
        }
    }

    #[test]
    fn nfr_07_record_order_is_part_of_the_request() {
        let w = World::new();
        ingest_with(&w, "k", base(&w, 1)).expect("first");
        let mut swapped = base(&w, 1);
        swapped.reverse();
        assert_eq!(
            ingest_with(&w, "k", swapped),
            Err(AppError::IdempotencyKeyReuse)
        );
    }

    #[test]
    fn nfr_07_a_repull_of_the_same_facts_with_fresh_proofs_returns_the_original_answer() {
        let w = World::new();
        let first = ingest_with(&w, "k", base(&w, 1)).expect("first");
        let before = footprint(&w);
        w.clock.advance_secs(1800);
        // Later capture time, new raw bytes and so new proof references: the same facts.
        let fresh = w.records(1, InvoiceStatus::Approved, None, w.clock.millis() - 60_000);
        assert_ne!(fresh[0].raw, base(&w, 1)[0].raw);
        let again = ingest_with(&w, "k", fresh).expect("re-pull replays");
        assert_eq!(again, first);
        assert_eq!(
            footprint(&w),
            before,
            "no new evidence, event or outbox entry"
        );
    }

    #[test]
    fn nfr_07_an_identical_repeat_returns_the_original_answer_with_no_side_effects() {
        let w = World::new();
        let records = base(&w, 1);
        let first = ingest_with(&w, "k", records.clone()).expect("first");
        let before = footprint(&w);
        assert_eq!(ingest_with(&w, "k", records).expect("repeat"), first);
        assert_eq!(footprint(&w), before);
    }

    #[test]
    fn nfr_07_property_one_key_answers_only_its_own_facts() {
        let config = PropConfig {
            cases: 12,
            failure_persistence: None,
            rng_algorithm: RngAlgorithm::ChaCha,
            ..PropConfig::default()
        };
        let mut runner =
            TestRunner::new_with_rng(config, TestRng::from_seed(RngAlgorithm::ChaCha, &[9u8; 32]));
        let result = runner.run(&(1u32..6, 1u32..6, 0i64..3_000_000), |(a, b, shift)| {
            let w = World::new();
            let first = ingest_with(&w, "k", base(&w, a)).expect("first");
            let later = w.records(
                b,
                InvoiceStatus::Approved,
                None,
                w.clock.millis() - HOUR_MS - shift,
            );
            let second = ingest_with(&w, "k", later);
            if a == b {
                prop_assert_eq!(second, Ok(first));
            } else {
                prop_assert_eq!(second, Err(AppError::IdempotencyKeyReuse));
            }
            Ok(())
        });
        assert!(result.is_ok(), "{result:?}");
    }
}
