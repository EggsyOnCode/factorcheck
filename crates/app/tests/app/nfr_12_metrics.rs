//! NFR-12 and D-23: every metric the application owns is registered under its frozen name and incremented;
//! one test per metric. `OperatorEvaluations` and `OperatorRateLimited` belong to the operator service (L2c)
//! and `HttpRequests` to the HTTP adapter (L4b); the application must not emit them (D-s4-l4a-10).

use super::common::*;
use factorcheck_app::*;
use factorcheck_config::Config;
use factorcheck_domain::financing::CloseReason;
use factorcheck_domain::reconciliation::RunPeriod;
use factorcheck_domain::shared::{Date, HexBytes, HpkePublicKey};
use factorcheck_ports::{Metric, MetricKind, SealedInput, SealedInputKind};
use std::collections::BTreeSet;

#[test]
fn nfr_12_every_metric_has_a_unique_factorcheck_prefixed_name() {
    let names: BTreeSet<&str> = Metric::ALL.iter().map(|m| m.name()).collect();
    assert_eq!(names.len(), Metric::ALL.len(), "names are unique");
    assert!(
        Metric::ALL
            .iter()
            .all(|m| m.name().starts_with("factorcheck_")),
        "D-23, D-31"
    );
    assert_eq!(Metric::ALL.len(), 18);
    assert_eq!(Metric::TagLogSize.kind(), MetricKind::Gauge);
}

#[test]
fn nfr_12_offers_submitted_total_counts_every_submitted_offer() {
    let w = World::new();
    w.offered(1, &w.f1);
    assert_eq!(w.metrics.counter(Metric::OffersSubmitted, &[]), 1);
    let evidence = w.ingest_invoice(2);
    let mut cmd = w.offer_cmd("rejected", &w.f1, 2, evidence);
    cmd.face = usd(APPROVED_MINOR + 1);
    cmd.requested_advance = usd(1);
    let _ = w.app.submit_offer(cmd);
    assert_eq!(
        w.metrics.counter(Metric::OffersSubmitted, &[]),
        2,
        "a rejected offer was still submitted"
    );
}

#[test]
fn nfr_12_offer_rejections_total_is_labelled_with_the_stored_reason() {
    let w = World::new();
    let evidence = w.ingest_invoice(1);
    let mut cmd = w.offer_cmd("rejected", &w.f1, 1, evidence);
    cmd.face = usd(APPROVED_MINOR + 1);
    cmd.requested_advance = usd(1);
    let _ = w.app.submit_offer(cmd);
    assert_eq!(
        w.metrics
            .counter(Metric::OfferRejections, &[("reason", "amount_mismatch")]),
        1
    );
    assert_eq!(
        w.metrics
            .counter(Metric::OfferRejections, &[("reason", "ineligible_status")]),
        0
    );
}

#[test]
fn nfr_12_offer_rejections_total_counts_a_duplicate_tag_rejection_too() {
    let w = World::new();
    let a = w.offered(1, &w.f1);
    let b = w.offered(1, &w.f2);
    w.register(&w.f1, a, tag(1), "r1").expect("winner");
    let _ = w.register(&w.f2, b, tag(1), "r2");
    assert_eq!(
        w.metrics
            .counter(Metric::OfferRejections, &[("reason", "duplicate_tag")]),
        1
    );
}

#[test]
fn nfr_12_purchases_activated_total_counts_activations() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    assert_eq!(w.metrics.counter(Metric::PurchasesActivated, &[]), 0);
    w.register(&w.f1, id, tag(1), "r1").expect("register");
    assert_eq!(w.metrics.counter(Metric::PurchasesActivated, &[]), 1);
}

#[test]
fn nfr_12_duplicates_detected_total_counts_rejected_appends() {
    let w = World::new();
    let a = w.offered(1, &w.f1);
    let b = w.offered(1, &w.f2);
    w.register(&w.f1, a, tag(1), "r1").expect("winner");
    assert_eq!(w.metrics.counter(Metric::DuplicatesDetected, &[]), 0);
    let _ = w.register(&w.f2, b, tag(1), "r2");
    assert_eq!(w.metrics.counter(Metric::DuplicatesDetected, &[]), 1);
}

#[test]
fn nfr_12_registrations_appended_total_is_labelled_by_leaf_type() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    w.register(&w.f1, id, tag(1), "r1").expect("register");
    assert_eq!(
        w.metrics
            .counter(Metric::RegistrationsAppended, &[("leaf_type", "register")]),
        1
    );
    assert_eq!(
        w.metrics
            .counter(Metric::RegistrationsAppended, &[("leaf_type", "release")]),
        0
    );
    w.close(&w.f1, id, CloseReason::Defaulted, "c1")
        .expect("close");
    assert_eq!(
        w.metrics
            .counter(Metric::RegistrationsAppended, &[("leaf_type", "release")]),
        1
    );
}

#[test]
fn nfr_12_tag_log_size_gauge_follows_the_tree_size() {
    let w = World::new();
    let a = w.offered(1, &w.f1);
    w.register(&w.f1, a, tag(1), "r1").expect("register");
    assert_eq!(w.metrics.gauge(Metric::TagLogSize), Some(1));
    let b = w.offered(2, &w.f1);
    w.register(&w.f1, b, tag(2), "r2").expect("register");
    assert_eq!(w.metrics.gauge(Metric::TagLogSize), Some(2));
}

fn anchored_world() -> World {
    let config = Config {
        anchor: factorcheck_config::Anchor {
            period_secs: 600,
            max_leaves: 1000,
        },
        ..Config::default()
    };
    let w = World::with(default_terms(), config);
    let id = w.offered(1, &w.f1);
    w.register(&w.f1, id, tag(1), "r1").expect("register");
    w
}

#[test]
fn nfr_12_anchors_published_total_counts_published_anchors() {
    let w = anchored_world();
    w.clock.advance_secs(600);
    w.tick().expect("tick");
    assert_eq!(w.metrics.counter(Metric::AnchorsPublished, &[]), 1);
}

#[test]
fn nfr_12_anchor_lag_gauge_is_seconds_since_the_oldest_unanchored_leaf_and_zero_after_anchoring() {
    let w = anchored_world();
    w.clock.advance_secs(60);
    w.tick().expect("tick");
    assert_eq!(
        w.metrics.gauge(Metric::AnchorLagSeconds),
        Some(60),
        "D-s4-l4a-8"
    );
    w.clock.advance_secs(540);
    w.tick().expect("tick");
    assert_eq!(
        w.metrics.gauge(Metric::AnchorLagSeconds),
        Some(0),
        "nothing unanchored after the publish"
    );
}

fn schedule_and_submit_all(w: &World) {
    let period = RunPeriod {
        start: Date::from_ymd(2025, 9, 1).expect("date"),
        end: Date::from_ymd(2025, 9, 30).expect("date"),
    };
    let run = w
        .app
        .schedule(ScheduleRun {
            idempotency_key: "s".to_string(),
            actor: w.supplier.id,
            program_id: w.program,
            period,
        })
        .expect("schedule");
    for (who, kind) in [
        (&w.supplier, SealedInputKind::SupplierFacts),
        (&w.f1, SealedInputKind::FactorBook),
        (&w.f2, SealedInputKind::FactorBook),
    ] {
        w.app
            .submit_input(SubmitSealedInput {
                idempotency_key: format!("in-{}", who.id.to_hex()),
                actor: who.id,
                run_id: run,
                input: SealedInput {
                    run_id: run,
                    from: who.id,
                    reply_key: HpkePublicKey::from_bytes([5; 32]),
                    kind,
                    enc: HexBytes::new(vec![1]),
                    ciphertext: HexBytes::new(vec![2]),
                },
            })
            .expect("input");
    }
    for _ in 0..3 {
        w.tick().expect("tick");
    }
}

#[test]
fn nfr_12_reconciliation_runs_total_is_labelled_published() {
    let w = World::new();
    w.enclave.set_recipients(vec![w.f1.id]);
    schedule_and_submit_all(&w);
    assert_eq!(
        w.metrics
            .counter(Metric::ReconciliationRuns, &[("state", "published")]),
        1
    );
    assert_eq!(
        w.metrics
            .counter(Metric::ReconciliationRuns, &[("state", "failed")]),
        0
    );
}

#[test]
fn nfr_12_reconciliation_run_duration_histogram_observes_each_finished_run() {
    let w = World::new();
    w.enclave.set_recipients(vec![w.f1.id]);
    schedule_and_submit_all(&w);
    assert_eq!(
        w.metrics
            .observations(Metric::ReconciliationRunDuration)
            .len(),
        1
    );
}

#[test]
fn nfr_12_alerts_raised_total_is_labelled_with_the_alert_kind() {
    let w = World::new();
    let a = w.offered(1, &w.f1);
    let b = w.offered(1, &w.f2);
    w.register(&w.f1, a, tag(1), "r1").expect("winner");
    let _ = w.register(&w.f2, b, tag(1), "r2");
    assert_eq!(
        w.metrics
            .counter(Metric::AlertsRaised, &[("kind", "duplicate_detected")]),
        3,
        "rejected factor, winning factor and supplier"
    );
}

#[test]
fn nfr_12_alerts_delivered_total_is_labelled_with_the_delivery_status() {
    let w = World::new();
    let a = w.offered(1, &w.f1);
    let b = w.offered(1, &w.f2);
    w.register(&w.f1, a, tag(1), "r1").expect("winner");
    let _ = w.register(&w.f2, b, tag(1), "r2");
    assert_eq!(
        w.metrics
            .counter(Metric::AlertsDelivered, &[("status", "delivered")]),
        3
    );
    assert_eq!(
        w.metrics
            .counter(Metric::AlertsDelivered, &[("status", "failed")]),
        0
    );
}

#[test]
fn nfr_12_outbox_pending_gauge_rises_while_delivery_fails_and_returns_to_zero() {
    let w = World::new();
    w.publisher.fail_next(1000, false);
    let evidence = w.ingest_invoice(1);
    w.app
        .submit_offer(w.offer_cmd("o1", &w.f1, 1, evidence))
        .expect("offer");
    let pending = w.metrics.gauge(Metric::OutboxPending).expect("gauge set");
    assert!(pending > 0);
    w.publisher.heal();
    w.tick().expect("tick");
    assert_eq!(w.metrics.gauge(Metric::OutboxPending), Some(0));
}

#[test]
fn nfr_12_conflict_retries_total_counts_retries() {
    let w = World::new();
    let evidence = w.ingest_invoice(1);
    w.uow.inject_conflicts(2);
    w.app
        .submit_offer(w.offer_cmd("o1", &w.f1, 1, evidence))
        .expect("offer");
    assert_eq!(w.metrics.counter(Metric::ConflictRetries, &[]), 2);
}

#[test]
fn nfr_12_idempotent_replays_total_counts_replayed_responses() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    w.register(&w.f1, id, tag(1), "r1").expect("first");
    assert_eq!(w.metrics.counter(Metric::IdempotentReplays, &[]), 0);
    w.register(&w.f1, id, tag(1), "r1").expect("replay");
    assert_eq!(w.metrics.counter(Metric::IdempotentReplays, &[]), 1);
}

#[test]
fn nfr_12_the_application_never_emits_the_operator_or_http_metrics() {
    let w = World::new();
    let a = w.offered(1, &w.f1);
    w.register(&w.f1, a, tag(1), "r1").expect("register");
    for m in [
        Metric::OperatorEvaluations,
        Metric::OperatorRateLimited,
        Metric::HttpRequests,
    ] {
        assert!(
            w.metrics.all().iter().all(|c| c.metric != m),
            "{} belongs to another lane",
            m.name()
        );
    }
}

#[test]
fn nfr_05_metric_labels_use_only_the_documented_keys_and_enum_values() {
    let w = World::new();
    let a = w.offered(1, &w.f1);
    let b = w.offered(1, &w.f2);
    w.register(&w.f1, a, tag(1), "r1").expect("winner");
    let _ = w.register(&w.f2, b, tag(1), "r2");
    let allowed = ["reason", "leaf_type", "kind", "status", "state"];
    for call in w.metrics.all() {
        for (k, v) in &call.labels {
            assert!(
                allowed.contains(&k.as_str()),
                "label key {k} is not documented in docs/wire/metrics.md"
            );
            assert!(
                v.len() <= 32 && !v.chars().all(|c| c.is_ascii_hexdigit() && v.len() > 8),
                "label value {v} looks like data"
            );
        }
    }
}
