//! Registry use cases: register (leaf signing, duplicate rejection), intents, proofs, audit, anchors, alerts
//! (FR-REG-04 to FR-REG-10, FR-ALR-01 to FR-ALR-03, I3, I4, I6, D-04, D-30, D-42; D-s4-l4a-3, -7, -8).

use super::common::doubles::TestCoSigner;
use super::common::*;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use factorcheck_app::*;
use factorcheck_config::Config;
use factorcheck_domain::events::EventPayload;
use factorcheck_domain::financing::{CloseReason, PurchaseState};
use factorcheck_domain::reconciliation::{AlertContent, AlertKind, DeliveryStatus};
use factorcheck_domain::registry::{verify_consistency, verify_inclusion, RegistryError};
use factorcheck_domain::shared::{
    ConsistencyProof, Leaf, LeafIndex, LeafType, Nonce, RejectReason, TreeSize,
};
use factorcheck_ports::{AppError, Metric, TagLogStore};
use std::sync::atomic::Ordering;

fn verify_leaf_signature(who: &Actor, leaf: &Leaf) {
    let key = VerifyingKey::from_bytes(who.pseudonym_public().as_bytes()).expect("key");
    let sig = Signature::from_bytes(leaf.signature().as_bytes());
    key.verify(&leaf.signing_bytes(), &sig).expect(
        "the leaf signature verifies under the factor's program pseudonym key (D-42, FR-REG-07)",
    );
    assert_ne!(who.pseudonym_public(), who.signing_public());
}

#[test]
fn fr_reg_07_register_appends_a_register_leaf_signed_through_the_signer_port() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    let receipt = w.register(&w.f1, id, tag(1), "r1").expect("register");
    let leaves = w.leaves();
    assert_eq!(leaves.len(), 1);
    assert_eq!(leaves[0].leaf_type(), LeafType::Register);
    assert_eq!(leaves[0].tag(), &tag(1));
    assert_eq!(leaves[0].ref_index(), LeafIndex::new(0));
    verify_leaf_signature(&w.f1, &leaves[0]);
    assert_eq!(
        w.f1.signer
            .as_ref()
            .expect("signer")
            .leaf_calls
            .load(Ordering::SeqCst),
        1
    );
    assert_eq!(receipt.leaf_index(), LeafIndex::new(0));
    assert_eq!(receipt.tree_size(), TreeSize::new(1));
    assert_eq!(receipt.tag(), &tag(1));
}

#[test]
fn fr_reg_07_the_signer_of_the_acting_factor_signs_not_another_factors() {
    let w = World::new();
    let a = w.offered(1, &w.f1);
    let b = w.offered(2, &w.f2);
    w.register(&w.f1, a, tag(1), "r1").expect("f1");
    w.register(&w.f2, b, tag(2), "r2").expect("f2");
    let leaves = w.leaves();
    verify_leaf_signature(&w.f1, &leaves[0]);
    verify_leaf_signature(&w.f2, &leaves[1]);
}

#[test]
fn fr_reg_07_release_leaf_references_the_registration_and_is_signed_through_the_signer() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    w.register(&w.f1, id, tag(1), "r1").expect("register");
    w.close(&w.f1, id, CloseReason::Defaulted, "c1")
        .expect("close");
    let leaves = w.leaves();
    assert_eq!(leaves[1].leaf_type(), LeafType::Release);
    assert_eq!(
        leaves[1].ref_index(),
        LeafIndex::new(0),
        "release references the registration's leaf index (D-42)"
    );
    verify_leaf_signature(&w.f1, &leaves[1]);
    assert_eq!(
        w.f1.signer
            .as_ref()
            .expect("signer")
            .leaf_calls
            .load(Ordering::SeqCst),
        2
    );
}

#[test]
fn fr_reg_07_the_receipt_verifies_against_the_log_root_with_a_real_inclusion_proof() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    let receipt = w.register(&w.f1, id, tag(1), "r1").expect("register");
    let leaf = w.leaves()[0];
    let proof = w
        .app
        .inclusion(w.program, receipt.leaf_index(), receipt.tree_size())
        .expect("proof");
    let root = w
        .tag_log
        .root_at(&w.program, receipt.tree_size())
        .expect("root");
    assert_eq!(receipt.root(), &root);
    let checked = verify_inclusion(&leaf, &proof, &root).expect("I3: verified inclusion");
    assert_eq!(checked, receipt);
}

#[test]
fn fr_reg_04_a_duplicate_tag_is_rejected_writes_no_leaf_and_names_the_winner() {
    let w = World::new();
    let a = w.offered(1, &w.f1);
    let b = w.offered(1, &w.f2);
    w.register(&w.f1, a, tag(1), "r1").expect("winner");
    let result = w.register(&w.f2, b, tag(1), "r2");
    assert_eq!(
        result,
        Err(AppError::Registry(RegistryError::DuplicateRegistration {
            winning_leaf_index: LeafIndex::new(0),
            tree_size: TreeSize::new(1),
        })),
        "the app runs the domain duplicate check (D-30) and returns its rejection"
    );
    assert_eq!(
        w.tree_size(),
        1,
        "no leaf is written for a rejected append (D-04)"
    );
    let view = w.status(&w.f2, b).expect("status");
    assert_eq!(view.state, PurchaseState::Rejected);
    assert_eq!(view.reject_reason, Some(RejectReason::DuplicateTag));
    assert_eq!(
        view.registration, None,
        "a duplicate-rejected purchase has no registration and no release leaf"
    );
}

#[test]
fn fr_reg_04_duplicate_detected_event_carries_winner_tag_purchase_time_and_size() {
    let w = World::new();
    let a = w.offered(1, &w.f1);
    let b = w.offered(1, &w.f2);
    w.register(&w.f1, a, tag(1), "r1").expect("winner");
    w.clock.advance_secs(60);
    let attempt = w.clock.instant();
    let _ = w.register(&w.f2, b, tag(1), "r2");
    let events: Vec<_> = w
        .events()
        .into_iter()
        .filter_map(|e| match e.payload() {
            EventPayload::DuplicateDetected(d) => Some(d.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(events.len(), 1, "one event per rejected append (D-04)");
    let d = &events[0];
    assert_eq!(d.program_id, w.program);
    assert_eq!(d.winning_leaf_index, LeafIndex::new(0));
    assert_eq!(d.tag, tag(1));
    assert_eq!(d.rejected_purchase_id, b);
    assert_eq!(
        d.attempted_at, attempt,
        "built with `now` from the Clock port (D-30)"
    );
    assert_eq!(d.tree_size_at_rejection, TreeSize::new(1));
}

#[test]
fn fr_reg_04_register_requires_ownership_a_verified_purchase_and_an_existing_purchase() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    assert_eq!(code(&w.register(&w.f2, id, tag(1), "x")), "app.forbidden");
    assert_eq!(
        code(&w.register(
            &w.f1,
            factorcheck_domain::shared::PurchaseId::from_bytes([1; 16]),
            tag(1),
            "y"
        )),
        "app.not_found"
    );
    w.register(&w.f1, id, tag(1), "r1").expect("register");
    assert_eq!(
        code(&w.register(&w.f1, id, tag(2), "r-again")),
        "financing.invalid_transition",
        "an active purchase cannot register a second tag"
    );
    assert_eq!(w.tree_size(), 1);
}

#[test]
fn fr_reg_04_a_rejected_purchase_cannot_register_later() {
    let w = World::new();
    let a = w.offered(1, &w.f1);
    let b = w.offered(1, &w.f2);
    w.register(&w.f1, a, tag(1), "r1").expect("winner");
    assert!(w.register(&w.f2, b, tag(1), "r2").is_err());
    assert_eq!(
        code(&w.register(&w.f2, b, tag(9), "r3")),
        "financing.invalid_transition"
    );
    assert_eq!(w.tree_size(), 1);
}

#[test]
fn fr_alr_01_a_duplicate_raises_three_alerts_with_the_disclosure_restricted_content() {
    let w = World::new();
    let a = w.offered(1, &w.f1);
    let b = w.offered(1, &w.f2);
    w.register(&w.f1, a, tag(1), "r1").expect("winner");
    w.clock.advance_secs(30);
    let attempt = w.clock.instant();
    let _ = w.register(&w.f2, b, tag(1), "r2");

    let rejected = w.app.alerts(w.f2.id).expect("alerts");
    assert_eq!(rejected.len(), 1);
    assert_eq!(rejected[0].kind, AlertKind::DuplicateDetected);
    assert_eq!(rejected[0].program_id, w.program);
    match &rejected[0].content {
        AlertContent::DuplicateRejected {
            purchase_id,
            tag: t,
            winning_leaf_index,
            inclusion_proof,
            no_release_through,
        } => {
            assert_eq!(*purchase_id, b, "(a) its own purchase id");
            assert_eq!(t, &tag(1));
            assert_eq!(*winning_leaf_index, LeafIndex::new(0));
            assert_eq!(
                *no_release_through,
                TreeSize::new(1),
                "the size up to which no release exists for the winner"
            );
            let root = w
                .tag_log
                .root_at(&w.program, inclusion_proof.tree_size)
                .expect("root");
            verify_inclusion(&w.leaves()[0], inclusion_proof, &root)
                .expect("an inclusion proof of the winning leaf at the current size");
            assert_eq!(inclusion_proof.tree_size, TreeSize::new(1));
        }
        other => panic!("rejected factor got {other:?}"),
    }

    let winner = w.app.alerts(w.f1.id).expect("alerts");
    assert_eq!(winner.len(), 1);
    assert_eq!(
        winner[0].content,
        AlertContent::DuplicateWinner { tag: tag(1), leaf_index: LeafIndex::new(0), attempted_at: attempt },
        "(b) the winning factor gets the tag, its own leaf index and the time of the rejected attempt"
    );

    let supplier = w.app.alerts(w.supplier.id).expect("alerts");
    assert_eq!(supplier.len(), 1);
    assert_eq!(
        supplier[0].content,
        AlertContent::DuplicateSupplier {
            tag: tag(1),
            attempted_at: attempt
        },
        "D-29: no factor identity, no purchase ids"
    );
    assert!(
        winner[0].counterparty.is_none()
            && rejected[0].counterparty.is_none()
            && supplier[0].counterparty.is_none()
    );
}

#[test]
fn fr_alr_03_alerts_are_delivered_through_the_sink_and_recorded_with_status() {
    let w = World::new();
    let a = w.offered(1, &w.f1);
    let b = w.offered(1, &w.f2);
    w.register(&w.f1, a, tag(1), "r1").expect("winner");
    let _ = w.register(&w.f2, b, tag(1), "r2");
    let delivered = w.alert_sink.delivered();
    let mut recipients: Vec<_> = delivered.iter().map(|(to, _)| *to).collect();
    recipients.sort();
    let mut expected = vec![w.f1.id, w.f2.id, w.supplier.id];
    expected.sort();
    assert_eq!(recipients, expected, "one delivery per recipient");
    for who in [&w.f1, &w.f2, &w.supplier] {
        let views = w.app.alerts(who.id).expect("alerts");
        assert_eq!(views[0].delivery, Some(DeliveryStatus::Delivered));
    }
}

#[test]
fn fr_alr_03_a_failing_sink_is_recorded_as_failed_and_does_not_change_the_rejection() {
    let w = World::new();
    let a = w.offered(1, &w.f1);
    let b = w.offered(1, &w.f2);
    w.register(&w.f1, a, tag(1), "r1").expect("winner");
    w.alert_sink.set_failing(true);
    let result = w.register(&w.f2, b, tag(1), "r2");
    assert_eq!(
        code(&result),
        "registry.duplicate_registration",
        "delivery trouble never masks the rejection"
    );
    let views = w.app.alerts(w.f2.id).expect("alerts");
    assert_eq!(
        views[0].delivery,
        Some(DeliveryStatus::Failed),
        "append-only record with delivery status (FR-ALR-03)"
    );
    assert_eq!(
        w.metrics
            .counter(Metric::AlertsDelivered, &[("status", "failed")]),
        3
    );
}

#[test]
fn fr_alr_01_identity_is_revealed_only_after_both_factors_consent() {
    let w = World::new();
    let a = w.offered(1, &w.f1);
    let b = w.offered(1, &w.f2);
    w.register(&w.f1, a, tag(1), "r1").expect("winner");
    let _ = w.register(&w.f2, b, tag(1), "r2");
    let f2_alert = w.app.alerts(w.f2.id).expect("alerts")[0].id;
    let f1_alert = w.app.alerts(w.f1.id).expect("alerts")[0].id;
    let first = w
        .app
        .consent(ConsentToDisclose {
            idempotency_key: "c-f2".to_string(),
            actor: w.f2.id,
            alert_id: f2_alert,
        })
        .expect("consent");
    assert_eq!(
        first.counterparty, None,
        "one consent reveals nothing (D-10)"
    );
    let second = w
        .app
        .consent(ConsentToDisclose {
            idempotency_key: "c-f1".to_string(),
            actor: w.f1.id,
            alert_id: f1_alert,
        })
        .expect("consent");
    assert_eq!(second.counterparty, Some(w.f2.id));
    assert_eq!(
        w.app.alerts(w.f2.id).expect("alerts")[0].counterparty,
        Some(w.f1.id)
    );
}

#[test]
fn fr_alr_01_only_the_recipient_may_consent_and_a_second_consent_is_refused() {
    let w = World::new();
    let a = w.offered(1, &w.f1);
    let b = w.offered(1, &w.f2);
    w.register(&w.f1, a, tag(1), "r1").expect("winner");
    let _ = w.register(&w.f2, b, tag(1), "r2");
    let f2_alert = w.app.alerts(w.f2.id).expect("alerts")[0].id;
    let by_other = w.app.consent(ConsentToDisclose {
        idempotency_key: "x".to_string(),
        actor: w.f1.id,
        alert_id: f2_alert,
    });
    assert!(matches!(
        code(&by_other),
        "app.forbidden" | "reconciliation.consent_not_allowed"
    ));
    w.app
        .consent(ConsentToDisclose {
            idempotency_key: "y".to_string(),
            actor: w.f2.id,
            alert_id: f2_alert,
        })
        .expect("first");
    let again = w.app.consent(ConsentToDisclose {
        idempotency_key: "z".to_string(),
        actor: w.f2.id,
        alert_id: f2_alert,
    });
    assert_eq!(code(&again), "reconciliation.consent_not_allowed");
}

#[test]
fn fr_reg_05_open_intent_returns_the_signer_s_token_for_the_purchase() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    let expiry = instant(w.clock.millis() + 300_000);
    let nonce = Nonce::from_bytes([0x11; 16]);
    let token = w
        .app
        .open_intent(OpenRegistrationIntent {
            idempotency_key: "i1".to_string(),
            actor: w.f1.id,
            purchase_id: id,
            expiry,
            nonce,
        })
        .expect("intent");
    let signer = w.f1.signer.as_ref().expect("signer");
    assert_eq!(token.factor, signer.pseudonym(&w.program));
    assert_eq!(token.purchase_id, id);
    assert_eq!(token.expiry, expiry);
    assert_eq!(token.nonce, nonce);
    assert_eq!(signer.intent_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn fr_reg_05_intent_expiry_is_bounded_by_ten_minutes_and_must_be_in_the_future() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    let mk = |ms: i64, key: &str| OpenRegistrationIntent {
        idempotency_key: key.to_string(),
        actor: w.f1.id,
        purchase_id: id,
        expiry: instant(ms),
        nonce: Nonce::from_bytes([1; 16]),
    };
    let now = w.clock.millis();
    assert!(
        w.app.open_intent(mk(now + 600_000, "ok")).is_ok(),
        "exactly 10 minutes is allowed"
    );
    assert_eq!(
        code(&w.app.open_intent(mk(now + 600_001, "late"))),
        "app.invalid_request"
    );
    assert_eq!(
        code(&w.app.open_intent(mk(now, "past"))),
        "app.invalid_request"
    );
}

#[test]
fn fr_reg_05_open_intent_requires_the_owner_and_a_verified_purchase() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    let cmd = |who: &Actor, key: &str| OpenRegistrationIntent {
        idempotency_key: key.to_string(),
        actor: who.id,
        purchase_id: id,
        expiry: instant(w.clock.millis() + 1000),
        nonce: Nonce::from_bytes([2; 16]),
    };
    assert_eq!(code(&w.app.open_intent(cmd(&w.f2, "a"))), "app.forbidden");
    w.register(&w.f1, id, tag(1), "r1").expect("register");
    assert_eq!(
        code(&w.app.open_intent(cmd(&w.f1, "b"))),
        "financing.invalid_transition"
    );
}

#[test]
fn fr_reg_08_consistency_proofs_between_sizes_verify_against_the_roots() {
    let w = World::new();
    for n in 1..=3u32 {
        let id = w.offered(n, &w.f1);
        w.register(&w.f1, id, tag(n as u8), &format!("r{n}"))
            .expect("register");
    }
    let proof: ConsistencyProof = w
        .app
        .consistency(w.program, TreeSize::new(1), TreeSize::new(3))
        .expect("proof");
    let old = w
        .tag_log
        .root_at(&w.program, TreeSize::new(1))
        .expect("root");
    let new = w
        .tag_log
        .root_at(&w.program, TreeSize::new(3))
        .expect("root");
    verify_consistency(&proof, &old, &new).expect("RFC 9162 consistency (I6)");
}

#[test]
fn fr_reg_08_inclusion_proofs_for_unknown_leaves_fail() {
    let w = World::new();
    let id = w.offered(1, &w.f1);
    w.register(&w.f1, id, tag(1), "r1").expect("register");
    assert!(w
        .app
        .inclusion(w.program, LeafIndex::new(5), TreeSize::new(1))
        .is_err());
    assert!(w
        .app
        .consistency(w.program, TreeSize::new(2), TreeSize::new(1))
        .is_err());
}

#[test]
fn fr_reg_10_audit_recomputes_findings_from_the_public_leaves() {
    let w = World::new();
    for n in 1..=2u32 {
        let id = w.offered(n, &w.f1);
        w.register(&w.f1, id, tag(n as u8), &format!("r{n}"))
            .expect("register");
    }
    let report = w.app.audit(w.program, TreeSize::new(2)).expect("audit");
    assert_eq!(report.findings.size, TreeSize::new(2));
    assert_eq!(report.findings.active_registrations, 2);
    assert!(
        report.findings.duplicate_active_tags.is_empty(),
        "I4 holds, a duplicate is never written (D-04)"
    );
    assert_eq!(
        report.findings.root,
        w.tag_log
            .root_at(&w.program, TreeSize::new(2))
            .expect("root")
    );
    assert_eq!(
        (report.anchors_checked, report.anchors_consistent),
        (0, true)
    );
}

#[test]
fn fr_reg_10_audit_at_an_earlier_size_ignores_later_leaves_and_a_future_size_is_an_error() {
    let w = World::new();
    for n in 1..=2u32 {
        let id = w.offered(n, &w.f1);
        w.register(&w.f1, id, tag(n as u8), &format!("r{n}"))
            .expect("register");
    }
    assert_eq!(
        w.app
            .audit(w.program, TreeSize::new(1))
            .expect("audit")
            .findings
            .active_registrations,
        1
    );
    assert!(w.app.audit(w.program, TreeSize::new(3)).is_err());
}

fn anchor_config(period_secs: u64, max_leaves: u64) -> Config {
    Config {
        anchor: factorcheck_config::Anchor {
            period_secs,
            max_leaves,
        },
        ..Config::default()
    }
}

fn registered_world(config: Config, cosigners: Vec<TestCoSigner>, leaves: u32) -> World {
    let w = World::with_cosigners(default_terms(), config, cosigners);
    for n in 1..=leaves {
        let id = w.offered(n, &w.f1);
        w.register(&w.f1, id, tag(n as u8), &format!("r{n}"))
            .expect("register");
    }
    w
}

fn three() -> Vec<TestCoSigner> {
    vec![
        TestCoSigner::new(1, false),
        TestCoSigner::new(2, false),
        TestCoSigner::new(3, false),
    ]
}

#[test]
fn fr_reg_09_tick_before_the_period_and_below_the_leaf_threshold_publishes_nothing() {
    let w = registered_world(anchor_config(600, 1000), three(), 1);
    w.clock.advance_secs(599);
    w.tick().expect("tick");
    assert!(w.anchor.published().is_empty());
}

#[test]
fn fr_reg_09_tick_after_the_period_publishes_an_anchor_signed_by_the_operators() {
    let w = registered_world(
        anchor_config(600, 1000),
        vec![
            TestCoSigner::new(3, false),
            TestCoSigner::new(1, false),
            TestCoSigner::new(2, false),
        ],
        1,
    );
    w.clock.advance_secs(600);
    w.tick().expect("tick");
    let published = w.anchor.published();
    assert_eq!(published.len(), 1);
    let a = &published[0];
    assert_eq!(a.program_id, w.program);
    assert_eq!(a.epoch, factorcheck_domain::shared::KeyEpoch::new(1));
    assert_eq!(a.size, TreeSize::new(1));
    assert_eq!(
        a.root,
        w.tag_log
            .root_at(&w.program, TreeSize::new(1))
            .expect("root")
    );
    assert_eq!(a.nonce, 1, "latest nonce plus one (D-09)");
    let signers: Vec<[u8; 20]> = a.signatures.iter().map(|s| s.signer).collect();
    let mut sorted = signers.clone();
    sorted.sort();
    assert_eq!(
        signers, sorted,
        "ordered by ascending signer address (D-49.6)"
    );
    assert!(
        signers.len() >= 2,
        "published once at least two operators signed (FR-REG-09)"
    );
    assert_eq!(w.metrics.counter(Metric::AnchorsPublished, &[]), 1);
    assert!(w.event_names().contains(&"AnchorPublished"));
    assert_eq!(
        w.app.latest_anchor(w.program).expect("latest").as_ref(),
        Some(a)
    );
    for c in &w.cosigners {
        let seen = c.proposals.lock().expect("lock").clone();
        assert_eq!(seen.len(), 1, "every operator is asked");
        assert_eq!(
            (seen[0].size, seen[0].nonce, seen[0].root),
            (a.size, a.nonce, a.root)
        );
    }
}

#[test]
fn fr_reg_09_a_second_tick_without_new_leaves_does_not_anchor_again() {
    let w = registered_world(anchor_config(600, 1000), three(), 1);
    w.clock.advance_secs(600);
    w.tick().expect("tick");
    w.clock.advance_secs(1200);
    w.tick().expect("tick");
    assert_eq!(
        w.anchor.published().len(),
        1,
        "size must grow strictly between anchors (I6, FR-ANC-02)"
    );
}

#[test]
fn fr_reg_09_reaching_the_leaf_threshold_anchors_before_the_period_ends() {
    let w = registered_world(anchor_config(600, 2), three(), 1);
    w.clock.advance_secs(600);
    w.tick().expect("first anchor");
    let id = w.offered(2, &w.f1);
    w.register(&w.f1, id, tag(2), "r2").expect("register");
    let id = w.offered(3, &w.f1);
    w.register(&w.f1, id, tag(3), "r3").expect("register");
    w.tick().expect("tick");
    let published = w.anchor.published();
    assert_eq!(
        published.len(),
        2,
        "two new leaves since the last anchor reach max_leaves"
    );
    assert_eq!(
        (published[1].size, published[1].nonce),
        (TreeSize::new(3), 2)
    );
}

#[test]
fn fr_reg_09_one_disagreeing_operator_still_leaves_two_signatures() {
    let w = registered_world(
        anchor_config(600, 1000),
        vec![
            TestCoSigner::new(1, false),
            TestCoSigner::new(2, true),
            TestCoSigner::new(3, false),
        ],
        1,
    );
    w.clock.advance_secs(600);
    w.tick().expect("tick");
    let published = w.anchor.published();
    assert_eq!(published.len(), 1);
    assert_eq!(published[0].signatures.len(), 2);
}

#[test]
fn fr_reg_09_fewer_than_two_signatures_publish_nothing_and_the_tick_succeeds() {
    let w = registered_world(
        anchor_config(600, 1000),
        vec![
            TestCoSigner::new(1, false),
            TestCoSigner::new(2, true),
            TestCoSigner::new(3, true),
        ],
        1,
    );
    w.clock.advance_secs(600);
    w.tick().expect("a lagging operator never fails the tick");
    assert!(w.anchor.published().is_empty());
    assert!(!w.event_names().contains(&"AnchorPublished"));
}

#[test]
fn fr_reg_10_audit_counts_published_anchors_and_reports_them_consistent() {
    let w = registered_world(anchor_config(600, 1000), three(), 2);
    w.clock.advance_secs(600);
    w.tick().expect("tick");
    let report = w.app.audit(w.program, TreeSize::new(2)).expect("audit");
    assert_eq!(report.anchors_checked, 1);
    assert!(report.anchors_consistent, "I6");
}
