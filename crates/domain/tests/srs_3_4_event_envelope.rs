//! SRS 3.4 / NFR-02 / D-49.2: the event envelope. `Event::new(aggregate, sequence, occurred_at, payload)` derives
//! the event ID deterministically (first 16 bytes of `SHA-256(EVENT_ID_DOMAIN || aggregate id bytes || sequence u64
//! big-endian || payload name)`), so replays give identical IDs and no clock or randomness is involved.
//!
//! Only properties are pinned (determinism, sensitivity to each input, accessors), not the exact byte layout of
//! "aggregate id bytes" (variant tags are an implementation detail until `docs/wire` pins them); the implementer
//! records the chosen layout as a decision.

use factorcheck_domain::events::{
    AggregateId, AnchorPublished, CustomerFactRecorded, DuplicateDetected, Event, EventPayload,
    EvidenceRejected, EvidenceVerified, OfferSubmitted, PurchaseActivated, PurchaseClosed,
    ReconciliationPublished, RegistrationAppended,
};
use factorcheck_domain::shared::{
    Currency, EvidenceGrade, EvidenceId, EvidenceRejection, Instant, InvoiceKey, InvoiceStatus,
    KeyEpoch, LeafIndex, LeafType, MerkleRoot, Money, ParticipantId, ProgramId, PurchaseId,
    PurchaseOutcome, RejectReason, RunId, Tag, TreeSize,
};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

fn pid(b: u8) -> ProgramId {
    ProgramId::from_bytes([b; 32])
}
fn evid(b: u8) -> EvidenceId {
    EvidenceId::from_bytes([b; 16])
}
fn purchase(b: u8) -> PurchaseId {
    PurchaseId::from_bytes([b; 16])
}
fn run(b: u8) -> RunId {
    RunId::from_bytes([b; 16])
}
fn tag() -> Tag {
    Tag::new([4u8; 32], KeyEpoch::new(2))
}
fn usd(v: i128) -> Money {
    Money::new(v, Currency::Usd).expect("money")
}
fn verified(b: u8) -> EventPayload {
    EventPayload::EvidenceVerified(EvidenceVerified {
        evidence_id: evid(b),
        grade: EvidenceGrade::A,
    })
}

#[test]
fn srs_3_4_event_accessors_return_constructor_arguments() {
    let aggregate = AggregateId::Evidence(evid(1));
    let payload = verified(1);
    let e = Event::new(
        aggregate.clone(),
        4,
        Instant::from_millis(1_700_000_000_000),
        payload.clone(),
    );
    assert_eq!(e.aggregate(), &aggregate);
    assert_eq!(e.occurred_at(), Instant::from_millis(1_700_000_000_000));
    assert_eq!(e.payload(), &payload);
    assert_eq!(e.id().as_bytes().len(), 16);
}

#[test]
fn srs_3_4_event_id_is_deterministic() {
    let a = Event::new(
        AggregateId::Evidence(evid(1)),
        7,
        Instant::from_millis(10),
        verified(1),
    );
    let b = Event::new(
        AggregateId::Evidence(evid(1)),
        7,
        Instant::from_millis(10),
        verified(1),
    );
    assert_eq!(a, b);
    assert_eq!(a.id(), b.id());
}

#[test]
fn srs_3_4_event_id_does_not_depend_on_the_occurrence_instant() {
    // the ID is derived from aggregate, sequence and payload name only (D-49.2)
    let a = Event::new(
        AggregateId::Evidence(evid(1)),
        7,
        Instant::from_millis(10),
        verified(1),
    );
    let b = Event::new(
        AggregateId::Evidence(evid(1)),
        7,
        Instant::from_millis(99_999),
        verified(1),
    );
    assert_eq!(a.id(), b.id());
    assert_ne!(a, b);
}

#[test]
fn srs_3_4_event_id_changes_with_sequence_aggregate_and_payload_name() {
    let base = Event::new(
        AggregateId::Evidence(evid(1)),
        7,
        Instant::from_millis(10),
        verified(1),
    );
    let other_seq = Event::new(
        AggregateId::Evidence(evid(1)),
        8,
        Instant::from_millis(10),
        verified(1),
    );
    let other_agg = Event::new(
        AggregateId::Evidence(evid(2)),
        7,
        Instant::from_millis(10),
        verified(1),
    );
    let other_payload = Event::new(
        AggregateId::Evidence(evid(1)),
        7,
        Instant::from_millis(10),
        EventPayload::EvidenceRejected(EvidenceRejected {
            evidence_id: evid(1),
            reason: EvidenceRejection::MalformedProof,
        }),
    );
    assert_ne!(base.id(), other_seq.id());
    assert_ne!(base.id(), other_agg.id());
    assert_ne!(base.id(), other_payload.id());
}

#[test]
fn srs_3_4_event_id_distinguishes_aggregate_kinds_holding_the_same_bytes() {
    let program = ProgramId::from_bytes([9; 32]);
    let a = Event::new(
        AggregateId::Program(program),
        0,
        Instant::from_millis(0),
        verified(1),
    );
    let b = Event::new(
        AggregateId::TagLog(program),
        0,
        Instant::from_millis(0),
        verified(1),
    );
    assert_ne!(a.id(), b.id());
}

#[test]
fn srs_3_4_event_id_covers_every_aggregate_variant() {
    let key = InvoiceKey::from_bytes([3; 32]);
    let aggregates = vec![
        AggregateId::Invoice {
            program: pid(1),
            key,
        },
        AggregateId::Evidence(evid(1)),
        AggregateId::Purchase(purchase(1)),
        AggregateId::TagLog(pid(1)),
        AggregateId::Run(run(1)),
        AggregateId::Program(pid(1)),
    ];
    let ids: Vec<_> = aggregates
        .into_iter()
        .map(|a| *Event::new(a, 1, Instant::from_millis(0), verified(1)).id())
        .collect();
    for i in 0..ids.len() {
        for j in i + 1..ids.len() {
            assert_ne!(ids[i], ids[j], "{i} vs {j}");
        }
    }
    // invoice aggregates differ by program and by key
    let a = Event::new(
        AggregateId::Invoice {
            program: pid(1),
            key,
        },
        1,
        Instant::from_millis(0),
        verified(1),
    );
    let b = Event::new(
        AggregateId::Invoice {
            program: pid(2),
            key,
        },
        1,
        Instant::from_millis(0),
        verified(1),
    );
    let c = Event::new(
        AggregateId::Invoice {
            program: pid(1),
            key: InvoiceKey::from_bytes([4; 32]),
        },
        1,
        Instant::from_millis(0),
        verified(1),
    );
    assert_ne!(a.id(), b.id());
    assert_ne!(a.id(), c.id());
}

#[test]
fn srs_3_4_prop_event_ids_are_unique_per_sequence_for_one_aggregate() {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 128,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[13u8; 32]),
    );
    runner
        .run(&(any::<u64>(), any::<u64>()), |(s1, s2)| {
            let a = Event::new(
                AggregateId::Purchase(purchase(5)),
                s1,
                Instant::from_millis(0),
                verified(1),
            );
            let b = Event::new(
                AggregateId::Purchase(purchase(5)),
                s2,
                Instant::from_millis(0),
                verified(1),
            );
            prop_assert_eq!(a.id() == b.id(), s1 == s2);
            Ok(())
        })
        .expect("property holds");
}

#[test]
fn srs_3_4_payload_names_are_the_event_names_of_the_srs() {
    let payloads: Vec<(EventPayload, &str)> = vec![
        (
            EventPayload::CustomerFactRecorded(CustomerFactRecorded {
                program_id: pid(1),
                invoice_key: InvoiceKey::from_bytes([1; 32]),
                evidence_id: evid(1),
                grade: EvidenceGrade::B,
                status: InvoiceStatus::Approved,
            }),
            "CustomerFactRecorded",
        ),
        (verified(1), "EvidenceVerified"),
        (
            EventPayload::EvidenceRejected(EvidenceRejected {
                evidence_id: evid(1),
                reason: EvidenceRejection::SessionStale,
            }),
            "EvidenceRejected",
        ),
        (
            EventPayload::OfferSubmitted(OfferSubmitted {
                purchase_id: purchase(1),
                program_id: pid(1),
                factor: ParticipantId::from_bytes([2; 16]),
                evidence_ids: vec![evid(1), evid(2)],
            }),
            "OfferSubmitted",
        ),
        (
            EventPayload::RegistrationAppended(RegistrationAppended {
                program_id: pid(1),
                purchase_id: Some(purchase(1)),
                leaf_type: LeafType::Register,
                tag: tag(),
                leaf_index: LeafIndex::new(0),
                tree_size: TreeSize::new(1),
                root: MerkleRoot::from_bytes([6; 32]),
            }),
            "RegistrationAppended",
        ),
        (
            EventPayload::DuplicateDetected(DuplicateDetected {
                program_id: pid(1),
                winning_leaf_index: LeafIndex::new(0),
                tag: tag(),
                rejected_purchase_id: purchase(2),
                attempted_at: Instant::from_millis(5),
                tree_size_at_rejection: TreeSize::new(1),
            }),
            "DuplicateDetected",
        ),
        (
            EventPayload::PurchaseActivated(PurchaseActivated {
                purchase_id: purchase(1),
                program_id: pid(1),
                factor: ParticipantId::from_bytes([2; 16]),
                tag: tag(),
                face: usd(1_000),
                advance: usd(800),
            }),
            "PurchaseActivated",
        ),
        (
            EventPayload::PurchaseClosed(PurchaseClosed {
                purchase_id: purchase(1),
                program_id: pid(1),
                outcome: PurchaseOutcome::Rejected,
                reject_reason: Some(RejectReason::DuplicateTag),
                registration: None,
            }),
            "PurchaseClosed",
        ),
        (
            EventPayload::AnchorPublished(AnchorPublished {
                program_id: pid(1),
                epoch: KeyEpoch::new(1),
                size: TreeSize::new(3),
                root: MerkleRoot::from_bytes([7; 32]),
                nonce: 9,
                tx_ref: "0xabc".to_string(),
            }),
            "AnchorPublished",
        ),
        (
            EventPayload::ReconciliationPublished(ReconciliationPublished {
                run_id: run(1),
                program_id: pid(1),
                result_digest: [5; 32],
                simulated: false,
            }),
            "ReconciliationPublished",
        ),
    ];
    // the three bucket-carrying events need a RatioBucket (constructor owned by L3c); they are covered in
    // crates/testkit/tests/srs_3_3_wire_json.rs through JSON
    assert_eq!(payloads.len(), 10);
    let mut seen = std::collections::BTreeSet::new();
    for (payload, name) in payloads {
        assert_eq!(payload.name(), name);
        assert!(seen.insert(name));
        // an envelope can wrap each payload kind and its id differs by name
        let e = Event::new(
            AggregateId::Program(pid(1)),
            0,
            Instant::from_millis(0),
            payload,
        );
        assert_eq!(e.payload().name(), name);
    }
}
