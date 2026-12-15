//! FR-SRC-01, FR-SRC-02 (D-05), SRS 5.2 and D-03: EvidenceRecord ingest, lifecycle and lazy staleness.
//! Also I2's pure freshness function `EvidenceRef::is_fresh` (D-03).

use factorcheck_domain::events::{AggregateId, EventPayload};
use factorcheck_domain::evidence::{assign_grade, EvidenceError, EvidenceRecord, EvidenceState};
use factorcheck_domain::shared::{
    EvidenceGrade, EvidenceId, EvidenceMethod, EvidenceRef, EvidenceRejection, FreshnessLimit,
    Instant, ProofRef, SourceId, SourceType,
};

const T0: i64 = 1_700_000_000_000;

fn eid() -> EvidenceId {
    EvidenceId::from_bytes([7; 16])
}

fn record(method: EvidenceMethod, source: SourceType, captured: i64) -> EvidenceRecord {
    EvidenceRecord::ingest(
        eid(),
        SourceId::new("portal-acme").expect("source id"),
        source,
        method,
        Instant::from_millis(captured),
        ProofRef::from_bytes([9; 32]),
    )
}

fn limit(secs: u64) -> FreshnessLimit {
    FreshnessLimit::from_secs(secs).expect("limit")
}

fn verified(captured: i64) -> EvidenceRecord {
    let mut r = record(
        EvidenceMethod::ZkTlsPresentation,
        SourceType::CustomerPortal,
        captured,
    );
    r.mark_verified(Instant::from_millis(captured + 1))
        .expect("verify");
    r
}

#[test]
fn fr_src_01_ingest_carries_source_method_capture_and_proof() {
    let r = record(
        EvidenceMethod::SignedMessage,
        SourceType::CustomerNetwork,
        T0,
    );
    assert_eq!(*r.id(), eid());
    assert_eq!(r.source_id().as_str(), "portal-acme");
    assert_eq!(r.source_type(), SourceType::CustomerNetwork);
    assert_eq!(r.method(), EvidenceMethod::SignedMessage);
    assert_eq!(r.captured_at(), Instant::from_millis(T0));
    assert_eq!(*r.proof_ref(), ProofRef::from_bytes([9; 32]));
}

#[test]
fn fr_src_01_ingest_is_pending_at_version_zero() {
    let r = record(
        EvidenceMethod::EnclaveConnector,
        SourceType::CustomerPortal,
        T0,
    );
    assert_eq!(r.state(), EvidenceState::Pending);
    assert_eq!(r.version(), 0);
}

#[test]
fn fr_src_02_ingest_grade_comes_from_assign_grade() {
    for method in [
        EvidenceMethod::ZkTlsPresentation,
        EvidenceMethod::EnclaveConnector,
        EvidenceMethod::SignedMessage,
        EvidenceMethod::Unverified,
    ] {
        for source in [
            SourceType::CustomerPortal,
            SourceType::CustomerNetwork,
            SourceType::SupplierSystem,
            SourceType::Bank,
            SourceType::FactorBook,
        ] {
            let r = record(method, source, T0);
            assert_eq!(
                r.grade(),
                assign_grade(method, source),
                "{method:?} {source:?}"
            );
        }
    }
}

#[test]
fn fr_src_01_evidence_ref_summarizes_id_grade_and_capture() {
    let r = record(EvidenceMethod::Unverified, SourceType::CustomerNetwork, T0);
    assert_eq!(
        r.evidence_ref(),
        EvidenceRef {
            id: eid(),
            grade: EvidenceGrade::B,
            captured_at: Instant::from_millis(T0),
        }
    );
}

#[test]
fn fr_src_01_mark_verified_moves_pending_to_verified_and_raises_event() {
    let mut r = record(
        EvidenceMethod::ZkTlsPresentation,
        SourceType::CustomerPortal,
        T0,
    );
    let now = Instant::from_millis(T0 + 5);
    let events = r.mark_verified(now).expect("verify");
    assert_eq!(r.state(), EvidenceState::Verified);
    assert_eq!(events.len(), 1);
    let e = &events[0];
    assert_eq!(*e.aggregate(), AggregateId::Evidence(eid()));
    assert_eq!(e.occurred_at(), now);
    match e.payload() {
        EventPayload::EvidenceVerified(p) => {
            assert_eq!(p.evidence_id, eid());
            assert_eq!(p.grade, EvidenceGrade::A);
        }
        other => panic!("expected EvidenceVerified, got {other:?}"),
    }
}

#[test]
fn fr_src_02_mark_rejected_raises_event_and_does_not_downgrade_grade() {
    // D-05: an invalid signature is rejected, not downgraded to B.
    let mut r = record(
        EvidenceMethod::SignedMessage,
        SourceType::CustomerNetwork,
        T0,
    );
    let now = Instant::from_millis(T0 + 5);
    let events = r
        .mark_rejected(EvidenceRejection::SignatureInvalid, now)
        .expect("reject");
    assert_eq!(r.state(), EvidenceState::Rejected);
    assert_eq!(r.grade(), EvidenceGrade::A);
    assert_eq!(events.len(), 1);
    assert_eq!(*events[0].aggregate(), AggregateId::Evidence(eid()));
    assert_eq!(events[0].occurred_at(), now);
    match events[0].payload() {
        EventPayload::EvidenceRejected(p) => {
            assert_eq!(p.evidence_id, eid());
            assert_eq!(p.reason, EvidenceRejection::SignatureInvalid);
        }
        other => panic!("expected EvidenceRejected, got {other:?}"),
    }
}

#[test]
fn fr_src_01_invalid_transitions_are_refused_without_change() {
    let now = Instant::from_millis(T0 + 10);
    let reason = EvidenceRejection::MalformedProof;

    let mut v = verified(T0);
    assert_eq!(v.mark_verified(now), Err(EvidenceError::InvalidTransition));
    assert_eq!(
        v.mark_rejected(reason, now),
        Err(EvidenceError::InvalidTransition)
    );
    assert_eq!(v.state(), EvidenceState::Verified);

    let mut r = record(
        EvidenceMethod::ZkTlsPresentation,
        SourceType::CustomerPortal,
        T0,
    );
    r.mark_rejected(reason, now).expect("reject");
    assert_eq!(r.mark_verified(now), Err(EvidenceError::InvalidTransition));
    assert_eq!(
        r.mark_rejected(reason, now),
        Err(EvidenceError::InvalidTransition)
    );
    assert_eq!(r.state(), EvidenceState::Rejected);
}

#[test]
fn fr_src_01_invalid_transition_has_stable_code() {
    assert_eq!(
        EvidenceError::InvalidTransition.code(),
        "evidence.invalid_transition"
    );
}

#[test]
fn d03_state_at_is_lazy_and_pure_for_verified_records() {
    let r = verified(T0);
    let lim = limit(60);
    // exactly at the limit is still fresh; one millisecond more is stale.
    assert_eq!(
        r.state_at(Instant::from_millis(T0 + 60_000), lim),
        EvidenceState::Verified
    );
    assert_eq!(
        r.state_at(Instant::from_millis(T0 + 60_001), lim),
        EvidenceState::Stale
    );
    // reading does not change the stored state.
    assert_eq!(r.state(), EvidenceState::Verified);
}

#[test]
fn d03_state_at_leaves_pending_and_rejected_alone() {
    let lim = limit(1);
    let far = Instant::from_millis(T0 + 10_000_000);
    let p = record(
        EvidenceMethod::ZkTlsPresentation,
        SourceType::CustomerPortal,
        T0,
    );
    assert_eq!(p.state_at(far, lim), EvidenceState::Pending);
    let mut rej = record(
        EvidenceMethod::ZkTlsPresentation,
        SourceType::CustomerPortal,
        T0,
    );
    rej.mark_rejected(EvidenceRejection::SessionStale, far)
        .expect("reject");
    assert_eq!(rej.state_at(far, lim), EvidenceState::Rejected);
}

#[test]
fn d03_state_at_of_stored_stale_stays_stale() {
    let mut r = verified(T0);
    let lim = limit(60);
    r.mark_stale(Instant::from_millis(T0 + 120_000), lim)
        .expect("stale");
    assert_eq!(r.state(), EvidenceState::Stale);
    assert_eq!(
        r.state_at(Instant::from_millis(T0 + 120_001), lim),
        EvidenceState::Stale
    );
}

#[test]
fn d03_mark_stale_persists_stale_when_older_than_limit() {
    let mut r = verified(T0);
    r.mark_stale(Instant::from_millis(T0 + 61_000), limit(60))
        .expect("stale");
    assert_eq!(r.state(), EvidenceState::Stale);
}

#[test]
fn d03_mark_stale_refuses_fresh_pending_rejected_and_stale_records() {
    let lim = limit(60);
    let mut fresh = verified(T0);
    assert_eq!(
        fresh.mark_stale(Instant::from_millis(T0 + 60_000), lim),
        Err(EvidenceError::InvalidTransition)
    );
    assert_eq!(fresh.state(), EvidenceState::Verified);

    let mut pending = record(
        EvidenceMethod::ZkTlsPresentation,
        SourceType::CustomerPortal,
        T0,
    );
    assert_eq!(
        pending.mark_stale(Instant::from_millis(T0 + 999_000), lim),
        Err(EvidenceError::InvalidTransition)
    );

    let mut stale = verified(T0);
    stale
        .mark_stale(Instant::from_millis(T0 + 61_000), lim)
        .expect("stale");
    assert_eq!(
        stale.mark_stale(Instant::from_millis(T0 + 62_000), lim),
        Err(EvidenceError::InvalidTransition)
    );
}

#[test]
fn i2_evidence_ref_is_fresh_boundary_table() {
    let r = EvidenceRef {
        id: eid(),
        grade: EvidenceGrade::A,
        captured_at: Instant::from_millis(T0),
    };
    let lim = limit(3600);
    let table: [(i64, bool); 6] = [
        (0, true),
        (1, true),
        (3_599_999, true),
        (3_600_000, true),
        (3_600_001, false),
        (86_400_000, false),
    ];
    for (age_ms, fresh) in table {
        assert_eq!(
            r.is_fresh(Instant::from_millis(T0 + age_ms), lim),
            fresh,
            "age {age_ms} ms"
        );
    }
}

#[test]
fn i2_evidence_ref_captured_in_the_future_is_fresh() {
    let r = EvidenceRef {
        id: eid(),
        grade: EvidenceGrade::A,
        captured_at: Instant::from_millis(T0 + 5_000),
    };
    assert!(r.is_fresh(Instant::from_millis(T0), limit(1)));
}

#[test]
fn i2_is_fresh_agrees_with_state_at() {
    let r = verified(T0);
    let lim = limit(90);
    for age in [0, 89_999, 90_000, 90_001, 500_000] {
        let now = Instant::from_millis(T0 + age);
        assert_eq!(
            r.evidence_ref().is_fresh(now, lim),
            r.state_at(now, lim) == EvidenceState::Verified,
            "age {age}"
        );
    }
}
