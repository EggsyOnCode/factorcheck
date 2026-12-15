//! SRS 5.2 run lifecycle (FR-REC-01, FR-REC-09, FR-REC-10): Scheduled to Collecting to Computing to Published,
//! Failed from any non-terminal state, every other transition is `ReconciliationError::InvalidTransition`.
//! `publish` stores the digest and the simulated flag and returns exactly one `ReconciliationPublished` event
//! (aggregate `Run(id)`, sequence = version + index, `Event::new`).

use crate::common::*;
use factorcheck_domain::events::{AggregateId, Event, EventPayload, ReconciliationPublished};
use factorcheck_domain::reconciliation::{
    ReconciliationError, ReconciliationRun, ResultDigest, RunFailure, RunState,
};
use factorcheck_domain::shared::Instant;

fn now(n: i64) -> Instant {
    Instant::from_millis(1_800_000_000_000 + n)
}

fn digest(n: u8) -> ResultDigest {
    ResultDigest::from_bytes([n; 32])
}

fn scheduled() -> ReconciliationRun {
    ReconciliationRun::schedule(run_id(), program(), period(), now(0))
}

fn collecting() -> ReconciliationRun {
    let mut r = scheduled();
    r.start_collecting(now(1)).expect("collecting");
    r
}

fn computing() -> ReconciliationRun {
    let mut r = collecting();
    r.start_computing(now(2)).expect("computing");
    r
}

fn published() -> ReconciliationRun {
    let mut r = computing();
    r.publish(digest(5), false, now(3)).expect("publish");
    r
}

fn failed() -> ReconciliationRun {
    let mut r = scheduled();
    r.fail(RunFailure::InputsInvalid, now(1)).expect("fail");
    r
}

#[test]
fn fr_rec_01_a_scheduled_run_starts_empty() {
    let r = scheduled();
    assert_eq!(r.id(), &run_id());
    assert_eq!(r.program_id(), &program());
    assert_eq!(r.period(), period());
    assert_eq!(r.state(), RunState::Scheduled);
    assert!(r.result_digest().is_none());
    assert!(!r.simulated());
    assert!(r.failure().is_none());
    assert_eq!(r.version(), 0);
}

#[test]
fn fr_rec_01_the_happy_path_walks_the_states_in_order() {
    let mut r = scheduled();
    r.start_collecting(now(1)).expect("collecting");
    assert_eq!(r.state(), RunState::Collecting);
    r.start_computing(now(2)).expect("computing");
    assert_eq!(r.state(), RunState::Computing);
    r.publish(digest(9), true, now(3)).expect("publish");
    assert_eq!(r.state(), RunState::Published);
}

#[test]
fn fr_rec_10_publish_stores_the_digest_and_the_simulated_flag() {
    let mut r = computing();
    r.publish(digest(7), true, now(3)).expect("publish");
    assert_eq!(r.result_digest(), Some(&digest(7)));
    assert!(r.simulated());
    let mut r = computing();
    r.publish(digest(8), false, now(3)).expect("publish");
    assert_eq!(r.result_digest(), Some(&digest(8)));
    assert!(!r.simulated());
}

#[test]
fn fr_rec_10_publish_raises_one_reconciliation_published_event() {
    let mut r = computing();
    let events = r.publish(digest(7), true, now(3)).expect("publish");
    let payload = EventPayload::ReconciliationPublished(ReconciliationPublished {
        run_id: run_id(),
        program_id: program(),
        result_digest: [7; 32],
        simulated: true,
    });
    let expected = Event::new(AggregateId::Run(run_id()), r.version(), now(3), payload);
    assert_eq!(events, vec![expected]);
}

#[test]
fn fr_rec_01_out_of_order_transitions_are_invalid() {
    type Attempt = fn(&mut ReconciliationRun) -> Result<(), ReconciliationError>;
    let collect: Attempt = |r| r.start_collecting(now(9));
    let compute: Attempt = |r| r.start_computing(now(9));
    let publish: Attempt = |r| r.publish(digest(1), false, now(9)).map(|_| ());
    let fail: Attempt = |r| r.fail(RunFailure::ComputeFailed, now(9));
    let cases: [(&str, ReconciliationRun, Vec<Attempt>); 5] = [
        ("scheduled", scheduled(), vec![compute, publish]),
        ("collecting", collecting(), vec![collect, publish]),
        ("computing", computing(), vec![collect, compute]),
        (
            "published",
            published(),
            vec![collect, compute, publish, fail],
        ),
        ("failed", failed(), vec![collect, compute, publish, fail]),
    ];
    for (name, run, attempts) in cases {
        for (i, attempt) in attempts.iter().enumerate() {
            let mut r = run.clone();
            assert_eq!(
                attempt(&mut r),
                Err(ReconciliationError::InvalidTransition),
                "{name} attempt {i}"
            );
            assert_eq!(
                r, run,
                "{name} attempt {i}: a rejected transition changes nothing"
            );
        }
    }
}

#[test]
fn fr_rec_01_fail_is_allowed_from_every_non_terminal_state() {
    for (name, mut r) in [
        ("scheduled", scheduled()),
        ("collecting", collecting()),
        ("computing", computing()),
    ] {
        r.fail(RunFailure::AttestationInvalid, now(5)).expect(name);
        assert_eq!(r.state(), RunState::Failed, "{name}");
        assert_eq!(r.failure(), Some(RunFailure::AttestationInvalid), "{name}");
        assert!(r.result_digest().is_none(), "{name}");
    }
}

#[test]
fn fr_rec_01_a_failed_run_keeps_the_reason_it_was_given() {
    for reason in RunFailure::ALL {
        let mut r = scheduled();
        r.fail(*reason, now(1)).expect("fail");
        assert_eq!(r.failure(), Some(*reason));
    }
}

#[test]
fn fr_rec_09_a_published_run_remembers_it_was_simulated() {
    assert!(!published().simulated());
}
