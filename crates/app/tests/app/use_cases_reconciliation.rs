//! Reconciliation use cases and the scheduler's run lifecycle (FR-REC-01, FR-REC-02, FR-REC-06, FR-REC-09,
//! I7, NFR-07, NFR-12; D-s4-l4a-9).

use super::common::doubles::{attestation_doc, derive};
use super::common::*;
use factorcheck_app::*;
use factorcheck_domain::events::EventPayload;
use factorcheck_domain::reconciliation::{RunPeriod, RunState};
use factorcheck_domain::shared::{Date, HexBytes, HpkePublicKey, ParticipantId, RunId};
use factorcheck_ports::{Metric, SealedInput, SealedInputKind};

fn run_id(w: &World, period: RunPeriod) -> RunId {
    RunId::try_from_slice(&derive(
        "run",
        &[
            w.program.as_bytes(),
            &period.start.days().to_be_bytes(),
            &period.end.days().to_be_bytes(),
        ],
        16,
    ))
    .expect("run id")
}

fn schedule(w: &World, period: RunPeriod, key: &str) -> Result<RunId, factorcheck_ports::AppError> {
    w.app.schedule(ScheduleRun {
        idempotency_key: key.to_string(),
        actor: w.supplier.id,
        program_id: w.program,
        period,
    })
}

fn future_period() -> RunPeriod {
    RunPeriod {
        start: Date::from_ymd(2025, 12, 1).expect("date"),
        end: Date::from_ymd(2025, 12, 31).expect("date"),
    }
}

fn input(run: RunId, from: ParticipantId, kind: SealedInputKind) -> SealedInput {
    SealedInput {
        run_id: run,
        from,
        reply_key: HpkePublicKey::from_bytes([5; 32]),
        kind,
        enc: HexBytes::new(vec![1, 2, 3]),
        ciphertext: HexBytes::new(vec![4, 5, 6]),
    }
}

fn submit(
    w: &World,
    run: RunId,
    from: &Actor,
    kind: SealedInputKind,
    key: &str,
) -> Result<(), factorcheck_ports::AppError> {
    w.app.submit_input(SubmitSealedInput {
        idempotency_key: key.to_string(),
        actor: from.id,
        run_id: run,
        input: input(run, from.id, kind),
    })
}

fn submit_all(w: &World, run: RunId) {
    submit(w, run, &w.supplier, SealedInputKind::SupplierFacts, "s-in").expect("supplier input");
    submit(w, run, &w.f1, SealedInputKind::FactorBook, "f1-in").expect("f1 input");
    submit(w, run, &w.f2, SealedInputKind::FactorBook, "f2-in").expect("f2 input");
}

#[test]
fn fr_rec_01_schedule_returns_the_run_id_derived_from_program_and_period() {
    let w = World::new();
    let id = schedule(&w, World::period(), "s1").expect("schedule");
    assert_eq!(
        id,
        run_id(&w, World::period()),
        "RunId = H(run, program || start days || end days)[..16] (D-49.2)"
    );
}

#[test]
fn fr_rec_01_a_scheduled_run_is_visible_to_program_members_in_state_scheduled() {
    let w = World::new();
    let id = schedule(&w, future_period(), "s1").expect("schedule");
    for who in [&w.supplier, &w.f1, &w.f2] {
        let view = w.app.result(id, who.id).expect("view");
        assert_eq!(view.id, id);
        assert_eq!(view.program_id, w.program);
        assert_eq!(view.period, future_period());
        assert_eq!(view.state, RunState::Scheduled);
        assert!(!view.simulated);
        assert!(view.result_digest.is_none() && view.output.is_none());
    }
}

#[test]
fn fr_rec_01_schedule_requires_membership_and_an_existing_program() {
    let w = World::new();
    let outsider = ParticipantId::from_bytes([0xcc; 16]);
    let cmd = |actor: ParticipantId, program| ScheduleRun {
        idempotency_key: "s".to_string(),
        actor,
        program_id: program,
        period: World::period(),
    };
    assert!(matches!(
        code(&w.app.schedule(cmd(outsider, w.program))),
        "app.forbidden" | "app.unauthenticated"
    ));
    assert_eq!(
        code(&w.app.schedule(cmd(
            w.supplier.id,
            factorcheck_domain::shared::ProgramId::from_bytes([1; 32])
        ))),
        "app.not_found"
    );
}

#[test]
fn fr_rec_01_scheduling_the_same_period_twice_with_new_keys_is_refused() {
    let w = World::new();
    schedule(&w, World::period(), "s1").expect("first");
    let second = schedule(&w, World::period(), "s2");
    assert!(
        second.is_err(),
        "one run per program per period (SRS 3.2): the deterministic id already exists"
    );
}

#[test]
fn fr_rec_01_result_of_a_run_is_refused_to_non_members_and_unknown_runs_are_not_found() {
    let w = World::new();
    let id = schedule(&w, World::period(), "s1").expect("schedule");
    assert!(matches!(
        code(&w.app.result(id, ParticipantId::from_bytes([0xcc; 16]))),
        "app.forbidden" | "app.unauthenticated"
    ));
    assert_eq!(
        code(&w.app.result(RunId::from_bytes([8; 16]), w.supplier.id)),
        "app.not_found"
    );
}

#[test]
fn fr_rec_02_attestation_is_the_enclave_s_document() {
    let w = World::new();
    assert_eq!(w.app.attestation().expect("attestation"), attestation_doc());
}

#[test]
fn fr_rec_01_submit_input_forwards_the_sealed_input_to_the_enclave_once() {
    let w = World::new();
    let id = schedule(&w, World::period(), "s1").expect("schedule");
    submit(&w, id, &w.f1, SealedInputKind::FactorBook, "in1").expect("submit");
    submit(&w, id, &w.f1, SealedInputKind::FactorBook, "in1").expect("replay");
    let seen = w.enclave.submissions();
    assert_eq!(
        seen.len(),
        1,
        "a replay with the same key does not reach the enclave twice (NFR-07)"
    );
    assert_eq!(seen[0].0, id);
    assert_eq!(seen[0].1, input(id, w.f1.id, SealedInputKind::FactorBook));
}

#[test]
fn fr_rec_01_submit_input_requires_the_sender_to_be_the_actor_and_a_known_run() {
    let w = World::new();
    let id = schedule(&w, World::period(), "s1").expect("schedule");
    let spoof = w.app.submit_input(SubmitSealedInput {
        idempotency_key: "x".to_string(),
        actor: w.f1.id,
        run_id: id,
        input: input(id, w.f2.id, SealedInputKind::FactorBook),
    });
    assert_eq!(
        code(&spoof),
        "app.forbidden",
        "a participant submits only its own input"
    );
    let unknown = submit(
        &w,
        RunId::from_bytes([3; 16]),
        &w.f1,
        SealedInputKind::FactorBook,
        "y",
    );
    assert_eq!(code(&unknown), "app.not_found");
    assert!(w.enclave.submissions().is_empty());
}

#[test]
fn fr_rec_01_tick_starts_collecting_only_after_the_period_ends() {
    let w = World::new();
    let id = schedule(&w, future_period(), "s1").expect("schedule");
    w.tick().expect("tick");
    assert_eq!(
        w.app.result(id, w.supplier.id).expect("view").state,
        RunState::Scheduled
    );
    w.clock.advance_secs(100 * 86_400);
    w.tick().expect("tick");
    assert_eq!(
        w.app.result(id, w.supplier.id).expect("view").state,
        RunState::Collecting
    );
}

#[test]
fn fr_rec_01_the_enclave_computes_only_once_every_participant_has_submitted() {
    let w = World::new();
    let id = schedule(&w, World::period(), "s1").expect("schedule");
    submit(&w, id, &w.supplier, SealedInputKind::SupplierFacts, "s-in").expect("supplier");
    submit(&w, id, &w.f1, SealedInputKind::FactorBook, "f1-in").expect("f1");
    for _ in 0..3 {
        w.tick().expect("tick");
    }
    assert!(
        w.enclave.computed().is_empty(),
        "f2 has not submitted: the run keeps collecting"
    );
    assert_eq!(
        w.app.result(id, w.supplier.id).expect("view").state,
        RunState::Collecting
    );
}

#[test]
fn fr_rec_06_published_run_exposes_only_the_callers_own_signed_output() {
    let w = World::new();
    w.enclave.set_recipients(vec![w.f1.id, w.supplier.id]);
    let id = schedule(&w, World::period(), "s1").expect("schedule");
    submit_all(&w, id);
    for _ in 0..3 {
        w.tick().expect("tick");
    }
    assert_eq!(w.enclave.computed(), vec![id], "computed exactly once");
    let f1 = w.app.result(id, w.f1.id).expect("f1");
    assert_eq!(f1.state, RunState::Published);
    assert!(
        f1.simulated,
        "the simulated flag of the signed output is carried (FR-REC-09)"
    );
    let own = f1.output.expect("own output");
    assert_eq!(own.recipient, w.f1.id);
    assert_eq!(f1.result_digest, Some(own.digest));
    let supplier = w.app.result(id, w.supplier.id).expect("supplier");
    assert_eq!(
        supplier.output.expect("own output").recipient,
        w.supplier.id
    );
    let f2 = w.app.result(id, w.f2.id).expect("f2");
    assert_eq!(f2.state, RunState::Published);
    assert!(
        f2.output.is_none() && f2.result_digest.is_none(),
        "I7: never another party's output"
    );
}

#[test]
fn fr_rec_06_publishing_raises_the_event_and_counts_the_run() {
    let w = World::new();
    w.enclave.set_recipients(vec![w.f1.id]);
    let id = schedule(&w, World::period(), "s1").expect("schedule");
    submit_all(&w, id);
    for _ in 0..3 {
        w.tick().expect("tick");
    }
    assert!(w.events().iter().any(|e| matches!(e.payload(), EventPayload::ReconciliationPublished(p) if p.run_id == id && p.simulated)));
    assert_eq!(
        w.metrics
            .counter(Metric::ReconciliationRuns, &[("state", "published")]),
        1
    );
    assert_eq!(
        w.metrics
            .observations(Metric::ReconciliationRunDuration)
            .len(),
        1
    );
}

#[test]
fn fr_rec_01_an_enclave_failure_fails_the_run_and_counts_it() {
    let w = World::new();
    w.enclave.set_fail_compute(true);
    let id = schedule(&w, World::period(), "s1").expect("schedule");
    submit_all(&w, id);
    for _ in 0..3 {
        w.tick().expect("a failing run never fails the tick");
    }
    assert_eq!(
        w.app.result(id, w.supplier.id).expect("view").state,
        RunState::Failed
    );
    assert_eq!(
        w.metrics
            .counter(Metric::ReconciliationRuns, &[("state", "failed")]),
        1
    );
}
