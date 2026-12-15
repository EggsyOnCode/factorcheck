//! Reconciliation use cases, alerts and the run lifecycle driven by the scheduler (FR-REC-01, FR-REC-02,
//! FR-REC-06, FR-REC-09, FR-ALR-01 to FR-ALR-03, I7, NFR-07, NFR-12; D-10, D-s4-l4a-7, -9).

use crate::app::App;
use crate::codec::request_hash;
use crate::commands::{ConsentToDisclose, ScheduleRun, SubmitSealedInput};
use crate::core::{locked, participant, program, require_member, Spec};
use crate::hashing::{derive, sha256};
use crate::views::{AlertView, RunView};
use factorcheck_domain::reconciliation::{ReconciliationRun, ResultDigest, RunFailure, RunState};
use factorcheck_domain::shared::{AlertId, Instant, ParticipantId, ParticipantRole, RunId};
use factorcheck_ports::{AppError, AttestationDoc, Metric, SealedInputKind, Tx, UnitOfWork};

const MILLIS_PER_DAY: i64 = 86_400_000;

impl<U: UnitOfWork> App<U> {
    pub(crate) fn schedule_uc(&self, cmd: ScheduleRun) -> Result<RunId, AppError> {
        let spec = Spec {
            event: "factorcheck.schedule",
            request_id: Some(&cmd.idempotency_key),
            program: None,
            batch: false,
        };
        let hash = request_hash("schedule", &cmd);
        self.command(
            &spec,
            &cmd.actor,
            &cmd.idempotency_key,
            hash,
            |tx, fx, now| {
                participant(tx, &cmd.actor)?;
                let joined = program(tx, &cmd.program_id)?;
                require_member(&joined, &cmd.actor)?;
                if cmd.period.start > cmd.period.end {
                    return Err(AppError::InvalidRequest);
                }
                let id = RunId::from_bytes(derive::<16>(
                    "run",
                    &[
                        cmd.program_id.as_bytes(),
                        &cmd.period.start.days().to_be_bytes(),
                        &cmd.period.end.days().to_be_bytes(),
                    ],
                ));
                fx.field("program_id", cmd.program_id.to_hex());
                fx.field("aggregate_id", id.to_hex());
                if tx.runs().load(&id)?.is_some() {
                    return Err(AppError::InvalidRequest);
                }
                let run = ReconciliationRun::schedule(id, cmd.program_id, cmd.period, now);
                tx.runs().save(&run, 0)?;
                fx.runs.push(id);
                Ok(Ok(id))
            },
        )
    }

    /// The run as the caller may see it: only the caller's own signed output, never another party's (I7).
    pub(crate) fn result_uc(
        &self,
        id: RunId,
        as_party: ParticipantId,
    ) -> Result<RunView, AppError> {
        let run = self.uow.run(|tx| {
            participant(tx, &as_party)?;
            let run = tx.runs().load(&id)?.ok_or(AppError::NotFound)?;
            let joined = program(tx, run.program_id())?;
            require_member(&joined, &as_party)?;
            Ok(run)
        })?;
        let output = locked(&self.runtime.outputs)?
            .get(&id)
            .and_then(|o| o.outputs.iter().find(|r| r.recipient == as_party).cloned());
        Ok(RunView {
            id,
            program_id: *run.program_id(),
            period: run.period(),
            state: run.state(),
            simulated: run.simulated(),
            result_digest: output.as_ref().map(|o| o.digest),
            output,
        })
    }

    pub(crate) fn attestation_uc(&self) -> Result<AttestationDoc, AppError> {
        Ok(self.deps.enclave.attestation()?)
    }

    /// Forwards a participant's sealed input to the enclave untouched; the application never stores it (NFR-05).
    pub(crate) fn submit_input_uc(&self, cmd: SubmitSealedInput) -> Result<(), AppError> {
        let spec = Spec {
            event: "factorcheck.submit_input",
            request_id: Some(&cmd.idempotency_key),
            program: None,
            batch: false,
        };
        let hash = request_hash("submit_input", &cmd);
        self.command(
            &spec,
            &cmd.actor,
            &cmd.idempotency_key,
            hash,
            |tx, fx, _now| {
                participant(tx, &cmd.actor)?;
                if cmd.input.from != cmd.actor {
                    return Err(AppError::Forbidden);
                }
                if cmd.input.run_id != cmd.run_id {
                    return Err(AppError::InvalidRequest);
                }
                let run = tx.runs().load(&cmd.run_id)?.ok_or(AppError::NotFound)?;
                fx.field("aggregate_id", cmd.run_id.to_hex());
                let joined = program(tx, run.program_id())?;
                let member = joined
                    .members()
                    .get(&cmd.actor)
                    .ok_or(AppError::Forbidden)?;
                let expected = match cmd.input.kind {
                    SealedInputKind::FactorBook => ParticipantRole::Factor,
                    SealedInputKind::SupplierFacts => ParticipantRole::Supplier,
                };
                if member.role != expected {
                    return Err(AppError::InvalidRequest);
                }
                self.deps.enclave.submit(cmd.run_id, cmd.input.clone())?;
                fx.submissions.push((cmd.run_id, cmd.actor));
                Ok(Ok(()))
            },
        )
    }

    pub(crate) fn consent_uc(&self, cmd: ConsentToDisclose) -> Result<AlertView, AppError> {
        let spec = Spec {
            event: "factorcheck.consent",
            request_id: Some(&cmd.idempotency_key),
            program: None,
            batch: false,
        };
        let hash = request_hash("consent", &cmd);
        let id = self.command(
            &spec,
            &cmd.actor,
            &cmd.idempotency_key,
            hash,
            |tx, fx, _now| {
                participant(tx, &cmd.actor)?;
                let mut alert = tx.alerts().load(&cmd.alert_id)?.ok_or(AppError::NotFound)?;
                fx.field("aggregate_id", cmd.alert_id.to_hex());
                if *alert.recipient() != cmd.actor {
                    return Err(AppError::Forbidden);
                }
                alert.consent(&cmd.actor)?;
                tx.alerts().record_consent(&cmd.alert_id, &cmd.actor)?;
                Ok(Ok(cmd.alert_id))
            },
        )?;
        self.uow.run(|tx| alert_view(tx, &id))
    }

    pub(crate) fn alerts_uc(&self, as_party: ParticipantId) -> Result<Vec<AlertView>, AppError> {
        self.uow.run(|tx| {
            participant(tx, &as_party)?;
            let ids: Vec<AlertId> = tx
                .alerts()
                .for_recipient(&as_party)?
                .iter()
                .map(|a| *a.id())
                .collect();
            ids.iter().map(|id| alert_view(tx, id)).collect()
        })
    }

    /// Moves one run along its lifecycle (D-s4-l4a-9): Scheduled to Collecting after the period end; once every
    /// program participant has submitted, the enclave computes and the run is Published, or Failed when the
    /// enclave fails. A failing run never fails the tick.
    pub(crate) fn advance_run_uc(&self, id: RunId, at: Instant) -> Result<(), AppError> {
        let spec = Spec {
            event: "factorcheck.run",
            request_id: None,
            program: None,
            batch: false,
        };
        self.transact_at(
            &spec,
            Some(at),
            |tx, fx, now| {
                let Some(mut run) = tx.runs().load(&id)? else {
                    return Ok(());
                };
                fx.field("aggregate_id", id.to_hex());
                let period_end = (i64::from(run.period().end.days()) + 1) * MILLIS_PER_DAY;
                if run.state() == RunState::Scheduled && now.millis() >= period_end {
                    run.start_collecting(now)?;
                }
                if run.state() == RunState::Collecting {
                    let joined = program(tx, run.program_id())?;
                    let complete = {
                        let index = locked(&self.runtime.index)?;
                        let submitted = index.submitted.get(&id);
                        joined
                            .members()
                            .keys()
                            .all(|m| submitted.is_some_and(|s| s.contains(m)))
                    };
                    if complete {
                        run.start_computing(now)?;
                        let started = self.now();
                        match self.deps.enclave.compute(id) {
                            Ok(output) => {
                                let mut digests = Vec::new();
                                for recipient in &output.outputs {
                                    digests.extend_from_slice(recipient.digest.as_bytes());
                                }
                                let digest = ResultDigest::from_bytes(sha256(&digests));
                                let events = run.publish(digest, output.simulated, now)?;
                                self.emit(tx, events)?;
                                locked(&self.runtime.outputs)?.insert(id, output);
                                fx.count(
                                    Metric::ReconciliationRuns,
                                    &[("state", RunState::Published.as_str())],
                                );
                            }
                            Err(_) => {
                                run.fail(RunFailure::ComputeFailed, now)?;
                                fx.count(
                                    Metric::ReconciliationRuns,
                                    &[("state", RunState::Failed.as_str())],
                                );
                            }
                        }
                        let elapsed = self.now().millis().saturating_sub(started.millis());
                        fx.observe(
                            Metric::ReconciliationRunDuration,
                            u64::try_from(elapsed).unwrap_or(0),
                        );
                    }
                }
                tx.runs().save(&run, run.version())?;
                Ok(())
            },
            |_| None,
        )
    }
}

/// An alert as its recipient sees it: the counterparty is revealed only once both factors consented (D-10).
fn alert_view(tx: &mut dyn Tx, id: &AlertId) -> Result<AlertView, AppError> {
    let alert = tx.alerts().load(id)?.ok_or(AppError::NotFound)?;
    let delivery = tx.alerts().delivery_status(id)?;
    let mut counterparty = None;
    if let Some(other_id) = alert.counterparty_alert() {
        if let Some(other) = tx.alerts().load(other_id)? {
            let both = alert.consented().contains(alert.recipient())
                && other.consented().contains(other.recipient());
            counterparty = both.then(|| *other.recipient());
        }
    }
    Ok(AlertView {
        id: *id,
        program_id: *alert.program_id(),
        kind: alert.content().kind(),
        content: alert.content().clone(),
        raised_at: alert.raised_at(),
        delivery,
        counterparty,
    })
}
