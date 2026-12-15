//! Program setup and participant registration (FR-API-01, NFR-07, NFR-09; D-07, D-49.2, D-49.17).

use crate::app::App;
use crate::codec::request_hash;
use crate::commands::{CreateProgram, RegisterParticipant};
use crate::core::{program, require_role, Spec};
use crate::hashing::derive;
use factorcheck_domain::participants::Participant;
use factorcheck_domain::program::Program;
use factorcheck_domain::shared::{FactorPseudonym, ParticipantId, ParticipantRole, ProgramId};
use factorcheck_ports::{AppError, UnitOfWork};

impl<U: UnitOfWork> App<U> {
    pub(crate) fn create_program_uc(&self, cmd: CreateProgram) -> Result<ProgramId, AppError> {
        let spec = Spec {
            event: "factorcheck.create_program",
            request_id: Some(&cmd.idempotency_key),
            program: None,
            batch: false,
        };
        let hash = request_hash("create_program", &cmd);
        self.command(
            &spec,
            &cmd.actor,
            &cmd.idempotency_key,
            hash,
            |tx, fx, _now| {
                require_role(tx, &cmd.actor, ParticipantRole::Supplier)?;
                let id = ProgramId::from_bytes(derive::<32>(
                    "program",
                    &[cmd.actor.as_bytes(), cmd.idempotency_key.as_bytes()],
                ));
                fx.field("program_id", id.to_hex());
                let created = Program::create(id, cmd.actor, cmd.terms.clone(), cmd.key_epoch);
                tx.programs().save(&created, 0)?;
                fx.programs.push(id);
                Ok(Ok(id))
            },
        )
    }

    pub(crate) fn register_participant_uc(
        &self,
        cmd: RegisterParticipant,
    ) -> Result<ParticipantId, AppError> {
        let spec = Spec {
            event: "factorcheck.register_participant",
            request_id: Some(&cmd.idempotency_key),
            program: None,
            batch: false,
        };
        let hash = request_hash("register_participant", &cmd);
        self.command(
            &spec,
            &cmd.actor,
            &cmd.idempotency_key,
            hash,
            |tx, fx, _now| {
                let id = ParticipantId::from_bytes(derive::<16>(
                    "participant",
                    &[cmd.signing_key.as_bytes()],
                ));
                if id != cmd.actor {
                    return Err(AppError::Forbidden);
                }
                if tx.participants().load(&id)?.is_none() {
                    let created = Participant::register(
                        id,
                        cmd.role,
                        &cmd.label,
                        cmd.signing_key,
                        cmd.anchor_address,
                    )?;
                    tx.participants().save(&created, 0)?;
                }
                if let Some(program_id) = cmd.program_id {
                    fx.field("program_id", program_id.to_hex());
                    let mut joined = program(tx, &program_id)?;
                    let pseudonym = (cmd.role == ParticipantRole::Factor).then(|| {
                        FactorPseudonym::from_bytes(derive::<16>(
                            "factor_pseudonym",
                            &[program_id.as_bytes(), id.as_bytes()],
                        ))
                    });
                    joined.add_member(id, cmd.role, pseudonym, cmd.pseudonym_key)?;
                    tx.programs().save(&joined, joined.version())?;
                }
                fx.field("aggregate_id", id.to_hex());
                Ok(Ok(id))
            },
        )
    }
}
