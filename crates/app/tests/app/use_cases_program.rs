//! Program setup and participant registration use cases (FR-API-01, NFR-02, NFR-07, NFR-09; D-07, D-49.2,
//! D-49.8, D-49.17). Named after the driving-port surface they exercise.

use super::common::doubles::derive;
use super::common::*;
use factorcheck_app::*;
use factorcheck_domain::program::ProgramError;
use factorcheck_domain::shared::{
    FactorPseudonym, KeyEpoch, ParticipantId, ParticipantRole, ProgramId,
};
use factorcheck_ports::UnitOfWork;

#[test]
fn fr_api_01_register_participant_returns_the_id_derived_from_the_signing_key() {
    let w = World::new();
    let id = w
        .register_self(&w.supplier, None, "again-supplier")
        .expect("id");
    assert_eq!(
        id, w.supplier.id,
        "ParticipantId = SHA-256(domain, participant, 0, key)[..16] (D-49.2)"
    );
    let expected = derive("participant", &[w.supplier.signing_public().as_bytes()], 16);
    assert_eq!(id.as_bytes().as_slice(), expected.as_slice());
}

#[test]
fn fr_api_01_registered_participant_is_stored_with_role_label_and_key() {
    let w = World::new();
    let stored = w
        .store
        .run(|tx| Ok(tx.participants().load(&w.f1.id)?))
        .expect("tx")
        .expect("stored");
    assert_eq!(stored.role(), ParticipantRole::Factor);
    assert_eq!(stored.signing_key(), &w.f1.signing_public());
    assert_eq!(stored.label(), format!("label-{}", w.f1.id.to_hex()));
}

#[test]
fn fr_api_01_register_participant_for_someone_elses_key_is_forbidden() {
    let w = World::new();
    let mut cmd = w.register_cmd(&w.f1, None, "impostor");
    cmd.actor = w.f2.id;
    let result = w.app.register_participant(cmd);
    assert_eq!(
        code(&result),
        "app.forbidden",
        "actor must equal the id derived from signing_key"
    );
}

#[test]
fn fr_api_01_create_program_id_is_derived_from_creator_and_idempotency_key() {
    let w = World::new();
    let expected = derive("program", &[w.supplier.id.as_bytes(), b"boot-program"], 32);
    assert_eq!(w.program.as_bytes().as_slice(), expected.as_slice());
}

#[test]
fn fr_api_01_ids_are_reproducible_across_independent_worlds() {
    let a = World::new();
    let b = World::new();
    assert_eq!(
        a.program, b.program,
        "same commands give the same ids (NFR-02)"
    );
    assert_eq!(a.supplier.id, b.supplier.id);
}

#[test]
fn fr_api_01_create_program_makes_the_creator_the_supplier_member() {
    let w = World::new();
    let program = w
        .store
        .run(|tx| Ok(tx.programs().load(&w.program)?))
        .expect("tx")
        .expect("stored");
    let supplier = program.members().get(&w.supplier.id).expect("member");
    assert_eq!(supplier.role, ParticipantRole::Supplier);
    assert_eq!(program.terms(), &default_terms());
    assert_eq!(program.key_epoch(), KeyEpoch::new(1));
}

#[test]
fn fr_api_01_create_program_by_unknown_actor_is_unauthenticated() {
    let w = World::new();
    let result = w.app.create_program(CreateProgram {
        idempotency_key: "p-unknown".to_string(),
        actor: ParticipantId::from_bytes([0xee; 16]),
        terms: default_terms(),
        key_epoch: KeyEpoch::new(1),
    });
    assert_eq!(code(&result), "app.unauthenticated");
}

#[test]
fn fr_api_01_only_a_supplier_may_create_a_program() {
    let w = World::new();
    let result = w.app.create_program(CreateProgram {
        idempotency_key: "p-factor".to_string(),
        actor: w.f1.id,
        terms: default_terms(),
        key_epoch: KeyEpoch::new(1),
    });
    assert_eq!(code(&result), "app.forbidden");
}

#[test]
fn fr_api_01_factor_joins_with_derived_pseudonym_and_pseudonym_key() {
    let w = World::new();
    let program = w
        .store
        .run(|tx| Ok(tx.programs().load(&w.program)?))
        .expect("tx")
        .expect("stored");
    let member = program.members().get(&w.f1.id).expect("f1 joined");
    assert_eq!(member.role, ParticipantRole::Factor);
    let expected = derive(
        "factor_pseudonym",
        &[w.program.as_bytes(), w.f1.id.as_bytes()],
        16,
    );
    assert_eq!(
        member.pseudonym,
        Some(FactorPseudonym::try_from_slice(&expected).expect("pseudonym")),
        "FactorPseudonym derives from (program, participant), D-49.17"
    );
    assert_eq!(member.pseudonym_key, Some(w.f1.pseudonym_public()));
    assert_ne!(
        member.pseudonym_key,
        Some(w.f1.signing_public()),
        "the pseudonym key is distinct from the request-signing key"
    );
}

#[test]
fn fr_api_01_factor_without_pseudonym_key_cannot_join() {
    let w = World::new();
    let mut cmd = w.register_cmd(&w.f1, Some(w.program), "join-no-key");
    cmd.pseudonym_key = None;
    let result = w.app.register_participant(cmd);
    assert_eq!(
        result,
        Err(AppError::Program(ProgramError::PseudonymRoleMismatch)),
        "a factor joining a program carries its pseudonym key"
    );
}

#[test]
fn fr_api_01_supplier_joining_with_a_pseudonym_key_is_a_mismatch() {
    let w = World::new();
    let mut cmd = w.register_cmd(&w.supplier, Some(w.program), "join-supplier");
    cmd.pseudonym_key = Some(w.f1.pseudonym_public());
    let result = w.app.register_participant(cmd);
    assert_eq!(
        result,
        Err(AppError::Program(ProgramError::PseudonymRoleMismatch))
    );
}

#[test]
fn fr_api_01_joining_twice_is_a_duplicate_member() {
    let w = World::new();
    let result = w.register_self(&w.f1, Some(w.program), "join-again");
    assert_eq!(
        result,
        Err(AppError::Program(ProgramError::DuplicateMember))
    );
}

#[test]
fn fr_api_01_joining_an_unknown_program_is_not_found() {
    let w = World::new();
    let result = w.register_self(
        &w.f1,
        Some(ProgramId::from_bytes([0x42; 32])),
        "join-nowhere",
    );
    assert_eq!(code(&result), "app.not_found");
}

#[test]
fn fr_api_01_idempotent_registration_returns_the_same_id_without_a_second_write() {
    let w = World::new();
    let events_before = w.events().len();
    let first = w.register_self(&w.f1, None, "boot-f1").expect("replay");
    assert_eq!(first, w.f1.id);
    assert_eq!(w.events().len(), events_before, "a replay writes nothing");
}

#[test]
fn nfr_09_alerts_and_status_of_unknown_party_are_unauthenticated() {
    let w = World::new();
    let result = w.app.alerts(ParticipantId::from_bytes([0xdd; 16]));
    assert_eq!(code(&result), "app.unauthenticated");
}
