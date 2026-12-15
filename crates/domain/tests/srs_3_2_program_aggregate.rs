//! SRS 3.2 Program aggregate (terms, participants, normalization profile versions, key epoch; D-06, D-49.17,
//! FR-INV-02).
//!
//! Provisional (D-s2-l2a-5): `create` makes the supplier the first member (role Supplier, no pseudonym);
//! `add_member` for a Factor needs both a pseudonym and a pseudonym key, any other role needs neither
//! (`PseudonymRoleMismatch` otherwise); a second add of the same participant is `DuplicateMember`; a failed
//! call changes nothing; `pin_profile` records the version per customer, a later pin replaces it.

use factorcheck_domain::program::{Member, Program, ProgramError};
use factorcheck_domain::shared::{
    BasisPoints, CustomerId, CustomerKind, Ed25519PublicKey, EvidenceGrade, FactorPseudonym,
    FreshnessLimit, InvoiceStatus, KeyEpoch, Money, ParticipantId, ParticipantRole, ProgramId,
    ProgramTerms,
};

fn terms() -> ProgramTerms {
    ProgramTerms::new(
        vec![InvoiceStatus::Approved],
        EvidenceGrade::A,
        BasisPoints::new(8000).expect("bp"),
        BasisPoints::new(2500).expect("bp"),
        5,
        FreshnessLimit::from_secs(86_400).expect("fresh"),
        Money::usd(0).expect("money"),
    )
    .expect("terms")
}
fn pid(n: u8) -> ParticipantId {
    ParticipantId::from_bytes([n; 16])
}
fn program() -> Program {
    Program::create(
        ProgramId::from_bytes([1; 32]),
        pid(10),
        terms(),
        KeyEpoch::new(1),
    )
}
fn cust(digits: &str) -> CustomerId {
    CustomerId::new(CustomerKind::Ein, digits).expect("customer")
}

#[test]
fn srs_3_2_program_create_holds_terms_epoch_and_the_supplier_as_first_member() {
    let p = program();
    assert_eq!(p.id(), &ProgramId::from_bytes([1; 32]));
    assert_eq!(p.terms(), &terms());
    assert_eq!(p.key_epoch(), KeyEpoch::new(1));
    assert_eq!(p.version(), 0);
    assert!(p.profile_versions().is_empty());
    assert_eq!(p.members().len(), 1);
    assert_eq!(
        p.members().get(&pid(10)),
        Some(&Member {
            role: ParticipantRole::Supplier,
            pseudonym: None,
            pseudonym_key: None,
        })
    );
}

#[test]
fn srs_3_2_program_add_factor_with_pseudonym_and_key() {
    let mut p = program();
    let ps = FactorPseudonym::from_bytes([6; 16]);
    let key = Ed25519PublicKey::from_bytes([7; 32]);
    p.add_member(pid(20), ParticipantRole::Factor, Some(ps), Some(key))
        .expect("factor");
    assert_eq!(
        p.members().get(&pid(20)),
        Some(&Member {
            role: ParticipantRole::Factor,
            pseudonym: Some(ps),
            pseudonym_key: Some(key),
        })
    );
    assert_eq!(p.members().len(), 2);
}

#[test]
fn srs_3_2_program_add_non_factor_members_without_pseudonym() {
    let mut p = program();
    for (n, role) in [
        (21, ParticipantRole::Customer),
        (22, ParticipantRole::Operator),
        (23, ParticipantRole::Supplier),
    ] {
        p.add_member(pid(n), role, None, None).expect("member");
        assert_eq!(p.members().get(&pid(n)).map(|m| m.role), Some(role));
    }
    assert_eq!(p.members().len(), 4);
}

#[test]
fn srs_3_2_program_pseudonym_must_match_role() {
    let ps = FactorPseudonym::from_bytes([6; 16]);
    let key = Ed25519PublicKey::from_bytes([7; 32]);
    let bad: [(
        ParticipantRole,
        Option<FactorPseudonym>,
        Option<Ed25519PublicKey>,
    ); 6] = [
        (ParticipantRole::Factor, None, None),
        (ParticipantRole::Factor, Some(ps), None),
        (ParticipantRole::Factor, None, Some(key)),
        (ParticipantRole::Customer, Some(ps), Some(key)),
        (ParticipantRole::Operator, Some(ps), None),
        (ParticipantRole::Supplier, None, Some(key)),
    ];
    for (role, pseudonym, pseudonym_key) in bad {
        let mut p = program();
        let before = p.clone();
        let err = p
            .add_member(pid(30), role, pseudonym, pseudonym_key)
            .expect_err("mismatch");
        assert_eq!(err, ProgramError::PseudonymRoleMismatch, "{role:?}");
        assert_eq!(err.code(), "program.pseudonym_role_mismatch");
        assert_eq!(p, before, "failed add must change nothing");
    }
}

#[test]
fn srs_3_2_program_duplicate_member_is_rejected_and_changes_nothing() {
    let mut p = program();
    let before = p.clone();
    let err = p
        .add_member(pid(10), ParticipantRole::Customer, None, None)
        .expect_err("duplicate");
    assert_eq!(err, ProgramError::DuplicateMember);
    assert_eq!(err.code(), "program.duplicate_member");
    assert_eq!(p, before);
    assert_eq!(
        p.members().get(&pid(10)).map(|m| m.role),
        Some(ParticipantRole::Supplier)
    );
}

#[test]
fn srs_3_2_program_members_iterate_in_participant_order() {
    let mut p = program();
    for n in [50u8, 5, 30] {
        p.add_member(pid(n), ParticipantRole::Customer, None, None)
            .expect("member");
    }
    let ids: Vec<u8> = p.members().keys().map(|k| k.as_bytes()[0]).collect();
    assert_eq!(ids, vec![5, 10, 30, 50]);
}

#[test]
fn fr_inv_02_program_pin_profile_records_version_per_customer() {
    let mut p = program();
    p.pin_profile(cust("111111111"), 1).expect("pin");
    p.pin_profile(cust("222222222"), 3).expect("pin");
    assert_eq!(p.profile_versions().get(&cust("111111111")), Some(&1));
    assert_eq!(p.profile_versions().get(&cust("222222222")), Some(&3));
    assert_eq!(p.profile_versions().len(), 2);
}

#[test]
fn fr_inv_02_program_pin_profile_replaces_an_earlier_pin_for_the_same_customer() {
    let mut p = program();
    p.pin_profile(cust("111111111"), 1).expect("pin");
    p.pin_profile(cust("111111111"), 2).expect("repin");
    assert_eq!(p.profile_versions().get(&cust("111111111")), Some(&2));
    assert_eq!(p.profile_versions().len(), 1);
}
