//! FR-REG-06 (and FR-REG-05) in the composition: the operators decide by program membership, not by whether the
//! program already holds an offer (D-s4-l4wire-7, D-s4-l4tight-2). A member factor gets an intent evaluated in a
//! program that holds no offer yet; a non-member, an unknown program, an expired intent and an over-quota factor
//! are still refused.

use crate::common::*;
use factorcheck_domain::shared::{
    FactorPseudonym, Instant, KeyEpoch, Nonce, ParticipantRole, ProgramId, PurchaseId,
};
use factorcheck_node::{HttpOperator, NodeError};
use factorcheck_ports::{BlindedElement, IntentToken, OprfOperator, PortError, Signer};

fn some_blinded() -> BlindedElement {
    use curve25519_dalek::constants::RISTRETTO_BASEPOINT_COMPRESSED;
    BlindedElement(RISTRETTO_BASEPOINT_COMPRESSED.to_bytes())
}

fn nonce(n: u64) -> Nonce {
    let mut bytes = [0u8; 16];
    bytes[8..].copy_from_slice(&n.to_be_bytes());
    Nonce::from_bytes(bytes)
}

/// An intent the factor's own node signs for `program` (no purchase exists: the operators never look at one).
fn intent_of(fx: &Fixture, who: &Actor, program: &ProgramId, n: u64, ttl_ms: i64) -> IntentToken {
    TestSigner::new(who.id, who.pseudonym_seed)
        .sign_intent(
            program,
            PurchaseId::from_bytes([0x5a; 16]),
            Instant::from_millis(fx.clock.millis() + ttl_ms),
            nonce(n),
        )
        .expect("signed intent")
}

fn insufficient(available: usize) -> NodeError {
    NodeError::InsufficientOperators {
        available,
        required: 2,
    }
}

fn program_of(fx: &Fixture) -> ProgramId {
    ProgramId::from_hex(&fx.program).expect("program")
}

#[test]
fn fr_reg_06_node_a_member_factor_is_evaluated_in_a_program_that_holds_no_offer() {
    let fx = Fixture::world();
    let program = program_of(&fx);
    let token = intent_of(&fx, &fx.f1, &program, 1, 300_000);
    for (i, addr) in fx.node().operator_addrs().into_iter().enumerate() {
        HttpOperator::new(addr)
            .evaluate(
                &intent_of(&fx, &fx.f1, &program, 1_000 + i as u64, 300_000),
                &some_blinded(),
            )
            .expect("operator evaluates for a member of an offerless program");
    }
    let tag = fx
        .node()
        .derive_tag(&token, &invoice_key(), KeyEpoch::new(1))
        .expect("tag before any offer exists");
    assert_eq!(tag.value(), &whole_key_tag(invoice_key().as_bytes()));
}

#[test]
fn fr_reg_06_node_the_second_member_is_evaluated_too_with_no_offer_anywhere() {
    let fx = Fixture::world();
    let program = program_of(&fx);
    let token = intent_of(&fx, &fx.f2, &program, 2, 300_000);
    fx.node()
        .derive_tag(&token, &invoice_key(), KeyEpoch::new(1))
        .expect("every member, not only the first");
}

#[test]
fn fr_reg_06_node_a_registered_participant_who_never_joined_the_program_is_refused() {
    let fx = Fixture::world();
    let program = program_of(&fx);
    let outsider = Actor::new(ParticipantRole::Factor, 9);
    let r = fx.register_participant(&outsider, None);
    assert_eq!(r.status, 201, "{}", r.text());
    let token = intent_of(&fx, &outsider, &program, 3, 300_000);
    for addr in fx.node().operator_addrs() {
        let err = HttpOperator::new(addr)
            .evaluate(&token, &some_blinded())
            .expect_err("not a member");
        assert_eq!(err, PortError::IntentRejected);
    }
    let err = fx
        .node()
        .derive_tag(&token, &invoice_key(), KeyEpoch::new(1))
        .expect_err("no tag for a non-member");
    assert_eq!(err, insufficient(0));
}

#[test]
fn fr_reg_06_node_a_pseudonym_of_an_unknown_program_is_refused() {
    let fx = Fixture::world();
    let other = ProgramId::from_bytes([0x42; 32]);
    let token = intent_of(&fx, &fx.f1, &other, 4, 300_000);
    let err = HttpOperator::new(fx.node().operator_addrs()[0])
        .evaluate(&token, &some_blinded())
        .expect_err("unknown program");
    assert_eq!(err, PortError::IntentRejected);
    let invented = IntentToken {
        factor: FactorPseudonym::from_bytes([0x33; 16]),
        ..intent_of(&fx, &fx.f1, &program_of(&fx), 5, 300_000)
    };
    let err = HttpOperator::new(fx.node().operator_addrs()[1])
        .evaluate(&invented, &some_blinded())
        .expect_err("unknown pseudonym");
    assert_eq!(err, PortError::IntentRejected);
}

#[test]
fn fr_reg_06_node_an_expired_intent_is_refused_in_an_offerless_program() {
    let fx = Fixture::world();
    let program = program_of(&fx);
    let token = intent_of(&fx, &fx.f1, &program, 6, 300_000);
    fx.clock.advance(600_000);
    let err = fx
        .node()
        .derive_tag(&token, &invoice_key(), KeyEpoch::new(1))
        .expect_err("expired");
    assert_eq!(err, insufficient(0));
}

#[test]
fn fr_reg_06_node_a_member_beyond_the_hourly_quota_is_rate_limited_without_an_offer() {
    let fx = Fixture::world();
    let program = program_of(&fx);
    let operator = HttpOperator::new(fx.node().operator_addrs()[0]);
    for n in 0..1000u64 {
        operator
            .evaluate(
                &intent_of(&fx, &fx.f1, &program, 10_000 + n, 300_000),
                &some_blinded(),
            )
            .unwrap_or_else(|e| panic!("evaluation {n} within the quota: {e:?}"));
    }
    let err = operator
        .evaluate(
            &intent_of(&fx, &fx.f1, &program, 20_000, 300_000),
            &some_blinded(),
        )
        .expect_err("1001st evaluation in the hour");
    assert_eq!(err, PortError::RateLimited);
    // The quota is per factor: the other member is not affected.
    operator
        .evaluate(
            &intent_of(&fx, &fx.f2, &program, 20_001, 300_000),
            &some_blinded(),
        )
        .expect("another factor has its own window");
}

#[test]
fn fr_reg_06_node_membership_does_not_widen_what_an_operator_learns_a_forged_signature_is_refused()
{
    let fx = Fixture::world();
    let program = program_of(&fx);
    let mut forged = intent_of(&fx, &fx.f1, &program, 7, 300_000);
    forged.signature = factorcheck_domain::shared::Ed25519Signature::from_bytes([0x11; 64]);
    let err = HttpOperator::new(fx.node().operator_addrs()[0])
        .evaluate(&forged, &some_blinded())
        .expect_err("forged");
    assert_eq!(err, PortError::IntentRejected);
}
