//! FR-REG-05 (D-07, D-49.11): commit before query. An operator evaluates only against a valid signed
//! registration intent, expiry at most 10 minutes out, fresh nonce.

use crate::common::*;
use factorcheck_domain::shared::{
    Ed25519Signature, Instant, Nonce, ENCLAVE_INTENT_SIGNATURE_DOMAIN, INTENT_SIGNATURE_DOMAIN,
    LEAF_SIGNATURE_DOMAIN, MAX_INTENT_LIFETIME_SECS,
};
use factorcheck_ports::{BlindedElement, OprfOperator, PortError};

fn one_operator(cfg: factorcheck_operator::OperatorConfig) -> (TestOperator, TestClock) {
    let r = rig(31, || cfg.clone());
    let clock = r.clock.clone();
    (r.operators.into_iter().next().expect("operator 1"), clock)
}

fn blinded(input: &[u8]) -> (factorcheck_voprf_threshold::Client, BlindedElement) {
    blind(input, &mut DetRng::new(77))
}

#[test]
fn fr_reg_05_wire_constants_match_the_frozen_wire_document() {
    assert_eq!(INTENT_SIGNATURE_DOMAIN, "factorcheck/intent/v1");
    assert_eq!(
        ENCLAVE_INTENT_SIGNATURE_DOMAIN,
        "factorcheck/intent-enclave/v1"
    );
    assert_eq!(MAX_INTENT_LIFETIME_SECS, 600);
}

#[test]
fn fr_reg_05_default_config_matches_config_keys() {
    let c = config();
    assert_eq!(c.rate_limit_max, 1000);
    assert_eq!(c.rate_limit_window_secs, 3600);
    assert_eq!(c.intent_expiry_secs, 600);
    assert_eq!(c.program, program());
}

#[test]
fn fr_reg_05_valid_signed_intent_is_evaluated_and_the_proof_verifies_against_the_share_key() {
    let (op, _) = one_operator(config());
    let input = b"invoice-key-1";
    let (client, b) = blinded(input);
    let out = op
        .evaluate(&intent(1, 1, T0 + 5 * MINUTE, 1), &b)
        .expect("evaluate");
    verify_against_share_key(&op, input, &client, &out)
        .expect("DLEQ proof verifies against the share public key");
}

#[test]
fn fr_reg_05_a_bad_signature_is_rejected_with_intent_rejected() {
    let (op, _) = one_operator(config());
    let (_, b) = blinded(b"k");
    let mut token = intent(1, 1, T0 + MINUTE, 1);
    let mut sig = *token.signature.as_bytes();
    sig[10] ^= 0x01;
    token.signature = Ed25519Signature::from_bytes(sig);
    let err = op.evaluate(&token, &b).expect_err("rejected");
    assert_eq!(err, PortError::IntentRejected);
    assert_eq!(err.code(), "port.intent_rejected");
}

#[test]
fn fr_reg_05_every_signed_field_is_bound_by_the_signature() {
    let (op, _) = one_operator(config());
    let (_, b) = blinded(b"k");
    let base = intent(1, 1, T0 + MINUTE, 1);

    let mut t = base;
    t.purchase_id = purchase(2);
    assert_eq!(
        op.evaluate(&t, &b),
        Err(PortError::IntentRejected),
        "purchase id"
    );

    let mut t = base;
    t.expiry = Instant::from_millis(T0 + 2 * MINUTE);
    assert_eq!(
        op.evaluate(&t, &b),
        Err(PortError::IntentRejected),
        "expiry"
    );

    let mut t = base;
    t.nonce = nonce(2);
    assert_eq!(op.evaluate(&t, &b), Err(PortError::IntentRejected), "nonce");

    // Factor 2's identity with factor 1's signature.
    let mut t = base;
    t.factor = factor(2);
    assert_eq!(
        op.evaluate(&t, &b),
        Err(PortError::IntentRejected),
        "factor"
    );
}

#[test]
fn fr_reg_05_signature_must_use_the_intent_domain_prefix() {
    let (op, _) = one_operator(config());
    let (_, b) = blinded(b"k");
    let (f, p, n) = (factor(1), purchase(1), nonce(1));
    let body = intent_body(&f, &p, T0 + MINUTE, &n);
    for (name, signature) in [
        ("no prefix", sign_with_domain(&factor_key(1), "", &body)),
        (
            "leaf prefix",
            sign_with_domain(&factor_key(1), LEAF_SIGNATURE_DOMAIN, &body),
        ),
        (
            "enclave prefix",
            sign_with_domain(&factor_key(1), ENCLAVE_INTENT_SIGNATURE_DOMAIN, &body),
        ),
    ] {
        let token = factorcheck_ports::IntentToken {
            factor: f,
            purchase_id: p,
            expiry: Instant::from_millis(T0 + MINUTE),
            nonce: n,
            signature,
        };
        assert_eq!(
            op.evaluate(&token, &b),
            Err(PortError::IntentRejected),
            "{name}"
        );
    }
}

#[test]
fn fr_reg_05_unknown_factor_or_a_signature_by_another_factors_key_is_rejected() {
    let (op, _) = one_operator(config());
    let (_, b) = blinded(b"k");
    // Factor 9 has no registered pseudonym key.
    assert_eq!(
        op.evaluate(&intent(9, 1, T0 + MINUTE, 1), &b),
        Err(PortError::IntentRejected)
    );
    // Factor 1's claim signed with factor 2's key.
    let (f, p, n) = (factor(1), purchase(1), nonce(1));
    let sig = sign_with_domain(
        &factor_key(2),
        INTENT_SIGNATURE_DOMAIN,
        &intent_body(&f, &p, T0 + MINUTE, &n),
    );
    let token = factorcheck_ports::IntentToken {
        factor: f,
        purchase_id: p,
        expiry: Instant::from_millis(T0 + MINUTE),
        nonce: n,
        signature: sig,
    };
    assert_eq!(op.evaluate(&token, &b), Err(PortError::IntentRejected));
}

#[test]
fn fr_reg_05_expired_intent_is_rejected_and_the_future_expiry_just_after_now_is_accepted() {
    let (op, clock) = one_operator(config());
    let (_, b) = blinded(b"k");
    assert_eq!(
        op.evaluate(&intent(1, 1, T0 - 1, 1), &b),
        Err(PortError::IntentRejected),
        "in the past"
    );
    assert!(
        op.evaluate(&intent(1, 1, T0 + 1, 2), &b).is_ok(),
        "one millisecond ahead"
    );
    // An intent valid at issue time expires as the clock moves.
    let later = intent(1, 2, T0 + 2 * MINUTE, 3);
    clock.set(T0 + 3 * MINUTE);
    assert_eq!(
        op.evaluate(&later, &b),
        Err(PortError::IntentRejected),
        "clock passed the expiry"
    );
}

#[test]
fn fr_reg_05_expiry_is_at_most_ten_minutes_after_receipt() {
    let (op, _) = one_operator(config());
    let (_, b) = blinded(b"k");
    assert!(
        op.evaluate(&intent(1, 1, T0 + 10 * MINUTE, 1), &b).is_ok(),
        "exactly 10 minutes"
    );
    assert_eq!(
        op.evaluate(&intent(1, 1, T0 + 10 * MINUTE + 1, 2), &b),
        Err(PortError::IntentRejected),
        "10 minutes and 1 ms"
    );
    assert_eq!(
        op.evaluate(&intent(1, 1, T0 + 24 * HOUR, 3), &b),
        Err(PortError::IntentRejected),
        "a day"
    );
}

#[test]
fn fr_reg_05_configured_intent_expiry_secs_tightens_the_limit() {
    let mut cfg = config();
    cfg.intent_expiry_secs = 60;
    let (op, _) = one_operator(cfg);
    let (_, b) = blinded(b"k");
    assert!(op.evaluate(&intent(1, 1, T0 + MINUTE, 1), &b).is_ok());
    assert_eq!(
        op.evaluate(&intent(1, 1, T0 + MINUTE + 1, 2), &b),
        Err(PortError::IntentRejected)
    );
}

#[test]
fn fr_reg_05_replay_with_the_same_blinded_element_returns_the_same_evaluation() {
    let (op, _) = one_operator(config());
    let (_, b) = blinded(b"k");
    let token = intent(1, 1, T0 + MINUTE, 1);
    let first = op.evaluate(&token, &b).expect("first");
    let second = op.evaluate(&token, &b).expect("replay of the same request");
    assert_eq!(first, second, "same evaluation and proof");
}

#[test]
fn fr_reg_05_same_nonce_with_a_different_blinded_element_is_rejected() {
    let (op, _) = one_operator(config());
    let (_, b1) = blinded(b"k1");
    let (_, b2) = blinded(b"k2");
    let token = intent(1, 1, T0 + MINUTE, 1);
    op.evaluate(&token, &b1).expect("first");
    assert_eq!(op.evaluate(&token, &b2), Err(PortError::IntentRejected));
}

#[test]
fn fr_reg_05_nonces_are_remembered_per_factor() {
    let (op, _) = one_operator(config());
    let (_, b1) = blinded(b"k1");
    let (_, b2) = blinded(b"k2");
    op.evaluate(&intent(1, 1, T0 + MINUTE, 5), &b1)
        .expect("factor 1");
    op.evaluate(&intent(2, 1, T0 + MINUTE, 5), &b2)
        .expect("factor 2 may use the same nonce value");
}

#[test]
fn fr_reg_05_a_rejected_intent_triggers_no_evaluation_and_no_count() {
    let (op, _) = one_operator(config());
    let (_, b) = blinded(b"k");
    let mut token = intent(1, 1, T0 + MINUTE, 1);
    token.nonce = Nonce::from_bytes([0; 16]);
    assert!(op.evaluate(&token, &b).is_err());
    assert_eq!(op.usage(&factor(1)), 0);
}

#[test]
fn fr_reg_05_malformed_blinded_element_is_an_invalid_argument() {
    let (op, _) = one_operator(config());
    let err = op
        .evaluate(&intent(1, 1, T0 + MINUTE, 1), &BlindedElement([0xff; 32]))
        .expect_err("bad point");
    assert_eq!(err, PortError::InvalidArgument);
}
