//! FR-REG-05 `[AMENDED D-43]`: the enclave is its own principal. Its intent is signed with the attested
//! enclave key, bound to a run ID; operators verify the attestation document before evaluating.

use crate::common::*;
use factorcheck_domain::shared::{Ed25519PublicKey, Ed25519Signature, Instant};
use factorcheck_ports::{BlindedElement, OprfOperator, PortError};

fn op() -> (TestOperator, TestClock) {
    let r = rig(51, config);
    let clock = r.clock.clone();
    (r.operators.into_iter().next().expect("operator"), clock)
}

fn b(n: u8) -> BlindedElement {
    blind(&[n], &mut DetRng::new(u64::from(n))).1
}

#[test]
fn fr_reg_05_enclave_intent_with_valid_attestation_and_signature_is_evaluated() {
    let (op, _) = op();
    let input = b"invoice-key-run";
    let (client, blinded) = blind(input, &mut DetRng::new(5));
    let out = op
        .evaluate_for_run(&enclave_intent(1, 3, T0 + 5 * MINUTE, 1), &blinded)
        .expect("evaluate");
    verify_against_share_key(&op, input, &client, &out)
        .expect("proof verifies against the share key");
}

#[test]
fn fr_reg_05_enclave_intent_with_an_attestation_that_does_not_verify_is_rejected() {
    let (op, _) = op();
    let mut token = enclave_intent(1, 3, T0 + 5 * MINUTE, 1);
    token.attestation = bad_attestation();
    assert_eq!(
        op.evaluate_for_run(&token, &b(1)),
        Err(PortError::IntentRejected)
    );
}

#[test]
fn fr_reg_05_enclave_key_must_be_the_attested_signing_key() {
    let (op, _) = op();
    // Signed by another key that claims to be the enclave: the attestation does not bind it.
    let other = ed25519_dalek::SigningKey::from_bytes(&[201; 32]);
    let other_pub = Ed25519PublicKey::from_bytes(other.verifying_key().to_bytes());
    let mut token = enclave_intent(1, 3, T0 + 5 * MINUTE, 1);
    token.enclave_key = other_pub;
    token.signature = sign_with_domain(
        &other,
        factorcheck_domain::shared::ENCLAVE_INTENT_SIGNATURE_DOMAIN,
        &enclave_body(&token.run_id, 3, T0 + 5 * MINUTE, &token.nonce, &other_pub),
    );
    assert_eq!(
        op.evaluate_for_run(&token, &b(1)),
        Err(PortError::IntentRejected)
    );
}

#[test]
fn fr_reg_05_every_enclave_signed_field_is_bound_by_the_signature() {
    let (op, _) = op();
    let base = enclave_intent(1, 3, T0 + 5 * MINUTE, 1);

    let mut t = base.clone();
    t.run_id = run_id(2);
    assert_eq!(
        op.evaluate_for_run(&t, &b(1)),
        Err(PortError::IntentRejected),
        "run id"
    );

    let mut t = base.clone();
    t.declared_invoices = 1000;
    assert_eq!(
        op.evaluate_for_run(&t, &b(1)),
        Err(PortError::IntentRejected),
        "declared invoices"
    );

    let mut t = base.clone();
    t.expiry = Instant::from_millis(T0 + 6 * MINUTE);
    assert_eq!(
        op.evaluate_for_run(&t, &b(1)),
        Err(PortError::IntentRejected),
        "expiry"
    );

    let mut t = base.clone();
    t.nonce = nonce(2);
    assert_eq!(
        op.evaluate_for_run(&t, &b(1)),
        Err(PortError::IntentRejected),
        "nonce"
    );

    let mut t = base;
    let mut sig = *t.signature.as_bytes();
    sig[0] ^= 1;
    t.signature = Ed25519Signature::from_bytes(sig);
    assert_eq!(
        op.evaluate_for_run(&t, &b(1)),
        Err(PortError::IntentRejected),
        "signature"
    );
}

#[test]
fn fr_reg_05_enclave_signature_must_use_the_enclave_intent_domain() {
    let (op, _) = op();
    let mut token = enclave_intent(1, 3, T0 + 5 * MINUTE, 1);
    token.signature = sign_with_domain(
        &enclave_key(),
        factorcheck_domain::shared::INTENT_SIGNATURE_DOMAIN,
        &enclave_body(
            &token.run_id,
            3,
            T0 + 5 * MINUTE,
            &token.nonce,
            &token.enclave_key,
        ),
    );
    assert_eq!(
        op.evaluate_for_run(&token, &b(1)),
        Err(PortError::IntentRejected)
    );
}

#[test]
fn fr_reg_05_enclave_intent_expiry_rules_match_factor_intents() {
    let (op, _) = op();
    assert_eq!(
        op.evaluate_for_run(&enclave_intent(1, 3, T0 - 1, 1), &b(1)),
        Err(PortError::IntentRejected)
    );
    assert!(op
        .evaluate_for_run(&enclave_intent(1, 3, T0 + 10 * MINUTE, 2), &b(2))
        .is_ok());
    assert_eq!(
        op.evaluate_for_run(&enclave_intent(1, 3, T0 + 10 * MINUTE + 1, 3), &b(3)),
        Err(PortError::IntentRejected)
    );
}

#[test]
fn fr_reg_05_enclave_intent_replay_is_idempotent_and_a_second_element_is_a_new_counted_unit() {
    // D-s4-l4e-5 (amends the rule "nonce reuse with another element is rejected", which held for one element per
    // run intent only): one run intent authorizes one evaluation per distinct invoice key, up to the declared
    // count. The factor principal keeps one nonce, one element (fr_reg_06_run_elements).
    let (op, _) = op();
    let token = enclave_intent(1, 3, T0 + 5 * MINUTE, 1);
    let first = op.evaluate_for_run(&token, &b(1)).expect("first");
    assert_eq!(op.evaluate_for_run(&token, &b(1)).expect("replay"), first);
    op.evaluate_for_run(&token, &b(2))
        .expect("a second element");
    assert_eq!(op.run_usage(&run_id(1)), 2);
}

#[test]
fn fr_reg_05_a_factor_intent_does_not_open_the_run_path_and_vice_versa() {
    // The two principals sign under different domains, so neither token validates as the other.
    let (op, _) = op();
    let factor_token = intent(1, 1, T0 + MINUTE, 1);
    let mut as_run = enclave_intent(1, 3, T0 + 5 * MINUTE, 1);
    as_run.signature = factor_token.signature;
    assert_eq!(
        op.evaluate_for_run(&as_run, &b(1)),
        Err(PortError::IntentRejected)
    );
}
