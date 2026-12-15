//! FR-REG-05 in the composition: the operators evaluate only against a valid signed registration intent, and the
//! intent flows app (Signer port) to client to operator over real HTTP.

use crate::common::*;
use factorcheck_domain::shared::{Ed25519Signature, Instant, KeyEpoch};
use factorcheck_node::{HttpOperator, NodeError};
use factorcheck_ports::{BlindedElement, IntentToken, OprfOperator, PortError};

fn insufficient(available: usize) -> NodeError {
    NodeError::InsufficientOperators {
        available,
        required: 2,
    }
}

fn some_blinded() -> BlindedElement {
    // The ristretto255 basepoint is a valid compressed element; the operator must still refuse it without an intent.
    use curve25519_dalek::constants::RISTRETTO_BASEPOINT_COMPRESSED;
    BlindedElement(RISTRETTO_BASEPOINT_COMPRESSED.to_bytes())
}

#[test]
fn fr_reg_05_node_a_valid_intent_from_the_app_is_accepted_by_every_operator() {
    let fx = Fixture::world();
    let p = fx.offered(&fx.f1);
    let (r, token) = fx.open_intent(&fx.f1, &p);
    assert_eq!(r.status, 201, "{}", r.text());
    let token = token.expect("token");
    // The token was signed through the Signer port under the factor's pseudonym key: the operators accept it.
    for addr in fx.node().operator_addrs() {
        let (_evaluated, _proof) = HttpOperator::new(addr)
            .evaluate(&token, &some_blinded())
            .expect("operator evaluates against the app's intent");
    }
}

#[test]
fn fr_reg_05_node_operators_refuse_an_intent_with_a_forged_signature() {
    let fx = Fixture::world();
    let p = fx.offered(&fx.f1);
    let (_r, token) = fx.open_intent(&fx.f1, &p);
    let mut forged = token.expect("token");
    forged.signature = Ed25519Signature::from_bytes([0x11; 64]);
    for addr in fx.node().operator_addrs() {
        let err = HttpOperator::new(addr)
            .evaluate(&forged, &some_blinded())
            .expect_err("forged");
        assert_eq!(err, PortError::IntentRejected);
    }
    let err = fx
        .node()
        .derive_tag(&forged, &invoice_key(), KeyEpoch::new(1))
        .expect_err("no tag from a forged intent");
    assert_eq!(err, insufficient(0));
}

#[test]
fn fr_reg_05_node_operators_refuse_an_intent_for_another_purchase_than_the_one_signed() {
    let fx = Fixture::world();
    let p = fx.offered(&fx.f1);
    let (_r, token) = fx.open_intent(&fx.f1, &p);
    let token = token.expect("token");
    let swapped = IntentToken {
        purchase_id: factorcheck_domain::shared::PurchaseId::from_bytes([0x77; 16]),
        ..token
    };
    let err = fx
        .node()
        .derive_tag(&swapped, &invoice_key(), KeyEpoch::new(1))
        .expect_err("the signature covers the purchase id");
    assert_eq!(err, insufficient(0));
}

#[test]
fn fr_reg_05_node_operators_refuse_an_unknown_factor_pseudonym() {
    let fx = Fixture::world();
    let p = fx.offered(&fx.f1);
    let (_r, token) = fx.open_intent(&fx.f1, &p);
    let token = token.expect("token");
    let stranger = IntentToken {
        factor: factorcheck_domain::shared::FactorPseudonym::from_bytes([0x33; 16]),
        ..token
    };
    let err = HttpOperator::new(fx.node().operator_addrs()[0])
        .evaluate(&stranger, &some_blinded())
        .expect_err("unknown pseudonym");
    assert_eq!(err, PortError::IntentRejected);
}

#[test]
fn fr_reg_05_node_an_expired_intent_is_refused_by_every_operator() {
    let fx = Fixture::world();
    let p = fx.offered(&fx.f1);
    let (_r, token) = fx.open_intent(&fx.f1, &p);
    let token = token.expect("token");
    assert!(token.expiry > Instant::from_millis(fx.clock.millis()));
    // Move the injected clock past the intent's expiry: the operators read the same clock.
    fx.clock.advance(600_000);
    let err = fx
        .node()
        .derive_tag(&token, &invoice_key(), KeyEpoch::new(1))
        .expect_err("expired");
    assert_eq!(err, insufficient(0));
}

#[test]
fn fr_reg_05_node_an_intent_cannot_be_replayed_with_another_blinded_element() {
    let fx = Fixture::world();
    let p = fx.offered(&fx.f1);
    let (_r, token) = fx.open_intent(&fx.f1, &p);
    let token = token.expect("token");
    let first = fx
        .node()
        .derive_tag(&token, &invoice_key(), KeyEpoch::new(1))
        .expect("first use");
    assert_eq!(first.value(), &whole_key_tag(invoice_key().as_bytes()));
    // Same intent, fresh blinding: the operators' replay cache refuses it.
    let err = fx
        .node()
        .derive_tag(&token, &invoice_key(), KeyEpoch::new(1))
        .expect_err("nonce already used");
    assert_eq!(err, insufficient(0));
}

#[test]
fn fr_reg_05_node_the_intent_endpoint_is_owner_only_and_needs_a_verified_purchase() {
    let fx = Fixture::world();
    let p = fx.offered(&fx.f1);
    let (foreign, _) = fx.open_intent(&fx.f2, &p);
    assert_eq!(foreign.status, 403, "{}", foreign.text());
    // An expiry beyond ten minutes is refused by the application before anything is signed (FR-REG-05).
    let too_long = fx.post(
        &fx.f1,
        &format!("/v1/purchases/{p}/intents"),
        &serde_json::json!({
            "expiry": Instant::from_millis(fx.clock.millis() + 700_000),
            "nonce": factorcheck_domain::shared::Nonce::from_bytes([0x66; 16]),
        }),
        "long-intent",
    );
    assert_eq!(too_long.status, 400, "{}", too_long.text());
}

#[test]
fn fr_reg_05_node_operators_never_evaluate_without_an_intent_over_raw_http() {
    let fx = Fixture::start();
    for addr in fx.node().operator_addrs() {
        let body =
            serde_json::to_vec(&serde_json::json!({"blinded": hex(&[0x01; 32])})).expect("json");
        let r = http(addr, "POST", "/v1/operator/evaluate", &[], &body);
        assert!(
            r.status == 400 || r.status == 403,
            "{}: {}",
            r.status,
            r.text()
        );
        assert!(!r.text().contains("evaluated"), "{}", r.text());
    }
}
