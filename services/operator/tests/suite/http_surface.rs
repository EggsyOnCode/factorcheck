//! HTTP surface of the operator (`docs/api.md` section "Operator service", `docs/wire/intent.md` HTTP form,
//! `docs/wire/metrics.md`). The transport is thin: `http::handle` is the testable function behind it.

use crate::common::*;
use factorcheck_operator::http::handle;
use factorcheck_operator::OperatorConfig;
use serde_json::{json, Value};

fn op(max: u32) -> TestOperator {
    let r = rig(71, || OperatorConfig {
        rate_limit_max: max,
        ..config()
    });
    r.operators.into_iter().next().expect("operator")
}

fn evaluate_body(n: u8, nonce_n: u8, blinded: &[u8; 32]) -> Vec<u8> {
    let t = intent(n, 8, T0 + 5 * MINUTE, nonce_n);
    json!({
        "intent": {
            "factor": t.factor.to_hex(),
            "purchase_id": t.purchase_id.to_hex(),
            "expiry": t.expiry.millis(),
            "nonce": t.nonce.to_hex(),
            "signature": t.signature.to_hex(),
        },
        "blinded": hex(blinded),
    })
    .to_string()
    .into_bytes()
}

fn parse(body: &str) -> Value {
    serde_json::from_str(body).expect("json body")
}

#[test]
fn fr_reg_01_http_health_and_share_key_routes() {
    let o = op(1000);
    let health = handle(&o, "GET", "/v1/health", b"");
    assert_eq!(health.status, 200);
    assert_eq!(parse(&health.body), json!({"status": "ok"}));

    let keys = handle(&o, "GET", "/v1/operator/keys/1", b"");
    assert_eq!(keys.status, 200);
    let v = parse(&keys.body);
    assert_eq!(v["operator"], 1);
    assert_eq!(v["epoch"], 1);
    assert_eq!(v["key"].as_str().expect("hex key").len(), 64);

    let unknown = handle(&o, "GET", "/v1/operator/keys/2", b"");
    assert_eq!(unknown.status, 422);
    assert_eq!(parse(&unknown.body)["error"]["code"], "port.unknown_epoch");
}

#[test]
fn fr_reg_05_http_evaluate_returns_hex_evaluation_and_proof() {
    let o = op(1000);
    let (_, blinded) = blind(b"k", &mut DetRng::new(1));
    let r = handle(
        &o,
        "POST",
        "/v1/operator/evaluate",
        &evaluate_body(1, 21, &blinded.0),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    let v = parse(&r.body);
    assert_eq!(v["evaluated"].as_str().expect("evaluated").len(), 64);
    assert_eq!(v["proof"].as_str().expect("proof").len(), 128);
}

#[test]
fn fr_reg_05_http_rejected_intent_is_403_with_the_stable_code() {
    let o = op(1000);
    let (_, blinded) = blind(b"k", &mut DetRng::new(1));
    let mut body: Value = serde_json::from_slice(&evaluate_body(1, 21, &blinded.0)).expect("json");
    body["intent"]["purchase_id"] = json!(purchase(9).to_hex());
    let r = handle(
        &o,
        "POST",
        "/v1/operator/evaluate",
        body.to_string().as_bytes(),
    );
    assert_eq!(r.status, 403);
    assert_eq!(parse(&r.body)["error"]["code"], "port.intent_rejected");
}

#[test]
fn fr_reg_06_http_over_quota_is_429_and_metrics_count_without_inputs() {
    let o = op(1);
    let (_, blinded) = blind(b"secret-invoice-reference", &mut DetRng::new(1));
    let body1 = evaluate_body(1, 21, &blinded.0);
    assert_eq!(
        handle(&o, "POST", "/v1/operator/evaluate", &body1).status,
        200
    );
    let over = handle(
        &o,
        "POST",
        "/v1/operator/evaluate",
        &evaluate_body(1, 22, &blinded.0),
    );
    assert_eq!(over.status, 429);
    assert_eq!(parse(&over.body)["error"]["code"], "port.rate_limited");

    let metrics = handle(&o, "GET", "/metrics", b"");
    assert_eq!(metrics.status, 200);
    let f = factor(1).to_hex();
    assert!(
        metrics.body.contains(&format!(
            "factorcheck_operator_evaluations_total{{factor=\"{f}\"}} 1"
        )),
        "evaluation counter: {}",
        metrics.body
    );
    assert!(
        metrics.body.contains(&format!(
            "factorcheck_operator_rate_limited_total{{factor=\"{f}\"}} 1"
        )),
        "rate-limited counter: {}",
        metrics.body
    );
    // Counts only, never inputs: no blinded element, nonce, purchase id or signature in the exposition.
    for secret in [
        hex(&blinded.0),
        nonce(21).to_hex(),
        purchase(8).to_hex(),
        intent(1, 8, T0 + 5 * MINUTE, 21).signature.to_hex(),
    ] {
        assert!(!metrics.body.contains(&secret), "metrics leak an input");
    }
}

#[test]
fn fr_reg_05_http_evaluate_run_accepts_the_enclave_intent() {
    let o = op(1000);
    let (_, blinded) = blind(b"k", &mut DetRng::new(1));
    let t = enclave_intent(1, 2, T0 + 5 * MINUTE, 1);
    let body = json!({
        "intent": {
            "run_id": t.run_id.to_hex(),
            "declared_invoices": t.declared_invoices,
            "expiry": t.expiry.millis(),
            "nonce": t.nonce.to_hex(),
            "enclave_key": t.enclave_key.to_hex(),
            "attestation": {"kind": "simulated", "document": t.attestation.document.to_hex()},
            "signature": t.signature.to_hex(),
        },
        "blinded": hex(&blinded.0),
    });
    let r = handle(
        &o,
        "POST",
        "/v1/operator/evaluate-run",
        body.to_string().as_bytes(),
    );
    assert_eq!(r.status, 200, "{}", r.body);
    assert_eq!(
        parse(&r.body)["evaluated"]
            .as_str()
            .expect("evaluated")
            .len(),
        64
    );
}

#[test]
fn fr_reg_05_http_malformed_requests_are_400_and_unknown_routes_404() {
    let o = op(1000);
    assert_eq!(
        handle(&o, "POST", "/v1/operator/evaluate", b"not json").status,
        400
    );
    assert_eq!(
        handle(&o, "POST", "/v1/operator/evaluate", b"{}").status,
        400
    );
    assert_eq!(handle(&o, "GET", "/v1/operator/nothing", b"").status, 404);
    assert_eq!(
        handle(&o, "GET", "/v1/operator/keys/not-a-number", b"").status,
        400
    );
}
