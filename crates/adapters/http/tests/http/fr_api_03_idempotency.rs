//! FR-API-03 (D-12, D-30, NFR-07): mutating endpoints are idempotent on `Idempotency-Key`; a replay returns
//! the stored status and body with `Idempotent-Replay: true` and runs nothing again.

use crate::common::*;
use factorcheck_domain::registry::RegistryError;
use factorcheck_domain::shared::{LeafIndex, TreeSize};
use factorcheck_ports::Metric;
use serde_json::{json, Value};

fn offer_body(w: &World) -> Value {
    json!({
        "factor": w.factor.id_hex(), "invoice_key": hex(&[0x12; 32]), "face": money("1000"),
        "requested_advance": money("800"), "evidence_ids": [evidence_hex()],
    })
}
fn offers(w: &World) -> String {
    let _ = w;
    format!("/v1/programs/{}/offers", program_hex())
}

#[test]
fn fr_api_03_first_request_runs_and_has_no_replay_header() {
    let w = World::new();
    let r = w.post(&w.factor, &offers(&w), &offer_body(&w), "k1");
    assert_eq!(r.status, 201);
    assert_eq!(r.header("Idempotent-Replay"), None);
    assert_eq!(w.fake.call_count(), 1);
}

#[test]
fn fr_api_03_replay_returns_the_stored_response_with_the_header_and_no_new_effects() {
    let w = World::new();
    let first = w.post(&w.factor, &offers(&w), &offer_body(&w), "k1");
    let second = w.post(&w.factor, &offers(&w), &offer_body(&w), "k1");
    assert_eq!(second.status, first.status);
    assert_eq!(second.body, first.body);
    assert_eq!(second.header("idempotent-replay"), Some("true"));
    assert_eq!(w.fake.call_count(), 1, "the use case must not run again");
}

#[test]
fn fr_api_03_replay_works_with_a_fresh_nonce_and_timestamp() {
    // The request hash covers method, target and body, not the signature headers.
    let w = World::new();
    w.post(&w.factor, &offers(&w), &offer_body(&w), "k1");
    *w.clock.0.lock().expect("clock") += 1_000;
    let again = w.post(&w.factor, &offers(&w), &offer_body(&w), "k1");
    assert_eq!(again.header("idempotent-replay"), Some("true"));
    assert_eq!(w.fake.call_count(), 1);
}

#[test]
fn fr_api_03_replay_is_independent_of_json_whitespace_and_key_order_only_if_bytes_match() {
    // Same bytes replay; different bytes with the same key are a different request (reuse error).
    let w = World::new();
    let body = offer_body(&w);
    w.post(&w.factor, &offers(&w), &body, "k1");
    let reordered = format!(
        "{{\"evidence_ids\":[\"{}\"],\"requested_advance\":{},\"face\":{},\"invoice_key\":\"{}\",\"factor\":\"{}\"}}",
        evidence_hex(),
        money("800"),
        money("1000"),
        hex(&[0x12; 32]),
        w.factor.id_hex()
    );
    let ts = NOW.to_string();
    let req = sign_with(
        &w.factor.key,
        &w.factor.id_hex(),
        "POST",
        &offers(&w),
        reordered.into_bytes(),
        (&ts, &w.fresh_nonce()),
        Some("k1"),
    );
    let r = w.api.handle(req);
    assert_eq!(r.status, 422);
    assert_eq!(error_code(&r), "app.idempotency_key_reuse");
}

#[test]
fn fr_api_03_same_key_different_request_is_422_key_reuse_and_runs_nothing() {
    let w = World::new();
    w.post(&w.factor, &offers(&w), &offer_body(&w), "k1");
    let mut other = offer_body(&w);
    other["requested_advance"] = money("700");
    let r = w.post(&w.factor, &offers(&w), &other, "k1");
    assert_eq!(r.status, 422);
    assert_eq!(error_code(&r), "app.idempotency_key_reuse");
    assert_eq!(r.header("idempotent-replay"), None);
    assert_eq!(w.fake.call_count(), 1);
}

#[test]
fn fr_api_03_same_key_on_another_route_is_key_reuse() {
    let w = World::new();
    w.post(&w.factor, &offers(&w), &offer_body(&w), "k1");
    let r = w.post(
        &w.factor,
        &format!("/v1/purchases/{}/close", purchase_hex()),
        &json!({"reason": "withdrawn"}),
        "k1",
    );
    assert_eq!(r.status, 422);
    assert_eq!(error_code(&r), "app.idempotency_key_reuse");
    assert_eq!(w.fake.call_count(), 1);
}

#[test]
fn fr_api_03_keys_are_scoped_per_participant() {
    let w = World::new();
    let body = json!({"reason": "withdrawn"});
    let target = format!("/v1/purchases/{}/close", purchase_hex());
    let a = w.post(&w.factor, &target, &body, "shared-key");
    let b = w.post(&w.other_factor, &target, &body, "shared-key");
    assert_eq!(a.status, 204);
    assert_eq!(b.status, 204);
    assert_eq!(b.header("idempotent-replay"), None);
    assert_eq!(w.fake.call_count(), 2);
}

#[test]
fn fr_api_03_idempotency_key_becomes_the_command_key() {
    let w = World::new();
    w.post(&w.factor, &offers(&w), &offer_body(&w), "my-key-123");
    match &w.fake.calls()[0] {
        Call::SubmitOffer(c) => assert_eq!(c.idempotency_key, "my-key-123"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn fr_api_03_a_stored_error_is_replayed_without_re_running_d30() {
    // D-30: a rejected duplicate registration replays as the same rejection, no leaf written.
    let w = World::new();
    w.fake.fail_with(
        RegistryError::DuplicateRegistration {
            winning_leaf_index: LeafIndex::new(4),
            tree_size: TreeSize::new(9),
        }
        .into(),
    );
    let target = format!("/v1/purchases/{}/registrations", purchase_hex());
    let body = json!({"tag": {"value": hex(&[0x55; 32]), "epoch": 1}});
    let first = w.post(&w.factor, &target, &body, "k-dup");
    let second = w.post(&w.factor, &target, &body, "k-dup");
    assert_eq!(first.status, 409);
    assert_eq!(second.status, 409);
    assert_eq!(second.body, first.body);
    assert_eq!(second.header("idempotent-replay"), Some("true"));
    assert_eq!(w.fake.call_count(), 1);
}

#[test]
fn fr_api_03_a_204_response_replays_as_204() {
    let w = World::new();
    let target = format!("/v1/purchases/{}/close", purchase_hex());
    let body = json!({"reason": "withdrawn"});
    w.post(&w.factor, &target, &body, "k-c");
    let r = w.post(&w.factor, &target, &body, "k-c");
    assert_eq!(r.status, 204);
    assert!(r.body.is_empty());
    assert_eq!(r.header("idempotent-replay"), Some("true"));
    assert_eq!(w.fake.call_count(), 1);
}

#[test]
fn fr_api_03_bodyless_posts_are_idempotent_too() {
    let w = World::new();
    let target = format!("/v1/evidence/{}/verify", evidence_hex());
    let a = w.call(&w.supplier, "POST", &target, None, Some("k-v"));
    let b = w.call(&w.supplier, "POST", &target, None, Some("k-v"));
    assert_eq!(a.body, b.body);
    assert_eq!(b.header("idempotent-replay"), Some("true"));
    assert_eq!(w.fake.call_count(), 1);
}

#[test]
fn fr_api_03_replay_increments_the_replay_metric() {
    let w = World::new();
    w.post(&w.factor, &offers(&w), &offer_body(&w), "k1");
    assert_eq!(w.metrics.total(Metric::IdempotentReplays), 0);
    w.post(&w.factor, &offers(&w), &offer_body(&w), "k1");
    w.post(&w.factor, &offers(&w), &offer_body(&w), "k1");
    assert_eq!(w.metrics.total(Metric::IdempotentReplays), 2);
}

#[test]
fn fr_api_03_every_post_requires_an_idempotency_key() {
    let w = World::new();
    for target in [
        "/v1/programs".to_string(),
        format!("/v1/programs/{}/evidence", program_hex()),
        format!("/v1/evidence/{}/verify", evidence_hex()),
        offers(&w),
        format!("/v1/purchases/{}/receipts", purchase_hex()),
        format!("/v1/purchases/{}/close", purchase_hex()),
        format!("/v1/purchases/{}/intents", purchase_hex()),
        format!("/v1/purchases/{}/registrations", purchase_hex()),
        format!("/v1/programs/{}/runs", program_hex()),
        format!("/v1/runs/{}/inputs", run_hex()),
        format!("/v1/alerts/{}/consent", alert_hex()),
    ] {
        let r = w.call(&w.supplier, "POST", &target, Some(&json!({})), None);
        assert_eq!(r.status, 400, "{target}");
        assert_eq!(error_code(&r), "app.invalid_request", "{target}");
    }
    assert_eq!(w.fake.call_count(), 0);
}

#[test]
fn fr_api_03_idempotency_key_must_be_1_to_128_printable_ascii() {
    let w = World::new();
    let target = format!("/v1/purchases/{}/close", purchase_hex());
    let body = json!({"reason": "withdrawn"});
    let long = "a".repeat(129);
    for bad in ["", long.as_str(), "has\ttab", "caf\u{e9}"] {
        // A header value with control or non-ASCII bytes still has to be signed over verbatim.
        let ts = NOW.to_string();
        let req = sign_with(
            &w.factor.key,
            &w.factor.id_hex(),
            "POST",
            &target,
            serde_json::to_vec(&body).expect("json"),
            (&ts, &w.fresh_nonce()),
            Some(bad),
        );
        let r = w.api.handle(req);
        assert_eq!(r.status, 400, "{bad:?}");
        assert_eq!(error_code(&r), "app.invalid_request", "{bad:?}");
    }
    let ok = "a".repeat(128);
    for good in ["x", ok.as_str(), "key with spaces ~!"] {
        let r = w.post(&w.factor, &target, &body, good);
        assert_eq!(r.status, 204, "{good:?}");
    }
}

#[test]
fn fr_api_03_get_requests_are_never_replayed() {
    let w = World::new();
    let target = format!("/v1/purchases/{}", purchase_hex());
    w.call(&w.factor, "GET", &target, None, Some("k-get"));
    let r = w.call(&w.factor, "GET", &target, None, Some("k-get"));
    assert_eq!(r.header("idempotent-replay"), None);
    assert_eq!(w.fake.call_count(), 2);
}

#[test]
fn fr_api_03_authentication_failures_are_not_stored() {
    let w = World::new();
    let target = format!("/v1/purchases/{}/close", purchase_hex());
    let body = json!({"reason": "withdrawn"});
    let mut bad = w.signed(&w.factor, "POST", &target, Some(&body), Some("k-a"));
    set_header(&mut bad, "X-FactorCheck-Signature", &hex(&[0u8; 64]));
    assert_eq!(w.api.handle(bad).status, 401);
    let good = w.post(&w.factor, &target, &body, "k-a");
    assert_eq!(good.status, 204);
    assert_eq!(good.header("idempotent-replay"), None);
}

#[test]
fn fr_api_03_a_replay_still_requires_a_valid_signature() {
    let w = World::new();
    let target = format!("/v1/purchases/{}/close", purchase_hex());
    let body = json!({"reason": "withdrawn"});
    w.post(&w.factor, &target, &body, "k-s");
    let mut forged = w.signed(&w.factor, "POST", &target, Some(&body), Some("k-s"));
    set_header(&mut forged, "X-FactorCheck-Signature", &hex(&[1u8; 64]));
    let r = w.api.handle(forged);
    assert_eq!(r.status, 401);
    assert_eq!(r.header("idempotent-replay"), None);
}

#[test]
fn fr_api_03_a_replay_cannot_be_read_by_another_participant() {
    let w = World::new();
    let target = format!("/v1/programs/{}/offers", program_hex());
    w.post(&w.factor, &target, &offer_body(&w), "k1");
    let r = w.post(&w.other_factor, &target, &offer_body(&w), "k1");
    assert_eq!(r.header("idempotent-replay"), None);
    assert_eq!(w.fake.call_count(), 2);
}

#[test]
fn fr_api_03_concurrent_requests_with_one_key_run_the_use_case_exactly_once() {
    // The use case is slow and call-counting, so a check-then-run that is not atomic per key lets every
    // thread past the lookup before any stores (D-s4-l4node-4). Nothing in the fake absorbs duplicates.
    const N: usize = 8;
    let w = World::new();
    w.fake
        .delay_ms
        .store(150, std::sync::atomic::Ordering::SeqCst);
    let body = offer_body(&w);
    let target = offers(&w);
    let barrier = std::sync::Barrier::new(N);
    let responses: Vec<_> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..N)
            .map(|_| {
                s.spawn(|| {
                    barrier.wait();
                    w.post(&w.factor, &target, &body, "same-key")
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("thread"))
            .collect()
    });
    assert_eq!(w.fake.call_count(), 1, "one effect for one idempotency key");
    assert!(responses.iter().all(|r| r.status == 201));
    assert!(responses.iter().all(|r| r.body == responses[0].body));
    let replays = responses
        .iter()
        .filter(|r| r.header("idempotent-replay") == Some("true"))
        .count();
    assert_eq!(replays, N - 1);
}
