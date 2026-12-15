//! NFR-09 (D-12, D-31; `docs/api.md` section 2): per-participant ed25519 request signatures with the
//! `X-FactorCheck-*` headers, a plus or minus 5 minute window, a nonce that cannot repeat, and a factor that
//! acts only on its own purchases (403).

use crate::common::*;
use factorcheck_domain::shared::{ParticipantId, PurchaseId};
use factorcheck_http::{request_signing_message, HttpRequest};
use factorcheck_ports::AppError;
use serde_json::json;

fn status_target() -> String {
    format!("/v1/purchases/{}", purchase_hex())
}

fn assert_unauthenticated(r: &factorcheck_http::HttpResponse, why: &str) {
    assert_eq!(
        r.status,
        401,
        "{why}: {:?}",
        String::from_utf8_lossy(&r.body)
    );
    assert_eq!(error_code(r), "app.unauthenticated", "{why}");
}

#[test]
fn nfr_09_signing_message_is_the_documented_bytes() {
    let m = request_signing_message(
        "POST",
        "/v1/programs?x=1",
        b"{\"a\":1}",
        "1760000000000",
        "00000000000000000000000000000001",
        Some("key-1"),
    );
    let expected = format!(
        "factorcheck/request/v1\nPOST\n/v1/programs?x=1\n{}\n1760000000000\n00000000000000000000000000000001\nkey-1",
        sha256_hex(b"{\"a\":1}")
    );
    assert_eq!(String::from_utf8(m).expect("ascii"), expected);
}

#[test]
fn nfr_09_signing_message_for_an_empty_body_and_absent_key() {
    let m = request_signing_message("GET", "/v1/alerts", b"", "5", "ab", None);
    let expected = format!(
        "factorcheck/request/v1\nGET\n/v1/alerts\n{}\n5\nab\n",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(String::from_utf8(m).expect("ascii"), expected);
}

#[test]
fn nfr_09_a_correctly_signed_request_is_accepted_and_actor_is_the_header_participant() {
    let w = World::new();
    let r = w.get(&w.factor, &status_target());
    assert_eq!(r.status, 200);
    assert_eq!(
        w.fake.calls(),
        vec![Call::Status(
            PurchaseId::from_bytes([0x33; 16]),
            w.factor.id
        )]
    );
}

#[test]
fn nfr_09_each_required_header_missing_is_401() {
    for header in [
        "X-FactorCheck-Participant",
        "X-FactorCheck-Timestamp",
        "X-FactorCheck-Nonce",
        "X-FactorCheck-Signature",
    ] {
        let w = World::new();
        let mut req = w.signed(&w.factor, "GET", &status_target(), None, None);
        remove_header(&mut req, header);
        assert_unauthenticated(&w.api.handle(req), header);
        assert_eq!(w.fake.call_count(), 0, "{header}");
    }
}

#[test]
fn nfr_09_header_names_are_case_insensitive() {
    let w = World::new();
    let mut req = w.signed(&w.factor, "GET", &status_target(), None, None);
    for (n, _) in req.headers.iter_mut() {
        *n = n.to_ascii_lowercase();
    }
    assert_eq!(w.api.handle(req).status, 200);
}

#[test]
fn nfr_09_no_signature_headers_on_a_protected_route_is_401() {
    let w = World::new();
    let r = w.api.handle(HttpRequest {
        method: "GET".into(),
        target: status_target(),
        headers: vec![],
        body: vec![],
    });
    assert_unauthenticated(&r, "no headers");
}

#[test]
fn nfr_09_unknown_participant_is_401() {
    let w = World::new();
    let stranger = Actor::new(77);
    let r = w.get(&stranger, &status_target());
    assert_unauthenticated(&r, "stranger");
}

#[test]
fn nfr_09_signature_by_another_participants_key_is_401() {
    let w = World::new();
    let ts = NOW.to_string();
    let req = sign_with(
        &w.other_factor.key,
        &w.factor.id_hex(),
        "GET",
        &status_target(),
        vec![],
        (&ts, &w.fresh_nonce()),
        None,
    );
    assert_unauthenticated(&w.api.handle(req), "wrong key");
}

#[test]
fn nfr_09_malformed_header_values_are_401() {
    for (header, value) in [
        ("X-FactorCheck-Participant", "zz"),
        ("X-FactorCheck-Participant", "abcd"),
        ("X-FactorCheck-Timestamp", "yesterday"),
        ("X-FactorCheck-Timestamp", "-1"),
        ("X-FactorCheck-Timestamp", "1.5e12"),
        ("X-FactorCheck-Nonce", "short"),
        ("X-FactorCheck-Nonce", "zz000000000000000000000000000000"),
        ("X-FactorCheck-Signature", "nothex"),
        ("X-FactorCheck-Signature", "abcd"),
        ("X-FactorCheck-Signature", ""),
    ] {
        let w = World::new();
        let mut req = w.signed(&w.factor, "GET", &status_target(), None, None);
        set_header(&mut req, header, value);
        assert_unauthenticated(&w.api.handle(req), &format!("{header}={value}"));
    }
}

#[test]
fn nfr_09_every_signed_field_is_covered_by_the_signature() {
    // Re-use a valid signature with exactly one signed input changed.
    let w = World::new();
    let body = json!({"reason": "withdrawn"});
    let target = format!("/v1/purchases/{}/close", purchase_hex());
    let base = w.signed(&w.factor, "POST", &target, Some(&body), Some("k-1"));

    let mut changes: Vec<(&str, HttpRequest)> = Vec::new();
    let mut r = base.clone();
    r.body = serde_json::to_vec(&json!({"reason": "defaulted"})).expect("json");
    changes.push(("body", r));
    let mut r = base.clone();
    r.target = format!("/v1/purchases/{}/close?x=1", purchase_hex());
    changes.push(("target", r));
    let mut r = base.clone();
    r.method = "PUT".into();
    changes.push(("method", r));
    let mut r = base.clone();
    set_header(&mut r, "X-FactorCheck-Timestamp", &(NOW + 1).to_string());
    changes.push(("timestamp", r));
    let mut r = base.clone();
    set_header(&mut r, "X-FactorCheck-Nonce", &w.fresh_nonce());
    changes.push(("nonce", r));
    let mut r = base.clone();
    set_header(&mut r, "Idempotency-Key", "k-2");
    changes.push(("idempotency key", r));
    let mut r = base.clone();
    remove_header(&mut r, "Idempotency-Key");
    changes.push(("idempotency key removed", r));

    for (what, req) in changes {
        let r = w.api.handle(req);
        assert_ne!(r.status, 204, "{what} was accepted");
        if what != "method" {
            assert_unauthenticated(&r, what);
        }
    }
    assert_eq!(w.fake.call_count(), 0);
}

#[test]
fn nfr_09_the_signature_covers_the_request_target_including_the_query() {
    let w = World::new();
    let ok = w.get(&w.factor, "/v1/alerts?a=1");
    assert_eq!(ok.status, 200);
    let mut req = w.signed(&w.factor, "GET", "/v1/alerts?a=1", None, None);
    req.target = "/v1/alerts?a=2".into();
    assert_unauthenticated(&w.api.handle(req), "query changed");
}

#[test]
fn nfr_09_timestamp_window_is_plus_or_minus_five_minutes_inclusive() {
    for (offset, ok) in [
        (0, true),
        (WINDOW_MS, true),
        (-WINDOW_MS, true),
        (WINDOW_MS + 1, false),
        (-WINDOW_MS - 1, false),
        (3_600_000, false),
        (-3_600_000, false),
    ] {
        let w = World::new();
        let ts = (NOW + offset).to_string();
        let req = sign_with(
            &w.factor.key,
            &w.factor.id_hex(),
            "GET",
            &status_target(),
            vec![],
            (&ts, &w.fresh_nonce()),
            None,
        );
        let r = w.api.handle(req);
        if ok {
            assert_eq!(r.status, 200, "offset {offset}");
        } else {
            assert_unauthenticated(&r, &format!("offset {offset}"));
        }
    }
}

#[test]
fn nfr_09_the_window_follows_the_injected_clock() {
    let w = World::new();
    let ts = NOW.to_string();
    let nonce = w.fresh_nonce();
    let req = sign_with(
        &w.factor.key,
        &w.factor.id_hex(),
        "GET",
        &status_target(),
        vec![],
        (&ts, &nonce),
        None,
    );
    *w.clock.0.lock().expect("clock") = NOW + 10 * WINDOW_MS;
    assert_unauthenticated(&w.api.handle(req), "clock moved on");
}

#[test]
fn nfr_09_a_repeated_nonce_is_401_even_with_a_valid_signature() {
    let w = World::new();
    let req = w.signed(&w.factor, "GET", &status_target(), None, None);
    assert_eq!(w.api.handle(req.clone()).status, 200);
    let r = w.api.handle(req);
    assert_unauthenticated(&r, "replayed request");
    assert_eq!(w.fake.call_count(), 1);
}

#[test]
fn nfr_09_the_same_nonce_from_two_participants_is_not_a_replay() {
    let w = World::new();
    let ts = NOW.to_string();
    let nonce = "0000000000000000000000000000abcd";
    for who in [&w.factor, &w.other_factor] {
        let req = sign_with(
            &who.key,
            &who.id_hex(),
            "GET",
            &status_target(),
            vec![],
            (&ts, nonce),
            None,
        );
        assert_eq!(w.api.handle(req).status, 200);
    }
}

#[test]
fn nfr_09_a_rejected_signature_does_not_burn_the_nonce() {
    let w = World::new();
    let mut bad = w.signed(&w.factor, "GET", &status_target(), None, None);
    let nonce = bad
        .header("X-FactorCheck-Nonce")
        .expect("nonce")
        .to_string();
    set_header(&mut bad, "X-FactorCheck-Signature", &hex(&[9u8; 64]));
    assert_eq!(w.api.handle(bad).status, 401);
    let ts = NOW.to_string();
    let good = sign_with(
        &w.factor.key,
        &w.factor.id_hex(),
        "GET",
        &status_target(),
        vec![],
        (&ts, &nonce),
        None,
    );
    assert_eq!(w.api.handle(good).status, 200);
}

#[test]
fn nfr_09_key_registry_failure_is_a_service_error_not_a_pass() {
    let w = World::new();
    *w.keys.fail.lock().expect("fail") = true;
    let r = w.get(&w.factor, &status_target());
    assert_eq!(r.status, 503);
    assert_eq!(error_code(&r), "port.unavailable");
    assert_eq!(w.fake.call_count(), 0);
}

#[test]
fn nfr_09_public_routes_need_no_signature() {
    let w = World::new();
    let program = program_hex();
    for target in [
        "/v1/health".to_string(),
        "/metrics".to_string(),
        "/v1/enclave/attestation".to_string(),
        format!("/v1/programs/{program}/log/head"),
        format!("/v1/programs/{program}/log/leaves?from=0&to=1"),
        format!("/v1/programs/{program}/log/inclusion?index=0&size=1"),
        format!("/v1/programs/{program}/log/consistency?old=1&new=2"),
        format!("/v1/programs/{program}/log/audit?size=1"),
        format!("/v1/programs/{program}/anchors/latest"),
    ] {
        let r = w.public_get(&target);
        assert!(r.status == 200 || r.status == 204, "{target}: {}", r.status);
    }
}

#[test]
fn nfr_09_protected_routes_reject_unsigned_requests() {
    let w = World::new();
    for (method, target) in [
        ("GET", status_target()),
        ("GET", format!("/v1/evidence/{}", evidence_hex())),
        ("GET", format!("/v1/runs/{}", run_hex())),
        ("GET", "/v1/alerts".to_string()),
        ("POST", "/v1/programs".to_string()),
        ("POST", format!("/v1/programs/{}/offers", program_hex())),
        (
            "POST",
            format!("/v1/purchases/{}/registrations", purchase_hex()),
        ),
        ("POST", format!("/v1/runs/{}/inputs", run_hex())),
        ("POST", format!("/v1/alerts/{}/consent", alert_hex())),
    ] {
        let r = w.api.handle(HttpRequest {
            method: method.into(),
            target: target.clone(),
            headers: vec![("Idempotency-Key".into(), "k".into())],
            body: b"{}".to_vec(),
        });
        assert_unauthenticated(&r, &format!("{method} {target}"));
    }
    assert_eq!(w.fake.call_count(), 0);
}

#[test]
fn nfr_09_participant_registration_is_verified_against_the_key_in_its_body() {
    let w = World::new();
    let newcomer = Actor::new(20);
    let body = json!({"role": "supplier", "label": "S", "signing_key": newcomer.public_hex()});
    // Signed by a different (registered) participant's key but claiming the newcomer's id: rejected.
    let bytes = serde_json::to_vec(&body).expect("json");
    let ts = NOW.to_string();
    let forged = sign_with(
        &w.supplier.key,
        &newcomer.id_hex(),
        "POST",
        "/v1/participants",
        bytes.clone(),
        (&ts, &w.fresh_nonce()),
        Some("k-p"),
    );
    assert_unauthenticated(&w.api.handle(forged), "wrong signer");
    // Header id that is not derived from the body key: rejected.
    let wrong_id = sign_with(
        &newcomer.key,
        &w.supplier.id_hex(),
        "POST",
        "/v1/participants",
        bytes.clone(),
        (&ts, &w.fresh_nonce()),
        Some("k-p"),
    );
    assert_unauthenticated(&w.api.handle(wrong_id), "id not derived from the key");
    // Unsigned: rejected.
    let unsigned = HttpRequest {
        method: "POST".into(),
        target: "/v1/participants".into(),
        headers: vec![("Idempotency-Key".into(), "k-p".into())],
        body: bytes,
    };
    assert_unauthenticated(&w.api.handle(unsigned), "unsigned");
    assert_eq!(w.fake.call_count(), 0);
}

#[test]
fn nfr_09_participant_registration_also_enforces_the_timestamp_window_and_nonce() {
    let w = World::new();
    let newcomer = Actor::new(21);
    let body = serde_json::to_vec(&json!({"role": "supplier", "label": "S",
        "signing_key": newcomer.public_hex()}))
    .expect("json");
    let stale = (NOW - WINDOW_MS - 1).to_string();
    let req = sign_with(
        &newcomer.key,
        &newcomer.id_hex(),
        "POST",
        "/v1/participants",
        body.clone(),
        (&stale, &w.fresh_nonce()),
        Some("k-p"),
    );
    assert_unauthenticated(&w.api.handle(req), "stale");
    let ts = NOW.to_string();
    let nonce = w.fresh_nonce();
    let req = sign_with(
        &newcomer.key,
        &newcomer.id_hex(),
        "POST",
        "/v1/participants",
        body,
        (&ts, &nonce),
        Some("k-q"),
    );
    assert_eq!(w.api.handle(req.clone()).status, 201);
    assert_unauthenticated(&w.api.handle(req), "nonce replay");
}

#[test]
fn nfr_09_a_factor_acts_only_on_its_own_purchases_403() {
    // The ownership rule lives in the app layer; the adapter hands over the authenticated actor and maps
    // the refusal to 403 for every purchase-scoped route.
    let target = status_target();
    for (method, path, body) in [
        ("GET", target.clone(), None),
        (
            "POST",
            format!("{target}/receipts"),
            Some(json!({"date": "2025-02-03", "amount": money("5")})),
        ),
        (
            "POST",
            format!("{target}/close"),
            Some(json!({"reason": "withdrawn"})),
        ),
        (
            "POST",
            format!("{target}/intents"),
            Some(json!({"expiry": NOW + 1000, "nonce": hex(&[1; 16])})),
        ),
        (
            "POST",
            format!("{target}/registrations"),
            Some(json!({"tag": {"value": hex(&[2; 32]), "epoch": 1}})),
        ),
    ] {
        let w = World::new();
        w.fake.fail_with(AppError::Forbidden);
        let key = (method == "POST").then_some("k-403");
        let r = w.call(&w.other_factor, method, &path, body.as_ref(), key);
        assert_eq!(r.status, 403, "{method} {path}");
        assert_eq!(error_code(&r), "app.forbidden");
        // The intruder, not the owner, was the actor the use case saw.
        let actor: ParticipantId = match &w.fake.calls()[0] {
            Call::Status(_, a) => *a,
            Call::RecordReceipt(c) => c.actor,
            Call::Close(c) => c.actor,
            Call::OpenIntent(c) => c.actor,
            Call::Register(c) => c.actor,
            other => panic!("{other:?}"),
        };
        assert_eq!(actor, w.other_factor.id, "{method} {path}");
    }
}

#[test]
fn nfr_09_body_fields_cannot_spoof_the_actor() {
    // `factor` in an offer body is data; `actor` is always the authenticated participant, and an `actor`
    // member in the body is an unknown field.
    let w = World::new();
    let mut body = json!({
        "factor": w.other_factor.id_hex(), "invoice_key": hex(&[0x12; 32]), "face": money("1000"),
        "requested_advance": money("800"), "evidence_ids": [evidence_hex()],
    });
    let target = format!("/v1/programs/{}/offers", program_hex());
    let r = w.post(&w.factor, &target, &body, "k-1");
    assert_eq!(r.status, 201);
    match &w.fake.calls()[0] {
        Call::SubmitOffer(c) => {
            assert_eq!(c.actor, w.factor.id);
            assert_eq!(c.factor, w.other_factor.id);
        }
        other => panic!("{other:?}"),
    }
    body["actor"] = json!(w.other_factor.id_hex());
    let r = w.post(&w.factor, &target, &body, "k-2");
    assert_eq!(r.status, 400);
    assert_eq!(error_code(&r), "app.invalid_request");
}

#[test]
fn nfr_09_read_scoped_routes_pass_the_caller_as_party() {
    // I7: evidence, purchase, run and alert reads are scoped by the caller identity given to the use case.
    let w = World::new();
    w.get(&w.other_factor, &format!("/v1/runs/{}", run_hex()));
    w.get(&w.other_factor, "/v1/alerts");
    w.get(&w.other_factor, &format!("/v1/evidence/{}", evidence_hex()));
    for c in w.fake.calls() {
        let who = match c {
            Call::Result(_, a) | Call::Alerts(a) | Call::Evidence(_, a) => a,
            other => panic!("{other:?}"),
        };
        assert_eq!(who, w.other_factor.id);
    }
}

#[test]
fn nfr_09_sealed_input_actor_is_the_authenticated_participant() {
    // The enclave accepts sealed inputs only from program participants: the use case decides membership from
    // the actor, so the adapter must never take it from the envelope.
    let w = World::new();
    let body = json!({"run_id": run_hex(), "from": w.supplier.id_hex(), "reply_key": hex(&[7; 32]),
        "kind": "factor_book", "enc": hex(&[8; 32]), "ciphertext": "00"});
    w.fake.fail_with(AppError::Forbidden);
    let r = w.post(
        &w.factor,
        &format!("/v1/runs/{}/inputs", run_hex()),
        &body,
        "k-in",
    );
    assert_eq!(r.status, 403);
    match &w.fake.calls()[0] {
        Call::SubmitInput(c) => {
            assert_eq!(c.actor, w.factor.id);
            assert_eq!(c.input.from, w.supplier.id);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn nfr_09_the_nonce_cache_is_keyed_by_the_participant_and_the_nonce() {
    let w = World::new();
    let req = w.signed(&w.factor, "GET", &status_target(), None, None);
    let nonce = req
        .header("X-FactorCheck-Nonce")
        .expect("nonce")
        .to_string();
    assert_eq!(w.api.handle(req).status, 200);
    let seen = w.nonces.seen.lock().expect("seen").clone();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, w.factor.id.as_bytes().to_vec());
    assert_eq!(hex(&seen[0].1), nonce);
}
