//! NFR-09 against the real composition over a real socket: unsigned requests are 401, and a factor acting on
//! another factor's purchase is 403 from the REAL application (not from a scripted fake).

use crate::common::*;
use factorcheck_domain::shared::KeyEpoch;
use serde_json::json;

fn program_body() -> serde_json::Value {
    json!({"terms": terms(), "key_epoch": KeyEpoch::new(1)})
}

#[test]
fn nfr_09_node_unsigned_request_is_401() {
    let fx = Fixture::world();
    let body = serde_json::to_vec(&program_body()).expect("json");
    let r = http(
        fx.addr,
        "POST",
        "/v1/programs",
        &[("Idempotency-Key".to_string(), "unsigned-1".to_string())],
        &body,
    );
    assert_eq!(r.status, 401, "{}", r.text());
    assert_eq!(r.code(), "app.unauthenticated");
    let read = http(fx.addr, "GET", "/v1/alerts", &[], &[]);
    assert_eq!(read.status, 401);
}

#[test]
fn nfr_09_node_tampered_signature_and_unknown_participant_are_401() {
    let fx = Fixture::world();
    let body = serde_json::to_vec(&program_body()).expect("json");
    let mut headers = fx.signed_headers(
        &fx.supplier,
        "POST",
        "/v1/programs",
        &body,
        Some("tamper-1"),
    );
    // Sign one body, send another.
    let other = serde_json::to_vec(&json!({"terms": terms(), "key_epoch": KeyEpoch::new(2)}))
        .expect("json");
    let r = http(fx.addr, "POST", "/v1/programs", &headers, &other);
    assert_eq!(r.status, 401, "{}", r.text());
    // A key that no one registered.
    let stranger = Actor::new(factorcheck_domain::shared::ParticipantRole::Supplier, 77);
    headers = fx.signed_headers(&stranger, "POST", "/v1/programs", &body, Some("stranger-1"));
    let r = http(fx.addr, "POST", "/v1/programs", &headers, &body);
    assert_eq!(r.status, 401, "{}", r.text());
    assert_eq!(r.code(), "app.unauthenticated");
}

#[test]
fn nfr_09_node_replayed_nonce_and_stale_timestamp_are_401() {
    let fx = Fixture::world();
    let headers = fx.signed_headers(&fx.f1, "GET", "/v1/alerts", &[], None);
    let first = http(fx.addr, "GET", "/v1/alerts", &headers, &[]);
    assert_eq!(first.status, 200, "{}", first.text());
    let replay = http(fx.addr, "GET", "/v1/alerts", &headers, &[]);
    assert_eq!(replay.status, 401, "the same nonce twice inside the window");
    // A request stamped ten minutes in the past is outside the plus or minus five minute window.
    let stale = sign_headers(
        &fx.f1.key,
        &fx.f1.id_hex(),
        "GET",
        "/v1/alerts",
        &[],
        (&(fx.clock.millis() - 600_000).to_string(), &fx.nonce()),
        None,
    );
    let r = http(fx.addr, "GET", "/v1/alerts", &stale, &[]);
    assert_eq!(r.status, 401, "{}", r.text());
}

#[test]
fn nfr_09_node_a_factor_cannot_read_intent_register_or_close_another_factors_purchase() {
    let fx = Fixture::world();
    let p1 = fx.offered(&fx.f1);
    // f2 is a valid, signed, registered participant of the same program, but p1 is not its purchase.
    let read = fx.get(&fx.f2, &format!("/v1/purchases/{p1}"));
    assert_eq!(read.status, 403, "{}", read.text());
    assert_eq!(read.code(), "app.forbidden");
    let (intent, token) = fx.open_intent(&fx.f2, &p1);
    assert_eq!(intent.status, 403, "{}", intent.text());
    assert!(token.is_none());
    let tag = factorcheck_domain::shared::Tag::new([0x5a; 32], KeyEpoch::new(1));
    let register = fx.register_tag(&fx.f2, &p1, &tag, "foreign-register");
    assert_eq!(register.status, 403, "{}", register.text());
    let close = fx.post(
        &fx.f2,
        &format!("/v1/purchases/{p1}/close"),
        &json!({"reason": "withdrawn"}),
        "foreign-close",
    );
    assert_eq!(close.status, 403, "{}", close.text());
    // Nothing happened to the purchase and nothing was written to the log.
    assert_eq!(fx.purchase_state(&fx.f1, &p1), "verified");
    assert_eq!(fx.log_head().0, 0);
}

#[test]
fn nfr_09_node_the_owner_still_succeeds_where_the_other_factor_got_403() {
    let fx = Fixture::world();
    let p1 = fx.offered(&fx.f1);
    let read = fx.get(&fx.f1, &format!("/v1/purchases/{p1}"));
    assert_eq!(read.status, 200, "{}", read.text());
    let view = read.json();
    assert_eq!(view["state"], "verified");
    assert_eq!(view["factor"], fx.f1.id_hex().as_str());
}

#[test]
fn nfr_09_node_a_non_member_participant_cannot_use_the_program() {
    let fx = Fixture::world();
    let outsider = Actor::new(factorcheck_domain::shared::ParticipantRole::Factor, 9);
    let r = fx.register_participant(&outsider, None);
    assert_eq!(r.status, 201, "{}", r.text());
    let ingest = fx.post(
        &outsider,
        &format!("/v1/programs/{}/evidence", fx.program),
        &json!({"records": []}),
        "outsider-ingest",
    );
    assert_eq!(ingest.status, 403, "{}", ingest.text());
}
