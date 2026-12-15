//! FR-API-01: every endpoint of `docs/api.md` section 4 exists, maps its request onto the use case with the
//! authenticated participant as `actor`, and renders the use case result with the documented status.

use crate::common::*;
use factorcheck_app::*;
use factorcheck_domain::financing::CloseReason;
use factorcheck_domain::reconciliation::RunPeriod;
use factorcheck_domain::shared::{
    AlertId, Date, Ed25519PublicKey, EvidenceId, Instant, InvoiceKey, KeyEpoch, LeafIndex, Money,
    Nonce, ParticipantRole, TreeSize,
};
use serde_json::json;

#[test]
fn fr_api_01_create_program_maps_command_and_returns_201_program_id() {
    let w = World::new();
    let body = json!({"terms": terms_json(), "key_epoch": 1});
    let r = w.post(&w.supplier, "/v1/programs", &body, "k-prog");
    assert_eq!(r.status, 201, "{:?}", String::from_utf8_lossy(&r.body));
    assert_eq!(json_body(&r), json!({"program_id": program_hex()}));
    assert_eq!(
        w.fake.calls(),
        vec![Call::CreateProgram(CreateProgram {
            idempotency_key: "k-prog".into(),
            actor: w.supplier.id,
            terms: terms(),
            key_epoch: KeyEpoch::new(1),
        })]
    );
}

#[test]
fn fr_api_01_response_is_json_utf8() {
    let w = World::new();
    let r = w.get(&w.factor, &format!("/v1/evidence/{}", evidence_hex()));
    let ct = r.header("content-type").expect("content-type");
    assert!(ct.starts_with("application/json"), "{ct}");
}

#[test]
fn fr_api_01_register_participant_is_self_authenticated_and_returns_201() {
    let w = World::new();
    let newcomer = Actor::new(9); // not in the key registry
    let body = json!({
        "role": "factor", "label": "Factor Nine", "signing_key": newcomer.public_hex(),
        "pseudonym_key": hex(&[0x5a; 32]), "anchor_address": hex(&[0x0a; 20]),
        "program_id": program_hex(),
    });
    let r = w.post(&newcomer, "/v1/participants", &body, "k-reg");
    assert_eq!(r.status, 201, "{:?}", String::from_utf8_lossy(&r.body));
    assert_eq!(json_body(&r), json!({"participant_id": newcomer.id_hex()}));
    assert_eq!(
        w.fake.calls(),
        vec![Call::RegisterParticipant(RegisterParticipant {
            idempotency_key: "k-reg".into(),
            actor: newcomer.id,
            program_id: Some(program_id()),
            role: ParticipantRole::Factor,
            label: "Factor Nine".into(),
            signing_key: newcomer.public(),
            pseudonym_key: Some(Ed25519PublicKey::from_bytes([0x5a; 32])),
            anchor_address: Some([0x0a; 20]),
        })]
    );
}

#[test]
fn fr_api_01_register_participant_optional_fields_may_be_absent() {
    let w = World::new();
    let newcomer = Actor::new(10);
    let body = json!({"role": "supplier", "label": "S", "signing_key": newcomer.public_hex()});
    let r = w.post(&newcomer, "/v1/participants", &body, "k-reg2");
    assert_eq!(r.status, 201);
    match &w.fake.calls()[0] {
        Call::RegisterParticipant(c) => {
            assert_eq!(c.program_id, None);
            assert_eq!(c.pseudonym_key, None);
            assert_eq!(c.anchor_address, None);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn fr_api_01_ingest_evidence_returns_201_ids() {
    let w = World::new();
    let body = json!({"records": []});
    let r = w.post(
        &w.supplier,
        &format!("/v1/programs/{}/evidence", program_hex()),
        &body,
        "k-ev",
    );
    assert_eq!(r.status, 201, "{:?}", String::from_utf8_lossy(&r.body));
    assert_eq!(json_body(&r), json!({"evidence_ids": [evidence_hex()]}));
    assert_eq!(
        w.fake.calls(),
        vec![Call::Ingest(IngestSourceRecords {
            idempotency_key: "k-ev".into(),
            actor: w.supplier.id,
            program_id: program_id(),
            records: vec![],
        })]
    );
}

#[test]
fn fr_api_01_verify_and_read_evidence_return_the_view() {
    let w = World::new();
    let expected = serde_json::to_value(evidence_view()).expect("view");
    let r = w.call(
        &w.supplier,
        "POST",
        &format!("/v1/evidence/{}/verify", evidence_hex()),
        None,
        Some("k-verify"),
    );
    assert_eq!(r.status, 200, "{:?}", String::from_utf8_lossy(&r.body));
    assert_eq!(json_body(&r), expected);
    let r = w.get(&w.factor, &format!("/v1/evidence/{}", evidence_hex()));
    assert_eq!(r.status, 200);
    assert_eq!(json_body(&r), expected);
    assert_eq!(
        w.fake.calls(),
        vec![
            Call::Verify(EvidenceId::from_bytes([0x22; 16]), w.supplier.id),
            Call::Evidence(EvidenceId::from_bytes([0x22; 16]), w.factor.id),
        ]
    );
}

#[test]
fn fr_api_01_submit_offer_returns_201_purchase_id() {
    let w = World::new();
    let body = json!({
        "factor": w.factor.id_hex(), "invoice_key": hex(&[0x12; 32]), "face": money("1000"),
        "requested_advance": money("800"), "evidence_ids": [evidence_hex()],
    });
    let r = w.post(
        &w.factor,
        &format!("/v1/programs/{}/offers", program_hex()),
        &body,
        "k-offer",
    );
    assert_eq!(r.status, 201, "{:?}", String::from_utf8_lossy(&r.body));
    assert_eq!(json_body(&r), json!({"purchase_id": purchase_hex()}));
    assert_eq!(
        w.fake.calls(),
        vec![Call::SubmitOffer(SubmitOffer {
            idempotency_key: "k-offer".into(),
            actor: w.factor.id,
            program_id: program_id(),
            factor: w.factor.id,
            invoice_key: InvoiceKey::from_bytes([0x12; 32]),
            face: Money::usd(1000).expect("money"),
            requested_advance: Money::usd(800).expect("money"),
            evidence_ids: vec![EvidenceId::from_bytes([0x22; 16])],
        })]
    );
}

#[test]
fn fr_api_01_purchase_status_returns_the_view_for_the_caller() {
    let w = World::new();
    let r = w.get(&w.factor, &format!("/v1/purchases/{}", purchase_hex()));
    assert_eq!(r.status, 200);
    assert_eq!(
        json_body(&r),
        serde_json::to_value(purchase_view()).expect("view")
    );
    assert_eq!(
        w.fake.calls(),
        vec![Call::Status(
            factorcheck_domain::shared::PurchaseId::from_bytes([0x33; 16]),
            w.factor.id
        )]
    );
}

#[test]
fn fr_api_01_record_receipt_returns_204_with_empty_body() {
    let w = World::new();
    let body = json!({"date": "2025-02-03", "amount": money("800")});
    let r = w.post(
        &w.factor,
        &format!("/v1/purchases/{}/receipts", purchase_hex()),
        &body,
        "k-rcpt",
    );
    assert_eq!(r.status, 204);
    assert!(r.body.is_empty());
    assert_eq!(
        w.fake.calls(),
        vec![Call::RecordReceipt(RecordReceipt {
            idempotency_key: "k-rcpt".into(),
            actor: w.factor.id,
            purchase_id: factorcheck_domain::shared::PurchaseId::from_bytes([0x33; 16]),
            date: Date::parse_iso("2025-02-03").expect("date"),
            amount: Money::usd(800).expect("money"),
        })]
    );
}

#[test]
fn fr_api_01_close_purchase_returns_204_for_each_reason() {
    for (text, reason) in [
        ("withdrawn", CloseReason::Withdrawn),
        ("repurchased", CloseReason::Repurchased),
        ("defaulted", CloseReason::Defaulted),
    ] {
        let w = World::new();
        let r = w.post(
            &w.factor,
            &format!("/v1/purchases/{}/close", purchase_hex()),
            &json!({"reason": text}),
            "k-close",
        );
        assert_eq!(r.status, 204, "{text}");
        assert_eq!(
            w.fake.calls(),
            vec![Call::Close(ClosePurchase {
                idempotency_key: "k-close".into(),
                actor: w.factor.id,
                purchase_id: factorcheck_domain::shared::PurchaseId::from_bytes([0x33; 16]),
                reason,
            })]
        );
    }
}

#[test]
fn fr_api_01_close_with_unknown_reason_is_400() {
    let w = World::new();
    let r = w.post(
        &w.factor,
        &format!("/v1/purchases/{}/close", purchase_hex()),
        &json!({"reason": "settled"}),
        "k-close",
    );
    assert_eq!(r.status, 400);
    assert_eq!(w.fake.call_count(), 0);
}

#[test]
fn fr_api_01_open_intent_returns_201_intent_token() {
    let w = World::new();
    let body = json!({"expiry": NOW + 60_000, "nonce": hex(&[0x0e; 16])});
    let r = w.post(
        &w.factor,
        &format!("/v1/purchases/{}/intents", purchase_hex()),
        &body,
        "k-int",
    );
    assert_eq!(r.status, 201, "{:?}", String::from_utf8_lossy(&r.body));
    let b = json_body(&r);
    assert_eq!(b["factor"], json!(hex(&[0x99; 16])));
    assert_eq!(b["purchase_id"], json!(purchase_hex()));
    assert_eq!(b["expiry"], json!(NOW + 60_000));
    assert_eq!(b["nonce"], json!(hex(&[0x0e; 16])));
    assert_eq!(b["signature"], json!(hex(&[0x0d; 64])));
    assert_eq!(
        w.fake.calls(),
        vec![Call::OpenIntent(OpenRegistrationIntent {
            idempotency_key: "k-int".into(),
            actor: w.factor.id,
            purchase_id: factorcheck_domain::shared::PurchaseId::from_bytes([0x33; 16]),
            expiry: Instant::from_millis(NOW + 60_000),
            nonce: Nonce::from_bytes([0x0e; 16]),
        })]
    );
}

#[test]
fn fr_api_01_register_returns_201_receipt() {
    let w = World::new();
    let body = json!({"tag": {"value": hex(&[0x55; 32]), "epoch": 1}});
    let r = w.post(
        &w.factor,
        &format!("/v1/purchases/{}/registrations", purchase_hex()),
        &body,
        "k-reg",
    );
    assert_eq!(r.status, 201, "{:?}", String::from_utf8_lossy(&r.body));
    assert_eq!(
        json_body(&r),
        json!({"tag": {"value": hex(&[0x55; 32]), "epoch": 1}, "leaf_index": 3, "tree_size": 5,
               "root": hex(&[0xaa; 32])})
    );
    assert_eq!(
        w.fake.calls(),
        vec![Call::Register(Register {
            idempotency_key: "k-reg".into(),
            actor: w.factor.id,
            purchase_id: factorcheck_domain::shared::PurchaseId::from_bytes([0x33; 16]),
            tag: tag(),
        })]
    );
}

#[test]
fn fr_api_01_log_head_is_public_and_reads_the_tag_log() {
    let w = World::new();
    let r = w.public_get(&format!("/v1/programs/{}/log/head", program_hex()));
    assert_eq!(r.status, 200);
    assert_eq!(
        json_body(&r),
        json!({"tree_size": 5, "root": hex(&[0xaa; 32])})
    );
    assert_eq!(
        w.log.calls.lock().expect("calls").clone(),
        vec![format!("head {}", program_hex())]
    );
}

#[test]
fn fr_api_01_log_leaves_returns_wire_hex_for_the_half_open_range() {
    let w = World::new();
    let r = w.public_get(&format!(
        "/v1/programs/{}/log/leaves?from=0&to=2",
        program_hex()
    ));
    assert_eq!(r.status, 200);
    assert_eq!(
        json_body(&r),
        json!({"leaves": [hex(&leaf(1).to_wire_bytes()), hex(&leaf(2).to_wire_bytes())]})
    );
    assert_eq!(
        w.log.calls.lock().expect("calls").clone(),
        vec![format!("leaves {} 0 2", program_hex())]
    );
}

#[test]
fn fr_api_01_log_inclusion_consistency_and_audit_are_public() {
    let w = World::new();
    let r = w.public_get(&format!(
        "/v1/programs/{}/log/inclusion?index=1&size=5",
        program_hex()
    ));
    assert_eq!(r.status, 200);
    assert_eq!(
        json_body(&r),
        json!({"leaf_index": 1, "tree_size": 5, "path": [hex(&[0xb1; 32]), hex(&[0xb2; 32])]})
    );
    let r = w.public_get(&format!(
        "/v1/programs/{}/log/consistency?old=2&new=5",
        program_hex()
    ));
    assert_eq!(r.status, 200);
    assert_eq!(
        json_body(&r),
        json!({"old_size": 2, "new_size": 5, "path": [hex(&[0xc1; 32])]})
    );
    let r = w.public_get(&format!("/v1/programs/{}/log/audit?size=5", program_hex()));
    assert_eq!(r.status, 200);
    assert_eq!(
        json_body(&r),
        serde_json::to_value(audit_report()).expect("report")
    );
    assert_eq!(
        w.fake.calls(),
        vec![
            Call::Inclusion(program_id(), LeafIndex::new(1), TreeSize::new(5)),
            Call::Consistency(program_id(), TreeSize::new(2), TreeSize::new(5)),
            Call::Audit(program_id(), TreeSize::new(5)),
        ]
    );
}

#[test]
fn fr_api_01_log_query_parameters_are_required_and_numeric() {
    let w = World::new();
    for target in [
        format!("/v1/programs/{}/log/inclusion?index=1", program_hex()),
        format!(
            "/v1/programs/{}/log/inclusion?index=x&size=5",
            program_hex()
        ),
        format!("/v1/programs/{}/log/consistency?old=2", program_hex()),
        format!("/v1/programs/{}/log/audit", program_hex()),
        format!("/v1/programs/{}/log/leaves?from=0", program_hex()),
        format!("/v1/programs/{}/log/leaves?from=-1&to=2", program_hex()),
    ] {
        let r = w.public_get(&target);
        assert_eq!(r.status, 400, "{target}");
        assert_eq!(error_code(&r), "app.invalid_request", "{target}");
    }
    assert_eq!(w.fake.call_count(), 0);
}

#[test]
fn fr_api_01_latest_anchor_204_when_none_and_200_when_present() {
    let w = World::new();
    let target = format!("/v1/programs/{}/anchors/latest", program_hex());
    let r = w.public_get(&target);
    assert_eq!(r.status, 204);
    assert!(r.body.is_empty());
    *w.fake.anchor.lock().expect("anchor") = Some(signed_anchor());
    let r = w.public_get(&target);
    assert_eq!(r.status, 200);
    let b = json_body(&r);
    assert_eq!(b["program_id"], json!(program_hex()));
    assert_eq!(b["epoch"], json!(1));
    assert_eq!(b["size"], json!(5));
    assert_eq!(b["root"], json!(hex(&[0xaa; 32])));
    assert_eq!(b["nonce"], json!(9));
    assert_eq!(
        b["signatures"],
        json!([{"signer": hex(&[0x01; 20]), "signature": hex(&[0x02; 65])}])
    );
}

#[test]
fn fr_api_01_schedule_run_returns_201_run_id() {
    let w = World::new();
    let body = json!({"period": {"start": "2025-01-01", "end": "2025-01-31"}});
    let r = w.post(
        &w.supplier,
        &format!("/v1/programs/{}/runs", program_hex()),
        &body,
        "k-run",
    );
    assert_eq!(r.status, 201, "{:?}", String::from_utf8_lossy(&r.body));
    assert_eq!(json_body(&r), json!({"run_id": run_hex()}));
    assert_eq!(
        w.fake.calls(),
        vec![Call::Schedule(ScheduleRun {
            idempotency_key: "k-run".into(),
            actor: w.supplier.id,
            program_id: program_id(),
            period: RunPeriod {
                start: Date::parse_iso("2025-01-01").expect("date"),
                end: Date::parse_iso("2025-01-31").expect("date"),
            },
        })]
    );
}

#[test]
fn fr_api_01_run_result_is_the_callers_view() {
    let w = World::new();
    let r = w.get(&w.factor, &format!("/v1/runs/{}", run_hex()));
    assert_eq!(r.status, 200);
    assert_eq!(
        json_body(&r),
        serde_json::to_value(run_view()).expect("view")
    );
    assert_eq!(
        w.fake.calls(),
        vec![Call::Result(
            factorcheck_domain::shared::RunId::from_bytes([0x44; 16]),
            w.factor.id
        )]
    );
}

fn sealed_body(from: &str) -> serde_json::Value {
    json!({"run_id": run_hex(), "from": from, "reply_key": hex(&[0x07; 32]), "kind": "factor_book",
           "enc": hex(&[0x08; 32]), "ciphertext": "deadbeef"})
}

#[test]
fn fr_api_01_submit_sealed_input_returns_204_and_passes_the_envelope() {
    let w = World::new();
    let body = sealed_body(&w.factor.id_hex());
    let r = w.post(
        &w.factor,
        &format!("/v1/runs/{}/inputs", run_hex()),
        &body,
        "k-in",
    );
    assert_eq!(r.status, 204, "{:?}", String::from_utf8_lossy(&r.body));
    assert!(r.body.is_empty());
    match &w.fake.calls()[0] {
        Call::SubmitInput(c) => {
            assert_eq!(c.actor, w.factor.id);
            assert_eq!(c.idempotency_key, "k-in");
            assert_eq!(
                c.run_id,
                factorcheck_domain::shared::RunId::from_bytes([0x44; 16])
            );
            assert_eq!(c.input.from, w.factor.id);
            assert_eq!(serde_json::to_value(&c.input).expect("input"), body);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn fr_api_01_sealed_input_run_id_must_match_the_path() {
    let w = World::new();
    let mut body = sealed_body(&w.factor.id_hex());
    body["run_id"] = json!(hex(&[0x45; 16]));
    let r = w.post(
        &w.factor,
        &format!("/v1/runs/{}/inputs", run_hex()),
        &body,
        "k-in",
    );
    assert_eq!(r.status, 400);
    assert_eq!(error_code(&r), "app.invalid_request");
    assert_eq!(w.fake.call_count(), 0);
}

#[test]
fn fr_api_01_enclave_attestation_is_public() {
    let w = World::new();
    let r = w.public_get("/v1/enclave/attestation");
    assert_eq!(r.status, 200);
    assert_eq!(
        json_body(&r),
        json!({"kind": "simulated", "document": "00ff"})
    );
    assert_eq!(w.fake.calls(), vec![Call::Attestation]);
}

#[test]
fn fr_api_01_alerts_list_is_the_callers_and_consent_returns_the_alert() {
    let w = World::new();
    let r = w.get(&w.supplier, "/v1/alerts");
    assert_eq!(r.status, 200);
    assert_eq!(
        json_body(&r),
        json!({"alerts": [serde_json::to_value(alert_view()).expect("alert")]})
    );
    let r = w.call(
        &w.factor,
        "POST",
        &format!("/v1/alerts/{}/consent", alert_hex()),
        None,
        Some("k-consent"),
    );
    assert_eq!(r.status, 200, "{:?}", String::from_utf8_lossy(&r.body));
    assert_eq!(
        json_body(&r),
        serde_json::to_value(alert_view()).expect("alert")
    );
    assert_eq!(
        w.fake.calls(),
        vec![
            Call::Alerts(w.supplier.id),
            Call::Consent(ConsentToDisclose {
                idempotency_key: "k-consent".into(),
                actor: w.factor.id,
                alert_id: AlertId::from_bytes([0x66; 16]),
            }),
        ]
    );
}

#[test]
fn fr_api_01_health_is_public_ok() {
    let w = World::new();
    let r = w.public_get("/v1/health");
    assert_eq!(r.status, 200);
    assert_eq!(json_body(&r), json!({"status": "ok"}));
    assert_eq!(w.fake.call_count(), 0);
}

#[test]
fn fr_api_01_metrics_serves_the_exposition_text_publicly() {
    let w = World::new();
    let r = w.public_get("/metrics");
    assert_eq!(r.status, 200);
    assert_eq!(
        String::from_utf8(r.body.clone()).expect("utf8"),
        METRICS_TEXT
    );
    let ct = r.header("content-type").expect("content-type");
    assert!(ct.starts_with("text/plain"), "{ct}");
}

#[test]
fn fr_api_01_unknown_routes_are_404_not_found() {
    let w = World::new();
    for (method, target) in [
        ("GET", "/v1/nope"),
        ("GET", "/nope"),
        ("GET", "/v1/operator/keys/1"),
        ("POST", "/v1/operator/evaluate"),
        ("DELETE", "/v1/programs"),
    ] {
        let r = w.call(&w.supplier, method, target, None, Some("k"));
        assert_eq!(r.status, 404, "{method} {target}");
        assert_eq!(error_code(&r), "app.not_found", "{method} {target}");
    }
    assert_eq!(w.fake.call_count(), 0);
}

#[test]
fn fr_api_01_malformed_requests_are_400_invalid_request_without_calling_the_use_case() {
    let w = World::new();
    let programs = "/v1/programs";
    let bad_bodies: Vec<(String, Vec<u8>)> = vec![
        ("not json".into(), b"{".to_vec()),
        ("empty body".into(), Vec::new()),
        (
            "unknown field".into(),
            serde_json::to_vec(&json!({"terms": terms_json(), "key_epoch": 1, "extra": 1}))
                .expect("json"),
        ),
        (
            "missing field".into(),
            serde_json::to_vec(&json!({"key_epoch": 1})).expect("json"),
        ),
        (
            "camel case".into(),
            serde_json::to_vec(&json!({"terms": terms_json(), "keyEpoch": 1})).expect("json"),
        ),
    ];
    for (name, body) in bad_bodies {
        let ts = NOW.to_string();
        let req = sign_with(
            &w.supplier.key,
            &w.supplier.id_hex(),
            "POST",
            programs,
            body,
            (&ts, &w.fresh_nonce()),
            Some("k-bad"),
        );
        let r = w.api.handle(req);
        assert_eq!(r.status, 400, "{name}");
        assert_eq!(error_code(&r), "app.invalid_request", "{name}");
    }
    for target in [
        "/v1/programs/zz/evidence".to_string(),
        format!("/v1/programs/{}/evidence", &program_hex()[2..]),
        format!("/v1/purchases/{}", program_hex()),
    ] {
        let r = w.call(
            &w.supplier,
            "POST",
            &target,
            Some(&json!({"records": []})),
            Some("k"),
        );
        assert_eq!(r.status, 400, "{target}");
        assert_eq!(error_code(&r), "app.invalid_request", "{target}");
    }
    assert_eq!(w.fake.call_count(), 0);
}

#[test]
fn fr_api_01_wrong_method_on_a_known_path_is_404() {
    let w = World::new();
    let r = w.call(&w.supplier, "GET", "/v1/programs", None, None);
    assert_eq!(r.status, 404);
    let r = w.call(
        &w.supplier,
        "PUT",
        &format!("/v1/purchases/{}", purchase_hex()),
        None,
        Some("k"),
    );
    assert_eq!(r.status, 404);
}

#[test]
fn fr_api_01_every_request_increments_http_requests_with_the_route_template() {
    use factorcheck_ports::Metric;
    let w = World::new();
    w.get(&w.factor, &format!("/v1/purchases/{}", purchase_hex()));
    w.public_get("/v1/health");
    w.public_get("/v1/nope");
    assert_eq!(w.metrics.total(Metric::HttpRequests), 3);
    let labels = w.metrics.labelled(Metric::HttpRequests);
    let get = |l: &Vec<(String, String)>, k: &str| {
        l.iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    assert_eq!(get(&labels[0], "method"), "GET");
    assert_eq!(get(&labels[0], "route"), "/v1/purchases/{purchase_id}");
    assert_eq!(get(&labels[0], "status"), "200");
    assert_eq!(get(&labels[1], "route"), "/v1/health");
    assert_eq!(get(&labels[2], "status"), "404");
    for l in &labels {
        let joined = format!("{l:?}");
        assert!(
            !joined.contains(&purchase_hex()),
            "route label must be the template: {joined}"
        );
    }
}

#[test]
fn fr_api_01_failed_authentication_is_also_counted() {
    use factorcheck_ports::Metric;
    let w = World::new();
    let r = w.api.handle(factorcheck_http::HttpRequest {
        method: "GET".into(),
        target: "/v1/alerts".into(),
        headers: vec![],
        body: vec![],
    });
    assert_eq!(r.status, 401);
    assert_eq!(w.metrics.total(Metric::HttpRequests), 1);
}

#[test]
fn fr_api_01_fixtures_are_valid_wire_values() {
    // Guards the red tests themselves: every canned value and request body parses with the frozen types.
    let _ = (
        evidence_view(),
        purchase_view(),
        run_view(),
        alert_view(),
        audit_report(),
        receipt(),
    );
    let _ = signed_anchor();
    let sealed: factorcheck_ports::SealedInput = from(
        json!({"run_id": run_hex(), "from": hex(&[1; 16]), "reply_key": hex(&[7; 32]),
            "kind": "factor_book", "enc": hex(&[8; 32]), "ciphertext": "deadbeef"}),
    );
    assert_eq!(
        sealed.run_id,
        factorcheck_domain::shared::RunId::from_bytes([0x44; 16])
    );
    let _: factorcheck_domain::shared::ProgramTerms = from(terms_json());
    let _: RunPeriod = from(json!({"start": "2025-01-01", "end": "2025-01-31"}));
    let _: Money = from(money("1000"));
    let _: CloseReason = from(json!("defaulted"));
    let a = Actor::new(1);
    assert_eq!(a.id, derive_participant(&a.key.verifying_key().to_bytes()));
}
