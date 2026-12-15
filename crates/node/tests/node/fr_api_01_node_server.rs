//! FR-API-01 over a real TCP socket against the real composition: health, a signed happy path from evidence to an
//! active purchase, idempotency under concurrency, source routing, the enclave, alerts, scheduler and shutdown.

use crate::common::*;
use factorcheck_domain::shared::{Date, HexBytes, KeyEpoch, Leaf};
use serde_json::{json, Value};
use std::sync::Arc;

#[test]
fn fr_api_01_node_health_over_real_tcp_is_200_on_loopback() {
    let fx = Fixture::start();
    assert!(fx.addr.ip().is_loopback(), "{}", fx.addr);
    assert_ne!(fx.addr.port(), 0);
    let r = public_get(fx.addr, "/v1/health");
    assert_eq!(r.status, 200);
    assert_eq!(r.json(), json!({"status": "ok"}));
}

#[test]
fn fr_api_01_node_unknown_route_is_404_with_an_error_body() {
    let fx = Fixture::start();
    let r = public_get(fx.addr, "/v1/nothing-here");
    assert_eq!(r.status, 404);
    assert_eq!(r.code(), "app.not_found");
}

#[test]
fn fr_api_01_node_metrics_expose_request_counts_in_prometheus_text() {
    let fx = Fixture::start();
    let _ = public_get(fx.addr, "/v1/health");
    let r = public_get(fx.addr, "/metrics");
    assert_eq!(r.status, 200);
    assert!(
        r.header("content-type")
            .unwrap_or("")
            .starts_with("text/plain"),
        "{:?}",
        r.headers
    );
    let text = r.text();
    assert!(text.contains("factorcheck_http_requests_total"), "{text}");
    assert!(text.contains("route=\"/v1/health\""), "{text}");
}

#[test]
fn fr_api_01_node_signed_happy_path_from_evidence_to_active_purchase() {
    let fx = Fixture::world();
    // Evidence: real zkTLS presentation fetched from the mock portal, ingested over HTTP, verified by the
    // PresentationVerifier configured with the roots and notary key of the node config.
    let evidence = fx.ingest();
    assert!(!evidence.is_empty());
    for id in &evidence {
        let read = fx.get(&fx.supplier, &format!("/v1/evidence/{id}"));
        assert_eq!(read.status, 200, "{}", read.text());
        let verified = fx.post(
            &fx.supplier,
            &format!("/v1/evidence/{id}/verify"),
            &json!({}),
            &fx.key("verify"),
        );
        assert_eq!(verified.status, 200, "verify {}", verified.text());
        let view = verified.json();
        assert_eq!(view["state"], "verified", "{view}");
        assert_eq!(view["grade"], "A", "{view}");
        assert_eq!(view["method"], "zk_tls_presentation", "{view}");
    }
    // Offer, then the registration intent, the operators and the log.
    let purchase = fx.offered(&fx.f1);
    assert_eq!(fx.purchase_state(&fx.f1, &purchase), "verified");
    assert_eq!(fx.log_head().0, 0);
    let registered = fx.register_through_operators(&fx.f1, &purchase);
    assert_eq!(registered.status, 201, "register {}", registered.text());
    let receipt = registered.json();
    assert_eq!(receipt["leaf_index"], 0, "{receipt}");
    assert_eq!(receipt["tree_size"], 1, "{receipt}");
    assert_eq!(fx.purchase_state(&fx.f1, &purchase), "active");
    // The public log: head, leaf and inclusion proof, with no signature needed (FR-REG-10).
    let (size, root) = fx.log_head();
    assert_eq!(size, 1);
    assert_eq!(receipt["root"], root.as_str());
    let leaves = public_get(
        fx.addr,
        &format!("/v1/programs/{}/log/leaves?from=0&to=1", fx.program),
    );
    assert_eq!(leaves.status, 200, "{}", leaves.text());
    let wire = leaves.json()["leaves"][0]
        .as_str()
        .expect("leaf")
        .to_string();
    let bytes = HexBytes::from_hex(&wire).expect("hex");
    let leaf = Leaf::from_wire_bytes(bytes.as_slice()).expect("109-byte leaf");
    assert_eq!(leaf.tag().epoch(), KeyEpoch::new(1));
    assert_eq!(
        serde_json::to_value(leaf.tag()).expect("tag"),
        receipt["tag"],
        "the receipt names the tag of the leaf"
    );
    let inclusion = public_get(
        fx.addr,
        &format!("/v1/programs/{}/log/inclusion?index=0&size=1", fx.program),
    );
    assert_eq!(inclusion.status, 200, "{}", inclusion.text());
    let audit = public_get(
        fx.addr,
        &format!("/v1/programs/{}/log/audit?size=1", fx.program),
    );
    assert_eq!(audit.status, 200, "{}", audit.text());
    // The anchor publisher is unconfigured until Stage 5: no anchor, a clear status.
    let anchor = public_get(
        fx.addr,
        &format!("/v1/programs/{}/anchors/latest", fx.program),
    );
    assert_eq!(anchor.status, 204);
    let metrics = public_get(fx.addr, "/metrics").text();
    assert!(
        metrics.contains("factorcheck_purchases_activated_total 1"),
        "{metrics}"
    );
}

#[test]
fn fr_api_01_node_idempotent_replay_over_tcp_returns_the_stored_response() {
    let fx = Fixture::world();
    let body = json!({"terms": terms(), "key_epoch": KeyEpoch::new(1)});
    let first = fx.post(&fx.supplier, "/v1/programs", &body, "replay-key-1");
    assert_eq!(first.status, 201, "{}", first.text());
    let again = fx.post(&fx.supplier, "/v1/programs", &body, "replay-key-1");
    assert_eq!(again.status, 201);
    assert_eq!(again.header("Idempotent-Replay"), Some("true"));
    assert_eq!(again.body, first.body);
    let other = fx.post(
        &fx.supplier,
        "/v1/programs",
        &json!({"terms": terms(), "key_epoch": KeyEpoch::new(2)}),
        "replay-key-1",
    );
    assert_eq!(other.status, 422);
    assert_eq!(other.code(), "app.idempotency_key_reuse");
}

#[test]
fn fr_api_01_node_concurrent_requests_with_one_idempotency_key_have_one_effect() {
    let fx = Arc::new(Fixture::world());
    let purchase = fx.offered(&fx.f1);
    let (r, token) = fx.open_intent(&fx.f1, &purchase);
    assert_eq!(r.status, 201, "{}", r.text());
    let tag = fx
        .node()
        .derive_tag(&token.expect("token"), &invoice_key(), KeyEpoch::new(1))
        .expect("tag");
    // Sixteen simultaneous registrations of the same purchase with the same idempotency key (distinct nonces).
    let key = "concurrent-register-1";
    let handles: Vec<_> = (0..16)
        .map(|_| {
            let fx = fx.clone();
            let purchase = purchase.clone();
            std::thread::spawn(move || fx.register_tag(&fx.f1, &purchase, &tag, key))
        })
        .collect();
    let answers: Vec<Resp> = handles
        .into_iter()
        .map(|h| h.join().expect("thread"))
        .collect();
    for a in &answers {
        assert_eq!(
            a.status,
            201,
            "every concurrent answer is the one stored: {}",
            a.text()
        );
    }
    let first = answers[0].json();
    for a in &answers {
        assert_eq!(a.json(), first, "the same receipt for every request");
    }
    // One effect: exactly one leaf, one activation, one purchase transition.
    assert_eq!(fx.log_head().0, 1, "one leaf, not one per request");
    assert_eq!(fx.purchase_state(&fx.f1, &purchase), "active");
    let metrics = public_get(fx.addr, "/metrics").text();
    assert!(
        metrics.contains("factorcheck_purchases_activated_total 1"),
        "{metrics}"
    );
}

#[test]
fn fr_api_01_node_source_adapters_are_routed_by_name_and_return_real_evidence() {
    let fx = Fixture::start();
    assert_eq!(fx.node().source_ids(), vec![SOURCE.to_string()]);
    let records = fx.node().fetch(&scope()).expect("fetch through the node");
    assert!(!records.is_empty());
    for record in &records {
        assert_eq!(record.evidence.source_id.as_str(), SOURCE);
        assert_eq!(
            record.evidence.method,
            factorcheck_domain::shared::EvidenceMethod::ZkTlsPresentation
        );
        assert!(
            !record.raw.as_slice().is_empty(),
            "the raw presentation travels with the record"
        );
    }
    let mut unknown = scope();
    unknown.source_id = factorcheck_domain::shared::SourceId::new("no-such-portal").expect("id");
    let err = fx.node().fetch(&unknown).expect_err("unconfigured source");
    assert_eq!(err, factorcheck_ports::SourceError::ConfigInvalid);
}

#[test]
fn fr_api_01_node_attestation_is_simulated_and_a_real_hpke_sealed_input_is_accepted() {
    let fx = Fixture::world();
    let r = public_get(fx.addr, "/v1/enclave/attestation");
    assert_eq!(r.status, 200, "{}", r.text());
    let doc = r.json();
    assert_eq!(doc["kind"], "simulated", "{doc}");
    let bytes = HexBytes::from_hex(doc["document"].as_str().expect("document")).expect("hex");
    let attested: Value =
        serde_json::from_slice(bytes.as_slice()).expect("simulated document is JSON");
    assert_eq!(attested["kind"], "simulated");
    let hpke =
        HexBytes::from_hex(attested["hpke_public_key"].as_str().expect("hpke")).expect("hex");
    let signing =
        HexBytes::from_hex(attested["signing_public_key"].as_str().expect("signing")).expect("hex");
    // The document is signed by the enclave key over the domain, the HPKE key and the signing key (I11).
    let mut message = b"factorcheck/attestation/v1".to_vec();
    message.extend_from_slice(hpke.as_slice());
    message.extend_from_slice(signing.as_slice());
    let sig = HexBytes::from_hex(attested["signature"].as_str().expect("signature")).expect("hex");
    let verifying =
        ed25519_dalek::VerifyingKey::from_bytes(signing.as_slice().try_into().expect("32"))
            .expect("key");
    verifying
        .verify_strict(
            &message,
            &ed25519_dalek::Signature::from_bytes(sig.as_slice().try_into().expect("64")),
        )
        .expect("attestation signature verifies");

    // The supplier schedules a run, seals its input with the real HPKE suite to the attested key and submits it.
    let period = json!({"start": Date::from_ymd(2025, 10, 1).expect("date"), "end": Date::from_ymd(2025, 10, 31).expect("date")});
    let scheduled = fx.post(
        &fx.supplier,
        &format!("/v1/programs/{}/runs", fx.program),
        &json!({"period": period}),
        "schedule-run-1",
    );
    assert_eq!(scheduled.status, 201, "{}", scheduled.text());
    let run_hex = scheduled.json()["run_id"]
        .as_str()
        .expect("run_id")
        .to_string();
    let run = factorcheck_domain::shared::RunId::from_hex(&run_hex).expect("run id");
    let input = json!({
        "run_id": run, "program_id": fx.program, "participant": fx.supplier.id,
        "period": period, "pseudonym_secret": hex(&[9u8; 32]), "customers": [],
    });
    let plaintext = serde_json::to_vec(&input).expect("json");
    let mut aad = run.as_bytes().to_vec();
    aad.extend_from_slice(fx.supplier.id.as_bytes());
    aad.push(0x02);
    use factorcheck_enclave::{HpkeSealer, Sealer};
    use rand_core::OsRng;
    let sealed = HpkeSealer::new(OsRng)
        .seal(
            hpke.as_slice().try_into().expect("32"),
            b"factorcheck/sealed-input/v1",
            &aad,
            &plaintext,
        )
        .expect("seal");
    let (_reply_secret, reply_public) = factorcheck_enclave::generate_keypair(&mut OsRng);
    let envelope = json!({
        "run_id": run, "from": fx.supplier.id, "kind": "supplier_facts",
        "reply_key": hex(&reply_public), "enc": hex(&sealed.enc), "ciphertext": hex(&sealed.ciphertext),
    });
    let accepted = fx.post(
        &fx.supplier,
        &format!("/v1/runs/{run_hex}/inputs"),
        &envelope,
        "input-1",
    );
    assert_eq!(accepted.status, 204, "sealed input: {}", accepted.text());
    // A ciphertext that was not sealed to the enclave's key is refused, never silently dropped.
    let mut forged = envelope.clone();
    forged["ciphertext"] = json!(hex(&[0xAB; 48]));
    let refused = fx.post(
        &fx.f1,
        &format!("/v1/runs/{run_hex}/inputs"),
        &forged,
        "input-forged",
    );
    assert!(refused.status >= 400, "{}", refused.status);
}

#[test]
fn fr_api_01_node_same_seed_same_enclave_identity_and_different_seed_differs() {
    let attestation = |seed: u8| {
        let mut opts = Opts::new();
        opts.seed = seed;
        let fx = Fixture::try_start(&opts).expect("start");
        public_get(fx.addr, "/v1/enclave/attestation").json()["document"]
            .as_str()
            .expect("document")
            .to_string()
    };
    let a = attestation(5);
    assert_eq!(
        a,
        attestation(5),
        "RNG injected: equal seeds give equal enclave keys"
    );
    assert_ne!(a, attestation(6));
}

#[test]
fn fr_api_01_node_status_reports_the_anchor_as_unconfigured() {
    let fx = Fixture::start();
    let status = fx.node().status();
    assert_eq!(status.anchor, factorcheck_node::AnchorStatus::Unconfigured);
    assert_eq!(status.api_addr, fx.addr);
    assert_eq!(status.operators_up, 3);
    assert!(status.simulated_enclave);
    assert!(
        fx.warnings.text().to_lowercase().contains("anchor"),
        "the startup output says the anchor publisher is unconfigured: {}",
        fx.warnings.text()
    );
}

#[test]
fn fr_api_01_node_duplicate_registration_is_409_and_alerts_are_delivered_by_the_scheduler() {
    let fx = Fixture::world();
    let p1 = fx.offered(&fx.f1);
    let p2 = fx.offered(&fx.f2);
    let first = fx.register_through_operators(&fx.f1, &p1);
    assert_eq!(first.status, 201, "{}", first.text());
    assert_eq!(fx.log_head().0, 1);
    let second = fx.register_through_operators(&fx.f2, &p2);
    assert_eq!(second.status, 409, "{}", second.text());
    assert_eq!(second.code(), "registry.duplicate_registration");
    let details = &second.json()["error"]["details"];
    assert_eq!(details["winning_leaf_index"], 0, "{details}");
    assert_eq!(details["tree_size"], 1, "{details}");
    assert_eq!(
        fx.log_head().0,
        1,
        "the rejected append wrote no leaf (D-04)"
    );
    assert_eq!(fx.purchase_state(&fx.f2, &p2), "rejected");
    assert_eq!(fx.purchase_state(&fx.f1, &p1), "active");
    // The outbox and the scheduler are wired: a tick delivers the three duplicate alerts to their recipients.
    fx.node().tick().expect("tick");
    let delivered = fx.node().delivered_alerts();
    let mut recipients: Vec<_> = delivered.iter().map(|(who, _)| *who).collect();
    recipients.sort();
    let mut expected = vec![fx.f1.id, fx.f2.id, fx.supplier.id];
    expected.sort();
    assert_eq!(recipients, expected, "winner, rejected factor and supplier");
    let alerts = fx.get(&fx.f2, "/v1/alerts");
    assert_eq!(alerts.status, 200, "{}", alerts.text());
    assert_eq!(alerts.json()["alerts"].as_array().expect("alerts").len(), 1);
}

#[test]
fn fr_api_01_node_shutdown_closes_the_api_and_the_operators() {
    let mut fx = Fixture::start();
    let node = fx.node.take().expect("node");
    let api = node.api_addr();
    let operators = node.operator_addrs();
    assert!(can_connect(api));
    for addr in operators {
        assert!(can_connect(addr), "{addr}");
    }
    node.shutdown();
    assert!(!can_connect(api));
    for addr in operators {
        assert!(!can_connect(addr), "{addr}");
    }
}

#[test]
fn fr_api_01_node_logs_and_startup_output_contain_no_secrets() {
    let fx = Fixture::world();
    let purchase = fx.offered(&fx.f1);
    let registered = fx.register_through_operators(&fx.f1, &purchase);
    assert_eq!(registered.status, 201, "{}", registered.text());
    let output = format!("{}\n{}", fx.warnings.text(), fx.logs.text());
    let secrets = [
        hex(&whole_key()),
        hex(&dealer_seed()),
        PORTAL_TOKEN.to_string(),
        PORTAL_TRACKER.to_string(),
        hex(fx.f1.key.as_bytes()),
        hex(&fx.f1.pseudonym_seed),
        hex(invoice_key().as_bytes()),
    ];
    for secret in secrets {
        assert!(
            !output.contains(&secret),
            "secret {secret} leaked into the node output"
        );
    }
    for share in dealt_shares() {
        assert!(!output.contains(&hex(&share)));
    }
}
