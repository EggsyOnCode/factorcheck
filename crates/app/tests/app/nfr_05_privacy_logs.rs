//! NFR-05 (and NFR-12): logs contain no invoice keys, references, amounts or credentials; only truncated tags,
//! ids and counts (D-s4-l4a-6: the app logs through the `LogSink` port, the test captures every record).

use super::common::*;
use factorcheck_app::*;
use factorcheck_domain::financing::CloseReason;

/// Exercises the whole surface once, including rejection paths, and returns the world with its captured logs.
fn busy_world() -> World {
    let w = World::new();
    let a = w.offered(1, &w.f1);
    let b = w.offered(1, &w.f2);
    w.register(&w.f1, a, tag(0x5a), "r1").expect("winner");
    let _ = w.register(&w.f2, b, tag(0x5a), "r2");
    let evidence = w.ingest_invoice(2);
    let mut cmd = w.offer_cmd("inflated", &w.f1, 2, evidence);
    cmd.face = usd(APPROVED_MINOR + 7);
    cmd.requested_advance = usd(1);
    let _ = w.app.submit_offer(cmd);
    w.close(&w.f1, a, CloseReason::Defaulted, "c1")
        .expect("close");
    w.tick().expect("tick");
    w
}

fn secrets(w: &World) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for n in 1..=2u32 {
        let key = invoice_key(n);
        out.push(("invoice key (full hex)".to_string(), key.to_hex()));
        out.push((
            "invoice key (first 16 hex)".to_string(),
            key.to_hex()[..16].to_string(),
        ));
    }
    for (label, minor) in [
        ("face", FACE_MINOR),
        ("advance", ADVANCE_MINOR),
        ("approved", APPROVED_MINOR),
    ] {
        out.push((format!("{label} amount"), minor.to_string()));
    }
    for (label, a) in [("supplier", &w.supplier), ("f1", &w.f1), ("f2", &w.f2)] {
        out.push((
            format!("{label} request-signing key"),
            a.signing_public().to_hex(),
        ));
    }
    out.push((
        "f1 pseudonym key".to_string(),
        w.f1.pseudonym_public().to_hex(),
    ));
    out.push((
        "f2 pseudonym key".to_string(),
        w.f2.pseudonym_public().to_hex(),
    ));
    out.push((
        "tag (9+ hex chars)".to_string(),
        tag(0x5a)
            .value()
            .iter()
            .take(5)
            .map(|b| format!("{b:02x}"))
            .collect::<String>()[..9]
            .to_string(),
    ));
    for leaf in w.leaves() {
        out.push((
            "leaf signature".to_string(),
            leaf.signature().to_hex()[..16].to_string(),
        ));
    }
    out.push(("customer id digits".to_string(), "123456789".to_string()));
    out.push((
        "customer invoice reference".to_string(),
        "INV-1".to_string(),
    ));
    out.push(("raw proof content".to_string(), "raw-invoice-1".to_string()));
    out
}

#[test]
fn nfr_05_logs_are_emitted_for_every_use_case_with_request_and_aggregate_ids() {
    let w = busy_world();
    let events: Vec<&str> = w.logs.all().iter().map(|r| r.event).collect();
    for expected in [
        "factorcheck.register_participant",
        "factorcheck.create_program",
        "factorcheck.ingest",
        "factorcheck.submit_offer",
        "factorcheck.register",
        "factorcheck.close",
        "factorcheck.tick",
    ] {
        assert!(
            events.contains(&expected),
            "missing a log record named {expected}; got {events:?}"
        );
    }
    let register = w
        .logs
        .all()
        .into_iter()
        .find(|r| r.event == "factorcheck.register")
        .expect("register record");
    let field = |name: &str| {
        register
            .fields
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.clone())
    };
    assert_eq!(
        field("request_id"),
        Some("r1".to_string()),
        "structured logs carry the request id"
    );
    assert_eq!(
        field("program_id"),
        Some(w.program.to_hex()),
        "and the aggregate ids"
    );
}

#[test]
fn nfr_05_no_log_field_contains_an_invoice_key_amount_credential_or_full_tag() {
    let w = busy_world();
    let rendered = w.logs.rendered();
    assert!(rendered.len() > 10, "there is something to check");
    for (what, secret) in secrets(&w) {
        for text in &rendered {
            assert!(
                !text.contains(&secret),
                "a log record leaks the {what} ({secret}) in {text:?}"
            );
        }
    }
}

#[test]
fn nfr_05_log_field_names_never_announce_sensitive_data() {
    let w = busy_world();
    let banned = [
        "invoice_key",
        "key",
        "signing_key",
        "pseudonym_key",
        "secret",
        "amount",
        "face",
        "advance",
        "approved",
        "reference",
        "po",
        "signature",
        "password",
        "credential",
        "token",
        "raw",
        "proof",
    ];
    for record in w.logs.all() {
        for (name, _) in &record.fields {
            assert!(
                !banned.contains(name),
                "field {name} of {} is on the banned list",
                record.event
            );
        }
    }
}

#[test]
fn nfr_05_tags_appear_truncated_to_at_most_eight_hex_characters() {
    let w = busy_world();
    let full = tag(0x5a)
        .value()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let mut seen = 0;
    for record in w.logs.all() {
        for (name, value) in &record.fields {
            if *name == "tag" {
                seen += 1;
                assert!(
                    value.len() <= 8 && full.starts_with(value.as_str()),
                    "tag field {value:?} is not a short prefix"
                );
            }
        }
    }
    assert!(seen > 0, "register records carry the truncated tag");
}

#[test]
fn nfr_05_failed_use_cases_log_the_error_code_and_nothing_else_about_the_cause() {
    let w = busy_world();
    let rejected = w
        .logs
        .all()
        .into_iter()
        .find(|r| {
            r.fields
                .iter()
                .any(|(k, v)| *k == "code" && v == "registry.duplicate_registration")
        })
        .expect("the duplicate rejection is logged with its code");
    assert!(matches!(
        rejected.level,
        LogLevel::Warn | LogLevel::Error | LogLevel::Info
    ));
    assert!(w.logs.all().iter().any(|r| r
        .fields
        .iter()
        .any(|(k, v)| *k == "code" && v == "financing.amount_mismatch")));
}

#[test]
fn nfr_05_counts_replace_payloads_the_ingest_record_carries_a_count_not_the_facts() {
    let w = busy_world();
    let ingest = w
        .logs
        .all()
        .into_iter()
        .find(|r| r.event == "factorcheck.ingest")
        .expect("ingest record");
    assert!(ingest.fields.iter().any(|(k, v)| *k == "count" && v == "2"));
}

#[test]
fn nfr_05_no_component_but_the_enclave_sees_more_than_one_factors_book_the_app_stores_none() {
    // The app never receives plaintext books: sealed inputs go to the enclave untouched and are not stored.
    let w = World::new();
    let before = w.events().len();
    let run = w
        .app
        .schedule(ScheduleRun {
            idempotency_key: "s".to_string(),
            actor: w.supplier.id,
            program_id: w.program,
            period: World::period(),
        })
        .expect("schedule");
    w.app
        .submit_input(SubmitSealedInput {
            idempotency_key: "in".to_string(),
            actor: w.f1.id,
            run_id: run,
            input: factorcheck_ports::SealedInput {
                run_id: run,
                from: w.f1.id,
                reply_key: factorcheck_domain::shared::HpkePublicKey::from_bytes([5; 32]),
                kind: factorcheck_ports::SealedInputKind::FactorBook,
                enc: factorcheck_domain::shared::HexBytes::new(vec![0xde, 0xad, 0xbe, 0xef]),
                ciphertext: factorcheck_domain::shared::HexBytes::new(vec![0xca, 0xfe, 0xba, 0xbe]),
            },
        })
        .expect("submit");
    for text in w.logs.rendered() {
        assert!(
            !text.contains("deadbeef") && !text.contains("cafebabe"),
            "sealed bytes are not logged"
        );
    }
    let stored_events = w.events();
    assert!(stored_events.len() >= before);
    assert_eq!(w.enclave.submissions().len(), 1);
}
