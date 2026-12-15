//! FR-API-02: the CLI exposes the same use cases as the HTTP API (D-31, docs/api.md section 7), calling the
//! driving ports in process. Body commands read the command JSON (the DTO of `factorcheck-app`, same field
//! names as the HTTP body) from `--file`; read commands take ids as arguments and the caller as `--as`.

use super::common::*;
use factorcheck_app::{
    ClosePurchase, ConsentToDisclose, IngestSourceRecords, Register, RegisterParticipant,
};
use factorcheck_domain::financing::CloseReason;
use factorcheck_domain::shared::{
    Ed25519PublicKey, EvidenceId, KeyEpoch, LeafIndex, ParticipantRole, ProgramId, PurchaseId,
    RunId, Tag, TreeSize,
};
use serde_json::json;

#[test]
fn fr_api_02_participant_register_passes_the_file_command_to_the_program_service() {
    let cmd = RegisterParticipant {
        idempotency_key: "k-1".to_string(),
        actor: pid(1),
        program_id: Some(prog(1)),
        role: ParticipantRole::Factor,
        label: "factor one".to_string(),
        signing_key: Ed25519PublicKey::from_bytes([0x11; 32]),
        pseudonym_key: Some(Ed25519PublicKey::from_bytes([0x22; 32])),
        anchor_address: None,
    };
    let file = tmp_file(
        "participant.json",
        &serde_json::to_string(&cmd).expect("json"),
    );
    let stub = Stub::new();
    let out = stub.run(&["participant", "register", "--file", &file]);
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!(stub.calls(), vec![Call::RegisterParticipant(cmd)]);
    assert_eq!(
        json_stdout(&out),
        json!({ "participant_id": hex_of([2u8; 16]) })
    );
    assert_eq!(out.stderr, "");
}

#[test]
fn fr_api_02_evidence_ingest_returns_the_evidence_ids_in_order() {
    let cmd = IngestSourceRecords {
        idempotency_key: "k-2".to_string(),
        actor: pid(1),
        program_id: prog(1),
        records: Vec::new(),
    };
    let file = tmp_file("ingest.json", &serde_json::to_string(&cmd).expect("json"));
    let stub = Stub::new();
    let out = stub.run(&["evidence", "ingest", "--file", &file]);
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!(stub.calls(), vec![Call::Ingest(cmd)]);
    assert_eq!(
        json_stdout(&out),
        json!({ "evidence_ids": [hex_of([3u8; 16]), hex_of([4u8; 16])] })
    );
}

#[test]
fn fr_api_02_purchase_close_succeeds_with_an_empty_object() {
    let cmd = ClosePurchase {
        idempotency_key: "k-3".to_string(),
        actor: pid(1),
        purchase_id: PurchaseId::from_bytes([5; 16]),
        reason: CloseReason::Withdrawn,
    };
    let file = tmp_file("close.json", &serde_json::to_string(&cmd).expect("json"));
    let stub = Stub::new();
    let out = stub.run(&["purchase", "close", "--file", &file]);
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!(stub.calls(), vec![Call::Close(cmd)]);
    assert_eq!(out.stdout, "{}\n");
}

#[test]
fn fr_api_02_registry_register_reports_the_application_error_code() {
    let cmd = Register {
        idempotency_key: "k-4".to_string(),
        actor: pid(1),
        purchase_id: PurchaseId::from_bytes([5; 16]),
        tag: Tag::new([0xaa; 32], KeyEpoch::new(1)),
    };
    let file = tmp_file("register.json", &serde_json::to_string(&cmd).expect("json"));
    let stub = Stub::new();
    let out = stub.run(&["registry", "register", "--file", &file]);
    assert_eq!(stub.calls(), vec![Call::Register(cmd)]);
    assert_eq!(out.code, 1, "application errors exit 1");
    assert_eq!(out.stdout, "", "nothing on stdout when the use case failed");
    assert_eq!(
        error_code(&out),
        APP_ERR_CODE,
        "same error codes as the HTTP API"
    );
}

#[test]
fn fr_api_02_alert_consent_passes_the_command_through() {
    let cmd = ConsentToDisclose {
        idempotency_key: "k-5".to_string(),
        actor: pid(1),
        alert_id: alert_id(6),
    };
    let file = tmp_file("consent.json", &serde_json::to_string(&cmd).expect("json"));
    let stub = Stub::new();
    let out = stub.run(&["alert", "consent", "--file", &file]);
    assert_eq!(stub.calls(), vec![Call::Consent(cmd)]);
    assert_eq!(out.code, 1);
    assert_eq!(error_code(&out), APP_ERR_CODE);
}

#[test]
fn fr_api_02_every_body_command_rejects_an_invalid_body_without_calling_the_service() {
    let file = tmp_file("empty_object.json", "{}");
    let stub = Stub::new();
    let table: [&[&str]; 11] = [
        &["program", "create"],
        &["participant", "register"],
        &["evidence", "ingest"],
        &["offer", "submit"],
        &["purchase", "receipt"],
        &["purchase", "close"],
        &["registry", "intent"],
        &["registry", "register"],
        &["run", "schedule"],
        &["run", "input"],
        &["alert", "consent"],
    ];
    for words in table {
        let mut args: Vec<&str> = words.to_vec();
        args.extend(["--file", &file]);
        let out = stub.run(&args);
        assert_eq!(out.code, 1, "{words:?}: {out:?}");
        assert_eq!(error_code(&out), "app.invalid_request", "{words:?}");
        assert_eq!(out.stdout, "", "{words:?}");
    }
    assert_eq!(
        stub.calls(),
        Vec::new(),
        "no use case is called for a body that does not parse"
    );
}

#[test]
fn fr_api_02_unknown_fields_in_a_body_are_rejected() {
    let cmd = ConsentToDisclose {
        idempotency_key: "k".to_string(),
        actor: pid(1),
        alert_id: alert_id(6),
    };
    let mut value = serde_json::to_value(&cmd).expect("value");
    value["surprise"] = json!(1);
    let file = tmp_file("consent_extra.json", &value.to_string());
    let stub = Stub::new();
    let out = stub.run(&["alert", "consent", "--file", &file]);
    assert_eq!(out.code, 1);
    assert_eq!(error_code(&out), "app.invalid_request");
    assert_eq!(stub.calls(), Vec::new());
}

#[test]
fn fr_api_02_missing_body_file_is_an_io_error_not_a_panic() {
    let stub = Stub::new();
    let out = stub.run(&[
        "alert",
        "consent",
        "--file",
        "/nonexistent/factorcheck/body.json",
    ]);
    assert_eq!(out.code, 1);
    assert_eq!(error_code(&out), "cli.io");
    assert_eq!(stub.calls(), Vec::new());
}

#[test]
fn fr_api_02_read_commands_pass_ids_and_the_caller_and_report_errors() {
    let ev = hex_of([3u8; 16]);
    let who = hex_of([9u8; 16]);
    let purchase = hex_of([5u8; 16]);
    let run = hex_of([10u8; 16]);
    let cases: [(Vec<&str>, Call); 4] = [
        (
            vec!["evidence", "get", &ev, "--as", &who],
            Call::EvidenceGet(EvidenceId::from_bytes([3; 16]), pid(9)),
        ),
        (
            vec!["evidence", "verify", &ev, "--as", &who],
            Call::EvidenceVerify(EvidenceId::from_bytes([3; 16]), pid(9)),
        ),
        (
            vec!["purchase", "status", &purchase, "--as", &who],
            Call::Status(PurchaseId::from_bytes([5; 16]), pid(9)),
        ),
        (
            vec!["run", "result", &run, "--as", &who],
            Call::RunResult(RunId::from_bytes([10; 16]), pid(9)),
        ),
    ];
    for (args, expected) in cases {
        let stub = Stub::new();
        let out = stub.run(&args);
        assert_eq!(stub.calls(), vec![expected], "{args:?}");
        assert_eq!(out.code, 1, "{args:?}");
        assert_eq!(error_code(&out), APP_ERR_CODE, "{args:?}");
    }
}

#[test]
fn fr_api_02_run_attestation_and_alerts_dispatch() {
    let stub = Stub::new();
    let out = stub.run(&["run", "attestation"]);
    assert_eq!((out.code, error_code(&out)), (1, APP_ERR_CODE.to_string()));
    let who = hex_of([9u8; 16]);
    let out = stub.run(&["alert", "list", "--as", &who]);
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!(json_stdout(&out), json!({ "alerts": [] }));
    assert_eq!(stub.calls(), vec![Call::Attestation, Call::Alerts(pid(9))]);
}

#[test]
fn fr_api_02_registry_audit_prints_the_report_of_the_use_case() {
    let stub = Stub::new();
    let program = hex_of([1u8; 32]);
    let out = stub.run(&["log", "audit", "--program", &program, "--size", "3"]);
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!(
        stub.calls(),
        vec![Call::Audit(
            ProgramId::from_bytes([1; 32]),
            TreeSize::new(3)
        )]
    );
    assert_eq!(
        json_stdout(&out),
        serde_json::to_value(&stub.audit_report).expect("report json")
    );
}

#[test]
fn fr_api_02_registry_inclusion_and_consistency_print_the_proofs() {
    let stub = Stub::new();
    let program = hex_of([1u8; 32]);
    let out = stub.run(&[
        "registry",
        "inclusion",
        &program,
        "--index",
        "1",
        "--size",
        "4",
    ]);
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!(
        json_stdout(&out),
        json!({ "leaf_index": 1, "tree_size": 4, "path": [hex_of([9u8; 32])] })
    );
    let out = stub.run(&[
        "registry",
        "consistency",
        &program,
        "--old",
        "2",
        "--new",
        "5",
    ]);
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!(
        json_stdout(&out),
        json!({ "old_size": 2, "new_size": 5, "path": [hex_of([8u8; 32]), hex_of([6u8; 32])] })
    );
    let p = ProgramId::from_bytes([1; 32]);
    assert_eq!(
        stub.calls(),
        vec![
            Call::Inclusion(p, LeafIndex::new(1), TreeSize::new(4)),
            Call::Consistency(p, TreeSize::new(2), TreeSize::new(5)),
        ]
    );
}

#[test]
fn fr_api_02_registry_anchor_without_an_anchor_prints_an_empty_object() {
    let stub = Stub::new();
    let program = hex_of([1u8; 32]);
    let out = stub.run(&["registry", "anchor", &program]);
    assert_eq!(out.code, 0, "{out:?}");
    assert_eq!(
        out.stdout, "{}\n",
        "null is never used on the wire (docs/wire/encoding.md)"
    );
    assert_eq!(
        stub.calls(),
        vec![Call::Anchor(ProgramId::from_bytes([1; 32]))]
    );
}

#[test]
fn fr_api_02_malformed_ids_are_usage_errors_and_never_reach_a_service() {
    let stub = Stub::new();
    let who = hex_of([9u8; 16]);
    for args in [
        vec!["evidence", "get", "zz", "--as", &who],
        vec!["evidence", "get", "0011", "--as", &who],
        vec!["purchase", "status", &who],
        vec!["registry", "inclusion", "00", "--index", "1", "--size", "4"],
        vec![
            "registry",
            "inclusion",
            &hex_of([1u8; 32]),
            "--index",
            "x",
            "--size",
            "4",
        ],
    ] {
        let out = stub.run(&args);
        assert_eq!(out.code, 2, "{args:?}: {out:?}");
        assert_eq!(out.stdout, "", "{args:?}");
        assert_eq!(error_code(&out), "cli.usage", "{args:?}");
    }
    assert_eq!(stub.calls(), Vec::new());
}

#[test]
fn fr_api_02_the_same_invocation_twice_gives_byte_identical_output() {
    let program = hex_of([1u8; 32]);
    let args = [
        "registry",
        "inclusion",
        &program,
        "--index",
        "1",
        "--size",
        "4",
    ];
    let a = Stub::new().run(&args);
    let b = Stub::new().run(&args);
    assert_eq!(a, b);
}
