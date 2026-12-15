//! FR-API-02 (lane l4nodetests): the paths of the `factorcheck` binary the Stage 4 tests of lane L4node leave
//! out: configuration and key-file failures at start-up (each with its documented `node.*` or `cli.*` code and
//! exit status), a malformed node address, and every use-case command without a node answering
//! `port.unavailable` (the `Detached` services). New file by design: lane l4wire edits `bin/factorcheck/src`.

use ed25519_dalek::SigningKey;
use factorcheck_app::{
    ClosePurchase, ConsentToDisclose, IngestSourceRecords, OpenRegistrationIntent, Register,
    RegisterParticipant, ScheduleRun, SubmitOffer, SubmitSealedInput,
};
use factorcheck_domain::financing::CloseReason;
use factorcheck_domain::reconciliation::RunPeriod;
use factorcheck_domain::shared::{
    AlertId, Date, EvidenceId, InvoiceKey, KeyEpoch, Money, Nonce, ParticipantId, ParticipantRole,
    ProgramId, PurchaseId, RunId, Tag,
};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

fn scratch(label: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "l4nodetests-bin-{label}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).expect("dir");
    dir
}

fn run(args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_factorcheck"));
    cmd.args(args)
        .env_remove("FACTORCHECK_NODE")
        .env_remove("FACTORCHECK_KEYRING");
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().expect("factorcheck runs")
}

fn error_body(out: &Output) -> Value {
    serde_json::from_slice(&out.stderr).unwrap_or_else(|e| {
        panic!(
            "stderr is an error body ({e}): {}",
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn code(out: &Output) -> String {
    error_body(out)["error"]["code"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

fn write(dir: &Path, name: &str, text: &str) -> String {
    let path = dir.join(name);
    std::fs::write(&path, text).expect("write");
    path.to_str().expect("utf-8").to_string()
}

#[test]
fn fr_api_02_node_cli_a_node_address_that_is_not_a_socket_address_is_a_usage_error() {
    for bad in ["not-an-address", "localhost", "127.0.0.1", ""] {
        let out = run(&["--help"], &[("FACTORCHECK_NODE", bad)]);
        assert_eq!(out.status.code(), Some(2), "{bad:?}");
        assert!(out.stdout.is_empty());
        assert_eq!(code(&out), "cli.usage");
        assert!(
            error_body(&out)["error"]["message"]
                .as_str()
                .expect("message")
                .contains("FACTORCHECK_NODE"),
            "the message names the variable"
        );
    }
}

#[test]
fn fr_api_02_node_cli_an_unreadable_keyring_file_is_node_io_and_names_the_file() {
    let dir = scratch("keyring-io");
    let missing = dir.join("no-such-keyring.json");
    let out = run(
        &["--help"],
        &[
            ("FACTORCHECK_NODE", "127.0.0.1:9"),
            ("FACTORCHECK_KEYRING", missing.to_str().expect("utf-8")),
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(code(&out), "node.io");
    let message = error_body(&out)["error"]["message"]
        .as_str()
        .expect("message")
        .to_string();
    assert!(message.contains("no-such-keyring.json"), "{message}");
}

#[test]
fn fr_api_02_node_cli_a_malformed_keyring_is_node_config_invalid_and_never_echoes_its_contents() {
    let dir = scratch("keyring-bad");
    let secret = "ab".repeat(32);
    for (name, text) in [
        ("not-json.json", "this is not json".to_string()),
        (
            "short-seed.json",
            json!({ "00".repeat(16): "abcd" }).to_string(),
        ),
        ("bad-id.json", json!({ "zz": secret.clone() }).to_string()),
    ] {
        let file = write(&dir, name, &text);
        let out = run(
            &["--help"],
            &[
                ("FACTORCHECK_NODE", "127.0.0.1:9"),
                ("FACTORCHECK_KEYRING", &file),
            ],
        );
        assert_eq!(out.status.code(), Some(1), "{name}");
        assert_eq!(code(&out), "node.config_invalid", "{name}");
        assert!(
            !String::from_utf8_lossy(&out.stderr).contains(&secret),
            "{name}: a key is never printed"
        );
    }
}

#[test]
fn fr_api_02_node_cli_a_valid_keyring_without_a_node_variable_is_ignored() {
    // `FACTORCHECK_KEYRING` alone changes nothing: no node is named, so the use cases stay detached.
    let dir = scratch("keyring-alone");
    let file = write(&dir, "keyring.json", "{}");
    let out = run(&["run", "attestation"], &[("FACTORCHECK_KEYRING", &file)]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(code(&out), "port.unavailable");
}

#[test]
fn fr_api_02_node_cli_serve_with_malformed_arguments_is_a_usage_error() {
    for args in [
        vec!["serve", "--config"],
        vec!["serve", "--bogus", "x"],
        vec!["serve", "--config", "a", "b"],
        vec!["serve", "x"],
    ] {
        let out = run(&args, &[]);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}: nothing on stdout");
        assert_eq!(code(&out), "cli.usage", "{args:?}");
    }
}

#[test]
fn fr_api_02_node_cli_serve_with_an_unreadable_or_malformed_config_fails_with_node_codes() {
    let dir = scratch("serve-config");
    let missing = dir.join("absent.yaml");
    let out = run(
        &["serve", "--config", missing.to_str().expect("utf-8")],
        &[],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(code(&out), "node.io");
    assert!(
        out.stdout.is_empty(),
        "no listening line for a node that did not start"
    );

    let broken = write(&dir, "broken.yaml", "listen: [unclosed\n");
    let out = run(&["serve", "--config", &broken], &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(code(&out), "node.config_invalid");
    assert!(out.stdout.is_empty());
}

#[test]
fn fr_api_02_node_cli_serve_with_a_missing_or_malformed_signers_file_fails_before_listening() {
    let dir = scratch("serve-signers");
    let roots = write(
        &dir,
        "roots.pem",
        &factorcheck_mock_portal::certs::Ca::generate()
            .expect("ca")
            .cert_pem(),
    );
    let base = format!(
        "listen: 127.0.0.1:0\ncore:\n  features: {{ dev_dealer: true, accept_simulated_enclave: true }}\nzktls:\n  trusted_roots_pem_file: {roots}\n  notary_key: {}\noperators:\n  epoch: 1\n  dev_dealer:\n    whole_key: {}\n    seed: {}\nscheduler: {{ tick_millis: 0 }}\n",
        "07".repeat(32),
        "42".repeat(31) + "01",
        "24".repeat(32)
    );
    // Missing file: node.io.
    let config = write(
        &dir,
        "missing-signers.yaml",
        &format!("{base}signers_file: absent-signers.json\n"),
    );
    let out = run(&["serve", "--config", &config], &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(code(&out), "node.io");
    assert!(out.stdout.is_empty());
    // Present but malformed: a node.* configuration error.
    write(&dir, "bad-signers.json", "[1, 2]");
    let config = write(
        &dir,
        "bad-signers.yaml",
        &format!("{base}signers_file: bad-signers.json\n"),
    );
    let out = run(&["serve", "--config", &config], &[]);
    assert_eq!(out.status.code(), Some(1));
    assert_ne!(code(&out), "", "an error body");
    assert!(code(&out).starts_with("node."), "{}", code(&out));
    assert!(out.stdout.is_empty());
}

fn p16() -> ParticipantId {
    ParticipantId::from_bytes([1; 16])
}

fn period() -> RunPeriod {
    RunPeriod {
        start: Date::from_ymd(2025, 10, 1).expect("date"),
        end: Date::from_ymd(2025, 10, 31).expect("date"),
    }
}

#[test]
fn fr_api_02_node_cli_every_use_case_command_without_a_node_is_port_unavailable() {
    let dir = scratch("detached-all");
    let program = ProgramId::from_bytes([2; 32]);
    let purchase = PurchaseId::from_bytes([3; 16]);
    let run_id = RunId::from_bytes([4; 16]);
    let key = SigningKey::from_bytes(&[5u8; 32]);
    let public =
        factorcheck_domain::shared::Ed25519PublicKey::from_bytes(key.verifying_key().to_bytes());
    let money = Money::usd(100).expect("money");
    let file = |name: &str, body: Value| write(&dir, name, &body.to_string());
    let participant = file(
        "participant.json",
        serde_json::to_value(RegisterParticipant {
            idempotency_key: "d-part".to_string(),
            actor: p16(),
            program_id: None,
            role: ParticipantRole::Supplier,
            label: "s".to_string(),
            signing_key: public,
            pseudonym_key: None,
            anchor_address: None,
        })
        .expect("json"),
    );
    let ingest = file(
        "ingest.json",
        serde_json::to_value(IngestSourceRecords {
            idempotency_key: "d-ingest".to_string(),
            actor: p16(),
            program_id: program,
            records: Vec::new(),
        })
        .expect("json"),
    );
    let offer = file(
        "offer.json",
        serde_json::to_value(SubmitOffer {
            idempotency_key: "d-offer".to_string(),
            actor: p16(),
            program_id: program,
            factor: p16(),
            invoice_key: InvoiceKey::from_bytes([6; 32]),
            face: money,
            requested_advance: money,
            evidence_ids: vec![EvidenceId::from_bytes([7; 16])],
        })
        .expect("json"),
    );
    let receipt = file(
        "receipt.json",
        json!({"idempotency_key": "d-receipt", "actor": p16(), "purchase_id": purchase,
               "date": Date::from_ymd(2025, 11, 3).expect("date"), "amount": money}),
    );
    let close = file(
        "close.json",
        serde_json::to_value(ClosePurchase {
            idempotency_key: "d-close".to_string(),
            actor: p16(),
            purchase_id: purchase,
            reason: CloseReason::Withdrawn,
        })
        .expect("json"),
    );
    let intent = file(
        "intent.json",
        serde_json::to_value(OpenRegistrationIntent {
            idempotency_key: "d-intent".to_string(),
            actor: p16(),
            purchase_id: purchase,
            expiry: factorcheck_domain::shared::Instant::from_millis(1_800_000_000_000),
            nonce: Nonce::from_bytes([8; 16]),
        })
        .expect("json"),
    );
    let register = file(
        "register.json",
        serde_json::to_value(Register {
            idempotency_key: "d-register".to_string(),
            actor: p16(),
            purchase_id: purchase,
            tag: Tag::new([9; 32], KeyEpoch::new(1)),
        })
        .expect("json"),
    );
    let schedule = file(
        "schedule.json",
        serde_json::to_value(ScheduleRun {
            idempotency_key: "d-run".to_string(),
            actor: p16(),
            program_id: program,
            period: period(),
        })
        .expect("json"),
    );
    let input = file(
        "input.json",
        serde_json::to_value(SubmitSealedInput {
            idempotency_key: "d-input".to_string(),
            actor: p16(),
            run_id,
            input: serde_json::from_value(factorcheck_ports_sealed(run_id)).expect("sealed input"),
        })
        .expect("json"),
    );
    let consent = file(
        "consent.json",
        serde_json::to_value(ConsentToDisclose {
            idempotency_key: "d-consent".to_string(),
            actor: p16(),
            alert_id: AlertId::from_bytes([10; 16]),
        })
        .expect("json"),
    );
    let (p, pu, r, a) = (
        program.to_hex(),
        purchase.to_hex(),
        run_id.to_hex(),
        p16().to_hex(),
    );
    let e = EvidenceId::from_bytes([7; 16]).to_hex();
    let commands: Vec<Vec<&str>> = vec![
        vec!["participant", "register", "--file", &participant],
        vec!["evidence", "ingest", "--file", &ingest],
        vec!["evidence", "get", "--as", &a, &e],
        vec!["evidence", "verify", "--as", &a, &e],
        vec!["offer", "submit", "--file", &offer],
        vec!["purchase", "receipt", "--file", &receipt],
        vec!["purchase", "close", "--file", &close],
        vec!["purchase", "status", "--as", &a, &pu],
        vec!["registry", "intent", "--file", &intent],
        vec!["registry", "register", "--file", &register],
        vec!["registry", "inclusion", "--index", "0", "--size", "1", &p],
        vec!["registry", "consistency", "--old", "1", "--new", "2", &p],
        vec!["registry", "anchor", &p],
        vec!["run", "schedule", "--file", &schedule],
        vec!["run", "result", "--as", &a, &r],
        vec!["run", "attestation"],
        vec!["run", "input", "--file", &input],
        vec!["alert", "consent", "--file", &consent],
        vec!["alert", "list", "--as", &a],
    ];
    for args in commands {
        let out = run(&args, &[]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty(), "{args:?}");
        assert_eq!(code(&out), "port.unavailable", "{args:?}");
    }
}

fn factorcheck_ports_sealed(run_id: RunId) -> Value {
    json!({
        "run_id": run_id, "from": p16(), "kind": "supplier_facts",
        "reply_key": "00".repeat(32), "enc": "00".repeat(32), "ciphertext": "00".repeat(48),
    })
}
