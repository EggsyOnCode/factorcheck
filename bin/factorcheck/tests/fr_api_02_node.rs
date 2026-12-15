//! FR-API-02 / FR-API-01 (lane L4node): `factorcheck serve --config <file>` starts the node on 127.0.0.1 and the
//! use-case commands work against it instead of the `Detached` stand-in (D-s4-l4node-6). Black-box tests of the
//! built binary over real processes and real sockets.
//!
//! Contract of the binary (D-s4-l4node-6):
//! - `serve --config <file>` prints `factorcheck listening on <addr>` as the first stdout line once the API and
//!   the three operators accept connections; warnings (test-only dealer, simulated enclave, anchor
//!   unconfigured) go to stderr; failure prints the error body of `docs/api.md` section 5 with a `node.*` code
//!   on stderr and exits 1; a missing `--config` is a usage error (exit 2).
//! - Use-case commands talk to a node when `FACTORCHECK_NODE=<addr>` and `FACTORCHECK_KEYRING=<file>` (a JSON
//!   object of participant id to request-signing seed) are set; without `FACTORCHECK_NODE` they answer
//!   `port.unavailable`, as before.

use ed25519_dalek::SigningKey;
use factorcheck_app::{CreateProgram, RegisterParticipant};
use factorcheck_domain::shared::{
    BasisPoints, Ed25519PublicKey, EvidenceGrade, FreshnessLimit, InvoiceStatus, KeyEpoch, Money,
    ParticipantId, ParticipantRole, ProgramTerms,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn scratch(label: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "l4node-bin-{label}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).expect("dir");
    dir
}

fn participant_id(public: &[u8; 32]) -> ParticipantId {
    let mut h = Sha256::new();
    h.update(b"factorcheck/id/v1");
    h.update(b"participant");
    h.update([0u8]);
    h.update(public);
    ParticipantId::try_from_slice(&h.finalize()[..16]).expect("16 bytes")
}

struct Who {
    key: SigningKey,
    id: ParticipantId,
    role: ParticipantRole,
}

fn who(role: ParticipantRole, seed: u8) -> Who {
    let key = SigningKey::from_bytes(&[seed; 32]);
    let id = participant_id(&key.verifying_key().to_bytes());
    Who { key, id, role }
}

fn node_yaml(dir: &Path, dealer_flag: bool, with_roots: bool, signers: &Path) -> String {
    let roots = dir.join("roots.pem");
    std::fs::write(
        &roots,
        factorcheck_mock_portal::certs::Ca::generate()
            .expect("ca")
            .cert_pem(),
    )
    .expect("roots");
    let notary = SigningKey::from_bytes(&[7u8; 32])
        .verifying_key()
        .to_bytes();
    let mut whole = [0x42u8; 32];
    whole[31] = 1;
    let mut y = format!(
        "listen: 127.0.0.1:0\ncore:\n  features: {{ dev_dealer: {dealer_flag}, accept_simulated_enclave: true }}\n\
         adapters_dir: {root}/config/adapters\nnormalization_dir: {root}/config/normalization\n\
         signers_file: {signers}\nzktls:\n",
        root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").display(),
        signers = signers.display(),
    );
    if with_roots {
        y.push_str(&format!("  trusted_roots_pem_file: {}\n", roots.display()));
    }
    y.push_str(&format!("  notary_key: {}\n", hex(&notary)));
    y.push_str(&format!(
        "operators:\n  epoch: 1\n  dev_dealer:\n    whole_key: {}\n    seed: {}\nscheduler: {{ tick_millis: 0 }}\n",
        hex(&whole),
        hex(&[0x24u8; 32])
    ));
    y
}

fn write_node_config(label: &str, dealer_flag: bool, with_roots: bool) -> (PathBuf, PathBuf) {
    let dir = scratch(label);
    let signers = dir.join("signers.json");
    std::fs::write(&signers, "{}").expect("signers");
    let config = dir.join("node.yaml");
    std::fs::write(&config, node_yaml(&dir, dealer_flag, with_roots, &signers)).expect("config");
    (dir, config)
}

fn factorcheck() -> Command {
    Command::new(env!("CARGO_BIN_EXE_factorcheck"))
}

/// A running `factorcheck serve` process, killed when dropped.
struct Served {
    child: Child,
    addr: String,
    first_line: String,
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn serve(config: &Path) -> Served {
    let mut child = factorcheck()
        .args(["serve", "--config", config.to_str().expect("utf-8")])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn serve");
    let mut line = String::new();
    BufReader::new(child.stdout.take().expect("stdout"))
        .read_line(&mut line)
        .expect("read the first line");
    let addr = line
        .split_whitespace()
        .find(|w| w.starts_with("127.0.0.1:"))
        .unwrap_or_else(|| panic!("`factorcheck serve` must print `factorcheck listening on 127.0.0.1:<port>`, got {line:?}"))
        .to_string();
    Served {
        child,
        addr,
        first_line: line,
    }
}

fn cli(node: Option<&Served>, keyring: Option<&Path>, args: &[&str]) -> Output {
    let mut cmd = factorcheck();
    cmd.args(args);
    cmd.env_remove("FACTORCHECK_NODE")
        .env_remove("FACTORCHECK_KEYRING");
    if let Some(node) = node {
        cmd.env("FACTORCHECK_NODE", &node.addr);
    }
    if let Some(keyring) = keyring {
        cmd.env("FACTORCHECK_KEYRING", keyring);
    }
    cmd.output().expect("factorcheck runs")
}

fn json_out(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout is JSON ({e}): {}",
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

fn error_code(out: &Output) -> String {
    let v: Value = serde_json::from_slice(&out.stderr).unwrap_or_else(|e| {
        panic!(
            "stderr is an error body ({e}): {}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    v["error"]["code"].as_str().unwrap_or_default().to_string()
}

fn terms() -> ProgramTerms {
    ProgramTerms::new(
        vec![InvoiceStatus::Approved],
        EvidenceGrade::A,
        BasisPoints::new(8000).expect("bp"),
        BasisPoints::new(10_000).expect("bp"),
        5,
        FreshnessLimit::from_secs(86_400).expect("freshness"),
        Money::usd(0).expect("money"),
    )
    .expect("terms")
}

fn body_file(dir: &Path, name: &str, body: &impl serde::Serialize) -> String {
    let path = dir.join(name);
    std::fs::write(&path, serde_json::to_string(body).expect("json")).expect("body");
    path.to_str().expect("utf-8").to_string()
}

#[test]
fn fr_api_02_node_serve_prints_the_listening_address_and_the_start_up_warnings() {
    let (_dir, config) = write_node_config("serve", true, true);
    let mut child = factorcheck()
        .args(["serve", "--config", config.to_str().expect("utf-8")])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let mut line = String::new();
    BufReader::new(child.stdout.take().expect("stdout"))
        .read_line(&mut line)
        .expect("line");
    assert!(line.contains("listening on 127.0.0.1:"), "{line:?}");
    // The API answers on the printed address.
    let addr = line
        .split_whitespace()
        .find(|w| w.starts_with("127.0.0.1:"))
        .expect("addr")
        .to_string();
    let reply = {
        use std::io::{Read, Write};
        let mut s = std::net::TcpStream::connect(&addr).expect("connect");
        s.write_all(b"GET /v1/health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .expect("write");
        let mut text = String::new();
        s.read_to_string(&mut text).expect("read");
        text
    };
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    let _ = child.kill();
    let output = child.wait_with_output().expect("wait");
    let stderr = String::from_utf8_lossy(&output.stderr).to_lowercase();
    assert!(
        stderr.contains("test-only"),
        "the dealer warning is printed: {stderr}"
    );
    assert!(
        stderr.contains("anchor"),
        "the unconfigured anchor publisher is announced: {stderr}"
    );
    let whole = {
        let mut k = [0x42u8; 32];
        k[31] = 1;
        hex(&k)
    };
    assert!(!stderr.contains(&whole), "no key material on stderr");
}

#[test]
fn fr_api_02_node_serve_refuses_dealer_shares_without_the_dev_flag() {
    let (_dir, config) = write_node_config("nodealer", false, true);
    let out = factorcheck()
        .args(["serve", "--config", config.to_str().expect("utf-8")])
        .output()
        .expect("runs");
    assert_eq!(out.status.code(), Some(1));
    assert!(
        out.stdout.is_empty(),
        "nothing is announced when startup fails"
    );
    assert_eq!(error_code(&out), "node.dev_dealer_not_enabled");
}

#[test]
fn fr_api_02_node_serve_requires_the_zktls_trust_roots() {
    let (_dir, config) = write_node_config("noroots", true, false);
    let out = factorcheck()
        .args(["serve", "--config", config.to_str().expect("utf-8")])
        .output()
        .expect("runs");
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(error_code(&out), "node.config_invalid");
    assert!(String::from_utf8_lossy(&out.stderr).contains("trusted_roots_pem_file"));
}

#[test]
fn fr_api_02_node_serve_without_a_config_is_a_usage_error() {
    let out = factorcheck().arg("serve").output().expect("runs");
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(error_code(&out), "cli.usage");
    let out = factorcheck()
        .args(["serve", "--config", "/no/such/node.yaml"])
        .output()
        .expect("runs");
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(error_code(&out), "node.io");
}

#[test]
fn fr_api_02_node_use_case_commands_work_against_the_served_node() {
    let (dir, config) = write_node_config("cli", true, true);
    let node = serve(&config);
    assert!(
        node.first_line.contains("listening on"),
        "{}",
        node.first_line
    );
    let supplier = who(ParticipantRole::Supplier, 21);
    let keyring = dir.join("keyring.json");
    std::fs::write(
        &keyring,
        json!({ supplier.id.to_hex(): hex(supplier.key.as_bytes()) }).to_string(),
    )
    .expect("keyring");
    // participant register: self-authenticating, signed with the key from the keyring.
    let register = body_file(
        &dir,
        "register.json",
        &RegisterParticipant {
            idempotency_key: "cli-reg-1".to_string(),
            actor: supplier.id,
            program_id: None,
            role: supplier.role,
            label: "supplier".to_string(),
            signing_key: Ed25519PublicKey::from_bytes(supplier.key.verifying_key().to_bytes()),
            pseudonym_key: None,
            anchor_address: None,
        },
    );
    let out = cli(
        Some(&node),
        Some(&keyring),
        &["participant", "register", "--file", &register],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        json_out(&out),
        json!({"participant_id": supplier.id.to_hex()})
    );
    // program create: the real application creates the program and derives its id.
    let create = body_file(
        &dir,
        "program.json",
        &CreateProgram {
            idempotency_key: "cli-prog-1".to_string(),
            actor: supplier.id,
            terms: terms(),
            key_epoch: KeyEpoch::new(1),
        },
    );
    let out = cli(
        Some(&node),
        Some(&keyring),
        &["program", "create", "--file", &create],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let program = json_out(&out)["program_id"]
        .as_str()
        .expect("program_id")
        .to_string();
    assert_eq!(program.len(), 64);
    // The same command again replays, giving the same program id (idempotency over the CLI).
    let again = cli(
        Some(&node),
        Some(&keyring),
        &["program", "create", "--file", &create],
    );
    assert_eq!(json_out(&again)["program_id"], program.as_str());
    // A public log route needs no key: the log of the fresh program is empty and consistent.
    let out = cli(
        Some(&node),
        None,
        &["log", "audit", "--program", &program, "--size", "0"],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // An application error comes back with its stable code and exit code 1.
    let out = cli(
        Some(&node),
        Some(&keyring),
        &[
            "purchase",
            "status",
            &hex(&[0x99; 16]),
            "--as",
            &supplier.id.to_hex(),
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(error_code(&out), "app.not_found");
    // The use-case commands of this node never leak the keyring.
    assert!(!String::from_utf8_lossy(&out.stderr).contains(&hex(supplier.key.as_bytes())));
}

#[test]
fn fr_api_02_node_a_command_for_an_actor_without_a_key_is_unauthenticated() {
    let (dir, config) = write_node_config("nokey", true, true);
    let node = serve(&config);
    let stranger = who(ParticipantRole::Supplier, 22);
    let empty = dir.join("empty-keyring.json");
    std::fs::write(&empty, "{}").expect("keyring");
    let create = body_file(
        &dir,
        "program.json",
        &CreateProgram {
            idempotency_key: "cli-nokey".to_string(),
            actor: stranger.id,
            terms: terms(),
            key_epoch: KeyEpoch::new(1),
        },
    );
    let out = cli(
        Some(&node),
        Some(&empty),
        &["program", "create", "--file", &create],
    );
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(error_code(&out), "app.unauthenticated");
}

#[test]
fn fr_api_02_node_without_a_node_the_use_case_commands_stay_port_unavailable() {
    let dir = scratch("detached");
    let stranger = who(ParticipantRole::Supplier, 23);
    let create = body_file(
        &dir,
        "program.json",
        &CreateProgram {
            idempotency_key: "cli-detached".to_string(),
            actor: stranger.id,
            terms: terms(),
            key_epoch: KeyEpoch::new(1),
        },
    );
    let out = cli(None, None, &["program", "create", "--file", &create]);
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(error_code(&out), "port.unavailable");
}

#[test]
fn fr_api_02_node_a_dead_node_address_is_port_unavailable_not_a_hang() {
    let dir = scratch("dead");
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().expect("addr")
    };
    let stranger = who(ParticipantRole::Supplier, 24);
    let keyring = dir.join("keyring.json");
    std::fs::write(
        &keyring,
        json!({ stranger.id.to_hex(): hex(stranger.key.as_bytes()) }).to_string(),
    )
    .expect("keyring");
    let create = body_file(
        &dir,
        "program.json",
        &CreateProgram {
            idempotency_key: "cli-dead".to_string(),
            actor: stranger.id,
            terms: terms(),
            key_epoch: KeyEpoch::new(1),
        },
    );
    let out = factorcheck()
        .args(["program", "create", "--file", &create])
        .env("FACTORCHECK_NODE", closed.to_string())
        .env("FACTORCHECK_KEYRING", &keyring)
        .output()
        .expect("runs");
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(error_code(&out), "port.unavailable");
    // Clear failure: the message names the address that did not answer (and never the keyring).
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(stderr.contains(&closed.to_string()), "{stderr}");
    assert!(!stderr.contains(&hex(stranger.key.as_bytes())), "{stderr}");
}
