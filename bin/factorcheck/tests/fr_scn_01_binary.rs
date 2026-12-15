//! FR-SCN-01, FR-SCN-04 and FR-ZK-01 through the executable: `factorcheck scenario run <file>` replays on the real
//! node (D-s4-l4wire-1) and `factorcheck prove` runs the supplier-side prover against a portal and a notary.
//!
//! `prove` contract (PROVISIONAL, D-s4-l4wire-2): `--adapter <name>` plus `--arg` pairs `adapters_dir`
//! (directory of adapter YAML), `portal_addr`, `notary_addr`, `roots_file` (PEM), `reference` (the customer
//! invoice reference) and `credentials_env` (name of an environment variable holding a JSON array of
//! `[header, value]` pairs). Stdout is one compact JSON object `{"adapter", "server_name", "presentation"}` with
//! the presentation as lowercase hex; nothing else on stdout, exit 0.

use factorcheck_domain::shared::Ed25519PublicKey;
use factorcheck_mock_portal::certs::{Ca, DEFAULT_NAMES};
use factorcheck_mock_portal::{
    sample_invoices, Config as PortalConfig, Server as Portal, Tls, TlsMode,
};
use serde_json::Value;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::OnceLock;

const TOKEN: &str = "test-token";
const TRACKER: &str = "abc123zz";
const CREDENTIALS_ENV: &str = "FACTORCHECK_TEST_PROVE_CREDENTIALS";

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn factorcheck(args: &[&str], envs: &[(&str, &str)]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_factorcheck"))
        .args(args)
        .envs(envs.iter().copied())
        .output()
        .expect("factorcheck runs")
}

fn scratch(name: &str, contents: &str) -> String {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("l4wire-bin");
    std::fs::create_dir_all(&dir).expect("dir");
    let path = dir.join(name);
    std::fs::write(&path, contents).expect("write");
    path.to_str().expect("utf-8").to_string()
}

fn scenario_file(name: &str) -> String {
    let path = repo_root()
        .join("crates/harness/tests/scenarios")
        .join(format!("{name}.yaml"));
    path.to_str().expect("utf-8").to_string()
}

fn error_body(out: &Output) -> Value {
    serde_json::from_slice(&out.stderr)
        .unwrap_or_else(|e| panic!("error body: {e}: {}", String::from_utf8_lossy(&out.stderr)))
}

// ---- scenario run ---------------------------------------------------------------------------------------

#[test]
fn fr_scn_01_binary_scenario_run_prints_the_deterministic_json_report() {
    let file = scenario_file("st01-happy-path");
    let out = factorcheck(&["scenario", "run", &file], &[]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).expect("stdout is the JSON report");
    assert_eq!(report["scenario"], "st01-happy-path");
    assert_eq!(report["schema_version"], 1);
    let library = factorcheck_harness::run_yaml(&std::fs::read_to_string(&file).expect("read"))
        .expect("library run");
    assert_eq!(
        String::from_utf8(out.stdout).expect("utf-8").trim_end(),
        library.to_json()
    );
}

#[test]
fn fr_scn_04_binary_two_scenario_runs_are_byte_identical() {
    let file = scenario_file("w01-f4-divert");
    let a = factorcheck(&["scenario", "run", &file], &[]);
    let b = factorcheck(&["scenario", "run", &file], &[]);
    assert_eq!(
        a.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&a.stderr)
    );
    assert_eq!(a.stdout, b.stdout);
    let md_a = factorcheck(&["scenario", "run", &file, "--markdown"], &[]);
    let md_b = factorcheck(&["scenario", "run", &file, "--markdown"], &[]);
    assert_eq!(md_a.status.code(), Some(0));
    assert_eq!(md_a.stdout, md_b.stdout);
    assert!(String::from_utf8_lossy(&md_a.stdout).starts_with("# w01-f4-divert"));
    let text = String::from_utf8_lossy(&a.stdout);
    assert!(!text.contains("127.0.0.1"), "no address in the report");
}

#[test]
fn fr_scn_01_binary_scenario_run_reports_f4_from_real_reconciliation() {
    let out = factorcheck(&["scenario", "run", &scenario_file("w01-f4-divert")], &[]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: Value = serde_json::from_slice(&out.stdout).expect("json");
    let d = report["strategies"]
        .as_array()
        .expect("strategies")
        .iter()
        .find(|s| s["strategy"] == "D_factorcheck")
        .expect("D");
    assert_eq!(d["frauds"]["F4"]["detected"], 1);
}

#[test]
fn fr_scn_01_binary_a_failed_expectation_exits_1_with_an_error_body_and_no_report() {
    let yaml = std::fs::read_to_string(scenario_file("st03-inflated-invoice"))
        .expect("read")
        .replace("financing.amount_mismatch", "financing.stale_evidence");
    let file = scratch("st03-wrong.yaml", &yaml);
    let out = factorcheck(&["scenario", "run", &file], &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let code = error_body(&out)["error"]["code"]
        .as_str()
        .expect("code")
        .to_string();
    assert!(code.starts_with("scenario."), "{code}");
    assert_ne!(code, "cli.not_implemented");
}

#[test]
fn fr_scn_01_binary_a_malformed_scenario_exits_1_with_a_scenario_error() {
    let file = scratch("bad.yaml", "schema_version: 1\nbogus: 1\n");
    let out = factorcheck(&["scenario", "run", &file], &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let code = error_body(&out)["error"]["code"]
        .as_str()
        .expect("code")
        .to_string();
    assert!(code.starts_with("scenario."), "{code}");
}

#[test]
fn fr_scn_01_binary_a_missing_scenario_file_is_a_cli_error_not_a_panic() {
    let out = factorcheck(&["scenario", "run", "/nonexistent/none.yaml"], &[]);
    assert_ne!(out.status.code(), Some(0));
    assert_ne!(out.status.code(), Some(101), "no panic");
    assert!(out.stdout.is_empty());
    assert!(error_body(&out)["error"]["code"].is_string());
}

// ---- prove ----------------------------------------------------------------------------------------------

struct World {
    notary_addr: String,
    notary_key: Ed25519PublicKey,
    portal_addr: String,
    roots_file: String,
}

fn world() -> &'static World {
    static WORLD: OnceLock<World> = OnceLock::new();
    WORLD.get_or_init(|| {
        let notary = factorcheck_notary::Server::start(factorcheck_notary::Config {
            port: 0,
            signing_seed: [7u8; 32],
        })
        .expect("notary");
        let notary_addr = notary.addr().to_string();
        let notary_key = Ed25519PublicKey::from_bytes(notary.public_key());
        let _ = Box::leak(Box::new(notary));
        let ca = Ca::generate().expect("ca");
        let leaf = ca.issue_server(DEFAULT_NAMES).expect("leaf");
        let portal = Portal::start(PortalConfig {
            port: 0,
            token: TOKEN.to_string(),
            invoices: sample_invoices(),
            tls: Some(Tls {
                mode: TlsMode::Tls12Only,
                cert_pem: leaf.cert_pem,
                key_pem: leaf.key_pem,
            }),
        })
        .expect("portal");
        let portal_addr = portal.addr().to_string();
        let _ = Box::leak(Box::new(portal));
        World {
            notary_addr,
            notary_key,
            portal_addr,
            roots_file: scratch("roots.pem", &ca.cert_pem()),
        }
    })
}

fn credentials() -> String {
    serde_json::json!([
        ["Authorization", format!("Bearer {TOKEN}")],
        ["Cookie", format!("session={TOKEN}; tracker={TRACKER}")]
    ])
    .to_string()
}

fn prove_args(w: &World, reference: &str) -> Vec<String> {
    let adapters = repo_root().join("config/adapters");
    let mut args = vec![
        "prove".to_string(),
        "--adapter".to_string(),
        "portal-a".to_string(),
    ];
    for (k, v) in [
        (
            "adapters_dir",
            adapters.to_str().expect("utf-8").to_string(),
        ),
        ("portal_addr", w.portal_addr.clone()),
        ("notary_addr", w.notary_addr.clone()),
        ("roots_file", w.roots_file.clone()),
        ("reference", reference.to_string()),
        ("credentials_env", CREDENTIALS_ENV.to_string()),
    ] {
        args.push("--arg".to_string());
        args.push(format!("{k}={v}"));
    }
    args
}

fn hex_decode(s: &str) -> Vec<u8> {
    assert!(
        s.len().is_multiple_of(2)
            && s.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "lowercase hex"
    );
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

#[test]
fn fr_zk_01_binary_prove_produces_a_notarized_presentation_of_the_portal_invoice() {
    let w = world();
    let args = prove_args(w, "INV-1001");
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = factorcheck(&refs, &[(CREDENTIALS_ENV, &credentials())]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let body: Value = serde_json::from_slice(&out.stdout).expect("stdout is one JSON object");
    assert_eq!(body["adapter"], "portal-a");
    assert_eq!(body["server_name"], "portal-a.test");
    let bytes = hex_decode(body["presentation"].as_str().expect("presentation hex"));
    let info =
        factorcheck_zktls::inspect(&bytes, &w.notary_key).expect("the notary's signature verifies");
    assert_eq!(info.server_name, "portal-a.test");
    assert_eq!(info.tls_version, "1.2");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        !text.contains(TOKEN) && !text.contains(TRACKER),
        "credentials are never printed (FR-ZK-02)"
    );
    assert!(!String::from_utf8_lossy(&out.stderr).contains(TOKEN));
}

#[test]
fn fr_zk_01_binary_prove_without_its_arguments_is_a_usage_error() {
    let out = factorcheck(&["prove", "--adapter", "portal-a"], &[]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty());
    assert_eq!(error_body(&out)["error"]["code"], "cli.usage");
}

#[test]
fn fr_zk_01_binary_prove_with_an_unknown_adapter_fails_without_a_presentation() {
    let w = world();
    let mut args = prove_args(w, "INV-1001");
    args[2] = "no-such-portal".to_string();
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = factorcheck(&refs, &[(CREDENTIALS_ENV, &credentials())]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let code = error_body(&out)["error"]["code"]
        .as_str()
        .expect("code")
        .to_string();
    assert!(code.starts_with("source."), "{code}");
}

#[test]
fn fr_zk_01_binary_prove_with_a_missing_credentials_variable_fails_naming_the_variable_only() {
    let w = world();
    let args = prove_args(w, "INV-1001");
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = factorcheck(&refs, &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains(CREDENTIALS_ENV));
}
