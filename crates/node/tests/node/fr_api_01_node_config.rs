//! The node configuration (NFR-13 style): required zkTLS trust anchors with no permissive default (D-s3-l3b-9),
//! unknown keys rejected, loopback-only listening, dev flags explicit, and the shipped example parsing.

use crate::common::*;
use factorcheck_node::{NodeConfig, NodeError};
use serde_json::json;

fn config_error(yaml: &str) -> String {
    match NodeConfig::from_yaml_str(yaml) {
        Err(NodeError::Config(message)) => message,
        other => panic!("expected NodeError::Config, got {other:?}"),
    }
}

fn base_yaml() -> String {
    let dir = scratch_dir("cfg");
    config_yaml(&Opts::new(), &dir)
}

#[test]
fn fr_api_01_node_config_valid_config_parses_and_exposes_listen_and_core() {
    let config = NodeConfig::from_yaml_str(&base_yaml()).expect("parses");
    assert_eq!(config.listen(), "127.0.0.1:0");
    assert!(config.core().features.dev_dealer);
    assert!(config.core().features.accept_simulated_enclave);
}

#[test]
fn fr_api_01_node_config_zktls_trust_roots_are_required_with_no_default() {
    let mut opts = Opts::new();
    opts.roots = None;
    let message = config_error(&config_yaml(&opts, &scratch_dir("cfg")));
    assert!(message.contains("trusted_roots_pem_file"), "{message}");
}

#[test]
fn fr_api_01_node_config_the_notary_key_is_required_and_must_be_32_hex_bytes() {
    let mut opts = Opts::new();
    opts.notary_key = None;
    let message = config_error(&config_yaml(&opts, &scratch_dir("cfg")));
    assert!(message.contains("notary_key"), "{message}");
    opts.notary_key = Some("abcd".to_string());
    let message = config_error(&config_yaml(&opts, &scratch_dir("cfg")));
    assert!(message.contains("notary_key"), "{message}");
}

#[test]
fn fr_api_01_node_config_unknown_keys_are_rejected_at_every_level() {
    let top = format!("{}\nsurprise: 1\n", base_yaml());
    assert!(config_error(&top).contains("surprise"));
    let nested = base_yaml().replace("zktls:\n", "zktls:\n  permissive: true\n");
    assert!(config_error(&nested).contains("permissive"));
    let core = base_yaml().replace("core:\n", "core:\n  nonsense: 1\n");
    assert!(config_error(&core).contains("nonsense"));
}

#[test]
fn fr_api_01_node_config_core_section_is_validated_like_the_process_wide_config() {
    let bad = base_yaml().replace("core:\n", "core:\n  intent_expiry_secs: 601\n");
    let message = config_error(&bad);
    assert!(message.contains("intent_expiry_secs"), "{message}");
}

#[test]
fn fr_api_01_node_config_refuses_to_listen_on_anything_but_loopback() {
    for listen in ["0.0.0.0:8080", "192.168.1.5:8080", "[::]:8080"] {
        let bad = base_yaml().replace("listen: 127.0.0.1:0", &format!("listen: \"{listen}\""));
        let message = config_error(&bad);
        assert!(message.contains("listen"), "{listen}: {message}");
    }
}

#[test]
fn fr_api_01_node_config_debug_output_never_contains_key_material() {
    let config = NodeConfig::from_yaml_str(&base_yaml()).expect("parses");
    let debug = format!("{config:?}");
    assert!(!debug.contains(&hex(&whole_key())), "{debug}");
    assert!(!debug.contains(&hex(&dealer_seed())), "{debug}");
    assert!(!debug.contains(PORTAL_TOKEN), "{debug}");
}

#[test]
fn fr_api_01_node_config_a_missing_file_is_an_io_error_naming_the_path() {
    let path = scratch_dir("cfg").join("absent.yaml");
    match NodeConfig::from_path(&path) {
        Err(NodeError::Io(message)) => assert!(message.contains("absent.yaml"), "{message}"),
        other => panic!("expected Io, got {other:?}"),
    }
}

#[test]
fn fr_api_01_node_config_the_shipped_example_parses() {
    let path = repo_root().join("config/node.example.yaml");
    let config = NodeConfig::from_path(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert!(
        config.listen().starts_with("127.0.0.1:"),
        "{}",
        config.listen()
    );
    // The example is safe by default: the test-only dealer is off and the file says where the roots come from.
    assert!(
        !config.core().features.dev_dealer,
        "the example must not enable the dealer"
    );
    let text = std::fs::read_to_string(&path).expect("read");
    assert!(text.contains("trusted_roots_pem_file"));
    assert!(text.contains("notary_key"));
}

#[test]
fn fr_api_01_node_config_an_empty_roots_file_is_refused_at_start() {
    let mut opts = Opts::new();
    opts.roots = Some(String::new());
    let err = Fixture::try_start(&opts)
        .err()
        .expect("an empty trust store is not a default");
    assert!(
        matches!(err, NodeError::Config(ref m) if m.contains("trusted_roots_pem_file")),
        "{err}"
    );
}

#[test]
fn fr_api_01_node_config_a_missing_roots_file_is_refused_at_start() {
    let mut opts = Opts::new();
    opts.extra = String::new();
    let dir = scratch_dir("cfg");
    let yaml = config_yaml(&opts, &dir).replace("roots.pem", "no-such-roots.pem");
    let config = NodeConfig::from_yaml_str(&yaml).expect("parse does not read files");
    let result = factorcheck_node::Node::start(
        config,
        factorcheck_node::NodeRuntime {
            clock: std::sync::Arc::new(ManualClock::new(wall_ms())),
            signers: Default::default(),
            rng_seed: [1; 32],
            logs: std::sync::Arc::new(CollectLogs::default()),
            warnings: Box::new(SharedBuf::default()),
            base_dir: dir,
        },
    );
    match result {
        Err(NodeError::Io(m)) => assert!(m.contains("no-such-roots.pem"), "{m}"),
        Err(other) => panic!("expected Io, got {other:?}"),
        Ok(_) => panic!("started without trust roots"),
    }
}

#[test]
fn fr_api_01_node_config_the_simulated_enclave_needs_the_accept_flag() {
    let mut opts = Opts::new();
    opts.accept_simulated = false;
    let err = Fixture::try_start(&opts).err().expect("refused");
    assert_eq!(err, NodeError::SimulatedEnclaveNotAccepted);
}

#[test]
fn fr_api_01_node_config_relative_paths_resolve_against_the_base_dir() {
    let dir = scratch_dir("cfg-rel");
    std::fs::write(dir.join("roots-rel.pem"), &env().ca_pem).expect("roots");
    let yaml = config_yaml(&Opts::new(), &dir).replace(
        &format!("{}", dir.join("roots.pem").display()),
        "roots-rel.pem",
    );
    let config = NodeConfig::from_yaml_str(&yaml).expect("parses");
    let node = factorcheck_node::Node::start(
        config,
        factorcheck_node::NodeRuntime {
            clock: std::sync::Arc::new(ManualClock::new(wall_ms())),
            signers: Default::default(),
            rng_seed: [1; 32],
            logs: std::sync::Arc::new(CollectLogs::default()),
            warnings: Box::new(SharedBuf::default()),
            base_dir: dir,
        },
    )
    .expect("relative roots path resolved against base_dir");
    assert_eq!(
        public_get(node.api_addr(), "/v1/health").json(),
        json!({"status": "ok"})
    );
    node.shutdown();
}

#[test]
fn fr_api_01_node_config_evidence_from_an_untrusted_ca_or_notary_never_verifies() {
    // Roots of a CA that did not sign the portal: the presentation cannot verify, so the offer is not accepted.
    let mut opts = Opts::new();
    opts.roots = Some(env().other_ca_pem.clone());
    let mut fx = Fixture::try_start(&opts).expect("start");
    fx.bootstrap();
    let offer = fx.offer_response(&fx.f1);
    assert_ne!(
        offer.status,
        201,
        "evidence under an unlisted root must not verify: {}",
        offer.text()
    );
    // A different notary key: the notary signature of the presentation does not verify.
    let mut opts = Opts::new();
    opts.notary_key = Some(hex(ed25519_dalek::SigningKey::from_bytes(&[9u8; 32])
        .verifying_key()
        .as_bytes()));
    let mut fx = Fixture::try_start(&opts).expect("start");
    fx.bootstrap();
    let offer = fx.offer_response(&fx.f1);
    assert_ne!(
        offer.status,
        201,
        "evidence under another notary key must not verify: {}",
        offer.text()
    );
}
