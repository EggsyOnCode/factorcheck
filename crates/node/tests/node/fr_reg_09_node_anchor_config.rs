//! FR-REG-09, NFR-13: the node's `anchor:` configuration. Absent means no chain, said at startup (the existing
//! status and notice); present means all keys are required, strict and never echoed; an unreachable or
//! mismatching chain refuses to start rather than falling back to a no-op publisher.

use crate::anchor_chain::{anchor_yaml, Anchored, Anvil, CHAIN_ID, OPERATOR_KEYS, SENDER_KEY};
use crate::common::*;
use factorcheck_node::{Node, NodeConfig, NodeError};

fn yaml_with(anchor: &str) -> String {
    let dir = scratch_dir("anchor-config");
    let mut opts = Opts::new();
    opts.extra = anchor.to_string();
    config_yaml(&opts, &dir)
}

fn good_anchor() -> String {
    anchor_yaml(
        "http://127.0.0.1:1",
        CHAIN_ID,
        &[0xcc; 20],
        &scratch_dir("anchor-cfg-state"),
    )
}

fn config_error(text: &str) -> String {
    // positive control: the unmodified section is valid, so the refusal below is about the change
    NodeConfig::from_yaml_str(&yaml_with(&good_anchor())).expect("the unmodified section is valid");
    match NodeConfig::from_yaml_str(text) {
        Err(NodeError::Config(message)) => message,
        Err(other) => panic!("expected NodeError::Config, got {other}"),
        Ok(_) => panic!("expected a configuration error"),
    }
}

#[test]
fn fr_reg_09_config_a_complete_anchor_section_parses_without_touching_the_chain() {
    NodeConfig::from_yaml_str(&yaml_with(&good_anchor())).expect("parses");
}

#[test]
fn fr_reg_09_config_every_anchor_key_is_required_and_named_in_the_error() {
    for key in [
        "rpc_url",
        "chain_id",
        "contract",
        "sender_key",
        "state_dir",
        "operators",
    ] {
        let text: String = good_anchor()
            .lines()
            .filter(|l| !l.trim_start().starts_with(&format!("{key}:")))
            .map(|l| format!("{l}\n"))
            .collect();
        // dropping `operators:` leaves its list items orphaned, which is an error as well
        let message = config_error(&yaml_with(&text));
        assert!(!message.is_empty(), "{key}");
        assert!(!message.contains(&SENDER_KEY[2..]), "{key}: {message}");
    }
}

#[test]
fn fr_reg_09_config_unknown_keys_and_bad_values_are_rejected_without_echoing_secrets() {
    let bad = [
        good_anchor() + "  surprise: 1\n",
        good_anchor().replace("chain_id: 31337", "chain_id: 0"),
        good_anchor().replace("chain_id: 31337", "chain_id: abc"),
        good_anchor().replace("contract: 0x", "contract: 0xzz"),
        good_anchor().replace(SENDER_KEY, "0x1234"),
        good_anchor().replace(OPERATOR_KEYS[0], "0x1234"),
        good_anchor().replace("index: 3", "index: 4"),
        good_anchor().replace("index: 2", "index: 1"),
        good_anchor().replace("rpc_url: http://127.0.0.1:1", "rpc_url: ftp://127.0.0.1:1"),
        good_anchor().replace("receipt_timeout_secs: 30", "receipt_timeout_secs: 0"),
    ];
    for text in bad {
        let message = config_error(&yaml_with(&text));
        for key in OPERATOR_KEYS.iter().chain([&SENDER_KEY]) {
            assert!(!message.contains(&key[2..]), "{message}");
        }
    }
}

#[test]
fn fr_reg_09_config_the_three_operator_anchor_keys_are_distinct() {
    let text = good_anchor().replace(OPERATOR_KEYS[1], OPERATOR_KEYS[0]);
    config_error(&yaml_with(&text));
}

#[test]
fn fr_reg_09_config_an_anchor_key_is_never_a_voprf_key_share() {
    // explicit shares: the share of operator 1 reused as its anchor key must be refused (separate keys, D-09)
    let share = hex(&dealt_shares()[0]);
    {
        let mut control = Opts::new();
        control.dev_dealer_flag = false;
        control.explicit_shares = true;
        control.extra = good_anchor();
        NodeConfig::from_yaml_str(&config_yaml(&control, &scratch_dir("anchor-share-ok")))
            .expect("distinct anchor and share keys are valid");
    }
    let mut opts = Opts::new();
    opts.dev_dealer_flag = false;
    opts.explicit_shares = true;
    opts.extra = good_anchor().replace(OPERATOR_KEYS[0], &format!("0x{share}"));
    let dir = scratch_dir("anchor-share");
    let text = config_yaml(&opts, &dir);
    match NodeConfig::from_yaml_str(&text) {
        Err(NodeError::Config(message)) => assert!(!message.contains(&share), "{message}"),
        other => panic!("expected a configuration error, got {:?}", other.err()),
    }
}

#[test]
fn fr_reg_09_config_the_sender_key_is_not_an_operator_key() {
    let text = good_anchor().replace(SENDER_KEY, OPERATOR_KEYS[2]);
    config_error(&yaml_with(&text));
}

#[test]
fn fr_reg_09_config_without_an_anchor_section_the_node_says_there_is_no_chain() {
    let fx = Fixture::start();
    assert_eq!(
        fx.node().status().anchor,
        factorcheck_node::AnchorStatus::Unconfigured
    );
    assert!(fx
        .warnings
        .text()
        .to_lowercase()
        .contains("no anchor publisher"));
}

fn start_with(anchor: &str) -> Result<Node, NodeError> {
    let dir = scratch_dir("anchor-start");
    let mut opts = Opts::new();
    opts.extra = anchor.to_string();
    let text = config_yaml(&opts, &dir);
    let config = NodeConfig::from_yaml_str(&text).expect("the configuration parses");
    let warnings = SharedBuf::default();
    Node::start(
        config,
        factorcheck_node::NodeRuntime {
            clock: std::sync::Arc::new(ManualClock::new(wall_ms())),
            signers: Default::default(),
            rng_seed: [1; 32],
            logs: std::sync::Arc::new(CollectLogs::default()),
            warnings: Box::new(warnings),
            base_dir: dir,
        },
    )
}

fn assert_refuses_to_start(result: Result<Node, NodeError>) {
    match result {
        Err(error) => {
            let message = error.to_string();
            for key in OPERATOR_KEYS.iter().chain([&SENDER_KEY]) {
                assert!(!message.contains(&key[2..]), "{message}");
            }
        }
        Ok(node) => {
            node.shutdown();
            panic!("the node must refuse to start, not fall back to no anchor");
        }
    }
}

#[test]
fn fr_reg_09_config_an_unreachable_chain_refuses_to_start() {
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().expect("addr").port()
    };
    let anchor = anchor_yaml(
        &format!("http://127.0.0.1:{dead}"),
        CHAIN_ID,
        &[0xcc; 20],
        &scratch_dir("anchor-dead"),
    );
    assert_refuses_to_start(start_with(&anchor));
}

#[test]
fn fr_reg_09_config_a_chain_id_mismatch_refuses_to_start() {
    let chain = Anvil::start();
    let contract = chain.deploy();
    let anchor = anchor_yaml(
        &chain.url(),
        84532,
        &contract,
        &scratch_dir("anchor-chainid"),
    );
    assert_refuses_to_start(start_with(&anchor));
}

#[test]
fn fr_reg_09_config_an_address_without_the_contract_refuses_to_start() {
    let chain = Anvil::start();
    let anchor = anchor_yaml(
        &chain.url(),
        CHAIN_ID,
        &[0xcc; 20],
        &scratch_dir("anchor-nocode"),
    );
    assert_refuses_to_start(start_with(&anchor));
}

#[test]
fn fr_reg_09_config_a_matching_chain_starts_and_reports_the_anchor_as_configured() {
    let a = Anchored::start(1000);
    assert_ne!(
        a.fx.node().status().anchor,
        factorcheck_node::AnchorStatus::Unconfigured
    );
}

#[test]
fn fr_reg_09_config_fixture_the_private_chain_deploys_the_real_contract() {
    // guards the fixture itself: a fresh LogAnchor has no anchors and expects nonce 1 for any program
    let chain = Anvil::start();
    let contract = chain.deploy();
    assert_eq!(chain.published(&contract), 0);
    assert_eq!(chain.next_nonce(&contract, &"07".repeat(32)), 1);
}
