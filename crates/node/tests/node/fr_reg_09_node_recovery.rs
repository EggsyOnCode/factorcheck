//! FR-REG-09, FR-REG-08, I6 (D-s5-l5c-1) on the composed node with a real Anvil chain and the real LogAnchor
//! contract: co-signing that recovers after outages. The three operators, their co-signer clients, the anchor
//! adapter and the chain are real; only the clock and the signers are injected.
//!
//! Expected API (new, `crates/node/src/node.rs`, fault injection like `stop_operator`):
//! `Node::restart_operator(&self, index: u8) -> bool` starts a stopped operator again on the SAME address,
//! reopening its anchor signer from its state file (a missing file is a first run, exactly as at node start) and
//! with the node's log and chain; false for an unknown or running operator.
//!
//! The operators of one node share the node's log object and RPC endpoint (D-s4-l4node-1): independence of the
//! operators needs separate deployment (D-s5-l5c-1). A node restart with the in-memory log leaves operators
//! refusing until the log is rebuilt; that is correct behaviour and not tested here.

use crate::anchor_chain::{
    Anchored, FUNDED, OPERATOR_ADDRESSES, OPERATOR_KEYS, SENDER_ADDRESS, SENDER_KEY,
};
use crate::common::{http, public_get, Resp};
use serde_json::{json, Value};

fn latest(a: &Anchored) -> Value {
    let r = public_get(
        a.fx.addr,
        &format!("/v1/programs/{}/anchors/latest", a.fx.program),
    );
    assert_eq!(r.status, 200, "anchors/latest: {}", r.text());
    r.json()
}

/// Indexes (0 to 2) of the operators whose signatures the anchor carries.
fn signed_by(anchor: &Value) -> Vec<usize> {
    let mut found: Vec<usize> = anchor["signatures"]
        .as_array()
        .expect("signatures")
        .iter()
        .map(|s| {
            let text = s["signer"].as_str().expect("signer");
            let bytes: Vec<u8> = (0..text.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
                .collect();
            OPERATOR_ADDRESSES
                .iter()
                .position(|a| a.as_slice() == bytes.as_slice())
                .expect("a known operator")
        })
        .collect();
    found.sort_unstable();
    found
}

fn assert_head_anchored(a: &Anchored, nonce: u64, signers: &[usize]) {
    let anchor = latest(a);
    let (size, root) = a.fx.log_head();
    assert_eq!(anchor["size"], size, "the new head is anchored");
    assert_eq!(anchor["root"], root);
    assert_eq!(anchor["nonce"], nonce);
    assert_eq!(signed_by(&anchor), signers);
    assert_eq!(a.chain.next_nonce(&a.contract, &a.fx.program), nonce + 1);
}

fn sign(a: &Anchored, operator: usize, size: u64, root: &str, nonce: u64) -> Resp {
    let body = json!({
        "program_id": a.fx.program,
        "epoch": 1,
        "size": size,
        "root": root,
        "nonce": nonce,
    })
    .to_string();
    http(
        a.fx.node().operator_addrs()[operator],
        "POST",
        "/v1/operator/anchor-sign",
        &[("Content-Type".to_string(), "application/json".to_string())],
        body.as_bytes(),
    )
}

fn refused(r: &Resp) {
    assert_eq!(r.status, 409, "{}", r.text());
    assert_eq!(r.code(), "port.integrity");
}

// ---- (a) an operator that was down while an anchor was published ----

#[test]
fn fr_reg_09_node_an_operator_that_was_down_for_an_anchor_cosigns_the_next_one_once_back() {
    let a = Anchored::start(1);
    a.register_leaf();
    assert!(a.fx.node().stop_operator(3));
    a.fx.node().tick().expect("tick");
    assert_eq!(a.published(), 1);
    assert_head_anchored(&a, 1, &[0, 1]);
    // operator 3 is back; a leaf arrives; now operator 1 is down, so the next anchor needs operator 3
    assert!(a.fx.node().restart_operator(3));
    a.add_leaf();
    assert!(a.fx.node().stop_operator(1));
    a.fx.node().tick().expect("tick");
    assert_eq!(a.published(), 2, "the second anchor was published");
    assert_head_anchored(&a, 2, &[1, 2]);
}

#[test]
fn fr_reg_09_node_restart_operator_is_for_stopped_operators_only() {
    let a = Anchored::start(1000);
    assert!(!a.fx.node().restart_operator(1), "already running");
    assert!(!a.fx.node().restart_operator(0));
    assert!(!a.fx.node().restart_operator(4));
    assert!(a.fx.node().stop_operator(2));
    assert!(a.fx.node().restart_operator(2));
    assert!(crate::common::can_connect(a.fx.node().operator_addrs()[1]));
    assert!(!a.fx.node().restart_operator(2));
}

// ---- (b) operators signed, the publish failed, new leaves arrived ----

#[test]
fn fr_reg_09_node_after_all_signed_and_the_publish_failed_the_next_tick_anchors_the_new_head() {
    let a = Anchored::start(1);
    a.register_leaf();
    // the gas payer is out of funds: the operators sign (1, nonce 1), the publish fails
    a.chain.set_balance(SENDER_ADDRESS, "0x0");
    a.fx.node()
        .tick()
        .expect("a failed publish never fails the tick");
    assert_eq!(a.published(), 0);
    assert_eq!(a.chain.next_nonce(&a.contract, &a.fx.program), 1);
    // a new leaf arrives, the gas payer is funded again
    a.add_leaf();
    a.chain.set_balance(SENDER_ADDRESS, FUNDED);
    a.fx.node().tick().expect("tick");
    assert_eq!(a.published(), 1, "the new head is anchored at nonce 1");
    let anchor = latest(&a);
    assert_eq!(anchor["size"], 2);
    assert_eq!(anchor["nonce"], 1);
    assert!(signed_by(&anchor).len() >= 2);
    assert_head_anchored(&a, 1, &signed_by(&anchor));
}

// ---- (c) only one operator signed ----

#[test]
fn fr_reg_09_node_after_only_one_operator_signed_the_next_tick_anchors_the_new_head() {
    let a = Anchored::start(1);
    a.register_leaf();
    assert!(a.fx.node().stop_operator(2));
    assert!(a.fx.node().stop_operator(3));
    a.fx.node().tick().expect("tick");
    assert_eq!(a.published(), 0, "one signature is not enough");
    // a leaf arrives and operator 2 returns; operator 3 stays down: operator 1 must sign the new head again
    a.add_leaf();
    assert!(a.fx.node().restart_operator(2));
    a.fx.node().tick().expect("tick");
    assert_eq!(a.published(), 1);
    assert_head_anchored(&a, 1, &[0, 1]);
}

// ---- (d) a lost state file ----

#[test]
fn fr_reg_09_node_an_operator_with_a_lost_state_file_checks_the_chain_before_it_signs() {
    let a = Anchored::start(1);
    a.register_leaf();
    a.fx.node().tick().expect("tick");
    assert_head_anchored(&a, 1, &[0, 1, 2]);
    let (size, root) = a.fx.log_head();
    // operator 2 loses its state file
    assert!(a.fx.node().stop_operator(2));
    std::fs::remove_file(a.state_file(2)).expect("operator 2 wrote a state file");
    assert!(a.fx.node().restart_operator(2));
    // with no state it used to sign nonce 1 again for the same root; the chain's latest anchor says that nonce
    // is taken, and the size is not larger than the anchored one
    refused(&sign(&a, 1, size, &root, 1));
    refused(&sign(&a, 1, size, &root, 2));
    // a larger log: the lost-state operator joins the next anchor, which needs it because operator 1 is down
    a.add_leaf();
    assert!(a.fx.node().stop_operator(1));
    a.fx.node().tick().expect("tick");
    assert_eq!(a.published(), 2);
    assert_head_anchored(&a, 2, &[1, 2]);
}

#[test]
fn fr_reg_09_node_a_proposal_that_does_not_extend_the_chains_anchor_is_refused() {
    let a = Anchored::start(1);
    a.register_leaf();
    a.fx.node().tick().expect("tick");
    a.add_leaf();
    let (size, root) = a.fx.log_head();
    // honest proposal for nonce 2 would pass; anything else is refused by every operator
    let mut forged = root.clone().into_bytes();
    forged[0] = if forged[0] == b'0' { b'1' } else { b'0' };
    let forged = String::from_utf8(forged).expect("ascii");
    for i in 0..3 {
        refused(&sign(&a, i, size, &forged, 2));
        refused(&sign(&a, i, size, &root, 1));
        refused(&sign(&a, i, size, &root, 3));
        refused(&sign(
            &a,
            i,
            1,
            &latest(&a)["root"].as_str().expect("root").to_string(),
            2,
        ));
    }
    for i in 0..3 {
        assert_eq!(sign(&a, i, size, &root, 2).status, 200);
    }
}

// ---- the route is unauthenticated: it must not be able to pin the operators ----

#[test]
fn fr_reg_09_node_an_unauthenticated_request_cannot_pin_the_operators() {
    let a = Anchored::start(1000);
    a.register_leaf();
    let (size, root) = a.fx.log_head();
    // anybody signs the head of the one-leaf log at nonce 1 with all three operators ...
    for i in 0..3 {
        assert_eq!(sign(&a, i, size, &root, 1).status, 200);
    }
    // ... a leaf arrives, and the application's next proposal (new head, chain nonce + 1 = 1) is still signed
    a.add_leaf();
    a.fx.clock.advance(601_000);
    a.fx.node().tick().expect("tick");
    assert_eq!(a.published(), 1);
    assert_head_anchored(&a, 1, &[0, 1, 2]);
}

// ---- the chain unreachable ----

#[test]
fn fr_reg_09_node_with_the_chain_unreachable_an_operator_answers_unavailable_and_signs_nothing() {
    let mut a = Anchored::start(1000);
    a.register_leaf();
    let (size, root) = a.fx.log_head();
    a.chain.stop();
    for i in 0..3 {
        let r = sign(&a, i, size, &root, 1);
        assert_eq!(r.status, 503, "{}", r.text());
        assert_eq!(r.code(), "port.unavailable");
        assert!(r.json().get("signature").is_none());
    }
}

#[test]
fn fr_reg_09_node_no_key_reaches_the_logs_in_the_recovery_paths() {
    let a = Anchored::start(1);
    a.register_leaf();
    a.chain.set_balance(SENDER_ADDRESS, "0x0");
    a.fx.node().tick().expect("tick");
    assert!(a.fx.node().stop_operator(1));
    assert!(a.fx.node().restart_operator(1));
    a.chain.set_balance(SENDER_ADDRESS, FUNDED);
    a.fx.node().tick().expect("tick");
    let everything = format!("{}\n{}", a.fx.logs.text(), a.fx.warnings.text()).to_lowercase();
    for key in OPERATOR_KEYS.iter().chain([&SENDER_KEY]) {
        assert!(
            !everything.contains(&key[2..]),
            "a key leaked into the output"
        );
    }
}
