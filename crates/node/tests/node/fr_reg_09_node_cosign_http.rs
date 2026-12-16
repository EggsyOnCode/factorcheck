//! FR-REG-09 at the operators of a composed node: the operator's anchor-sign route answers over real HTTP, signs
//! only what its own copy of the node's log supports, and refuses everything else (wrong root, wrong epoch,
//! wrong nonce, a size its log has not reached). The route needs no participant signature (D-s5-l5b-4: the
//! operator verifies every claim against its own state and log, and the request carries no authority).

use crate::anchor_chain::{Anchored, OPERATOR_ADDRESSES};
use crate::common::{hex, http, Resp};
use serde_json::json;

fn sign(a: &Anchored, operator: usize, epoch: u32, size: u64, root_hex: &str, nonce: u64) -> Resp {
    let body = json!({
        "program_id": a.fx.program,
        "epoch": epoch,
        "size": size,
        "root": root_hex,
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

#[test]
fn fr_reg_09_node_operators_sign_the_log_head_over_http_and_refuse_the_rest() {
    let a = Anchored::start(1000);
    a.register_leaf();
    let (size, root) = a.fx.log_head();
    for (i, address) in OPERATOR_ADDRESSES.iter().enumerate() {
        let r = sign(&a, i, 1, size, &root, 1);
        assert_eq!(r.status, 200, "{}", r.text());
        let j = r.json();
        assert_eq!(j["signer"], hex(address));
        assert_eq!(j["signature"].as_str().expect("signature").len(), 130);
    }
    let mut forged = root.clone().into_bytes();
    forged[0] = if forged[0] == b'0' { b'1' } else { b'0' };
    let forged = String::from_utf8(forged).expect("ascii");
    for i in 0..3 {
        refused(&sign(&a, i, 1, size, &forged, 1));
        refused(&sign(&a, i, 2, size, &root, 1));
        refused(&sign(&a, i, 1, size, &root, 2));
        refused(&sign(&a, i, 1, size, &root, 0));
        refused(&sign(&a, i, 1, size + 1, &root, 1));
        refused(&sign(&a, i, 1, 0, &root, 1));
    }
}

#[test]
fn fr_reg_09_node_an_operator_follows_the_chains_nonce_across_the_tick_and_a_second_request() {
    let a = Anchored::start(1);
    a.register_leaf();
    a.fx.node().tick().expect("tick");
    let (size, root) = a.fx.log_head();
    // nonce 1 is on the chain now (D-s5-l5c-1: nonce = chain latest + 1): it is not signed again, and nonce 2
    // needs a larger size than the anchored one
    refused(&sign(&a, 0, 1, size, &root, 1));
    refused(&sign(&a, 0, 1, size, &root, 2));
}

#[test]
fn fr_reg_09_node_an_operator_that_is_down_refuses_connections_and_the_others_still_sign() {
    let a = Anchored::start(1000);
    a.register_leaf();
    let (size, root) = a.fx.log_head();
    assert!(a.fx.node().stop_operator(1));
    assert!(!crate::common::can_connect(a.fx.node().operator_addrs()[0]));
    assert_eq!(sign(&a, 1, 1, size, &root, 1).status, 200);
}
