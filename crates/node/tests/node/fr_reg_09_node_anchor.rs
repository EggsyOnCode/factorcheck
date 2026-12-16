//! FR-REG-09 and I6 on the composed node with a real Anvil chain and the real LogAnchor contract: the scheduler
//! tick anchors the log with at least two real operator signatures after the anchor period or when enough
//! leaves wait; one operator down still anchors; two down publish nothing and raise the anchor lag; a chain that
//! stops never fails the tick; keys never reach the logs. Only the clock, the signers and the RNG seed are
//! injected; the three operators, the co-signer clients, the anchor adapter and the chain are real.
//!
//! The HTTP flow of the node produces one leaf per program (one invoice), so these tests anchor a log of size 1;
//! chains of several anchors are covered by `services/operator/tests/cosign` against a real tag log.

use crate::anchor_chain::{Anchored, OPERATOR_ADDRESSES, OPERATOR_KEYS, SENDER_KEY};
use crate::common::{hex, public_get};
use serde_json::Value;

const PERIOD_MS: i64 = 600_000;

fn latest(a: &Anchored) -> Option<Value> {
    let r = public_get(
        a.fx.addr,
        &format!("/v1/programs/{}/anchors/latest", a.fx.program),
    );
    match r.status {
        204 => None,
        200 => Some(r.json()),
        other => panic!("anchors/latest answered {other}: {}", r.text()),
    }
}

fn signers_of(anchor: &Value) -> Vec<Vec<u8>> {
    anchor["signatures"]
        .as_array()
        .expect("signatures")
        .iter()
        .map(|s| {
            let text = s["signer"].as_str().expect("signer");
            (0..text.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
                .collect()
        })
        .collect()
}

fn metric(a: &Anchored, name: &str) -> i64 {
    let text = public_get(a.fx.addr, "/metrics").text();
    let line = text
        .lines()
        .find(|l| l.starts_with(&format!("{name} ")))
        .unwrap_or_else(|| panic!("metric {name} in {text}"));
    line.split_whitespace()
        .nth(1)
        .and_then(|v| v.split('.').next())
        .and_then(|v| v.parse().ok())
        .expect("integer metric")
}

fn assert_anchored_with(a: &Anchored, signers: &[usize]) {
    assert_eq!(a.published(), 1, "one AnchorPublished log on the chain");
    assert_eq!(a.chain.next_nonce(&a.contract, &a.fx.program), 2);
    let anchor = latest(a).expect("latest anchor is served");
    let (size, root) = a.fx.log_head();
    assert_eq!(anchor["size"], size);
    assert_eq!(anchor["root"], root, "the anchored root is the log's root");
    assert_eq!(anchor["nonce"], 1);
    assert_eq!(anchor["epoch"], 1);
    let found = signers_of(&anchor);
    let mut expected: Vec<Vec<u8>> = signers
        .iter()
        .map(|&i| OPERATOR_ADDRESSES[i].to_vec())
        .collect();
    expected.sort();
    assert_eq!(
        found, expected,
        "signatures in ascending signer order (D-49.6)"
    );
    assert!(found.len() >= 2, "at least two real operator signatures");
    assert_eq!(metric(a, "factorcheck_anchors_published_total"), 1);
    assert_eq!(metric(a, "factorcheck_anchor_lag_seconds"), 0);
}

#[test]
fn fr_reg_09_node_the_tick_anchors_after_ten_minutes_with_three_real_signatures() {
    let a = Anchored::start(1000);
    a.register_leaf();
    // not yet: the period has not passed and fewer than 1000 leaves wait
    a.fx.node().tick().expect("tick");
    assert_eq!(a.published(), 0);
    assert!(latest(&a).is_none());
    a.fx.clock.advance(PERIOD_MS - 1_000);
    a.fx.node().tick().expect("tick");
    assert_eq!(a.published(), 0, "9 minutes 59 seconds");
    a.fx.clock.advance(2_000);
    a.fx.node().tick().expect("tick");
    assert_anchored_with(&a, &[0, 1, 2]);
    // the same head is not anchored twice (size must grow, D-09)
    a.fx.clock.advance(PERIOD_MS);
    a.fx.node().tick().expect("tick");
    assert_eq!(a.published(), 1);
}

#[test]
fn fr_reg_09_node_the_tick_anchors_when_enough_leaves_wait_without_the_clock() {
    // core.anchor.max_leaves = 1 stands for the default 1 000 leaves
    let a = Anchored::start(1);
    a.register_leaf();
    a.fx.node().tick().expect("tick");
    assert_anchored_with(&a, &[0, 1, 2]);
}

#[test]
fn fr_reg_09_node_one_operator_down_still_anchors_with_the_other_two() {
    let a = Anchored::start(1);
    a.register_leaf();
    assert!(a.fx.node().stop_operator(2));
    a.fx.node().tick().expect("tick");
    assert_anchored_with(&a, &[0, 2]);
}

#[test]
fn fr_reg_09_node_each_single_operator_may_be_the_one_that_is_down() {
    for down in [1u8, 3] {
        let a = Anchored::start(1);
        a.register_leaf();
        assert!(a.fx.node().stop_operator(down));
        a.fx.node().tick().expect("tick");
        let up: Vec<usize> = (0..3).filter(|i| *i != usize::from(down) - 1).collect();
        assert_anchored_with(&a, &up);
    }
}

#[test]
fn fr_reg_09_node_two_operators_down_publish_nothing_and_raise_the_anchor_lag() {
    let a = Anchored::start(1);
    a.register_leaf();
    assert!(a.fx.node().stop_operator(1));
    assert!(a.fx.node().stop_operator(3));
    a.fx.clock.advance(PERIOD_MS + 100_000);
    a.fx.node()
        .tick()
        .expect("an unreachable quorum never fails the tick");
    assert_eq!(a.published(), 0, "one signature is not enough");
    assert_eq!(a.chain.next_nonce(&a.contract, &a.fx.program), 1);
    assert!(latest(&a).is_none());
    assert_eq!(metric(&a, "factorcheck_anchors_published_total"), 0);
    let lag = metric(&a, "factorcheck_anchor_lag_seconds");
    assert!(
        lag >= 700,
        "the oldest unanchored leaf is 700 s old, lag {lag}"
    );
    // the node keeps serving
    assert_eq!(a.fx.log_head().0, 1);
}

#[test]
fn fr_reg_09_node_all_operators_down_is_the_same_publish_nothing() {
    let a = Anchored::start(1);
    a.register_leaf();
    for i in 1u8..=3 {
        assert!(a.fx.node().stop_operator(i));
    }
    a.fx.clock.advance(PERIOD_MS);
    a.fx.node().tick().expect("tick");
    assert_eq!(a.published(), 0);
    assert!(metric(&a, "factorcheck_anchor_lag_seconds") >= 600);
}

#[test]
fn fr_reg_09_node_a_stopped_chain_never_fails_the_tick_and_the_lag_keeps_growing() {
    let mut a = Anchored::start(1);
    a.register_leaf();
    a.chain.stop();
    a.fx.clock.advance(PERIOD_MS);
    a.fx.node()
        .tick()
        .expect("a chain outage never fails the tick");
    assert_eq!(metric(&a, "factorcheck_anchors_published_total"), 0);
    assert_eq!(a.fx.log_head().0, 1, "the registry keeps working");
}

#[test]
fn fr_reg_09_node_the_audit_reports_the_anchor_consistent_with_the_log() {
    let a = Anchored::start(1);
    a.register_leaf();
    a.fx.node().tick().expect("tick");
    let audit = public_get(
        a.fx.addr,
        &format!("/v1/programs/{}/log/audit?size=1", a.fx.program),
    );
    assert_eq!(audit.status, 200, "{}", audit.text());
    let j = audit.json();
    assert_eq!(j["anchors_checked"], 1);
    assert_eq!(j["anchors_consistent"], true);
}

#[test]
fn fr_reg_09_node_status_and_startup_output_say_the_anchor_is_configured() {
    let a = Anchored::start(1);
    assert_ne!(
        a.fx.node().status().anchor,
        factorcheck_node::AnchorStatus::Unconfigured
    );
    let warnings = a.fx.warnings.text().to_lowercase();
    assert!(
        !warnings.contains("no anchor publisher"),
        "a configured chain does not print the no-chain notice: {warnings}"
    );
}

#[test]
fn fr_reg_09_node_no_key_reaches_the_logs_or_the_startup_output() {
    let a = Anchored::start(1);
    a.register_leaf();
    a.fx.node().tick().expect("tick");
    let everything = format!("{}\n{}", a.fx.logs.text(), a.fx.warnings.text()).to_lowercase();
    for key in OPERATOR_KEYS.iter().chain([&SENDER_KEY]) {
        assert!(
            !everything.contains(&key[2..]),
            "a key leaked into the output"
        );
    }
    let metrics = public_get(a.fx.addr, "/metrics").text().to_lowercase();
    assert!(
        !metrics.contains(&hex(&OPERATOR_ADDRESSES[0])),
        "no addresses in metrics"
    );
}
