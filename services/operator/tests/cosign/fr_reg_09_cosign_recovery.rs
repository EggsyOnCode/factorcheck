//! FR-REG-09, FR-REG-08, I6 (D-s5-l5c-1): co-signing that recovers after outages. Reproduces the two defects of
//! D-s5-l5b-1 and D-s5-l5b-2 at the operator with a real tag log and a fake chain behind the frozen `Anchor`
//! port:
//! (A) an operator that was down while an anchor was published refused every later anchor;
//! (B) after operators signed nonce n and the publish failed, a new leaf made every one of them refuse for ever.
//! The rule (the operator reads the chain's latest anchor through the `Anchor` port, latest only):
//! to sign (program, epoch, size, root, nonce) it needs (1) root == its own log's root at size, (2) chain view:
//! nonce == chain latest nonce + 1 (1 when none), size > chain latest size, epoch == chain latest epoch, chain
//! latest root == its own log's root at that size, RFC 9162 consistency proof from the chain's (size, root);
//! (3) own state: size >= last signed size (same root when equal), consistency proof from its last signed
//! (size, root) when greater, same epoch. State is persisted before the answer. Chain unreachable: 503.
//!
//! Expected API: `AnchorSigner::open(chain_id, contract, key, log: Arc<dyn TagLogStore + Send + Sync>,
//! chain: Arc<dyn Anchor + Send + Sync>, state_path)` (the new `chain` argument is the only change).

use crate::common::*;
fn signer_of(r: &factorcheck_operator::http::HttpResponse) -> Vec<u8> {
    unhex(json_of(r)["signer"].as_str().expect("signer"))
}

// ---- (A) an operator that was down for an anchor ----

#[test]
fn fr_reg_09_recover_an_operator_that_missed_an_anchor_signs_the_next_one() {
    let log = SwapLog::new(1, 3);
    let op = operator_over(&log, &state_path("missed"));
    // the anchor of nonce 1 was published with the other two operators' signatures; this one never saw it
    log.chain().publish_raw(1, 3, &log.root(3), 1);
    log.grow_to(1, 7);
    assert_signed(&propose(&op, &log, 7, 2), 7, &log.root(7), 2);
}

#[test]
fn fr_reg_09_recover_an_operator_that_missed_several_anchors_signs_the_next_one() {
    let log = SwapLog::new(1, 2);
    let op = operator_over(&log, &state_path("missed-many"));
    for (n, size) in [(1u64, 2u64), (2, 5), (3, 9)] {
        log.grow_to(1, size);
        log.chain().publish_raw(1, size, &log.root(size), n);
    }
    log.grow_to(1, 12);
    // the old nonce and a size that is not larger than the chain's are still refused
    assert_refused(&propose(&op, &log, 12, 1));
    assert_refused(&propose(&op, &log, 12, 5));
    assert_refused(&propose(&op, &log, 9, 4));
    assert_signed(&propose(&op, &log, 12, 4), 12, &log.root(12), 4);
}

#[test]
fn fr_reg_09_recover_three_operators_one_down_for_an_anchor_signs_when_another_goes_down() {
    let log = SwapLog::new(1, 3);
    let ops: Vec<_> = [KEY_1, KEY_2, KEY_3]
        .iter()
        .enumerate()
        .map(|(i, k)| operator_keyed(&log, &state_path(&format!("trio-{i}")), k))
        .collect();
    // anchor 1: operators 1 and 2 sign and publish; operator 3 is down
    assert_signed(
        &propose_unpublished(&ops[0], &log, 3, 1),
        3,
        &log.root(3),
        1,
    );
    assert_signed_by(
        &propose_unpublished(&ops[1], &log, 3, 1),
        &ADDRESS_2,
        3,
        &log.root(3),
        1,
    );
    log.chain().publish_raw(1, 3, &log.root(3), 1);
    // anchor 2: operator 1 is down, operators 2 and 3 are needed
    log.grow_to(1, 8);
    let second = propose_unpublished(&ops[1], &log, 8, 2);
    assert_signed_by(&second, &ADDRESS_2, 8, &log.root(8), 2);
    let third = propose_unpublished(&ops[2], &log, 8, 2);
    assert_signed_by(&third, &ADDRESS_3, 8, &log.root(8), 2);
    assert_ne!(signer_of(&second), signer_of(&third));
}

// ---- (B), (C) the publish failed, new leaves arrived ----

#[test]
fn fr_reg_09_recover_after_a_failed_publish_the_new_head_is_signed_at_the_same_nonce() {
    let log = SwapLog::new(1, 3);
    let ops: Vec<_> = [KEY_1, KEY_2, KEY_3]
        .iter()
        .enumerate()
        .map(|(i, k)| operator_keyed(&log, &state_path(&format!("failed-{i}")), k))
        .collect();
    // all three signed (3, nonce 1) and the publish failed: the chain has nothing
    for (op, address) in ops.iter().zip([&ADDRESS_1, &ADDRESS_2, &ADDRESS_3]) {
        let r = propose_unpublished(op, &log, 3, 1);
        assert_signed_by(&r, address, 3, &log.root(3), 1);
    }
    assert_eq!(log.chain().latest_nonce(), 0);
    log.grow_to(1, 6);
    for (op, address) in ops.iter().zip([&ADDRESS_1, &ADDRESS_2, &ADDRESS_3]) {
        let r = propose_unpublished(op, &log, 6, 1);
        assert_signed_by(&r, address, 6, &log.root(6), 1);
    }
}

#[test]
fn fr_reg_09_recover_after_only_one_operator_signed_the_next_head_is_signed_by_it_again() {
    let log = SwapLog::new(1, 3);
    let one = operator_keyed(&log, &state_path("one-signed-1"), KEY_1);
    let two = operator_keyed(&log, &state_path("one-signed-2"), KEY_2);
    assert_signed(&propose_unpublished(&one, &log, 3, 1), 3, &log.root(3), 1);
    log.grow_to(1, 5);
    // operator 2 returns and operator 1 is asked again for the new head: both sign it for nonce 1
    assert_signed(&propose_unpublished(&one, &log, 5, 1), 5, &log.root(5), 1);
    assert_signed_by(
        &propose_unpublished(&two, &log, 5, 1),
        &ADDRESS_2,
        5,
        &log.root(5),
        1,
    );
}

#[test]
fn fr_reg_09_recover_a_second_root_for_one_nonce_extends_the_first_and_never_goes_back() {
    let log = SwapLog::new(1, 3);
    let op = operator_over(&log, &state_path("same-nonce"));
    let first = log.root(3);
    assert_signed(&propose_unpublished(&op, &log, 3, 1), 3, &first, 1);
    log.grow_to(1, 6);
    assert_signed(&propose_unpublished(&op, &log, 6, 1), 6, &log.root(6), 1);
    // the stored last signed size never decreases: the shorter proposal is refused now
    assert_refused(&propose_unpublished(&op, &log, 3, 1));
    assert_refused(&propose_unpublished(&op, &log, 4, 1));
    // the identical request of the last signature is still answered
    assert_signed(&propose_unpublished(&op, &log, 6, 1), 6, &log.root(6), 1);
}

#[test]
fn fr_reg_09_recover_the_last_signed_size_survives_a_restart_and_never_decreases() {
    let log = SwapLog::new(1, 3);
    let path = state_path("size-restart");
    {
        let op = operator_over(&log, &path);
        assert_signed(&propose_unpublished(&op, &log, 3, 1), 3, &log.root(3), 1);
        log.grow_to(1, 6);
        assert_signed(&propose_unpublished(&op, &log, 6, 1), 6, &log.root(6), 1);
    }
    let op = operator_over(&log, &path);
    assert_refused(&propose_unpublished(&op, &log, 3, 1));
    log.grow_to(1, 9);
    assert_signed(&propose_unpublished(&op, &log, 9, 1), 9, &log.root(9), 1);
    drop(op);
    let op = operator_over(&log, &path);
    assert_refused(&propose_unpublished(&op, &log, 6, 1));
}

#[test]
fn fr_reg_09_recover_an_old_signature_published_later_is_continued_from_by_the_next_round() {
    let log = SwapLog::new(1, 3);
    let op = operator_over(&log, &state_path("old-published"));
    let root3 = log.root(3);
    assert_signed(&propose_unpublished(&op, &log, 3, 1), 3, &root3, 1);
    log.grow_to(1, 6);
    assert_signed(&propose_unpublished(&op, &log, 6, 1), 6, &log.root(6), 1);
    // somebody publishes the older, valid anchor (3, nonce 1) with the signatures they kept
    log.chain().publish_raw(1, 3, &root3, 1);
    // the next round continues from it: nonce 2; the proposal of the head (6) and of a longer head both pass
    assert_refused(&propose_unpublished(&op, &log, 6, 1));
    assert_refused(&propose_unpublished(&op, &log, 4, 2)); // below its own last signed size
    assert_signed(&propose_unpublished(&op, &log, 6, 2), 6, &log.root(6), 2);
    log.grow_to(1, 8);
    assert_signed(&propose_unpublished(&op, &log, 8, 2), 8, &log.root(8), 2);
    log.chain().publish_raw(1, 8, &log.root(8), 2);
    log.grow_to(1, 9);
    assert_signed(&propose(&op, &log, 9, 3), 9, &log.root(9), 3);
}

#[test]
fn fr_reg_09_recover_an_unauthenticated_request_cannot_pin_the_operator() {
    let log = SwapLog::new(1, 9);
    let op = operator_over(&log, &state_path("pin"));
    // anybody who reaches the route can obtain a signature for a prefix of the log and a nonce of their choice
    // within the rules; none of it stops the honest proposal of the head
    assert_signed(&propose_unpublished(&op, &log, 2, 1), 2, &log.root(2), 1);
    assert_signed(&propose_unpublished(&op, &log, 4, 1), 4, &log.root(4), 1);
    // requests that are outside the rules do not move the state either
    assert_refused(&propose_unpublished(&op, &log, 5, 7));
    assert_refused(&post(&op, &request(&program(), 1, 9, &[3u8; 32], 1)));
    assert_refused(&propose_unpublished(&op, &log, 3, 1));
    assert_signed(&propose_unpublished(&op, &log, 9, 1), 9, &log.root(9), 1);
}

// ---- (D) a lost state file: the chain's latest anchor is checked against the own log ----

#[test]
fn fr_reg_09_recover_a_lost_state_file_does_not_allow_nonce_1_again() {
    let log = SwapLog::new(1, 4);
    let path = state_path("lost-nonce");
    {
        let op = operator_over(&log, &path);
        assert_signed(&propose(&op, &log, 4, 1), 4, &log.root(4), 1);
    }
    std::fs::remove_file(&path).expect("state file existed");
    let op = operator_over(&log, &path);
    // the chain holds nonce 1: the first anchor of a fresh state is no longer nonce 1, and a size that is not
    // larger than the chain's is refused whatever the nonce
    assert_refused(&propose_unpublished(&op, &log, 4, 1));
    assert_refused(&propose_unpublished(&op, &log, 4, 2));
    log.grow_to(1, 7);
    assert_refused(&propose_unpublished(&op, &log, 7, 1));
    assert_signed(&propose_unpublished(&op, &log, 7, 2), 7, &log.root(7), 2);
}

#[test]
fn fr_reg_09_recover_a_lost_state_file_and_a_rewritten_log_never_sign() {
    let log = SwapLog::new(1, 4);
    let path = state_path("lost-rewritten");
    {
        let op = operator_over(&log, &path);
        assert_signed(&propose(&op, &log, 4, 1), 4, &log.root(4), 1);
    }
    std::fs::remove_file(&path).expect("state file existed");
    // the operator's log copy is now another history that has grown past the anchored size: its root at the
    // anchored size is not the chain's
    log.replace(2, 9);
    let op = operator_over(&log, &path);
    assert_refused(&propose_unpublished(&op, &log, 9, 2));
    assert_refused(&propose_unpublished(&op, &log, 6, 2));
}

#[test]
fn fr_reg_09_recover_a_chain_anchor_that_is_not_the_own_logs_root_blocks_signing() {
    let log = SwapLog::new(1, 6);
    let op = operator_over(&log, &state_path("chain-root"));
    log.chain().publish_raw(1, 3, &[0x99; 32], 1);
    assert_refused(&propose_unpublished(&op, &log, 6, 2));
    assert_refused(&propose_unpublished(&op, &log, 5, 2));
}

#[test]
fn fr_reg_09_recover_a_chain_anchor_beyond_the_own_log_blocks_signing() {
    let log = SwapLog::new(1, 5);
    let op = operator_over(&log, &state_path("chain-ahead"));
    let longer = SwapLog::new(1, 9);
    log.chain().publish_raw(1, 9, &longer.root(9), 1);
    assert_refused(&propose_unpublished(&op, &log, 5, 2));
    assert_refused(&post(&op, &request(&program(), 1, 9, &longer.root(9), 2)));
}

#[test]
fn fr_reg_09_recover_the_epoch_must_equal_the_chains_latest_epoch() {
    let log = SwapLog::new(1, 6);
    let op = operator_over(&log, &state_path("chain-epoch"));
    // an anchor of key epoch 2 is on the chain; this operator serves epoch 1 and the proposal says epoch 1
    log.chain().publish_raw(2, 3, &log.root(3), 1);
    assert_refused(&propose_unpublished(&op, &log, 6, 2));
}

#[test]
fn fr_reg_09_recover_the_proposal_must_extend_the_chains_anchor_with_a_larger_size() {
    let log = SwapLog::new(1, 8);
    let op = operator_over(&log, &state_path("chain-size"));
    log.chain().publish_raw(1, 5, &log.root(5), 1);
    for size in [1u64, 4, 5] {
        assert_refused(&propose_unpublished(&op, &log, size, 2));
    }
    assert_signed(&propose_unpublished(&op, &log, 6, 2), 6, &log.root(6), 2);
}

// ---- the chain view ----

#[test]
fn fr_reg_09_recover_the_operator_reads_the_chain_and_an_unreachable_chain_is_unavailable() {
    let log = SwapLog::new(1, 4);
    let op = operator_over(&log, &state_path("chain-down"));
    let before = log.chain().reads();
    assert_signed(&propose_unpublished(&op, &log, 4, 1), 4, &log.root(4), 1);
    assert!(log.chain().reads() > before, "the chain was asked");
    log.grow_to(1, 6);
    log.chain().set_down(true);
    // no signature at all, not even the identical repeat of an earlier one, and nothing is recorded
    for (size, nonce) in [(6u64, 1u64), (4, 1), (6, 2)] {
        let r = propose_unpublished(&op, &log, size, nonce);
        assert_eq!(r.status, 503, "{}", r.body);
        let j = json_of(&r);
        assert_eq!(j["error"]["code"], "port.unavailable");
        assert!(j.get("signature").is_none());
    }
    log.chain().set_down(false);
    assert_signed(&propose_unpublished(&op, &log, 6, 1), 6, &log.root(6), 1);
}

#[test]
fn fr_reg_09_recover_an_unreachable_chain_at_the_first_request_leaves_no_state() {
    let log = SwapLog::new(1, 4);
    let path = state_path("chain-down-first");
    let op = operator_over(&log, &path);
    log.chain().set_down(true);
    assert_eq!(propose_unpublished(&op, &log, 4, 1).status, 503);
    assert!(
        !path.exists() || open(&log, &path).is_ok(),
        "no half-written state"
    );
    log.chain().set_down(false);
    assert_signed(&propose_unpublished(&op, &log, 4, 1), 4, &log.root(4), 1);
}
