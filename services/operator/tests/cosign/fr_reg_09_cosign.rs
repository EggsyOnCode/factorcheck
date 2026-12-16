//! FR-REG-09, I6, D-09, D-49.6: an operator signs the EIP-712 `Anchor` digest only for a root that matches its own
//! copy of the log, that extends what it signed before, with the next nonce, its own epoch and its own program;
//! and never signs two different roots for one nonce or one size.

use crate::common::*;
use factorcheck_operator::AnchorKey;
use factorcheck_ports::PortError;

#[test]
fn fr_reg_09_cosign_signs_the_first_anchor_over_the_eip712_digest() {
    let log = SwapLog::new(1, 5);
    let op = operator_over(&log, &state_path("first"));
    let root = log.root(5);
    let r = propose(&op, &log, 5, 1);
    assert_signed(&r, 5, &root, 1);
}

#[test]
fn fr_reg_09_cosign_signer_is_the_anchor_key_address_not_a_voprf_identity() {
    let key = AnchorKey::from_hex(KEY_1).expect("key");
    assert_eq!(key.address(), ADDRESS_1);
    // the same key with a 0x prefix, uppercase and surrounding whitespace parses to the same address
    let again = AnchorKey::from_hex(&format!(" {} ", KEY_1.to_uppercase().replace("0X", "0x")))
        .expect("key");
    assert_eq!(again.address(), ADDRESS_1);
}

#[test]
fn fr_reg_09_cosign_key_parsing_rejects_garbage_and_never_prints_the_key() {
    for bad in ["", "0x12", "zz", &"00".repeat(32), &"ff".repeat(33)] {
        assert_eq!(
            AnchorKey::from_hex(bad).err(),
            Some(PortError::InvalidArgument),
            "{bad:?}"
        );
    }
    let key = AnchorKey::from_hex(KEY_1).expect("key");
    let shown = format!("{key:?}");
    assert!(!shown.contains(&KEY_1[2..]), "{shown}");
    let log = SwapLog::new(1, 2);
    let signer = open(&log, &state_path("debug")).expect("signer");
    let shown = format!("{signer:?}");
    assert!(!shown.contains(&KEY_1[2..]), "{shown}");
}

#[test]
fn fr_reg_09_cosign_identical_proposal_is_answered_again_with_the_same_signature() {
    let log = SwapLog::new(1, 4);
    let op = operator_over(&log, &state_path("idem"));
    let root = log.root(4);
    let first = assert_signed(&propose_unpublished(&op, &log, 4, 1), 4, &root, 1);
    // the repeat is not published: once the chain holds nonce 1 a repeat is refused (D-s5-l5c-1)
    let second = assert_signed(&propose_unpublished(&op, &log, 4, 1), 4, &root, 1);
    assert_eq!(first, second);
}

#[test]
fn fr_reg_09_cosign_second_anchor_extends_the_first() {
    let log = SwapLog::new(1, 3);
    let op = operator_over(&log, &state_path("second"));
    assert_signed(&propose(&op, &log, 3, 1), 3, &log.root(3), 1);
    log.grow_to(1, 7);
    assert_signed(&propose(&op, &log, 7, 2), 7, &log.root(7), 2);
    log.grow_to(1, 1000);
    assert_signed(&propose(&op, &log, 1000, 3), 1000, &log.root(1000), 3);
}

#[test]
fn fr_reg_09_cosign_refuses_a_root_that_is_not_the_roots_of_its_own_log() {
    let log = SwapLog::new(1, 5);
    let op = operator_over(&log, &state_path("badroot"));
    let mut forged = log.root(5);
    forged[0] ^= 1;
    assert_refused(&post(&op, &request(&program(), 1, 5, &forged, 1)));
    // a root of another history of the same size
    let other = SwapLog::new(2, 5);
    assert_refused(&post(&op, &request(&program(), 1, 5, &other.root(5), 1)));
    // nothing was recorded by the refusals: the honest proposal still gets nonce 1
    assert_signed(&propose(&op, &log, 5, 1), 5, &log.root(5), 1);
}

#[test]
fn fr_reg_09_cosign_refuses_a_size_its_own_log_has_not_reached_or_zero() {
    let log = SwapLog::new(1, 5);
    let op = operator_over(&log, &state_path("size"));
    let ahead = SwapLog::new(1, 9);
    assert_refused(&post(&op, &request(&program(), 1, 9, &ahead.root(9), 1)));
    assert_refused(&post(&op, &request(&program(), 1, 0, &[0u8; 32], 1)));
}

#[test]
fn fr_reg_09_cosign_refuses_a_wrong_epoch() {
    let log = SwapLog::new(1, 5);
    let op = operator_over(&log, &state_path("epoch"));
    for epoch in [0u32, 2, u32::MAX] {
        assert_refused(&post(&op, &request(&program(), epoch, 5, &log.root(5), 1)));
    }
    assert_signed(&propose(&op, &log, 5, 1), 5, &log.root(5), 1);
}

#[test]
fn fr_reg_09_cosign_refuses_another_program() {
    let log = SwapLog::new(1, 5);
    let op = operator_over(&log, &state_path("program"));
    let other = factorcheck_domain::shared::ProgramId::from_bytes([8; 32]);
    assert_refused(&post(&op, &request(&other, 1, 5, &log.root(5), 1)));
}

#[test]
fn fr_reg_09_cosign_refuses_a_wrong_nonce_first_and_after_a_signature() {
    let log = SwapLog::new(1, 6);
    let op = operator_over(&log, &state_path("nonce"));
    for nonce in [0u64, 2, 3, u64::MAX] {
        assert_refused(&propose(&op, &log, 3, nonce));
    }
    assert_signed(&propose(&op, &log, 3, 1), 3, &log.root(3), 1);
    // the next nonce is 2: not 1 with a new root, not 3 (skipping), not 0
    for nonce in [0u64, 3, 4] {
        assert_refused(&propose(&op, &log, 6, nonce));
    }
    assert_signed(&propose(&op, &log, 6, 2), 6, &log.root(6), 2);
}

#[test]
fn fr_reg_09_cosign_never_signs_two_different_roots_for_one_nonce() {
    let log = SwapLog::new(1, 3);
    let op = operator_over(&log, &state_path("twice-nonce"));
    assert_signed(&propose(&op, &log, 3, 1), 3, &log.root(3), 1);
    log.grow_to(1, 6);
    assert_refused(&propose(&op, &log, 6, 1));
    // not even the same size with a different history
    log.replace(2, 3);
    assert_refused(&propose(&op, &log, 3, 1));
}

#[test]
fn fr_reg_09_cosign_never_signs_two_different_roots_for_one_size() {
    let log = SwapLog::new(1, 3);
    let op = operator_over(&log, &state_path("twice-size"));
    let first = log.root(3);
    assert_signed(&propose(&op, &log, 3, 1), 3, &first, 1);
    // the same size and root again at the next nonce: size must be strictly greater (D-09)
    assert_refused(&propose(&op, &log, 3, 2));
    // a different root of the same size at the next nonce
    log.replace(2, 3);
    assert_ne!(log.root(3), first);
    assert_refused(&propose(&op, &log, 3, 2));
}

#[test]
fn fr_reg_09_cosign_refuses_a_smaller_size_than_the_last_signed() {
    let log = SwapLog::new(1, 7);
    let op = operator_over(&log, &state_path("smaller"));
    assert_signed(&propose(&op, &log, 7, 1), 7, &log.root(7), 1);
    for size in [1u64, 4, 6] {
        assert_refused(&propose(&op, &log, size, 2));
    }
}

#[test]
fn fr_reg_09_cosign_refuses_a_root_that_does_not_extend_the_previous_anchor() {
    let log = SwapLog::new(1, 3);
    let op = operator_over(&log, &state_path("fork"));
    assert_signed(&propose(&op, &log, 3, 1), 3, &log.root(3), 1);
    // a history that rewrote the first three leaves and then grew: the root matches the (rewritten) log the
    // operator now sees at size 6, but it does not extend what the operator signed
    log.replace(2, 6);
    assert_refused(&propose(&op, &log, 6, 2));
}

#[test]
fn fr_reg_09_cosign_a_rewritten_first_leaf_is_never_anchored_after_a_restart_either() {
    let log = SwapLog::new(1, 4);
    let path = state_path("fork-restart");
    {
        let op = operator_over(&log, &path);
        assert_signed(&propose(&op, &log, 4, 1), 4, &log.root(4), 1);
    }
    log.replace(3, 9);
    let op = operator_over(&log, &path);
    assert_refused(&propose(&op, &log, 9, 2));
}

#[test]
fn fr_reg_09_cosign_ignores_a_previous_root_supplied_by_the_proposer() {
    let log = SwapLog::new(1, 3);
    let op = operator_over(&log, &state_path("proposer-previous"));
    assert_signed(&propose(&op, &log, 3, 1), 3, &log.root(3), 1);
    log.replace(2, 6);
    let mut body: serde_json::Value =
        serde_json::from_slice(&request(&program(), 1, 6, &log.root(6), 2)).expect("json");
    // the proposer claims the previous anchor was the rewritten history's own size-3 root
    body["previous_size"] = serde_json::json!(3);
    body["previous_root"] = serde_json::json!(hex(&log.root(3)));
    body["consistency_proof"] = serde_json::json!([]);
    assert_refused(&post(&op, body.to_string().as_bytes()));
}

#[test]
fn fr_reg_09_cosign_malformed_requests_are_400_and_change_nothing() {
    let log = SwapLog::new(1, 3);
    let op = operator_over(&log, &state_path("malformed"));
    let good: serde_json::Value =
        serde_json::from_slice(&request(&program(), 1, 3, &log.root(3), 1)).expect("json");
    let mut bodies: Vec<Vec<u8>> = vec![b"".to_vec(), b"not json".to_vec(), b"[]".to_vec()];
    for field in ["program_id", "epoch", "size", "root", "nonce"] {
        let mut missing = good.clone();
        missing.as_object_mut().expect("object").remove(field);
        bodies.push(missing.to_string().into_bytes());
    }
    let mut short_root = good.clone();
    short_root["root"] = serde_json::json!("abcd");
    bodies.push(short_root.to_string().into_bytes());
    let mut negative = good.clone();
    negative["size"] = serde_json::json!(-1);
    bodies.push(negative.to_string().into_bytes());
    let mut float = good.clone();
    float["nonce"] = serde_json::json!(1.5);
    bodies.push(float.to_string().into_bytes());
    for body in bodies {
        let r = post(&op, &body);
        assert_eq!(r.status, 400, "{}", String::from_utf8_lossy(&body));
        assert_eq!(json_of(&r)["error"]["code"], "port.invalid_argument");
    }
    assert_signed(&propose(&op, &log, 3, 1), 3, &log.root(3), 1);
}

#[test]
fn fr_reg_09_cosign_an_operator_without_an_anchor_signer_is_unavailable() {
    let op = plain();
    let r = post(&op, &request(&program(), 1, 3, &[1u8; 32], 1));
    assert_eq!(r.status, 503, "{}", r.body);
    assert_eq!(json_of(&r)["error"]["code"], "port.unavailable");
}

#[test]
fn fr_reg_09_cosign_concurrent_proposals_for_one_nonce_sign_roots_of_one_history() {
    // D-s5-l5c-1 replaces "exactly one root per nonce": several growing roots of one history may be signed for
    // a nonce the chain has not used, in any order that never goes backwards; nothing else is.
    let log = SwapLog::new(1, 12);
    let op = operator_over(&log, &state_path("race"));
    let sizes: Vec<u64> = (3..=12).collect();
    let answers: Vec<(u64, u16)> = std::thread::scope(|s| {
        let handles: Vec<_> = sizes
            .iter()
            .map(|&size| {
                let (op, log) = (&op, &log);
                s.spawn(move || (size, propose_unpublished(op, log, size, 1).status))
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("thread"))
            .collect()
    });
    assert!(
        answers.iter().all(|a| a.1 == 200 || a.1 == 409),
        "{answers:?}"
    );
    assert!(answers.iter().any(|a| a.1 == 200), "{answers:?}");
    // the answers were serialized: nothing smaller than the largest signed size can be signed afterwards
    let largest = answers
        .iter()
        .filter(|a| a.1 == 200)
        .map(|a| a.0)
        .max()
        .expect("one");
    for size in 3..largest {
        assert_refused(&propose_unpublished(&op, &log, size, 1));
    }
    assert_signed(
        &propose_unpublished(&op, &log, largest, 1),
        largest,
        &log.root(largest),
        1,
    );
}
