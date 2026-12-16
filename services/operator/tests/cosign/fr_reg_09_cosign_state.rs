//! FR-REG-09, I6: what an operator does at its first anchor and across a restart. The previous anchored root
//! comes from the operator's own persistent state, never from the proposer. A first anchor is accepted only for
//! nonce 1 and a root the operator recomputes from its own log (trust on first use of its own log); a restart
//! reloads the state; unreadable state fails closed.

use crate::common::*;
use factorcheck_ports::PortError;

#[test]
fn fr_reg_09_state_a_restart_keeps_what_was_signed() {
    let log = SwapLog::new(1, 3);
    let path = state_path("restart");
    let first = {
        let op = operator_over(&log, &path);
        assert_signed(&propose_unpublished(&op, &log, 3, 1), 3, &log.root(3), 1)
    };
    let op = operator_over(&log, &path);
    // the same proposal (not yet on the chain) is answered again with the same signature
    assert_eq!(
        assert_signed(&propose_unpublished(&op, &log, 3, 1), 3, &log.root(3), 1),
        first
    );
    // the anchor is published; nonce 1 is now the chain's (D-s5-l5c-1: nonce must be chain + 1)
    log.chain().publish_raw(1, 3, &log.root(3), 1);
    assert_refused(&propose(&op, &log, 3, 1));
    log.grow_to(1, 6);
    assert_refused(&propose(&op, &log, 6, 1));
    // and the chain continues with nonce 2
    assert_signed(&propose(&op, &log, 6, 2), 6, &log.root(6), 2);
    drop(op);
    let op = operator_over(&log, &path);
    assert_refused(&propose(&op, &log, 6, 3));
    log.grow_to(1, 8);
    assert_signed(&propose(&op, &log, 8, 3), 8, &log.root(8), 3);
}

#[test]
fn fr_reg_09_state_refusals_leave_no_trace_across_a_restart() {
    let log = SwapLog::new(1, 4);
    let path = state_path("refusal-restart");
    {
        let op = operator_over(&log, &path);
        assert_refused(&propose(&op, &log, 4, 2));
        let mut forged = log.root(4);
        forged[31] ^= 1;
        assert_refused(&post(&op, &request(&program(), 1, 4, &forged, 1)));
    }
    let op = operator_over(&log, &path);
    assert_signed(&propose(&op, &log, 4, 1), 4, &log.root(4), 1);
}

#[test]
fn fr_reg_09_state_first_anchor_after_a_restart_without_a_signature_still_needs_nonce_1() {
    let log = SwapLog::new(1, 4);
    let path = state_path("fresh-restart");
    drop(operator_over(&log, &path));
    let op = operator_over(&log, &path);
    assert_refused(&propose(&op, &log, 4, 2));
    assert_signed(&propose(&op, &log, 4, 1), 4, &log.root(4), 1);
}

#[test]
fn fr_reg_09_state_unreadable_state_fails_closed() {
    let log = SwapLog::new(1, 3);
    let path = state_path("corrupt");
    {
        let op = operator_over(&log, &path);
        assert_signed(&propose(&op, &log, 3, 1), 3, &log.root(3), 1);
    }
    let good = std::fs::read(&path).expect("state file exists after a signature");
    for broken in [
        b"garbage".to_vec(),
        good[..good.len() / 2].to_vec(),
        Vec::new(),
    ] {
        std::fs::write(&path, &broken).expect("write");
        assert_eq!(
            open(&log, &path).err(),
            Some(PortError::Integrity),
            "{broken:?}"
        );
    }
}

#[test]
fn fr_reg_09_state_file_is_written_at_the_given_path_and_holds_no_key() {
    let log = SwapLog::new(1, 3);
    let path = state_path("nokey");
    let op = operator_over(&log, &path);
    assert_signed(&propose(&op, &log, 3, 1), 3, &log.root(3), 1);
    let bytes = std::fs::read(&path).expect("state file");
    let key = unhex(&KEY_1[2..]);
    assert!(
        !bytes.windows(key.len()).any(|w| w == key.as_slice()),
        "raw key in state"
    );
    assert!(
        !String::from_utf8_lossy(&bytes).contains(&KEY_1[2..]),
        "hex key in state"
    );
}

#[test]
fn fr_reg_09_state_a_state_for_another_chain_or_contract_is_not_reused() {
    let log = SwapLog::new(1, 3);
    let path = state_path("domain");
    {
        let op = operator_over(&log, &path);
        assert_signed(&propose(&op, &log, 3, 1), 3, &log.root(3), 1);
    }
    let key = factorcheck_operator::AnchorKey::from_hex(KEY_1).expect("key");
    let other_chain =
        factorcheck_operator::AnchorSigner::open(1, CONTRACT, key, log.clone(), log.chain(), &path);
    assert_eq!(other_chain.err(), Some(PortError::Integrity));
}
