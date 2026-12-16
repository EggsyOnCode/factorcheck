//! FR-ANC-04: behaviour when the transaction is sent but the receipt does not arrive in time.
//!
//! PROVISIONAL D-s5-l5a-3: `publish` waits `receipt_timeout` for the receipt and then returns
//! `PortError::Timeout`; the transaction may still be mined. Retrying the SAME `SignedAnchor` is safe and
//! converges: if the chain already holds exactly this anchor as the latest of the program (same epoch, size,
//! root, nonce) `publish` does not send another transaction and returns `Ok` with the `TxRef` of the
//! transaction that recorded it (found from the `AnchorPublished` log), so the result is never lost and the
//! anchor is never recorded twice. A different anchor with an already used nonce stays `Conflict`.

use super::common::*;
use std::time::{Duration, Instant};

use factorcheck_anchor_evm::{AnchorEvmConfig, EvmAnchor};
use factorcheck_ports::{Anchor, PortError};

const OPS: [&str; 3] = OPERATOR_KEYS;

fn wait_for_nonce(anvil: &Anvil, c: &[u8; 20], program: u8, want: u64) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while anvil.next_nonce(c, program) < want {
        assert!(Instant::now() < deadline, "transaction never mined");
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn slow_chain() -> (Anvil, [u8; 20], EvmAnchor) {
    let anvil = Anvil::start_with(31337, Some(2));
    let c = anvil.deploy();
    let adapter = EvmAnchor::connect(AnchorEvmConfig {
        receipt_timeout: Duration::from_millis(300),
        ..config(&anvil, c, Duration::from_secs(30))
    })
    .expect("connect");
    (anvil, c, adapter)
}

#[test]
fn fr_anc_04_receipt_timeout_is_a_timeout_error_and_the_anchor_lands_later() {
    let (anvil, c, adapter) = slow_chain();
    let a = anchor((31337, &c), 1, 1, 10, 0x01, 1, &[OPS[0], OPS[1]]);
    let started = Instant::now();
    assert_eq!(adapter.publish(&a), Err(PortError::Timeout));
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "returns promptly after the timeout"
    );
    wait_for_nonce(&anvil, &c, 1, 2);
    assert_eq!(anvil.published_logs(&c).len(), 1);
}

#[test]
fn fr_anc_04_retry_after_timeout_returns_the_original_transaction_without_anchoring_twice() {
    let (anvil, c, adapter) = slow_chain();
    let a = anchor((31337, &c), 1, 1, 10, 0x01, 1, &[OPS[0], OPS[1]]);
    assert_eq!(adapter.publish(&a), Err(PortError::Timeout));
    wait_for_nonce(&anvil, &c, 1, 2);
    let sender = address_of(SENDER_KEY);
    let sent_before_retry = anvil.tx_count(&sender);

    let tx = adapter.publish(&a).expect("retry converges to Ok");
    let logs = anvil.published_logs(&c);
    assert_eq!(logs.len(), 1, "anchored exactly once");
    assert_eq!(
        logs[0]["transactionHash"].as_str().expect("hash"),
        tx.0,
        "TxRef is the recording transaction"
    );
    assert_eq!(
        anvil.tx_count(&sender),
        sent_before_retry,
        "retry sent no new transaction"
    );
    assert_eq!(anvil.next_nonce(&c, 1), 2);
}

#[test]
fn fr_anc_04_immediate_retry_while_pending_never_records_twice() {
    let (anvil, c, adapter) = slow_chain();
    let a = anchor((31337, &c), 1, 1, 10, 0x01, 1, &[OPS[0], OPS[1]]);
    assert_eq!(adapter.publish(&a), Err(PortError::Timeout));
    // The retry may time out again or succeed, but it must not be a second recording.
    let second = adapter.publish(&a);
    assert!(
        matches!(second, Ok(_) | Err(PortError::Timeout)),
        "got {second:?}"
    );
    wait_for_nonce(&anvil, &c, 1, 2);
    std::thread::sleep(Duration::from_secs(5));
    assert_eq!(anvil.published_logs(&c).len(), 1, "one anchor on chain");
    assert_eq!(
        adapter.latest(&a.program_id).expect("latest"),
        Some(a.clone())
    );
    let again = adapter.publish(&a).expect("settled retry is Ok");
    assert_eq!(
        anvil.published_logs(&c)[0]["transactionHash"]
            .as_str()
            .expect("hash"),
        again.0
    );
}

#[test]
fn fr_anc_04_idempotent_retry_applies_only_to_the_identical_latest_anchor() {
    let anvil = Anvil::start();
    let c = anvil.deploy();
    let adapter = connect(&anvil, c);
    let a = anchor((31337, &c), 1, 1, 10, 0x01, 1, &[OPS[0], OPS[1]]);
    let tx1 = adapter.publish(&a).expect("first");
    let tx2 = adapter.publish(&a).expect("identical retry");
    assert_eq!(tx1, tx2);
    assert_eq!(anvil.published_logs(&c).len(), 1);
    let other = anchor((31337, &c), 1, 1, 30, 0x05, 1, &[OPS[0], OPS[1]]);
    assert_eq!(adapter.publish(&other), Err(PortError::Conflict));
    let next = anchor((31337, &c), 1, 1, 30, 0x05, 2, &[OPS[0], OPS[1]]);
    adapter.publish(&next).expect("next");
    assert_eq!(
        adapter.publish(&a),
        Err(PortError::Conflict),
        "no longer the latest"
    );
}
