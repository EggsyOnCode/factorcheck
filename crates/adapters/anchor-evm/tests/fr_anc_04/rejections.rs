//! FR-ANC-04: every violation is rejected with a clear `PortError` and leaves the chain untouched.

use super::common::*;
use std::time::Duration;

use factorcheck_anchor_evm::{AnchorEvmConfig, EvmAnchor, SenderKey};
use factorcheck_ports::{Anchor, PortError, SignedAnchor};

const OPS: [&str; 3] = OPERATOR_KEYS;

fn cfg(anvil: &Anvil, chain_id: u64, contract: [u8; 20]) -> AnchorEvmConfig {
    AnchorEvmConfig {
        chain_id,
        ..config(anvil, contract, Duration::from_secs(30))
    }
}

/// Publishes a first good anchor (program 1, size 10, nonce 1) and returns the adapter.
fn with_first_anchor(anvil: &Anvil, c: [u8; 20]) -> (EvmAnchor, SignedAnchor) {
    let adapter = connect(anvil, c);
    let a = anchor((31337, &c), 1, 1, 10, 0x01, 1, &[OPS[0], OPS[1]]);
    adapter.publish(&a).expect("first publish");
    (adapter, a)
}

fn assert_rejected(
    anvil: &Anvil,
    c: &[u8; 20],
    adapter: &EvmAnchor,
    a: &SignedAnchor,
    want: PortError,
) {
    let before_logs = anvil.published_logs(c).len();
    let before_nonce = anvil.next_nonce(c, 1);
    let err = adapter.publish(a).expect_err("must be rejected");
    assert_eq!(err, want, "wrong error code {}", err.code());
    assert_eq!(
        anvil.published_logs(c).len(),
        before_logs,
        "no anchor recorded"
    );
    assert_eq!(anvil.next_nonce(c, 1), before_nonce, "nonce unchanged");
}

#[test]
fn fr_anc_04_wrong_chain_id_is_rejected_at_connect() {
    let anvil = Anvil::start();
    let c = anvil.deploy();
    for wrong in [1u64, 84532, 0] {
        let err = EvmAnchor::connect(cfg(&anvil, wrong, c))
            .err()
            .expect("rejected");
        assert_eq!(err, PortError::InvalidArgument, "chain {wrong}");
    }
}

#[test]
fn fr_anc_04_wrong_contract_address_is_rejected_at_connect() {
    let anvil = Anvil::start();
    let _c = anvil.deploy();
    // An address with no code (an externally owned account and a never-used address).
    for addr in [address_of(OPERATOR_KEYS[0]), [0x42; 20], [0u8; 20]] {
        let err = EvmAnchor::connect(cfg(&anvil, 31337, addr))
            .err()
            .expect("rejected");
        assert_eq!(err, PortError::NotFound, "address {}", hex_encode(&addr));
    }
}

#[test]
fn fr_anc_04_contract_at_a_different_address_than_signed_for_is_rejected() {
    // Signatures made for another deployment (other verifyingContract) recover to unknown signers here.
    let anvil = Anvil::start();
    let c = anvil.deploy();
    let adapter = connect(&anvil, c);
    let a = anchor((31337, &[0x77; 20]), 1, 1, 10, 0x01, 1, &[OPS[0], OPS[1]]);
    assert_rejected(&anvil, &c, &adapter, &a, PortError::Integrity);
}

#[test]
fn fr_anc_04_signatures_for_another_chain_id_are_rejected() {
    let anvil = Anvil::start();
    let c = anvil.deploy();
    let adapter = connect(&anvil, c);
    let a = anchor((84532, &c), 1, 1, 10, 0x01, 1, &[OPS[0], OPS[1]]);
    assert_rejected(&anvil, &c, &adapter, &a, PortError::Integrity);
}

#[test]
fn fr_anc_04_unreachable_rpc_is_unavailable() {
    let port = free_port();
    let cfg = AnchorEvmConfig {
        rpc_url: format!("http://127.0.0.1:{port}"),
        chain_id: 31337,
        contract: [0x5f; 20],
        sender: SenderKey::from_hex(SENDER_KEY).expect("key"),
        receipt_timeout: Duration::from_secs(2),
    };
    assert_eq!(EvmAnchor::connect(cfg).err(), Some(PortError::Unavailable));
}

#[test]
fn fr_anc_04_too_few_signatures_are_rejected() {
    let anvil = Anvil::start();
    let c = anvil.deploy();
    let adapter = connect(&anvil, c);
    for signers in [&[][..], &[OPS[0]][..]] {
        let a = anchor((31337, &c), 1, 1, 10, 0x01, 1, signers);
        assert_rejected(&anvil, &c, &adapter, &a, PortError::Integrity);
    }
}

#[test]
fn fr_anc_04_foreign_signatures_are_rejected() {
    let anvil = Anvil::start();
    let c = anvil.deploy();
    let adapter = connect(&anvil, c);
    // Two signatures, neither from an operator; and one operator plus one foreign signer.
    for signers in [&[FOREIGN_KEY, SENDER_KEY][..], &[OPS[0], FOREIGN_KEY][..]] {
        let a = anchor((31337, &c), 1, 1, 10, 0x01, 1, signers);
        assert_rejected(&anvil, &c, &adapter, &a, PortError::Integrity);
    }
}

#[test]
fn fr_anc_04_duplicate_signer_does_not_count_twice() {
    let anvil = Anvil::start();
    let c = anvil.deploy();
    let adapter = connect(&anvil, c);
    let a = anchor((31337, &c), 1, 1, 10, 0x01, 1, &[OPS[0], OPS[0]]);
    assert_rejected(&anvil, &c, &adapter, &a, PortError::Integrity);
}

#[test]
fn fr_anc_04_signatures_not_in_ascending_signer_order_are_rejected() {
    let anvil = Anvil::start();
    let c = anvil.deploy();
    let adapter = connect(&anvil, c);
    let mut a = anchor((31337, &c), 1, 1, 10, 0x01, 1, &[OPS[0], OPS[1]]);
    a.signatures.reverse();
    assert_rejected(&anvil, &c, &adapter, &a, PortError::Integrity);
}

#[test]
fn fr_anc_04_tampered_anchor_fields_invalidate_the_signatures() {
    let anvil = Anvil::start();
    let c = anvil.deploy();
    let adapter = connect(&anvil, c);
    let mut a = anchor((31337, &c), 1, 1, 10, 0x01, 1, &[OPS[0], OPS[1]]);
    a.root = factorcheck_domain::shared::MerkleRoot::from_bytes([0xee; 32]);
    assert_rejected(&anvil, &c, &adapter, &a, PortError::Integrity);
}

#[test]
fn fr_anc_04_equal_size_is_rejected() {
    let anvil = Anvil::start();
    let c = anvil.deploy();
    let (adapter, _) = with_first_anchor(&anvil, c);
    let a = anchor((31337, &c), 1, 1, 10, 0x02, 2, &[OPS[0], OPS[1]]);
    assert_rejected(&anvil, &c, &adapter, &a, PortError::InvalidArgument);
}

#[test]
fn fr_anc_04_smaller_size_is_rejected() {
    let anvil = Anvil::start();
    let c = anvil.deploy();
    let (adapter, _) = with_first_anchor(&anvil, c);
    let a = anchor((31337, &c), 1, 1, 9, 0x02, 2, &[OPS[0], OPS[1]]);
    assert_rejected(&anvil, &c, &adapter, &a, PortError::InvalidArgument);
}

#[test]
fn fr_anc_04_replayed_nonce_with_other_content_is_rejected() {
    let anvil = Anvil::start();
    let c = anvil.deploy();
    let (adapter, _) = with_first_anchor(&anvil, c);
    // Same nonce 1, larger size, different root, validly signed: a nonce replay.
    let a = anchor((31337, &c), 1, 1, 20, 0x09, 1, &[OPS[0], OPS[1]]);
    assert_rejected(&anvil, &c, &adapter, &a, PortError::Conflict);
}

#[test]
fn fr_anc_04_replay_of_an_older_anchor_after_a_newer_one_is_rejected() {
    let anvil = Anvil::start();
    let c = anvil.deploy();
    let (adapter, first) = with_first_anchor(&anvil, c);
    let second = anchor((31337, &c), 1, 1, 20, 0x02, 2, &[OPS[1], OPS[2]]);
    adapter.publish(&second).expect("second");
    assert_rejected(&anvil, &c, &adapter, &first, PortError::Conflict);
}

#[test]
fn fr_anc_04_skipped_nonce_is_rejected() {
    let anvil = Anvil::start();
    let c = anvil.deploy();
    let (adapter, _) = with_first_anchor(&anvil, c);
    let a = anchor((31337, &c), 1, 1, 20, 0x02, 3, &[OPS[0], OPS[1]]);
    assert_rejected(&anvil, &c, &adapter, &a, PortError::Conflict);
}

#[test]
fn fr_anc_04_first_nonce_must_be_one() {
    let anvil = Anvil::start();
    let c = anvil.deploy();
    let adapter = connect(&anvil, c);
    let a = anchor((31337, &c), 1, 1, 10, 0x01, 0, &[OPS[0], OPS[1]]);
    assert_rejected(&anvil, &c, &adapter, &a, PortError::Conflict);
}

#[test]
fn fr_anc_04_state_is_unchanged_by_rejections_and_publication_continues() {
    let anvil = Anvil::start();
    let c = anvil.deploy();
    let (adapter, first) = with_first_anchor(&anvil, c);
    let bad = anchor((31337, &c), 1, 1, 10, 0x02, 2, &[OPS[0], OPS[1]]);
    assert!(adapter.publish(&bad).is_err());
    assert_eq!(
        adapter.latest(&first.program_id).expect("latest"),
        Some(first.clone())
    );
    let next = anchor((31337, &c), 1, 1, 11, 0x03, 2, &[OPS[0], OPS[1]]);
    adapter
        .publish(&next)
        .expect("next anchor after a rejection");
    assert_eq!(
        adapter.latest(&first.program_id).expect("latest"),
        Some(next)
    );
}
