//! FR-ANC-04: the EIP-712 digest computed in Rust equals the contract's `anchorDigest`.

use super::common::*;
use factorcheck_anchor_evm::anchor_digest;
use factorcheck_ports::{AnchorProposal, SignedAnchor};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

fn proposal(a: &SignedAnchor) -> AnchorProposal {
    AnchorProposal {
        program_id: a.program_id,
        epoch: a.epoch,
        size: a.size,
        root: a.root,
        nonce: a.nonce,
    }
}

fn contract_digest(anvil: &Anvil, contract: &[u8; 20], a: &SignedAnchor) -> [u8; 32] {
    let mut data = keccak(b"anchorDigest(bytes32,uint32,uint64,bytes32,uint64)")[..4].to_vec();
    data.extend_from_slice(a.program_id.as_bytes());
    for v in [u64::from(a.epoch.get()), a.size.get()] {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&v.to_be_bytes());
        data.extend_from_slice(&w);
    }
    data.extend_from_slice(a.root.as_bytes());
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&a.nonce.to_be_bytes());
    data.extend_from_slice(&w);
    anvil.call(contract, &data).try_into().expect("32 bytes")
}

#[test]
fn fr_anc_04_digest_equals_independent_reference_without_chain() {
    let contract = [0x5f; 20];
    for (chain, program, epoch, size, nonce) in [
        (31337u64, 1u8, 1u32, 1u64, 1u64),
        (84532, 2, 7, 1_000_000, 42),
        (1, 255, u32::MAX, u64::MAX, u64::MAX),
    ] {
        let a = anchor(
            (chain, &contract),
            program,
            epoch,
            size,
            9,
            nonce,
            &[OPERATOR_KEYS[0]],
        );
        assert_eq!(
            anchor_digest(chain, &contract, &proposal(&a)),
            ref_digest(chain, &contract, &a),
            "chain {chain} size {size}"
        );
    }
}

#[test]
fn fr_anc_04_digest_binds_chain_contract_and_every_field() {
    let c = [0x11; 20];
    let a = anchor((31337, &c), 1, 1, 5, 3, 1, &[]);
    let base = anchor_digest(31337, &c, &proposal(&a));
    assert_ne!(base, anchor_digest(84532, &c, &proposal(&a)), "chain id");
    assert_ne!(
        base,
        anchor_digest(31337, &[0x12; 20], &proposal(&a)),
        "contract"
    );
    let mut p = proposal(&a);
    p.nonce = 2;
    assert_ne!(base, anchor_digest(31337, &c, &p), "nonce");
    let mut p = proposal(&a);
    p.size = factorcheck_domain::shared::TreeSize::new(6);
    assert_ne!(base, anchor_digest(31337, &c, &p), "size");
    let mut p = proposal(&a);
    p.epoch = factorcheck_domain::shared::KeyEpoch::new(2);
    assert_ne!(base, anchor_digest(31337, &c, &p), "epoch");
    let mut p = proposal(&a);
    p.root = factorcheck_domain::shared::MerkleRoot::from_bytes([4; 32]);
    assert_ne!(base, anchor_digest(31337, &c, &p), "root");
    let mut p = proposal(&a);
    p.program_id = factorcheck_domain::shared::ProgramId::from_bytes([2; 32]);
    assert_ne!(base, anchor_digest(31337, &c, &p), "program");
}

#[test]
fn fr_anc_04_digest_equals_contract_anchor_digest_on_anvil() {
    let anvil = Anvil::start();
    let contract = anvil.deploy();
    for (program, epoch, size, nonce) in [
        (1u8, 1u32, 1u64, 1u64),
        (9, 3, 77, 5),
        (200, u32::MAX, u64::MAX, 9),
    ] {
        let a = anchor((31337, &contract), program, epoch, size, 6, nonce, &[]);
        assert_eq!(
            anchor_digest(31337, &contract, &proposal(&a)),
            contract_digest(&anvil, &contract, &a)
        );
    }
}

#[test]
fn fr_anc_04_digest_equals_contract_for_generated_anchors_with_fixed_seed() {
    let anvil = Anvil::start();
    let contract = anvil.deploy();
    let mut runner = TestRunner::new_with_rng(
        Config::with_cases(16),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[7u8; 32]),
    );
    let strat = (
        proptest::array::uniform32(proptest::prelude::any::<u8>()),
        proptest::prelude::any::<u32>(),
        proptest::prelude::any::<u64>(),
        proptest::array::uniform32(proptest::prelude::any::<u8>()),
        proptest::prelude::any::<u64>(),
    );
    for _ in 0..16 {
        let (prog, epoch, size, root, nonce) = strat.new_tree(&mut runner).expect("tree").current();
        let a = SignedAnchor {
            program_id: factorcheck_domain::shared::ProgramId::from_bytes(prog),
            epoch: factorcheck_domain::shared::KeyEpoch::new(epoch),
            size: factorcheck_domain::shared::TreeSize::new(size),
            root: factorcheck_domain::shared::MerkleRoot::from_bytes(root),
            nonce,
            signatures: Vec::new(),
        };
        assert_eq!(
            anchor_digest(31337, &contract, &proposal(&a)),
            contract_digest(&anvil, &contract, &a)
        );
    }
}
