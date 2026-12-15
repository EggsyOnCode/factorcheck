//! EIP-712 digest of an anchor (docs/wire/anchor.md).

use alloy::primitives::{keccak256, Address, B256, U256};
use factorcheck_ports::AnchorProposal;

const DOMAIN_TYPE: &str =
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)";
const ANCHOR_TYPE: &str =
    "Anchor(bytes32 programId,uint32 epoch,uint64 size,bytes32 root,uint64 nonce)";

pub(crate) fn anchor_digest(chain_id: u64, contract: &[u8; 20], p: &AnchorProposal) -> [u8; 32] {
    let mut domain = Vec::with_capacity(160);
    domain.extend_from_slice(keccak256(DOMAIN_TYPE).as_slice());
    domain.extend_from_slice(keccak256("FactorCheck LogAnchor").as_slice());
    domain.extend_from_slice(keccak256("1").as_slice());
    domain.extend_from_slice(&U256::from(chain_id).to_be_bytes::<32>());
    domain.extend_from_slice(Address::from(*contract).into_word().as_slice());
    let domain_separator = keccak256(&domain);

    let mut s = Vec::with_capacity(192);
    s.extend_from_slice(keccak256(ANCHOR_TYPE).as_slice());
    s.extend_from_slice(p.program_id.as_bytes());
    s.extend_from_slice(&U256::from(p.epoch.get()).to_be_bytes::<32>());
    s.extend_from_slice(&U256::from(p.size.get()).to_be_bytes::<32>());
    s.extend_from_slice(p.root.as_bytes());
    s.extend_from_slice(&U256::from(p.nonce).to_be_bytes::<32>());
    let struct_hash = keccak256(&s);

    let mut m = Vec::with_capacity(66);
    m.extend_from_slice(&[0x19, 0x01]);
    m.extend_from_slice(domain_separator.as_slice());
    m.extend_from_slice(struct_hash.as_slice());
    let out: B256 = keccak256(&m);
    out.0
}
