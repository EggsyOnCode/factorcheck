//! Tag log store and anchor ports (SRS 7.2; FR-REG-07, FR-REG-08, FR-REG-09, FR-ANC-04, I6; D-04, D-09,
//! D-30).

use crate::error::PortError;
use factorcheck_domain::shared::{
    ConsistencyProof, InclusionProof, KeyEpoch, Leaf, LeafIndex, MerkleRoot, ProgramId, TreeSize,
};

/// Stores leaves and serves RFC 9162 proofs; it holds NO business rules (SRS 7.3, D-30). Duplicate
/// detection happens in the domain `TagLog` before `append` is called, so `append` has no duplicate error
/// and a rejected registration never reaches it. One store instance serves one program.
pub trait TagLogStore {
    /// Appends a leaf and returns its index, the new size and the new root.
    fn append(&self, leaf: Leaf) -> Result<(LeafIndex, TreeSize, MerkleRoot), PortError>;

    /// Inclusion proof of leaf `i` in the tree of size `size` (FR-REG-08).
    fn inclusion(&self, i: LeafIndex, size: TreeSize) -> Result<InclusionProof, PortError>;

    /// Consistency proof from `old` to `new` (FR-REG-08, I6).
    fn consistency(&self, old: TreeSize, new: TreeSize) -> Result<ConsistencyProof, PortError>;

    /// Leaves from `from` inclusive to `to` exclusive, in order.
    fn leaves(&self, from: LeafIndex, to: LeafIndex) -> Result<Vec<Leaf>, PortError>;

    /// Current size and root. PROVISIONAL D-S0b-6: added beyond SRS 7.2 so the application can rebuild
    /// the `TagLog` index and anchor without scanning.
    fn head(&self) -> Result<(TreeSize, MerkleRoot), PortError>;

    /// Root at an earlier size. PROVISIONAL D-S0b-6: needed to verify inclusion and consistency proofs
    /// against the root a client trusts (FR-REG-08).
    fn root_at(&self, size: TreeSize) -> Result<MerkleRoot, PortError>;
}

/// Transaction reference returned by an anchor publication (hex of the transaction hash).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxRef(pub String);

/// One operator's secp256k1 signature over the EIP-712 anchor digest (FR-REG-09, D-09).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchorSignature {
    /// Ethereum address of the signing operator (20 bytes).
    pub signer: [u8; 20],
    /// `r || s || v`, 65 bytes, `v` in 27 or 28.
    pub signature: [u8; 65],
}

/// A log root and size signed by at least two operators (SRS 1.3, FR-REG-09, FR-ANC-01, D-09). The signed
/// EIP-712 type is `ANCHOR_EIP712_TYPE` in `docs/wire/anchor.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedAnchor {
    /// Program.
    pub program_id: ProgramId,
    /// Key epoch.
    pub epoch: KeyEpoch,
    /// Anchored tree size.
    pub size: TreeSize,
    /// Anchored root.
    pub root: MerkleRoot,
    /// Latest nonce plus one per program (D-09).
    pub nonce: u64,
    /// At least two signatures, ordered by ascending signer address (PROVISIONAL D-S0b-9).
    pub signatures: Vec<AnchorSignature>,
}

/// Anchor publication (SRS 7.2). Adapters: `anchor-evm` on Anvil and Base Sepolia, noop for unit tests.
pub trait Anchor {
    /// Publishes a signed anchor to the LogAnchor contract.
    fn publish(&self, a: &SignedAnchor) -> Result<TxRef, PortError>;

    /// Latest anchor recorded on chain, if any.
    fn latest(&self) -> Result<Option<SignedAnchor>, PortError>;
}
