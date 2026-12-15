//! Tag log value objects shared by Registry, Financing and Reconciliation (SRS 3.2 TagLog; FR-REG-07,
//! FR-REG-08, D-04, D-07, D-30). Defined in `shared` because contexts may not import each other.

use serde::{Deserialize, Serialize};

use super::{
    DomainError, Ed25519Signature, KeyEpoch, LeafIndex, LeafType, MerkleRoot, NodeHash, Tag,
    TreeSize,
};

/// One leaf of the public tag log (FR-REG-07). Contains only tag, key epoch (inside the tag), leaf type,
/// the referenced leaf index for releases and the registering factor's signature; never amounts, dates or
/// identities. Wire form and leaf hash: `docs/wire/leaf.md` (byte layout D-37).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Leaf {
    tag: Tag,
    leaf_type: LeafType,
    ref_index: LeafIndex,
    signature: Ed25519Signature,
}

impl Leaf {
    /// A register leaf; `ref_index` is 0 (D-07).
    pub fn register(_tag: Tag, _signature: Ed25519Signature) -> Leaf {
        todo!("L2b: FR-REG-07")
    }

    /// A release leaf referencing the register leaf at `ref_index` (FR-REG-07).
    pub fn release(_tag: Tag, _ref_index: LeafIndex, _signature: Ed25519Signature) -> Leaf {
        todo!("L2b: FR-REG-07")
    }

    /// The tag.
    pub fn tag(&self) -> &Tag {
        &self.tag
    }

    /// Register or release.
    pub fn leaf_type(&self) -> LeafType {
        self.leaf_type
    }

    /// Referenced register leaf for a release; index 0 for a register leaf (D-07).
    pub fn ref_index(&self) -> LeafIndex {
        self.ref_index
    }

    /// The factor's ed25519 signature over `LEAF_SIGNATURE_DOMAIN || preceding fields` (D-07).
    pub fn signature(&self) -> &Ed25519Signature {
        &self.signature
    }

    /// Canonical binary wire form (`docs/wire/leaf.md`, D-37 byte layout).
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        todo!("L2b: FR-REG-07 (D-37)")
    }

    /// Parses the canonical binary wire form.
    pub fn from_wire_bytes(_bytes: &[u8]) -> Result<Leaf, DomainError> {
        todo!("L2b: FR-REG-07 (D-37)")
    }

    /// The message a factor signs for a leaf that does not exist yet: `LEAF_SIGNATURE_DOMAIN` followed by
    /// `tag || epoch || type || ref_index` (D-07, D-31, D-37). The `Signer` port signs exactly these bytes
    /// (D-42); a release leaf cannot be pre-signed because `ref_index` is the leaf index of the
    /// registration, unknown until it is appended.
    pub fn signing_message(_tag: &Tag, _leaf_type: LeafType, _ref_index: LeafIndex) -> Vec<u8> {
        todo!("L2b: FR-REG-07 (D-07, D-31, D-37)")
    }

    /// The bytes the factor signed for this leaf: [`Leaf::signing_message`] of its own fields
    /// (D-07, D-31).
    pub fn signing_bytes(&self) -> Vec<u8> {
        todo!("L2b: FR-REG-07 (D-07, D-31)")
    }

    /// RFC 9162 leaf hash `SHA-256(0x00 || wire form)` (D-07, FR-REG-08).
    pub fn leaf_hash(&self) -> NodeHash {
        todo!("L2b: FR-REG-08 (D-07)")
    }
}

/// RFC 9162 inclusion proof of `leaf_index` in the tree of size `tree_size` (FR-REG-08).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InclusionProof {
    /// Index of the proven leaf.
    pub leaf_index: LeafIndex,
    /// Tree size the proof is relative to.
    pub tree_size: TreeSize,
    /// Audit path, leaf to root order (RFC 9162 2.1.3).
    pub path: Vec<NodeHash>,
}

/// RFC 9162 consistency proof between two tree sizes (FR-REG-08, I6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsistencyProof {
    /// Older size.
    pub old_size: TreeSize,
    /// Newer size.
    pub new_size: TreeSize,
    /// Proof path (RFC 9162 2.1.4).
    pub path: Vec<NodeHash>,
}

/// Outcome of a successful registration: the leaf, its position and the root at that size (SRS 7.1
/// `RegistryService::register`). `Purchase::mark_registered` and `Purchase::activate` take it; it can only
/// be built by the Registry after the inclusion proof verified (I3), so holding one means the registration
/// is in the log (D-03, D-22).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrationReceipt {
    tag: Tag,
    leaf_index: LeafIndex,
    tree_size: TreeSize,
    root: MerkleRoot,
}

impl RegistrationReceipt {
    /// Builds a receipt from an inclusion proof that has already been verified against `root` (I3). Callers
    /// other than the Registry's verification function and the application's registration use case must
    /// not construct receipts.
    pub fn from_verified(
        tag: Tag,
        leaf_index: LeafIndex,
        tree_size: TreeSize,
        root: MerkleRoot,
    ) -> RegistrationReceipt {
        RegistrationReceipt {
            tag,
            leaf_index,
            tree_size,
            root,
        }
    }

    /// Registered tag.
    pub fn tag(&self) -> &Tag {
        &self.tag
    }

    /// Position of the register leaf.
    pub fn leaf_index(&self) -> LeafIndex {
        self.leaf_index
    }

    /// Tree size covered by the verified inclusion proof.
    pub fn tree_size(&self) -> TreeSize {
        self.tree_size
    }

    /// Root of the tree at that size.
    pub fn root(&self) -> &MerkleRoot {
        &self.root
    }

    /// Key epoch of the tag.
    pub fn epoch(&self) -> KeyEpoch {
        self.tag.epoch()
    }
}
