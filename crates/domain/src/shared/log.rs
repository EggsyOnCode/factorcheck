//! Tag log value objects shared by Registry, Financing and Reconciliation (SRS 3.2 TagLog; FR-REG-07,
//! FR-REG-08, D-04, D-07, D-30). Defined in `shared` because contexts may not import each other.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    DomainError, Ed25519Signature, KeyEpoch, LeafIndex, LeafType, MerkleRoot, NodeHash, Tag,
    TreeSize, LEAF_SIGNATURE_DOMAIN, MERKLE_LEAF_PREFIX,
};

/// Length of the canonical leaf wire form (D-37).
const LEAF_WIRE_LEN: usize = 109;
/// Length of the signed prefix of the wire form: tag, epoch, type, ref index.
const LEAF_SIGNED_LEN: usize = 45;

fn type_byte(leaf_type: LeafType) -> u8 {
    match leaf_type {
        LeafType::Register => 0x01,
        LeafType::Release => 0x02,
    }
}

fn unsigned_fields(tag: &Tag, leaf_type: LeafType, ref_index: LeafIndex) -> Vec<u8> {
    let mut out = Vec::with_capacity(LEAF_SIGNED_LEN);
    out.extend_from_slice(tag.value());
    out.extend_from_slice(&tag.epoch().get().to_be_bytes());
    out.push(type_byte(leaf_type));
    out.extend_from_slice(&ref_index.get().to_be_bytes());
    out
}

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
    pub fn register(tag: Tag, signature: Ed25519Signature) -> Leaf {
        Leaf {
            tag,
            leaf_type: LeafType::Register,
            ref_index: LeafIndex::new(0),
            signature,
        }
    }

    /// A release leaf referencing the register leaf at `ref_index` (FR-REG-07).
    pub fn release(tag: Tag, ref_index: LeafIndex, signature: Ed25519Signature) -> Leaf {
        Leaf {
            tag,
            leaf_type: LeafType::Release,
            ref_index,
            signature,
        }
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
        let mut out = unsigned_fields(&self.tag, self.leaf_type, self.ref_index);
        out.extend_from_slice(self.signature.as_bytes());
        out
    }

    /// Parses the canonical binary wire form.
    pub fn from_wire_bytes(bytes: &[u8]) -> Result<Leaf, DomainError> {
        if bytes.len() != LEAF_WIRE_LEN {
            return Err(DomainError::InvalidLength);
        }
        let leaf_type = match bytes[36] {
            0x01 => LeafType::Register,
            0x02 => LeafType::Release,
            _ => return Err(DomainError::InvalidValue),
        };
        let mut value = [0u8; 32];
        value.copy_from_slice(&bytes[..32]);
        let mut epoch = [0u8; 4];
        epoch.copy_from_slice(&bytes[32..36]);
        let mut index = [0u8; 8];
        index.copy_from_slice(&bytes[37..45]);
        Ok(Leaf {
            tag: Tag::new(value, KeyEpoch::new(u32::from_be_bytes(epoch))),
            leaf_type,
            ref_index: LeafIndex::new(u64::from_be_bytes(index)),
            signature: Ed25519Signature::try_from_slice(&bytes[45..])?,
        })
    }

    /// The message a factor signs for a leaf that does not exist yet: `LEAF_SIGNATURE_DOMAIN` followed by
    /// `tag || epoch || type || ref_index` (D-07, D-31, D-37). The `Signer` port signs exactly these bytes
    /// (D-42); a release leaf cannot be pre-signed because `ref_index` is the leaf index of the
    /// registration, unknown until it is appended.
    pub fn signing_message(tag: &Tag, leaf_type: LeafType, ref_index: LeafIndex) -> Vec<u8> {
        let mut out = LEAF_SIGNATURE_DOMAIN.as_bytes().to_vec();
        out.extend_from_slice(&unsigned_fields(tag, leaf_type, ref_index));
        out
    }

    /// The bytes the factor signed for this leaf: [`Leaf::signing_message`] of its own fields
    /// (D-07, D-31).
    pub fn signing_bytes(&self) -> Vec<u8> {
        Leaf::signing_message(&self.tag, self.leaf_type, self.ref_index)
    }

    /// RFC 9162 leaf hash `SHA-256(0x00 || wire form)` (D-07, FR-REG-08).
    pub fn leaf_hash(&self) -> NodeHash {
        let mut hasher = Sha256::new();
        hasher.update([MERKLE_LEAF_PREFIX]);
        hasher.update(self.to_wire_bytes());
        NodeHash::from_bytes(hasher.finalize().into())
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
