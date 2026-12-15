//! Registry context: TagLog, Registration, RFC 9162 verification (SRS 3.1, 3.2, 5.2; FR-REG-04, FR-REG-07,
//! FR-REG-08, FR-REG-09, FR-REG-10, I4, I6; D-04, D-07, D-09, D-30).
//!
//! Detection of duplicates is domain logic (D-30): the app runs [`TagLog::check_append`] inside the
//! per-program serialized append (NFR-06), calls `TagLogStore::append`, then [`TagLog::record_appended`].
//! The `taglog` adapter stores leaves and serves proofs only. Lane L2b implements everything here.

use crate::events::Event;
use crate::shared::{
    ConsistencyProof, DomainError, InclusionProof, Instant, KeyEpoch, Leaf, LeafIndex, MerkleRoot,
    NodeHash, ProgramId, PurchaseId, RegistrationReceipt, Tag, TreeSize,
};
use std::collections::BTreeMap;

/// Registry errors (FR-REG-04, FR-REG-08, I4, I6).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegistryError {
    /// The tag already has an active registration: the append is rejected and NO leaf is written (FR-REG-04,
    /// D-04, D-30, `ErrDuplicate`). Carries what the app needs to build `DuplicateDetected` and the alerts.
    #[error("tag already has an active registration")]
    DuplicateRegistration {
        /// Leaf index of the winning (active) registration.
        winning_leaf_index: LeafIndex,
        /// Tree size at rejection; unchanged by it.
        tree_size: TreeSize,
    },
    /// A release leaf references a leaf that does not exist or is not a register leaf.
    #[error("release references an unknown registration")]
    UnknownRegistration,
    /// A release leaf references a registration that is already released.
    #[error("registration already released")]
    AlreadyReleased,
    /// A release leaf whose tag differs from the referenced registration's tag.
    #[error("release tag mismatch")]
    ReleaseTagMismatch,
    /// A leaf whose key epoch differs from the log's current epoch.
    #[error("key epoch mismatch")]
    EpochMismatch,
    /// An RFC 9162 inclusion or consistency proof did not verify (FR-REG-08).
    #[error("proof verification failed")]
    InvalidProof,
    /// An anchor whose size is not strictly greater than the latest, or nonce not latest plus one (I6,
    /// D-09).
    #[error("anchor not monotonic")]
    AnchorNotMonotonic,
    /// Replay found a log that violates I4 (two active registrations for one tag).
    #[error("log violates uniqueness")]
    UniquenessViolated,
    /// A value-object rule failed.
    #[error(transparent)]
    Domain(#[from] DomainError),
}

impl RegistryError {
    /// Stable code, `registry.<variant>`; wrapped shared errors keep their `shared.*` codes.
    pub fn code(&self) -> &'static str {
        match self {
            RegistryError::DuplicateRegistration { .. } => "registry.duplicate_registration",
            RegistryError::UnknownRegistration => "registry.unknown_registration",
            RegistryError::AlreadyReleased => "registry.already_released",
            RegistryError::ReleaseTagMismatch => "registry.release_tag_mismatch",
            RegistryError::EpochMismatch => "registry.epoch_mismatch",
            RegistryError::InvalidProof => "registry.invalid_proof",
            RegistryError::AnchorNotMonotonic => "registry.anchor_not_monotonic",
            RegistryError::UniquenessViolated => "registry.uniqueness_violated",
            RegistryError::Domain(e) => e.code(),
        }
    }
}

string_enum! {
    /// Registration states (SRS 5.2): never re-activated; re-financing appends a new register leaf.
    pub enum RegistrationState {
        /// A register leaf with no release leaf referencing it.
        Active => "active",
        /// A release leaf references it.
        Released => "released",
    }
}

/// Registration entity: one register leaf and whether it was released (SRS 5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Registration {
    leaf_index: LeafIndex,
    tag: Tag,
    state: RegistrationState,
}

impl Registration {
    /// Position of the register leaf.
    pub fn leaf_index(&self) -> LeafIndex {
        self.leaf_index
    }

    /// Tag of the register leaf.
    pub fn tag(&self) -> &Tag {
        &self.tag
    }

    /// Active or Released.
    pub fn state(&self) -> RegistrationState {
        self.state
    }
}

/// TagLog aggregate: one per program (SRS 3.2). It holds the registration index needed to enforce I4; the
/// leaves and the tree live in the `TagLogStore` adapter. State is rebuilt with [`TagLog::replay`] from the
/// stored leaves (D-49.3 adds `TagLogStore::head` and `root_at` so the app can detect drift).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagLog {
    program_id: ProgramId,
    size: TreeSize,
    registrations: BTreeMap<LeafIndex, Registration>,
    active_by_tag: BTreeMap<Tag, LeafIndex>,
    latest_anchor_size: TreeSize,
    latest_anchor_nonce: u64,
}

impl TagLog {
    /// An empty log for a program.
    pub fn new(_program_id: ProgramId) -> TagLog {
        todo!("L2b: SRS 3.2 TagLog")
    }

    /// Rebuilds the index from the stored leaves in order, enforcing I4 (`UniquenessViolated` on a log that
    /// breaks it).
    pub fn replay(_program_id: ProgramId, _leaves: &[Leaf]) -> Result<TagLog, RegistryError> {
        todo!("L2b: FR-REG-10, I4")
    }

    /// Program the log belongs to.
    pub fn program_id(&self) -> &ProgramId {
        &self.program_id
    }

    /// Every register leaf seen so far, by leaf index.
    pub fn registrations(&self) -> &BTreeMap<LeafIndex, Registration> {
        &self.registrations
    }

    /// Active register leaf per tag (I4: at most one).
    pub fn active_tags(&self) -> &BTreeMap<Tag, LeafIndex> {
        &self.active_by_tag
    }

    /// Size and nonce of the latest recorded anchor (I6, D-09); size 0 and nonce 0 before the first.
    pub fn latest_anchor(&self) -> (TreeSize, u64) {
        (self.latest_anchor_size, self.latest_anchor_nonce)
    }

    /// Current tree size known to the aggregate.
    pub fn size(&self) -> TreeSize {
        self.size
    }

    /// `ActiveFor(tag)`: the active registration for a tag, if any; at most one (I4, SRS 3.2).
    pub fn active_for(&self, _tag: &Tag) -> Option<&Registration> {
        todo!("L2b: I4")
    }

    /// The registration at a leaf index, if that index is a register leaf.
    pub fn registration(&self, _index: LeafIndex) -> Option<&Registration> {
        todo!("L2b: FR-REG-07")
    }

    /// `Append` step 1, pure (FR-REG-04, D-04, D-30): checks the leaf against the index and returns the
    /// index it would get. A register leaf whose tag is already active fails with
    /// `DuplicateRegistration{winning_leaf_index, tree_size}` and nothing changes. A release leaf must
    /// reference an active register leaf with the same tag. The signature is not checked here (ed25519 is
    /// outside the domain allowlist; the leaf's signer is authenticated by the app).
    pub fn check_append(&self, _leaf: &Leaf) -> Result<LeafIndex, RegistryError> {
        todo!("L2b: FR-REG-04, I4 (D-04, D-30)")
    }

    /// `Append` step 2 after the store accepted the leaf: updates the index, size and registration states
    /// and returns `RegistrationAppended` (SRS 3.4). `index` must equal what `check_append` returned.
    pub fn record_appended(
        &mut self,
        _leaf: &Leaf,
        _index: LeafIndex,
        _size: TreeSize,
        _root: MerkleRoot,
        _purchase_id: Option<PurchaseId>,
        _now: Instant,
    ) -> Result<Vec<Event>, RegistryError> {
        todo!("L2b: FR-REG-07, SRS 3.4 RegistrationAppended")
    }

    /// Records a published anchor (I6: size strictly greater than the latest, nonce latest plus one, D-09)
    /// and returns `AnchorPublished`.
    pub fn record_anchor(
        &mut self,
        _epoch: KeyEpoch,
        _size: TreeSize,
        _root: MerkleRoot,
        _nonce: u64,
        _tx_ref: String,
        _now: Instant,
    ) -> Result<Vec<Event>, RegistryError> {
        todo!("L2b: FR-REG-09, I6 (D-09)")
    }
}

/// Builds the receipt a purchase needs after verifying that `proof` shows `leaf` at `proof.leaf_index`
/// under `root` for `proof.tree_size` (I3, FR-REG-08, RFC 9162 2.1.3). `InvalidProof` on failure.
pub fn verify_inclusion(
    _leaf: &Leaf,
    _proof: &InclusionProof,
    _root: &MerkleRoot,
) -> Result<RegistrationReceipt, RegistryError> {
    todo!("L2b: FR-REG-08, I3")
}

/// Verifies an RFC 9162 consistency proof between two roots (I6, FR-REG-08, FR-REG-09, RFC 9162 2.1.4).
pub fn verify_consistency(
    _proof: &ConsistencyProof,
    _old_root: &MerkleRoot,
    _new_root: &MerkleRoot,
) -> Result<(), RegistryError> {
    todo!("L2b: FR-REG-08, I6")
}

/// RFC 9162 Merkle tree hash over leaf hashes in order (MTH, RFC 9162 2.1.1); used by the `taglog` adapter,
/// the audit CLI and tests as the reference (FR-REG-08, FR-REG-10).
pub fn merkle_root(_leaf_hashes: &[NodeHash]) -> MerkleRoot {
    todo!("L2b: FR-REG-08")
}

/// What `factorcheck log audit` recomputes from the public log alone (FR-REG-10).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AuditFindings {
    /// Size audited.
    pub size: TreeSize,
    /// Root recomputed from the leaves.
    pub root: MerkleRoot,
    /// Number of active registrations at that size.
    pub active_registrations: u64,
    /// Tags with more than one active registration; empty when I4 holds (D-04: duplicates are never
    /// written, so a non-empty list proves a faulty log).
    pub duplicate_active_tags: Vec<Tag>,
}

/// Recomputes [`AuditFindings`] from the public leaf sequence (FR-REG-10).
pub fn audit(_leaves: &[Leaf]) -> Result<AuditFindings, RegistryError> {
    todo!("L2b: FR-REG-10")
}
