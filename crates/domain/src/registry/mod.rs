//! Registry context: TagLog, Registration, RFC 9162 verification (SRS 3.1, 3.2, 5.2; FR-REG-04, FR-REG-07,
//! FR-REG-08, FR-REG-09, FR-REG-10, I4, I6; D-04, D-07, D-09, D-30).
//!
//! Detection of duplicates is domain logic (D-30): the app runs [`TagLog::check_append`] inside the
//! per-program serialized append (NFR-06), calls `TagLogStore::append`, then [`TagLog::record_appended`].
//! The `taglog` adapter stores leaves and serves proofs only. Lane L2b implements everything here.

use crate::events::{AggregateId, AnchorPublished, Event, EventPayload, RegistrationAppended};
use crate::shared::{
    ConsistencyProof, DomainError, InclusionProof, Instant, KeyEpoch, Leaf, LeafIndex, LeafType,
    MerkleRoot, NodeHash, ProgramId, PurchaseId, RegistrationReceipt, Tag, TreeSize,
    MERKLE_NODE_PREFIX,
};
use sha2::{Digest, Sha256};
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
    pub fn new(program_id: ProgramId) -> TagLog {
        TagLog {
            program_id,
            size: TreeSize::new(0),
            registrations: BTreeMap::new(),
            active_by_tag: BTreeMap::new(),
            latest_anchor_size: TreeSize::new(0),
            latest_anchor_nonce: 0,
        }
    }

    /// Rebuilds the index from the stored leaves in order, enforcing I4 (`UniquenessViolated` on a log that
    /// breaks it).
    pub fn replay(program_id: ProgramId, leaves: &[Leaf]) -> Result<TagLog, RegistryError> {
        let mut log = TagLog::new(program_id);
        for (position, leaf) in (0u64..).zip(leaves) {
            let index = match log.check_append(leaf) {
                Err(RegistryError::DuplicateRegistration { .. }) => {
                    return Err(RegistryError::UniquenessViolated)
                }
                other => other?,
            };
            log.apply(leaf, index);
            log.size = TreeSize::new(position + 1);
        }
        Ok(log)
    }

    fn apply(&mut self, leaf: &Leaf, index: LeafIndex) {
        match leaf.leaf_type() {
            LeafType::Register => {
                self.registrations.insert(
                    index,
                    Registration {
                        leaf_index: index,
                        tag: *leaf.tag(),
                        state: RegistrationState::Active,
                    },
                );
                self.active_by_tag.insert(*leaf.tag(), index);
            }
            LeafType::Release => {
                if let Some(reg) = self.registrations.get_mut(&leaf.ref_index()) {
                    reg.state = RegistrationState::Released;
                }
                self.active_by_tag.remove(leaf.tag());
            }
        }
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
    pub fn active_for(&self, tag: &Tag) -> Option<&Registration> {
        let index = self.active_by_tag.get(tag)?;
        self.registrations.get(index)
    }

    /// The registration at a leaf index, if that index is a register leaf.
    pub fn registration(&self, index: LeafIndex) -> Option<&Registration> {
        self.registrations.get(&index)
    }

    /// `Append` step 1, pure (FR-REG-04, D-04, D-30): checks the leaf against the index and returns the
    /// index it would get. A register leaf whose tag is already active fails with
    /// `DuplicateRegistration{winning_leaf_index, tree_size}` and nothing changes. A release leaf must
    /// reference an active register leaf with the same tag. The signature is not checked here (ed25519 is
    /// outside the domain allowlist; the leaf's signer is authenticated by the app).
    pub fn check_append(&self, leaf: &Leaf) -> Result<LeafIndex, RegistryError> {
        match leaf.leaf_type() {
            LeafType::Register => match self.active_by_tag.get(leaf.tag()) {
                Some(winner) => Err(RegistryError::DuplicateRegistration {
                    winning_leaf_index: *winner,
                    tree_size: self.size,
                }),
                None => Ok(LeafIndex::new(self.size.get())),
            },
            LeafType::Release => {
                let reg = self
                    .registrations
                    .get(&leaf.ref_index())
                    .ok_or(RegistryError::UnknownRegistration)?;
                if reg.tag != *leaf.tag() {
                    return Err(RegistryError::ReleaseTagMismatch);
                }
                if reg.state == RegistrationState::Released {
                    return Err(RegistryError::AlreadyReleased);
                }
                Ok(LeafIndex::new(self.size.get()))
            }
        }
    }

    /// `Append` step 2 after the store accepted the leaf: updates the index, size and registration states
    /// and returns `RegistrationAppended` (SRS 3.4). `index` must equal what `check_append` returned.
    pub fn record_appended(
        &mut self,
        leaf: &Leaf,
        index: LeafIndex,
        size: TreeSize,
        root: MerkleRoot,
        purchase_id: Option<PurchaseId>,
        now: Instant,
    ) -> Result<Vec<Event>, RegistryError> {
        let expected = self.check_append(leaf)?;
        if index != expected || size.get() != index.get().saturating_add(1) {
            return Err(RegistryError::Domain(DomainError::InvalidValue));
        }
        self.apply(leaf, index);
        self.size = size;
        Ok(vec![Event::new(
            AggregateId::TagLog(self.program_id),
            index.get(),
            now,
            EventPayload::RegistrationAppended(RegistrationAppended {
                program_id: self.program_id,
                purchase_id,
                leaf_type: leaf.leaf_type(),
                tag: *leaf.tag(),
                leaf_index: index,
                tree_size: size,
                root,
            }),
        )])
    }

    /// Records a published anchor (I6: size strictly greater than the latest, nonce latest plus one, D-09)
    /// and returns `AnchorPublished`.
    pub fn record_anchor(
        &mut self,
        epoch: KeyEpoch,
        size: TreeSize,
        root: MerkleRoot,
        nonce: u64,
        tx_ref: String,
        now: Instant,
    ) -> Result<Vec<Event>, RegistryError> {
        if size <= self.latest_anchor_size || Some(nonce) != self.latest_anchor_nonce.checked_add(1)
        {
            return Err(RegistryError::AnchorNotMonotonic);
        }
        self.latest_anchor_size = size;
        self.latest_anchor_nonce = nonce;
        Ok(vec![Event::new(
            AggregateId::TagLog(self.program_id),
            nonce,
            now,
            EventPayload::AnchorPublished(AnchorPublished {
                program_id: self.program_id,
                epoch,
                size,
                root,
                nonce,
                tx_ref,
            }),
        )])
    }
}

/// Builds the receipt a purchase needs after verifying that `proof` shows `leaf` at `proof.leaf_index`
/// under `root` for `proof.tree_size` (I3, FR-REG-08, RFC 9162 2.1.3). `InvalidProof` on failure.
pub fn verify_inclusion(
    leaf: &Leaf,
    proof: &InclusionProof,
    root: &MerkleRoot,
) -> Result<RegistrationReceipt, RegistryError> {
    let size = proof.tree_size.get();
    let mut fnode = proof.leaf_index.get();
    if fnode >= size {
        return Err(RegistryError::InvalidProof);
    }
    let mut snode = size - 1;
    let mut r = leaf.leaf_hash();
    for p in &proof.path {
        if snode == 0 {
            return Err(RegistryError::InvalidProof);
        }
        if fnode & 1 == 1 || fnode == snode {
            r = node_hash(p, &r);
            if fnode & 1 == 0 {
                while fnode & 1 == 0 && fnode != 0 {
                    fnode >>= 1;
                    snode >>= 1;
                }
            }
        } else {
            r = node_hash(&r, p);
        }
        fnode >>= 1;
        snode >>= 1;
    }
    if snode != 0 || r.as_bytes() != root.as_bytes() {
        return Err(RegistryError::InvalidProof);
    }
    Ok(RegistrationReceipt::from_verified(
        *leaf.tag(),
        proof.leaf_index,
        proof.tree_size,
        *root,
    ))
}

/// Verifies an RFC 9162 consistency proof between two roots (I6, FR-REG-08, FR-REG-09, RFC 9162 2.1.4).
pub fn verify_consistency(
    proof: &ConsistencyProof,
    old_root: &MerkleRoot,
    new_root: &MerkleRoot,
) -> Result<(), RegistryError> {
    let old = proof.old_size.get();
    let new = proof.new_size.get();
    if old == 0 || old > new {
        return Err(RegistryError::InvalidProof);
    }
    if old == new {
        if proof.path.is_empty() && old_root == new_root {
            return Ok(());
        }
        return Err(RegistryError::InvalidProof);
    }
    let mut path: Vec<NodeHash> = Vec::with_capacity(proof.path.len() + 1);
    if old.is_power_of_two() {
        path.push(NodeHash::from_bytes(*old_root.as_bytes()));
    }
    path.extend_from_slice(&proof.path);
    let Some((first, rest)) = path.split_first() else {
        return Err(RegistryError::InvalidProof);
    };
    let mut fnode = old - 1;
    let mut snode = new - 1;
    while fnode & 1 == 1 {
        fnode >>= 1;
        snode >>= 1;
    }
    let mut fr = *first;
    let mut sr = *first;
    for c in rest {
        if snode == 0 {
            return Err(RegistryError::InvalidProof);
        }
        if fnode & 1 == 1 || fnode == snode {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            if fnode & 1 == 0 {
                while fnode & 1 == 0 && fnode != 0 {
                    fnode >>= 1;
                    snode >>= 1;
                }
            }
        } else {
            sr = node_hash(&sr, c);
        }
        fnode >>= 1;
        snode >>= 1;
    }
    if snode == 0 && fr.as_bytes() == old_root.as_bytes() && sr.as_bytes() == new_root.as_bytes() {
        Ok(())
    } else {
        Err(RegistryError::InvalidProof)
    }
}

/// `SHA-256(0x01 || left || right)` (RFC 9162 2.1.1).
fn node_hash(left: &NodeHash, right: &NodeHash) -> NodeHash {
    let mut hasher = Sha256::new();
    hasher.update([MERKLE_NODE_PREFIX]);
    hasher.update(left.as_bytes());
    hasher.update(right.as_bytes());
    NodeHash::from_bytes(hasher.finalize().into())
}

/// RFC 9162 Merkle tree hash over leaf hashes in order (MTH, RFC 9162 2.1.1); used by the `taglog` adapter,
/// the audit CLI and tests as the reference (FR-REG-08, FR-REG-10).
pub fn merkle_root(leaf_hashes: &[NodeHash]) -> MerkleRoot {
    MerkleRoot::from_bytes(*subtree_hash(leaf_hashes).as_bytes())
}

fn subtree_hash(hashes: &[NodeHash]) -> NodeHash {
    match hashes {
        [] => NodeHash::from_bytes(Sha256::digest([]).into()),
        [only] => *only,
        _ => {
            let split = largest_power_of_two_below(hashes.len());
            node_hash(
                &subtree_hash(&hashes[..split]),
                &subtree_hash(&hashes[split..]),
            )
        }
    }
}

/// Largest power of two strictly less than `n` (n >= 2).
fn largest_power_of_two_below(n: usize) -> usize {
    let one: usize = 1;
    one << (usize::BITS - 1 - (n - 1).leading_zeros())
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
pub fn audit(leaves: &[Leaf]) -> Result<AuditFindings, RegistryError> {
    let mut released: BTreeMap<u64, Tag> = BTreeMap::new();
    let mut registers: BTreeMap<u64, Tag> = BTreeMap::new();
    for (index, leaf) in (0u64..).zip(leaves) {
        match leaf.leaf_type() {
            LeafType::Register => {
                registers.insert(index, *leaf.tag());
            }
            LeafType::Release => {
                let target = leaf.ref_index().get();
                let tag = registers
                    .get(&target)
                    .ok_or(RegistryError::UnknownRegistration)?;
                if tag != leaf.tag() {
                    return Err(RegistryError::ReleaseTagMismatch);
                }
                if released.insert(target, *tag).is_some() {
                    return Err(RegistryError::AlreadyReleased);
                }
            }
        }
    }
    let mut active_per_tag: BTreeMap<Tag, u64> = BTreeMap::new();
    let mut active_registrations = 0u64;
    for (index, tag) in &registers {
        if !released.contains_key(index) {
            active_registrations += 1;
            *active_per_tag.entry(*tag).or_insert(0) += 1;
        }
    }
    let hashes: Vec<NodeHash> = leaves.iter().map(Leaf::leaf_hash).collect();
    Ok(AuditFindings {
        size: TreeSize::new(leaves.len() as u64),
        root: merkle_root(&hashes),
        active_registrations,
        duplicate_active_tags: active_per_tag
            .into_iter()
            .filter(|(_, count)| *count > 1)
            .map(|(tag, _)| tag)
            .collect(),
    })
}
