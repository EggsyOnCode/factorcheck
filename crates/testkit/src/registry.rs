//! In-memory registry stub for lane tests (L2a; test support only). It stands in for the real tag log (L2b):
//! it assigns leaf indexes, enforces "one active registration per tag" (I4) and hands out
//! `RegistrationReceipt`s the way the Registry does after an inclusion proof verified. Roots are placeholders
//! derived from the tree size, not Merkle roots.

use factorcheck_domain::shared::{LeafIndex, MerkleRoot, RegistrationReceipt, Tag, TreeSize};

/// Why the stub refused an append.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StubRegistryError {
    /// The tag already has an active registration; carries the winning leaf (D-04, no leaf is written).
    Duplicate(LeafIndex),
    /// The leaf to release does not exist or is not an active register leaf.
    UnknownLeaf,
}

#[derive(Debug, Clone)]
enum StubLeaf {
    Register { tag: Tag, active: bool },
    Release,
}

/// Append-only stub log.
#[derive(Debug, Clone, Default)]
pub struct StubRegistry {
    leaves: Vec<StubLeaf>,
}

impl StubRegistry {
    /// Empty log.
    pub fn new() -> StubRegistry {
        StubRegistry::default()
    }

    /// Number of leaves, register and release.
    pub fn size(&self) -> u64 {
        self.leaves.len() as u64
    }

    fn root_at(size: u64) -> MerkleRoot {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&size.to_be_bytes());
        MerkleRoot::from_bytes(bytes)
    }

    /// Appends a register leaf for `tag` and returns the receipt, or the winning leaf for a duplicate.
    pub fn register(&mut self, tag: Tag) -> Result<RegistrationReceipt, StubRegistryError> {
        for (i, leaf) in self.leaves.iter().enumerate() {
            if let StubLeaf::Register {
                tag: t,
                active: true,
            } = leaf
            {
                if *t == tag {
                    return Err(StubRegistryError::Duplicate(LeafIndex::new(i as u64)));
                }
            }
        }
        let index = self.size();
        self.leaves.push(StubLeaf::Register { tag, active: true });
        let size = self.size();
        Ok(RegistrationReceipt::from_verified(
            tag,
            LeafIndex::new(index),
            TreeSize::new(size),
            StubRegistry::root_at(size),
        ))
    }

    /// Appends a release leaf for an active register leaf (what PurchaseClosed drives, FR-FIN-08).
    pub fn release(&mut self, leaf: LeafIndex) -> Result<(), StubRegistryError> {
        let i = usize::try_from(leaf.get()).map_err(|_| StubRegistryError::UnknownLeaf)?;
        match self.leaves.get_mut(i) {
            Some(StubLeaf::Register { active, .. }) if *active => {
                *active = false;
                self.leaves.push(StubLeaf::Release);
                Ok(())
            }
            _ => Err(StubRegistryError::UnknownLeaf),
        }
    }

    /// True when `tag` has an active registration.
    pub fn is_active(&self, tag: &Tag) -> bool {
        self.leaves
            .iter()
            .any(|l| matches!(l, StubLeaf::Register { tag: t, active: true } if t == tag))
    }
}
