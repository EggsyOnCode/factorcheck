//! `TagLogStore` adapters (SRS 7.2, FR-REG-08; D-04, D-30, D-49.3, D-49.16): an in-memory log and a file-backed
//! log. They store leaves and serve RFC 9162 proofs; they hold no business rules (duplicate detection is the
//! domain `TagLog`, D-30). One instance serves every program, one tree per program (D-49.16).
//!
//! Test-author scaffold (lane L2b): the type names and constructors below are the shape the contract tests
//! compile against (provisional decision D-s2-l2b-1); every body is `todo!()` for the implementer.

use std::path::Path;

use factorcheck_domain::shared::{
    ConsistencyProof, InclusionProof, Leaf, LeafIndex, MerkleRoot, ProgramId, TreeSize,
};
use factorcheck_ports::{PortError, TagLogStore};

/// In-memory tag log: every program's leaves in a vector behind a lock.
#[derive(Debug, Default)]
pub struct MemTagLog {}

impl MemTagLog {
    /// An empty store.
    pub fn new() -> MemTagLog {
        todo!("L2b: FR-REG-08 in-memory TagLogStore")
    }
}

/// File-backed tag log: one append-only file per program under a directory; reopening the directory
/// restores every program's leaves and roots.
#[derive(Debug)]
pub struct FileTagLog {}

impl FileTagLog {
    /// Opens (creating the directory when missing) the store rooted at `dir`; `PortError::Integrity` when
    /// a stored file is corrupt (for example a partial trailing leaf).
    pub fn open(_dir: &Path) -> Result<FileTagLog, PortError> {
        todo!("L2b: FR-REG-08 file-backed TagLogStore")
    }
}

macro_rules! scaffold_store {
    ($ty:ty) => {
        impl TagLogStore for $ty {
            fn append(
                &self,
                _program: &ProgramId,
                _leaf: Leaf,
            ) -> Result<(LeafIndex, TreeSize, MerkleRoot), PortError> {
                todo!("L2b: FR-REG-08 append")
            }

            fn inclusion(
                &self,
                _program: &ProgramId,
                _i: LeafIndex,
                _size: TreeSize,
            ) -> Result<InclusionProof, PortError> {
                todo!("L2b: FR-REG-08 inclusion")
            }

            fn consistency(
                &self,
                _program: &ProgramId,
                _old: TreeSize,
                _new: TreeSize,
            ) -> Result<ConsistencyProof, PortError> {
                todo!("L2b: FR-REG-08 consistency")
            }

            fn leaves(
                &self,
                _program: &ProgramId,
                _from: LeafIndex,
                _to: LeafIndex,
            ) -> Result<Vec<Leaf>, PortError> {
                todo!("L2b: FR-REG-08 leaves")
            }

            fn head(&self, _program: &ProgramId) -> Result<(TreeSize, MerkleRoot), PortError> {
                todo!("L2b: FR-REG-08 head")
            }

            fn root_at(
                &self,
                _program: &ProgramId,
                _size: TreeSize,
            ) -> Result<MerkleRoot, PortError> {
                todo!("L2b: FR-REG-08 root_at")
            }
        }
    };
}

scaffold_store!(MemTagLog);
scaffold_store!(FileTagLog);
