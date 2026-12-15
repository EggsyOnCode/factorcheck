//! `TagLogStore` adapters (SRS 7.2, FR-REG-08; D-04, D-30, D-49.3, D-49.16): an in-memory log and a file-backed
//! log. They store leaves and serve RFC 9162 proofs; they hold no business rules (duplicate detection is the
//! domain `TagLog`, D-30). One instance serves every program, one tree per program (D-49.16).
//!
//! Shape and contract rulings: D-s2-l2b-1 and D-s2-l2b-2.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use factorcheck_domain::registry::merkle_root;
use factorcheck_domain::shared::{
    ConsistencyProof, InclusionProof, Leaf, LeafIndex, MerkleRoot, NodeHash, ProgramId, TreeSize,
};
use factorcheck_ports::{PortError, TagLogStore};

const LEAF_LEN: usize = 109;
const FILE_SUFFIX: &str = ".log";

type Trees = BTreeMap<ProgramId, Vec<Leaf>>;

fn hashes_of(leaves: &[Leaf]) -> Vec<NodeHash> {
    leaves.iter().map(Leaf::leaf_hash).collect()
}

fn subtree(hashes: &[NodeHash]) -> NodeHash {
    NodeHash::from_bytes(*merkle_root(hashes).as_bytes())
}

/// Largest power of two strictly less than `n` (n >= 2).
fn split_point(n: usize) -> usize {
    1usize << (usize::BITS - 1 - (n - 1).leading_zeros())
}

/// RFC 9162 2.1.3.1 PATH(m, D[n]).
fn inclusion_path(m: usize, hashes: &[NodeHash]) -> Vec<NodeHash> {
    if hashes.len() <= 1 {
        return Vec::new();
    }
    let k = split_point(hashes.len());
    if m < k {
        let mut path = inclusion_path(m, &hashes[..k]);
        path.push(subtree(&hashes[k..]));
        path
    } else {
        let mut path = inclusion_path(m - k, &hashes[k..]);
        path.push(subtree(&hashes[..k]));
        path
    }
}

/// RFC 9162 2.1.4.1 SUBPROOF(m, D[n], b).
fn consistency_path(m: usize, hashes: &[NodeHash], complete: bool) -> Vec<NodeHash> {
    let n = hashes.len();
    if m == n {
        return if complete {
            Vec::new()
        } else {
            vec![subtree(hashes)]
        };
    }
    let k = split_point(n);
    if m <= k {
        let mut path = consistency_path(m, &hashes[..k], complete);
        path.push(subtree(&hashes[k..]));
        path
    } else {
        let mut path = consistency_path(m - k, &hashes[k..], false);
        path.push(subtree(&hashes[..k]));
        path
    }
}

fn to_usize(value: u64) -> Result<usize, PortError> {
    usize::try_from(value).map_err(|_| PortError::InvalidArgument)
}

/// Read-only operations over one program's leaves.
fn serve_head(leaves: &[Leaf]) -> (TreeSize, MerkleRoot) {
    (
        TreeSize::new(leaves.len() as u64),
        merkle_root(&hashes_of(leaves)),
    )
}

fn serve_inclusion(
    leaves: &[Leaf],
    i: LeafIndex,
    size: TreeSize,
) -> Result<InclusionProof, PortError> {
    let n = to_usize(size.get())?;
    let m = to_usize(i.get())?;
    if n == 0 || n > leaves.len() || m >= n {
        return Err(PortError::InvalidArgument);
    }
    Ok(InclusionProof {
        leaf_index: i,
        tree_size: size,
        path: inclusion_path(m, &hashes_of(&leaves[..n])),
    })
}

fn serve_consistency(
    leaves: &[Leaf],
    old: TreeSize,
    new: TreeSize,
) -> Result<ConsistencyProof, PortError> {
    let m = to_usize(old.get())?;
    let n = to_usize(new.get())?;
    if m == 0 || m > n || n > leaves.len() {
        return Err(PortError::InvalidArgument);
    }
    let path = if m == n {
        Vec::new()
    } else {
        consistency_path(m, &hashes_of(&leaves[..n]), true)
    };
    Ok(ConsistencyProof {
        old_size: old,
        new_size: new,
        path,
    })
}

fn serve_leaves(leaves: &[Leaf], from: LeafIndex, to: LeafIndex) -> Result<Vec<Leaf>, PortError> {
    let a = to_usize(from.get())?;
    let b = to_usize(to.get())?;
    if a > b || b > leaves.len() {
        return Err(PortError::InvalidArgument);
    }
    Ok(leaves[a..b].to_vec())
}

fn serve_root_at(leaves: &[Leaf], size: TreeSize) -> Result<MerkleRoot, PortError> {
    let n = to_usize(size.get())?;
    if n > leaves.len() {
        return Err(PortError::InvalidArgument);
    }
    Ok(merkle_root(&hashes_of(&leaves[..n])))
}

fn lock(trees: &Mutex<Trees>) -> Result<std::sync::MutexGuard<'_, Trees>, PortError> {
    trees.lock().map_err(|_| PortError::Internal)
}

/// In-memory tag log: every program's leaves in a vector behind a lock.
#[derive(Debug, Default)]
pub struct MemTagLog {
    trees: Mutex<Trees>,
}

impl MemTagLog {
    /// An empty store.
    pub fn new() -> MemTagLog {
        MemTagLog::default()
    }
}

/// File-backed tag log: one append-only file per program under a directory; reopening the directory
/// restores every program's leaves and roots.
#[derive(Debug)]
pub struct FileTagLog {
    dir: PathBuf,
    trees: Mutex<Trees>,
}

impl FileTagLog {
    /// Opens (creating the directory when missing) the store rooted at `dir`; `PortError::Integrity` when
    /// a stored file is corrupt (for example a partial trailing leaf).
    pub fn open(dir: &Path) -> Result<FileTagLog, PortError> {
        fs::create_dir_all(dir).map_err(|_| PortError::Unavailable)?;
        let mut trees = Trees::new();
        for entry in fs::read_dir(dir).map_err(|_| PortError::Unavailable)? {
            let entry = entry.map_err(|_| PortError::Unavailable)?;
            let name = entry.file_name();
            let Some(stem) = name.to_str().and_then(|n| n.strip_suffix(FILE_SUFFIX)) else {
                continue;
            };
            let program = ProgramId::from_hex(stem).map_err(|_| PortError::Integrity)?;
            let bytes = fs::read(entry.path()).map_err(|_| PortError::Unavailable)?;
            if bytes.len() % LEAF_LEN != 0 {
                return Err(PortError::Integrity);
            }
            let leaves = bytes
                .chunks(LEAF_LEN)
                .map(|chunk| Leaf::from_wire_bytes(chunk).map_err(|_| PortError::Integrity))
                .collect::<Result<Vec<Leaf>, PortError>>()?;
            trees.insert(program, leaves);
        }
        Ok(FileTagLog {
            dir: dir.to_path_buf(),
            trees: Mutex::new(trees),
        })
    }

    fn persist(&self, program: &ProgramId, leaf: &Leaf) -> Result<(), PortError> {
        let path = self.dir.join(format!("{}{FILE_SUFFIX}", program.to_hex()));
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|_| PortError::Unavailable)?;
        file.write_all(&leaf.to_wire_bytes())
            .and_then(|()| file.sync_data())
            .map_err(|_| PortError::Unavailable)
    }
}

macro_rules! store_impl {
    ($ty:ty, $persist:expr) => {
        impl TagLogStore for $ty {
            fn append(
                &self,
                program: &ProgramId,
                leaf: Leaf,
            ) -> Result<(LeafIndex, TreeSize, MerkleRoot), PortError> {
                let mut trees = lock(&self.trees)?;
                let leaves = trees.entry(*program).or_default();
                let persist: fn(&$ty, &ProgramId, &Leaf) -> Result<(), PortError> = $persist;
                persist(self, program, &leaf)?;
                let index = LeafIndex::new(leaves.len() as u64);
                leaves.push(leaf);
                let (size, root) = serve_head(leaves);
                Ok((index, size, root))
            }

            fn inclusion(
                &self,
                program: &ProgramId,
                i: LeafIndex,
                size: TreeSize,
            ) -> Result<InclusionProof, PortError> {
                let trees = lock(&self.trees)?;
                serve_inclusion(trees.get(program).map_or(&[], Vec::as_slice), i, size)
            }

            fn consistency(
                &self,
                program: &ProgramId,
                old: TreeSize,
                new: TreeSize,
            ) -> Result<ConsistencyProof, PortError> {
                let trees = lock(&self.trees)?;
                serve_consistency(trees.get(program).map_or(&[], Vec::as_slice), old, new)
            }

            fn leaves(
                &self,
                program: &ProgramId,
                from: LeafIndex,
                to: LeafIndex,
            ) -> Result<Vec<Leaf>, PortError> {
                let trees = lock(&self.trees)?;
                serve_leaves(trees.get(program).map_or(&[], Vec::as_slice), from, to)
            }

            fn head(&self, program: &ProgramId) -> Result<(TreeSize, MerkleRoot), PortError> {
                let trees = lock(&self.trees)?;
                Ok(serve_head(trees.get(program).map_or(&[], Vec::as_slice)))
            }

            fn root_at(
                &self,
                program: &ProgramId,
                size: TreeSize,
            ) -> Result<MerkleRoot, PortError> {
                let trees = lock(&self.trees)?;
                serve_root_at(trees.get(program).map_or(&[], Vec::as_slice), size)
            }
        }
    };
}

store_impl!(MemTagLog, |_, _, _| Ok(()));
store_impl!(FileTagLog, FileTagLog::persist);
