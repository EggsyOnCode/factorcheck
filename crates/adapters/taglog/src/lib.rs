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
    MERKLE_NODE_PREFIX,
};
use factorcheck_ports::{PortError, TagLogStore};
use sha2::{Digest, Sha256};

const LEAF_LEN: usize = 109;
const FILE_SUFFIX: &str = ".log";

/// The leaves of one program's tree and the hashes of every complete aligned subtree over them, so that a
/// head, a root at an earlier size and a proof cost O(log n) hashes instead of rehashing all leaves (NFR-11).
/// `levels[k][j]` is the RFC 9162 hash of the leaves `j * 2^k .. (j + 1) * 2^k`.
#[derive(Debug, Default)]
struct Tree {
    leaves: Vec<Leaf>,
    levels: Vec<Vec<NodeHash>>,
}

type Trees = BTreeMap<ProgramId, Tree>;

static EMPTY_TREE: Tree = Tree {
    leaves: Vec::new(),
    levels: Vec::new(),
};

/// `SHA-256(0x01 || left || right)` (RFC 9162 2.1.1).
fn node_hash(left: &NodeHash, right: &NodeHash) -> NodeHash {
    let mut hasher = Sha256::new();
    hasher.update([MERKLE_NODE_PREFIX]);
    hasher.update(left.as_bytes());
    hasher.update(right.as_bytes());
    NodeHash::from_bytes(hasher.finalize().into())
}

impl Tree {
    fn from_leaves(leaves: Vec<Leaf>) -> Tree {
        let mut tree = Tree::default();
        for leaf in leaves {
            tree.push(leaf);
        }
        tree
    }

    fn len(&self) -> usize {
        self.leaves.len()
    }

    fn push(&mut self, leaf: Leaf) {
        let mut hash = leaf.leaf_hash();
        self.leaves.push(leaf);
        let mut level = 0;
        loop {
            if self.levels.len() == level {
                self.levels.push(Vec::new());
            }
            self.levels[level].push(hash);
            let row = &self.levels[level];
            if row.len() % 2 == 1 {
                break;
            }
            hash = node_hash(&row[row.len() - 2], &row[row.len() - 1]);
            level += 1;
        }
    }

    /// RFC 9162 MTH of the leaves `from..to` (`from < to`, `from` aligned as the RFC recursion produces it).
    fn range_hash(&self, from: usize, to: usize) -> NodeHash {
        let n = to - from;
        if n.is_power_of_two() && from.is_multiple_of(n) {
            return self.levels[n.trailing_zeros() as usize][from / n];
        }
        let k = split_point(n);
        node_hash(
            &self.range_hash(from, from + k),
            &self.range_hash(from + k, to),
        )
    }

    /// MTH of the first `n` leaves (`n == 0` is the hash of the empty string).
    fn root_of(&self, n: usize) -> MerkleRoot {
        if n == 0 {
            return merkle_root(&[]);
        }
        MerkleRoot::from_bytes(*self.range_hash(0, n).as_bytes())
    }
}

/// Largest power of two strictly less than `n` (n >= 2).
fn split_point(n: usize) -> usize {
    1usize << (usize::BITS - 1 - (n - 1).leading_zeros())
}

/// Audit path of leaf `m` inside the leaves `from..to`.
fn inclusion_path(tree: &Tree, m: usize, from: usize, to: usize) -> Vec<NodeHash> {
    if to - from <= 1 {
        return Vec::new();
    }
    let k = split_point(to - from);
    if m < k {
        let mut path = inclusion_path(tree, m, from, from + k);
        path.push(tree.range_hash(from + k, to));
        path
    } else {
        let mut path = inclusion_path(tree, m - k, from + k, to);
        path.push(tree.range_hash(from, from + k));
        path
    }
}

/// RFC 9162 SUBPROOF of the first `m` leaves inside the leaves `from..to`.
fn consistency_path(
    tree: &Tree,
    m: usize,
    from: usize,
    to: usize,
    complete: bool,
) -> Vec<NodeHash> {
    let n = to - from;
    if m == n {
        return if complete {
            Vec::new()
        } else {
            vec![tree.range_hash(from, to)]
        };
    }
    let k = split_point(n);
    if m <= k {
        let mut path = consistency_path(tree, m, from, from + k, complete);
        path.push(tree.range_hash(from + k, to));
        path
    } else {
        let mut path = consistency_path(tree, m - k, from + k, to, false);
        path.push(tree.range_hash(from, from + k));
        path
    }
}

fn to_usize(value: u64) -> Result<usize, PortError> {
    usize::try_from(value).map_err(|_| PortError::InvalidArgument)
}

/// Read-only operations over one program's leaves, served from the stored subtree hashes.
fn serve_head(tree: &Tree) -> (TreeSize, MerkleRoot) {
    (TreeSize::new(tree.len() as u64), tree.root_of(tree.len()))
}

fn serve_inclusion(tree: &Tree, i: LeafIndex, size: TreeSize) -> Result<InclusionProof, PortError> {
    let n = to_usize(size.get())?;
    let m = to_usize(i.get())?;
    if n == 0 || n > tree.len() || m >= n {
        return Err(PortError::InvalidArgument);
    }
    Ok(InclusionProof {
        leaf_index: i,
        tree_size: size,
        path: inclusion_path(tree, m, 0, n),
    })
}

fn serve_consistency(
    tree: &Tree,
    old: TreeSize,
    new: TreeSize,
) -> Result<ConsistencyProof, PortError> {
    let m = to_usize(old.get())?;
    let n = to_usize(new.get())?;
    if m == 0 || m > n || n > tree.len() {
        return Err(PortError::InvalidArgument);
    }
    let path = if m == n {
        Vec::new()
    } else {
        consistency_path(tree, m, 0, n, true)
    };
    Ok(ConsistencyProof {
        old_size: old,
        new_size: new,
        path,
    })
}

fn serve_leaves(tree: &Tree, from: LeafIndex, to: LeafIndex) -> Result<Vec<Leaf>, PortError> {
    let a = to_usize(from.get())?;
    let b = to_usize(to.get())?;
    if a > b || b > tree.len() {
        return Err(PortError::InvalidArgument);
    }
    Ok(tree.leaves[a..b].to_vec())
}

fn serve_root_at(tree: &Tree, size: TreeSize) -> Result<MerkleRoot, PortError> {
    let n = to_usize(size.get())?;
    if n > tree.len() {
        return Err(PortError::InvalidArgument);
    }
    Ok(tree.root_of(n))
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
            trees.insert(program, Tree::from_leaves(leaves));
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
                let tree = trees.entry(*program).or_default();
                let persist: fn(&$ty, &ProgramId, &Leaf) -> Result<(), PortError> = $persist;
                persist(self, program, &leaf)?;
                let index = LeafIndex::new(tree.len() as u64);
                tree.push(leaf);
                let (size, root) = serve_head(tree);
                Ok((index, size, root))
            }

            fn inclusion(
                &self,
                program: &ProgramId,
                i: LeafIndex,
                size: TreeSize,
            ) -> Result<InclusionProof, PortError> {
                let trees = lock(&self.trees)?;
                serve_inclusion(trees.get(program).unwrap_or(&EMPTY_TREE), i, size)
            }

            fn consistency(
                &self,
                program: &ProgramId,
                old: TreeSize,
                new: TreeSize,
            ) -> Result<ConsistencyProof, PortError> {
                let trees = lock(&self.trees)?;
                serve_consistency(trees.get(program).unwrap_or(&EMPTY_TREE), old, new)
            }

            fn leaves(
                &self,
                program: &ProgramId,
                from: LeafIndex,
                to: LeafIndex,
            ) -> Result<Vec<Leaf>, PortError> {
                let trees = lock(&self.trees)?;
                serve_leaves(trees.get(program).unwrap_or(&EMPTY_TREE), from, to)
            }

            fn head(&self, program: &ProgramId) -> Result<(TreeSize, MerkleRoot), PortError> {
                let trees = lock(&self.trees)?;
                Ok(serve_head(trees.get(program).unwrap_or(&EMPTY_TREE)))
            }

            fn root_at(
                &self,
                program: &ProgramId,
                size: TreeSize,
            ) -> Result<MerkleRoot, PortError> {
                let trees = lock(&self.trees)?;
                serve_root_at(trees.get(program).unwrap_or(&EMPTY_TREE), size)
            }
        }
    };
}

store_impl!(MemTagLog, |_, _, _| Ok(()));
store_impl!(FileTagLog, FileTagLog::persist);
