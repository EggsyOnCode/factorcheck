//! FR-REG-08: RFC 9162 tree hash, inclusion verification and consistency verification, against
//! `testdata/vectors/merkle_rfc9162.json` (roots for sizes 0..=17, consistency proofs for every
//! 1 <= old <= new <= 17, invalid cases) and an independent reference (`common/rfc9162.rs`) that is first
//! validated against the vector inclusion paths and consistency proofs.
//!
//! The vector leaves are arbitrary byte strings, so `verify_inclusion` (which takes a 109-byte `Leaf`) is
//! exercised with real leaves and reference-built proofs; `verify_consistency` takes only proofs and roots,
//! so every vector consistency proof is fed to it directly.
//!
//! Expected API (frozen): `merkle_root(&[NodeHash]) -> MerkleRoot`, `verify_inclusion(&Leaf,
//! &InclusionProof, &MerkleRoot) -> Result<RegistrationReceipt, RegistryError>`, `verify_consistency(
//! &ConsistencyProof, &MerkleRoot, &MerkleRoot) -> Result<(), RegistryError>`. Every failure is
//! `RegistryError::InvalidProof` (code `registry.invalid_proof`), including old_size 0, old > new, an index
//! at or beyond the size, a path of the wrong length, and a size 0 inclusion.

#[path = "common/json.rs"]
mod json;
#[path = "common/rfc9162.rs"]
mod rfc;

use factorcheck_domain::registry::{
    merkle_root, verify_consistency, verify_inclusion, RegistryError,
};
use factorcheck_domain::shared::{
    ConsistencyProof, Ed25519Signature, InclusionProof, KeyEpoch, Leaf, LeafIndex, MerkleRoot,
    NodeHash, Tag, TreeSize,
};

const VECTORS: &str = include_str!("../../../testdata/vectors/merkle_rfc9162.json");

fn hashes_of(list: &[json::Json]) -> Vec<rfc::Hash> {
    list.iter().map(|h| json::hex_32(h.str())).collect()
}

fn nodes(hashes: &[rfc::Hash]) -> Vec<NodeHash> {
    hashes.iter().map(|h| NodeHash::from_bytes(*h)).collect()
}

fn root(h: &rfc::Hash) -> MerkleRoot {
    MerkleRoot::from_bytes(*h)
}

struct Vectors {
    leaf_hashes: Vec<rfc::Hash>,
    roots: Vec<rfc::Hash>,
    doc: json::Json,
}

fn vectors() -> Vectors {
    let doc = json::parse(VECTORS);
    let leaf_hashes = hashes_of(doc.get("leaf_hashes").arr());
    let roots = hashes_of(doc.get("roots").arr());
    Vectors {
        leaf_hashes,
        roots,
        doc,
    }
}

fn real_leaf(i: usize) -> Leaf {
    let n = u8::try_from(i % 250).expect("small") + 1;
    let tag = Tag::new([n; 32], KeyEpoch::new(1));
    let sig = Ed25519Signature::from_bytes([n; 64]);
    if i % 3 == 2 {
        Leaf::release(
            tag,
            LeafIndex::new(u64::try_from(i / 3).expect("small")),
            sig,
        )
    } else {
        Leaf::register(tag, sig)
    }
}

fn real_leaves(n: usize) -> Vec<Leaf> {
    (0..n).map(real_leaf).collect()
}

fn leaf_hashes(leaves: &[Leaf]) -> Vec<rfc::Hash> {
    leaves.iter().map(|l| *l.leaf_hash().as_bytes()).collect()
}

fn flip(mut h: rfc::Hash) -> rfc::Hash {
    h[0] ^= 0x01;
    h
}

#[test]
fn fr_reg_08_reference_implementation_matches_the_vectors() {
    let v = vectors();
    assert_eq!(v.roots.len(), v.leaf_hashes.len() + 1);
    let raw_leaves = v.doc.get("leaves").arr();
    assert_eq!(raw_leaves.len(), v.leaf_hashes.len());
    for (raw, expected) in raw_leaves.iter().zip(&v.leaf_hashes) {
        assert_eq!(&rfc::leaf_hash(&json::hex_decode(raw.str())), expected);
    }
    for (size, expected) in v.roots.iter().enumerate() {
        assert_eq!(&rfc::mth(&v.leaf_hashes[..size]), expected, "root {size}");
    }
    for entry in v.doc.get("inclusion").arr() {
        let i = usize::try_from(entry.get("leaf_index").u64()).expect("index");
        let n = usize::try_from(entry.get("tree_size").u64()).expect("size");
        assert_eq!(
            rfc::inclusion_path(i, &v.leaf_hashes[..n]),
            hashes_of(entry.get("path").arr()),
            "inclusion {i}/{n}"
        );
    }
    for entry in v.doc.get("consistency").arr() {
        let m = usize::try_from(entry.get("old_size").u64()).expect("old");
        let n = usize::try_from(entry.get("new_size").u64()).expect("new");
        assert_eq!(
            rfc::consistency_proof(m, &v.leaf_hashes[..n]),
            hashes_of(entry.get("proof").arr()),
            "consistency {m}/{n}"
        );
    }
}

#[test]
fn fr_reg_08_merkle_root_matches_vector_roots_for_every_size() {
    let v = vectors();
    let all = nodes(&v.leaf_hashes);
    for (size, expected) in v.roots.iter().enumerate() {
        assert_eq!(merkle_root(&all[..size]), root(expected), "size {size}");
    }
}

#[test]
fn fr_reg_08_merkle_root_of_empty_tree_is_sha256_of_empty_string() {
    let v = vectors();
    let empty = json::hex_32(v.doc.get("empty_root").str());
    assert_eq!(merkle_root(&[]), root(&empty));
}

#[test]
fn fr_reg_08_merkle_root_of_real_leaves_matches_reference() {
    for n in 0..=40 {
        let hashes = leaf_hashes(&real_leaves(n));
        assert_eq!(
            merkle_root(&nodes(&hashes)),
            root(&rfc::mth(&hashes)),
            "n {n}"
        );
    }
}

#[test]
fn fr_reg_08_verify_consistency_accepts_every_vector_proof() {
    let v = vectors();
    let entries = v.doc.get("consistency").arr();
    assert!(!entries.is_empty());
    for entry in entries {
        let old = usize::try_from(entry.get("old_size").u64()).expect("old");
        let new = usize::try_from(entry.get("new_size").u64()).expect("new");
        let proof = ConsistencyProof {
            old_size: TreeSize::new(u64::try_from(old).expect("u64")),
            new_size: TreeSize::new(u64::try_from(new).expect("u64")),
            path: nodes(&hashes_of(entry.get("proof").arr())),
        };
        assert_eq!(
            verify_consistency(&proof, &root(&v.roots[old]), &root(&v.roots[new])),
            Ok(()),
            "{old}->{new}"
        );
    }
}

#[test]
fn fr_reg_08_verify_consistency_rejects_tampered_proofs() {
    let v = vectors();
    for entry in v.doc.get("consistency").arr() {
        let old = usize::try_from(entry.get("old_size").u64()).expect("old");
        let new = usize::try_from(entry.get("new_size").u64()).expect("new");
        let good = hashes_of(entry.get("proof").arr());
        let make = |path: Vec<rfc::Hash>| ConsistencyProof {
            old_size: TreeSize::new(u64::try_from(old).expect("u64")),
            new_size: TreeSize::new(u64::try_from(new).expect("u64")),
            path: nodes(&path),
        };
        let (old_root, new_root) = (root(&v.roots[old]), root(&v.roots[new]));
        let check = |proof: ConsistencyProof, what: &str| {
            assert_eq!(
                verify_consistency(&proof, &old_root, &new_root),
                Err(RegistryError::InvalidProof),
                "{old}->{new} {what}"
            );
        };
        for k in 0..good.len() {
            let mut bad = good.clone();
            bad[k] = flip(bad[k]);
            check(make(bad), "flipped element");
        }
        let mut extra = good.clone();
        extra.push([0u8; 32]);
        check(make(extra), "extra element");
        if !good.is_empty() {
            check(make(good[..good.len() - 1].to_vec()), "truncated");
        }
        assert_eq!(
            verify_consistency(&make(good.clone()), &root(&flip(v.roots[old])), &new_root),
            Err(RegistryError::InvalidProof),
            "{old}->{new} wrong old root"
        );
        assert_eq!(
            verify_consistency(&make(good), &old_root, &root(&flip(v.roots[new]))),
            Err(RegistryError::InvalidProof),
            "{old}->{new} wrong new root"
        );
    }
}

#[test]
fn fr_reg_08_verify_consistency_rejects_the_invalid_cases_in_the_vector_file() {
    let v = vectors();
    let top = v.roots.len() - 1;
    for entry in v.doc.get("invalid").get("consistency").arr() {
        let old = entry.get("old_size").u64();
        let new = entry.get("new_size").u64();
        let proof = ConsistencyProof {
            old_size: TreeSize::new(old),
            new_size: TreeSize::new(new),
            path: Vec::new(),
        };
        let any_roots = (root(&v.roots[top]), root(&v.roots[top.min(3)]));
        assert_eq!(
            verify_consistency(&proof, &any_roots.0, &any_roots.1),
            Err(RegistryError::InvalidProof),
            "{old}->{new}"
        );
    }
}

#[test]
fn fr_reg_08_verify_inclusion_accepts_reference_proofs_and_returns_the_receipt() {
    let leaves = real_leaves(19);
    let hashes = leaf_hashes(&leaves);
    for size in 1..=leaves.len() {
        let tree_root = root(&rfc::mth(&hashes[..size]));
        for (i, leaf) in leaves[..size].iter().enumerate() {
            let proof = InclusionProof {
                leaf_index: LeafIndex::new(u64::try_from(i).expect("u64")),
                tree_size: TreeSize::new(u64::try_from(size).expect("u64")),
                path: nodes(&rfc::inclusion_path(i, &hashes[..size])),
            };
            let receipt = verify_inclusion(leaf, &proof, &tree_root)
                .unwrap_or_else(|e| panic!("{i}/{size}: {e:?}"));
            assert_eq!(receipt.tag(), leaf.tag());
            assert_eq!(receipt.leaf_index(), proof.leaf_index);
            assert_eq!(receipt.tree_size(), proof.tree_size);
            assert_eq!(receipt.root(), &tree_root);
            assert_eq!(receipt.epoch(), leaf.tag().epoch());
        }
    }
}

#[test]
fn fr_reg_08_verify_inclusion_rejects_wrong_leaf_root_index_size_and_path() {
    let leaves = real_leaves(11);
    let hashes = leaf_hashes(&leaves);
    let size = leaves.len();
    let tree_root = root(&rfc::mth(&hashes));
    let good = |i: usize| InclusionProof {
        leaf_index: LeafIndex::new(u64::try_from(i).expect("u64")),
        tree_size: TreeSize::new(u64::try_from(size).expect("u64")),
        path: nodes(&rfc::inclusion_path(i, &hashes)),
    };
    for i in 0..size {
        let leaf = &leaves[i];
        let reject = |leaf: &Leaf, proof: &InclusionProof, r: &MerkleRoot, what: &str| {
            assert_eq!(
                verify_inclusion(leaf, proof, r),
                Err(RegistryError::InvalidProof),
                "{i} {what}"
            );
        };
        reject(&leaves[(i + 1) % size], &good(i), &tree_root, "other leaf");
        reject(
            leaf,
            &good(i),
            &root(&flip(rfc::mth(&hashes))),
            "wrong root",
        );
        let mut moved = good(i);
        moved.leaf_index = LeafIndex::new(u64::try_from((i + 1) % size).expect("u64"));
        reject(leaf, &moved, &tree_root, "wrong index");
        let mut beyond = good(i);
        beyond.leaf_index = LeafIndex::new(u64::try_from(size).expect("u64"));
        reject(leaf, &beyond, &tree_root, "index at size");
        // tree_size is bound only through the audit-path length and shape (RFC 9162
        // 2.1.3.2); a size with the same path shape (e.g. 11 -> 12 for leaf 0) is
        // authenticated by the trusted root, not by the proof. 32 leaves force a
        // 5-element path, which no 11-leaf proof (at most 4 elements) can match.
        let mut bigger = good(i);
        bigger.tree_size = TreeSize::new(32);
        reject(leaf, &bigger, &tree_root, "wrong size");
        let mut flipped = good(i);
        let last = flipped.path.len() - 1;
        flipped.path[last] = NodeHash::from_bytes(flip(*flipped.path[last].as_bytes()));
        reject(leaf, &flipped, &tree_root, "flipped path element");
        let mut longer = good(i);
        longer.path.push(NodeHash::from_bytes([0u8; 32]));
        reject(leaf, &longer, &tree_root, "extra path element");
        let mut shorter = good(i);
        shorter.path.pop();
        reject(leaf, &shorter, &tree_root, "truncated path");
    }
    let empty = InclusionProof {
        leaf_index: LeafIndex::new(0),
        tree_size: TreeSize::new(0),
        path: Vec::new(),
    };
    assert_eq!(
        verify_inclusion(&leaves[0], &empty, &root(&rfc::mth(&[]))),
        Err(RegistryError::InvalidProof),
        "the empty tree has no inclusion proofs"
    );
}

#[test]
fn fr_reg_08_invalid_proof_error_code_is_stable() {
    assert_eq!(RegistryError::InvalidProof.code(), "registry.invalid_proof");
}
