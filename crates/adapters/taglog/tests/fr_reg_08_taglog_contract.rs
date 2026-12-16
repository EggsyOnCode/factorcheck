//! FR-REG-08 adapter contract suite for `TagLogStore`, run against BOTH the in-memory (`MemTagLog`) and the
//! file-backed (`FileTagLog`) store. The store only stores leaves and serves RFC 9162 proofs, with no business
//! rules (D-30): every proof and root is checked against the independent reference (`rfc9162.rs`, itself
//! validated against the vector file in the domain tests) and the domain verifiers; duplicate tags are
//! stored when appended directly. Also the app-side two-phase flow (D-49.3): `check_append` rejects a
//! duplicate before the store sees it, so the store's size and root do not change (FR-REG-04), and the
//! audit recomputes the same root from the stored leaves (FR-REG-10).
//!
//! Provisional adapter shape (D-s2-l2b-1, scaffolded in `src/lib.rs`): `MemTagLog::new()`,
//! `FileTagLog::open(&Path) -> Result<FileTagLog, PortError>`; both `Sync` and both implement
//! `TagLogStore`. Contract rulings (D-s2-l2b-2): an unknown program has head `(0, SHA-256(""))`;
//! `PortError::InvalidArgument` for a leaf index at or beyond the size, a size beyond the head, an inclusion
//! proof for size 0, a consistency proof with old 0 or old > new, `leaves(from, to)` with from > to or
//! to > size, and `root_at` beyond the head; `root_at(0)` is the empty root; a partial trailing leaf in a
//! file is `PortError::Integrity` on open.

#[path = "../../../domain/tests/common/rfc9162.rs"]
mod rfc;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use factorcheck_domain::registry::{
    audit, merkle_root, verify_consistency, verify_inclusion, RegistryError, TagLog,
};
use factorcheck_domain::shared::{
    Ed25519Signature, Instant, KeyEpoch, Leaf, LeafIndex, MerkleRoot, NodeHash, ProgramId, Tag,
    TreeSize,
};
use factorcheck_ports::{PortError, TagLogStore};
use factorcheck_taglog::{FileTagLog, MemTagLog};

static NEXT: AtomicU64 = AtomicU64::new(0);

fn scratch_dir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "taglog-{name}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    if dir.exists() {
        std::fs::remove_dir_all(&dir).expect("clear scratch dir");
    }
    dir
}

fn prog(n: u8) -> ProgramId {
    ProgramId::from_bytes([n; 32])
}

fn tag(n: u8) -> Tag {
    Tag::new([n; 32], KeyEpoch::new(1))
}

fn sig(n: u8) -> Ed25519Signature {
    Ed25519Signature::from_bytes([n; 64])
}

/// Leaf `i` of the shared test sequence: registers of distinct tags with a release after every third.
fn leaf(i: usize) -> Leaf {
    let n = u8::try_from(i % 200).expect("small") + 1;
    if i % 3 == 2 {
        Leaf::release(
            tag(n - 1),
            LeafIndex::new(u64::try_from(i - 2).expect("u64")),
            sig(n),
        )
    } else {
        Leaf::register(tag(n), sig(n))
    }
}

fn sz(n: usize) -> TreeSize {
    TreeSize::new(u64::try_from(n).expect("u64"))
}

fn ix(n: usize) -> LeafIndex {
    LeafIndex::new(u64::try_from(n).expect("u64"))
}

fn nodes(hashes: &[rfc::Hash]) -> Vec<NodeHash> {
    hashes.iter().map(|h| NodeHash::from_bytes(*h)).collect()
}

fn hashes_of(leaves: &[Leaf]) -> Vec<rfc::Hash> {
    leaves
        .iter()
        .map(|l| rfc::leaf_hash(&l.to_wire_bytes()))
        .collect()
}

fn root(h: rfc::Hash) -> MerkleRoot {
    MerkleRoot::from_bytes(h)
}

/// Leaves of the shared sequence in the contract tests: 131 = 128 + 3 crosses a power of two and leaves an
/// unbalanced right edge, so subtree boundaries of every height are exercised (extended from 20, lane L6d).
const N: usize = 131;

fn fill<S: TagLogStore>(store: &S, program: &ProgramId, n: usize) -> Vec<Leaf> {
    let leaves: Vec<Leaf> = (0..n).map(leaf).collect();
    for (i, l) in leaves.iter().enumerate() {
        let (index, size, r) = store.append(program, *l).expect("append");
        assert_eq!(index, ix(i));
        assert_eq!(size, sz(i + 1));
        assert_eq!(
            r,
            root(rfc::mth(&hashes_of(&leaves[..=i]))),
            "root after append {i}"
        );
    }
    leaves
}

// ---- the contract, generic over the store ---------------------------------------------------------

fn empty_program<S: TagLogStore>(store: &S) {
    let p = prog(1);
    let empty = root(rfc::mth(&[]));
    assert_eq!(store.head(&p), Ok((sz(0), empty)));
    assert_eq!(store.root_at(&p, sz(0)), Ok(empty));
    assert_eq!(store.leaves(&p, ix(0), ix(0)), Ok(Vec::new()));
    assert_eq!(
        store.inclusion(&p, ix(0), sz(0)),
        Err(PortError::InvalidArgument)
    );
    assert_eq!(
        store.consistency(&p, sz(0), sz(0)),
        Err(PortError::InvalidArgument)
    );
    assert_eq!(store.root_at(&p, sz(1)), Err(PortError::InvalidArgument));
}

fn append_head_root_at_and_leaves<S: TagLogStore>(store: &S) {
    let p = prog(1);
    let leaves = fill(store, &p, N);
    let hashes = hashes_of(&leaves);
    assert_eq!(store.head(&p), Ok((sz(N), root(rfc::mth(&hashes)))));
    for size in 0..=N {
        assert_eq!(
            store.root_at(&p, sz(size)),
            Ok(root(rfc::mth(&hashes[..size]))),
            "size {size}"
        );
    }
    assert_eq!(
        store.root_at(&p, sz(N + 1)),
        Err(PortError::InvalidArgument)
    );
    assert_eq!(store.leaves(&p, ix(0), ix(N)), Ok(leaves.clone()));
    assert_eq!(store.leaves(&p, ix(3), ix(9)), Ok(leaves[3..9].to_vec()));
    assert_eq!(store.leaves(&p, ix(7), ix(7)), Ok(Vec::new()));
    assert_eq!(
        store.leaves(&p, ix(N - 1), ix(N)),
        Ok(leaves[N - 1..].to_vec())
    );
    assert_eq!(
        store.leaves(&p, ix(5), ix(4)),
        Err(PortError::InvalidArgument)
    );
    assert_eq!(
        store.leaves(&p, ix(0), ix(N + 1)),
        Err(PortError::InvalidArgument)
    );
    assert_eq!(
        store.leaves(&p, ix(N + 1), ix(N + 2)),
        Err(PortError::InvalidArgument)
    );
}

fn inclusion_proofs<S: TagLogStore>(store: &S) {
    let p = prog(1);
    let leaves = fill(store, &p, N);
    let hashes = hashes_of(&leaves);
    for size in 1..=N {
        let size_root = store.root_at(&p, sz(size)).expect("root_at");
        for (i, member) in leaves.iter().enumerate().take(size) {
            let proof = store.inclusion(&p, ix(i), sz(size)).expect("inclusion");
            assert_eq!(proof.leaf_index, ix(i));
            assert_eq!(proof.tree_size, sz(size));
            assert_eq!(
                proof.path,
                nodes(&rfc::inclusion_path(i, &hashes[..size])),
                "{i}/{size}"
            );
            let receipt = verify_inclusion(member, &proof, &size_root)
                .unwrap_or_else(|e| panic!("domain rejects the adapter's proof {i}/{size}: {e:?}"));
            assert_eq!(receipt.leaf_index(), ix(i));
            assert_eq!(receipt.tree_size(), sz(size));
        }
        assert_eq!(
            store.inclusion(&p, ix(size), sz(size)),
            Err(PortError::InvalidArgument)
        );
    }
    assert_eq!(
        store.inclusion(&p, ix(0), sz(N + 1)),
        Err(PortError::InvalidArgument)
    );
}

fn consistency_proofs<S: TagLogStore>(store: &S) {
    let p = prog(1);
    let leaves = fill(store, &p, N);
    let hashes = hashes_of(&leaves);
    for old in 1..=N {
        for new in old..=N {
            let proof = store
                .consistency(&p, sz(old), sz(new))
                .expect("consistency");
            assert_eq!(proof.old_size, sz(old));
            assert_eq!(proof.new_size, sz(new));
            assert_eq!(
                proof.path,
                nodes(&rfc::consistency_proof(old, &hashes[..new])),
                "{old}->{new}"
            );
            let old_root = store.root_at(&p, sz(old)).expect("old root");
            let new_root = store.root_at(&p, sz(new)).expect("new root");
            assert_eq!(
                verify_consistency(&proof, &old_root, &new_root),
                Ok(()),
                "{old}->{new}"
            );
        }
    }
    assert_eq!(
        store.consistency(&p, sz(0), sz(5)),
        Err(PortError::InvalidArgument)
    );
    assert_eq!(
        store.consistency(&p, sz(5), sz(3)),
        Err(PortError::InvalidArgument)
    );
    assert_eq!(
        store.consistency(&p, sz(5), sz(N + 1)),
        Err(PortError::InvalidArgument)
    );
}

fn programs_are_isolated<S: TagLogStore>(store: &S) {
    let a = prog(1);
    let b = prog(2);
    let leaves_a = fill(store, &a, 5);
    assert_eq!(store.head(&b), Ok((sz(0), root(rfc::mth(&[])))));
    // same leaves, different program: indices start at 0 again and the roots agree (the tree holds leaves only)
    let leaves_b: Vec<Leaf> = (0..3).map(leaf).collect();
    for (i, l) in leaves_b.iter().enumerate() {
        assert_eq!(store.append(&b, *l).expect("append b").0, ix(i));
    }
    assert_eq!(store.head(&a).expect("head a").0, sz(5));
    assert_eq!(store.head(&b).expect("head b").0, sz(3));
    assert_eq!(store.leaves(&a, ix(0), ix(5)), Ok(leaves_a));
    assert_eq!(store.leaves(&b, ix(0), ix(3)), Ok(leaves_b));
    assert_eq!(
        store.leaves(&b, ix(0), ix(4)),
        Err(PortError::InvalidArgument)
    );
}

fn store_has_no_business_rules<S: TagLogStore>(store: &S) {
    // D-30: duplicate detection is the domain's job; a store appended to directly keeps what it is given.
    let p = prog(1);
    let first = Leaf::register(tag(7), sig(1));
    let again = Leaf::register(tag(7), sig(2));
    assert_eq!(store.append(&p, first).expect("first").0, ix(0));
    assert_eq!(
        store.append(&p, again).expect("duplicate tag is stored").0,
        ix(1)
    );
    let orphan_release = Leaf::release(tag(9), LeafIndex::new(77), sig(3));
    assert_eq!(
        store.append(&p, orphan_release).expect("no validation").0,
        ix(2)
    );
    assert_eq!(store.head(&p).expect("head").0, sz(3));
    assert_eq!(
        store.leaves(&p, ix(0), ix(3)),
        Ok(vec![first, again, orphan_release])
    );
}

fn two_phase_flow_writes_no_leaf_for_a_duplicate<S: TagLogStore>(store: &S) {
    let p = prog(1);
    let mut log = TagLog::new(p);
    let t0 = Instant::from_millis(1_700_000_000_000);
    let register = |log: &mut TagLog, l: Leaf| -> Result<LeafIndex, RegistryError> {
        let expected = log.check_append(&l)?;
        let (index, size, root) = store.append(&p, l).expect("store append");
        assert_eq!(
            index, expected,
            "the store assigns the index the domain predicted"
        );
        log.record_appended(&l, index, size, root, None, t0)
            .expect("record");
        Ok(index)
    };
    assert_eq!(
        register(&mut log, Leaf::register(tag(1), sig(1))),
        Ok(ix(0))
    );
    assert_eq!(
        register(&mut log, Leaf::register(tag(2), sig(2))),
        Ok(ix(1))
    );
    let head_before = store.head(&p).expect("head");
    let attempt = Leaf::register(tag(1), sig(3));
    let expected = Err(RegistryError::DuplicateRegistration {
        winning_leaf_index: ix(0),
        tree_size: sz(2),
    });
    assert_eq!(register(&mut log, attempt), expected);
    assert_eq!(
        register(&mut log, attempt),
        expected,
        "replay: the same rejection"
    );
    assert_eq!(
        store.head(&p),
        Ok(head_before),
        "no leaf written: size and root unchanged"
    );
    assert_eq!(store.leaves(&p, ix(0), ix(2)).expect("leaves").len(), 2);
    // release then register again works end to end
    assert_eq!(
        register(&mut log, Leaf::release(tag(1), ix(0), sig(4))),
        Ok(ix(2))
    );
    assert_eq!(register(&mut log, attempt), Ok(ix(3)));
    // the aggregate rebuilt from the stored leaves, and the audit of the public log, agree with the store
    let (size, head_root) = store.head(&p).expect("head");
    let stored = store
        .leaves(&p, ix(0), ix(usize::try_from(size.get()).expect("usize")))
        .expect("leaves");
    assert_eq!(TagLog::replay(p, &stored), Ok(log));
    let findings = audit(&stored).expect("audit");
    assert_eq!(findings.size, size);
    assert_eq!(findings.root, head_root);
    assert_eq!(findings.active_registrations, 2);
    assert!(findings.duplicate_active_tags.is_empty());
    assert_eq!(
        merkle_root(&stored.iter().map(Leaf::leaf_hash).collect::<Vec<_>>()),
        head_root
    );
}

fn concurrent_appends_get_distinct_consecutive_indices<S: TagLogStore + Sync>(store: &S) {
    let p = prog(1);
    let indices: Vec<Vec<u64>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..4usize)
            .map(|t| {
                let p = &p;
                scope.spawn(move || {
                    (0..10usize)
                        .map(|k| {
                            let n = u8::try_from(t * 10 + k).expect("small") + 1;
                            store
                                .append(p, Leaf::register(tag(n), sig(n)))
                                .expect("append")
                                .0
                                .get()
                        })
                        .collect::<Vec<u64>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("thread"))
            .collect()
    });
    let all: BTreeSet<u64> = indices.into_iter().flatten().collect();
    assert_eq!(all, (0..40u64).collect::<BTreeSet<u64>>());
    let (size, head_root) = store.head(&p).expect("head");
    assert_eq!(size, sz(40));
    let stored = store.leaves(&p, ix(0), ix(40)).expect("leaves");
    assert_eq!(head_root, root(rfc::mth(&hashes_of(&stored))));
}

fn determinism<A: TagLogStore, B: TagLogStore>(a: &A, b: &B) {
    let p = prog(1);
    fill(a, &p, 12);
    fill(b, &p, 12);
    assert_eq!(a.head(&p), b.head(&p));
    for size in 0..=12 {
        assert_eq!(a.root_at(&p, sz(size)), b.root_at(&p, sz(size)));
    }
}

// ---- in-memory ----------------------------------------------------------------------------------

#[test]
fn fr_reg_08_contract_memory_empty_program() {
    empty_program(&MemTagLog::new());
}

#[test]
fn fr_reg_08_contract_memory_append_head_root_at_and_leaves() {
    append_head_root_at_and_leaves(&MemTagLog::new());
}

#[test]
fn fr_reg_08_contract_memory_inclusion_proofs() {
    inclusion_proofs(&MemTagLog::new());
}

#[test]
fn fr_reg_08_contract_memory_consistency_proofs() {
    consistency_proofs(&MemTagLog::new());
}

#[test]
fn fr_reg_08_contract_memory_programs_are_isolated() {
    programs_are_isolated(&MemTagLog::new());
}

#[test]
fn fr_reg_08_contract_memory_store_has_no_business_rules() {
    store_has_no_business_rules(&MemTagLog::new());
}

#[test]
fn fr_reg_08_contract_memory_concurrent_appends() {
    concurrent_appends_get_distinct_consecutive_indices(&MemTagLog::new());
}

#[test]
fn fr_reg_04_flow_memory_duplicate_writes_no_leaf() {
    two_phase_flow_writes_no_leaf_for_a_duplicate(&MemTagLog::new());
}

// ---- file-backed --------------------------------------------------------------------------------

fn file_store(name: &str) -> FileTagLog {
    FileTagLog::open(&scratch_dir(name)).expect("open")
}

#[test]
fn fr_reg_08_contract_file_empty_program() {
    empty_program(&file_store("empty"));
}

#[test]
fn fr_reg_08_contract_file_append_head_root_at_and_leaves() {
    append_head_root_at_and_leaves(&file_store("append"));
}

#[test]
fn fr_reg_08_contract_file_inclusion_proofs() {
    inclusion_proofs(&file_store("inclusion"));
}

#[test]
fn fr_reg_08_contract_file_consistency_proofs() {
    consistency_proofs(&file_store("consistency"));
}

#[test]
fn fr_reg_08_contract_file_programs_are_isolated() {
    programs_are_isolated(&file_store("isolated"));
}

#[test]
fn fr_reg_08_contract_file_store_has_no_business_rules() {
    store_has_no_business_rules(&file_store("rules"));
}

#[test]
fn fr_reg_08_contract_file_concurrent_appends() {
    concurrent_appends_get_distinct_consecutive_indices(&file_store("concurrent"));
}

#[test]
fn fr_reg_04_flow_file_duplicate_writes_no_leaf() {
    two_phase_flow_writes_no_leaf_for_a_duplicate(&file_store("flow"));
}

// ---- cross-implementation and persistence -------------------------------------------------------

#[test]
fn fr_reg_08_memory_and_file_stores_produce_identical_roots_and_proofs() {
    determinism(&MemTagLog::new(), &file_store("same-as-mem"));
    determinism(&file_store("det-a"), &file_store("det-b"));
}

#[test]
fn fr_reg_08_file_store_survives_reopen_and_keeps_appending() {
    let dir = scratch_dir("reopen");
    let p = prog(1);
    let q = prog(2);
    let leaves = {
        let store = FileTagLog::open(&dir).expect("open");
        let leaves = fill(&store, &p, 9);
        store.append(&q, leaf(0)).expect("other program");
        leaves
    };
    let store = FileTagLog::open(&dir).expect("reopen");
    let hashes = hashes_of(&leaves);
    assert_eq!(store.head(&p), Ok((sz(9), root(rfc::mth(&hashes)))));
    assert_eq!(store.head(&q).expect("q").0, sz(1));
    assert_eq!(store.leaves(&p, ix(0), ix(9)), Ok(leaves.clone()));
    for size in 0..=9 {
        assert_eq!(
            store.root_at(&p, sz(size)),
            Ok(root(rfc::mth(&hashes[..size])))
        );
    }
    let proof = store
        .inclusion(&p, ix(4), sz(9))
        .expect("inclusion after reopen");
    assert_eq!(proof.path, nodes(&rfc::inclusion_path(4, &hashes)));
    // continues where it left off
    let next = leaf(9);
    let (index, size, new_root) = store.append(&p, next).expect("append after reopen");
    assert_eq!((index, size), (ix(9), sz(10)));
    let mut all = leaves;
    all.push(next);
    assert_eq!(new_root, root(rfc::mth(&hashes_of(&all))));
    let consistency = store
        .consistency(&p, sz(9), sz(10))
        .expect("consistency across reopen");
    assert_eq!(
        verify_consistency(&consistency, &root(rfc::mth(&hashes)), &new_root),
        Ok(())
    );
}

#[test]
fn fr_reg_08_file_store_is_append_only_across_reopens() {
    // I6 at the storage level: roots published before a restart stay consistent with roots after it.
    let dir = scratch_dir("append-only");
    let p = prog(1);
    let mut published: Vec<(usize, MerkleRoot)> = Vec::new();
    let mut next = 0usize;
    for round in 0..4 {
        let store = FileTagLog::open(&dir).expect("open");
        for _ in 0..(3 + round) {
            let (_, size, r) = store.append(&p, leaf(next)).expect("append");
            next += 1;
            published.push((usize::try_from(size.get()).expect("usize"), r));
        }
    }
    let store = FileTagLog::open(&dir).expect("final open");
    for (i, (old_size, old_root)) in published.iter().enumerate() {
        for (new_size, new_root) in &published[i..] {
            let proof = store
                .consistency(&p, sz(*old_size), sz(*new_size))
                .expect("proof");
            assert_eq!(
                verify_consistency(&proof, old_root, new_root),
                Ok(()),
                "{old_size}->{new_size}"
            );
        }
    }
}

#[test]
fn fr_reg_08_file_store_creates_a_missing_directory() {
    let dir = scratch_dir("nested").join("a").join("b");
    let store = FileTagLog::open(&dir).expect("open creates the directory");
    assert_eq!(store.head(&prog(1)), Ok((sz(0), root(rfc::mth(&[])))));
}

#[test]
fn fr_reg_08_file_store_with_a_partial_trailing_leaf_is_an_integrity_error() {
    let dir = scratch_dir("corrupt");
    {
        let store = FileTagLog::open(&dir).expect("open");
        fill(&store, &prog(1), 4);
    }
    let mut touched = 0;
    for entry in std::fs::read_dir(&dir).expect("read_dir") {
        let path = entry.expect("entry").path();
        if path.is_file() {
            let mut bytes = std::fs::read(&path).expect("read");
            bytes.push(0xab); // a stray byte: not a whole 109-byte leaf
            std::fs::write(&path, bytes).expect("write");
            touched += 1;
        }
    }
    assert!(touched > 0, "the store wrote at least one file");
    assert_eq!(FileTagLog::open(&dir).err(), Some(PortError::Integrity));
}

/// Every root, inclusion proof and consistency proof of `store` against the reference, for the whole sequence of
/// `n` leaves of program `p` (the contract of a freshly filled store, checked on a reopened one).
fn verify_whole_sequence<S: TagLogStore>(store: &S, p: &ProgramId, leaves: &[Leaf]) {
    let n = leaves.len();
    let hashes = hashes_of(leaves);
    assert_eq!(store.head(p), Ok((sz(n), root(rfc::mth(&hashes)))));
    assert_eq!(store.leaves(p, ix(0), ix(n)), Ok(leaves.to_vec()));
    for size in 0..=n {
        assert_eq!(
            store.root_at(p, sz(size)),
            Ok(root(rfc::mth(&hashes[..size]))),
            "root_at {size}"
        );
    }
    let head_root = root(rfc::mth(&hashes));
    for (i, member) in leaves.iter().enumerate() {
        let proof = store.inclusion(p, ix(i), sz(n)).expect("inclusion");
        assert_eq!(
            proof.path,
            nodes(&rfc::inclusion_path(i, &hashes)),
            "{i}/{n}"
        );
        assert!(
            verify_inclusion(member, &proof, &head_root).is_ok(),
            "{i}/{n}"
        );
    }
    for old in 1..=n {
        let proof = store.consistency(p, sz(old), sz(n)).expect("consistency");
        assert_eq!(
            proof.path,
            nodes(&rfc::consistency_proof(old, &hashes)),
            "{old}->{n}"
        );
        let old_root = store.root_at(p, sz(old)).expect("old root");
        assert_eq!(
            verify_consistency(&proof, &old_root, &head_root),
            Ok(()),
            "{old}->{n}"
        );
    }
}

#[test]
fn fr_reg_08_file_store_with_131_leaves_serves_every_root_and_proof_after_a_reopen() {
    let dir = scratch_dir("reopen-131");
    let p = prog(1);
    let leaves = {
        let store = FileTagLog::open(&dir).expect("open");
        fill(&store, &p, N)
    };
    assert_eq!(leaves.len(), 131);
    let reopened = FileTagLog::open(&dir).expect("reopen");
    verify_whole_sequence(&reopened, &p, &leaves);
    // A second reopen of the reopened store changes nothing.
    drop(reopened);
    let again = FileTagLog::open(&dir).expect("reopen again");
    verify_whole_sequence(&again, &p, &leaves);
}

#[test]
fn fr_reg_08_file_store_with_131_leaves_keeps_appending_after_a_reopen_in_the_middle() {
    let dir = scratch_dir("reopen-mid-131");
    let p = prog(1);
    let all: Vec<Leaf> = (0..N).map(leaf).collect();
    {
        let store = FileTagLog::open(&dir).expect("open");
        for l in &all[..70] {
            store.append(&p, *l).expect("append");
        }
    }
    let store = FileTagLog::open(&dir).expect("reopen");
    for (i, l) in all.iter().enumerate().skip(70) {
        let (index, size, r) = store.append(&p, *l).expect("append after reopen");
        assert_eq!((index, size), (ix(i), sz(i + 1)));
        assert_eq!(
            r,
            root(rfc::mth(&hashes_of(&all[..=i]))),
            "root after append {i}"
        );
    }
    verify_whole_sequence(&store, &p, &all);
}

#[test]
fn fr_reg_08_memory_and_file_stores_agree_at_131_leaves() {
    let mem = MemTagLog::new();
    let file = file_store("same-131");
    let p = prog(1);
    fill(&mem, &p, N);
    fill(&file, &p, N);
    assert_eq!(mem.head(&p), file.head(&p));
    for size in 0..=N {
        assert_eq!(mem.root_at(&p, sz(size)), file.root_at(&p, sz(size)));
    }
    for old in [1, 2, 63, 64, 65, 127, 128, 129, 130, 131] {
        assert_eq!(
            mem.consistency(&p, sz(old), sz(N)),
            file.consistency(&p, sz(old), sz(N))
        );
    }
}
