//! Random register and release sequences driven through the two-phase append (`check_append` then
//! `record_appended`, D-49.3) against an independent model of the log, for the I4 and I6 property tests.
//! A rejection (duplicate, unknown or already released registration, tag mismatch) is an expected outcome
//! (D-04); a rejected op must leave the aggregate and the leaf sequence unchanged. Shared through `#[path]`;
//! every item is used by each including file.

use factorcheck_domain::events::{AggregateId, EventPayload};
use factorcheck_domain::registry::{merkle_root, RegistryError, TagLog};
use factorcheck_domain::shared::{
    Ed25519Signature, Instant, KeyEpoch, Leaf, LeafIndex, LeafType, MerkleRoot, ProgramId, Tag,
    TreeSize,
};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

pub const TAGS: u8 = 4;

#[derive(Debug, Clone, Copy)]
pub enum Op {
    /// Register tag number `0..TAGS`.
    Register(u8),
    /// Release the leaf at `target` modulo (size + 2) (so unknown indices occur); with `wrong_tag` the leaf
    /// carries another tag than the registration it references.
    Release { target: u8, wrong_tag: bool },
}

pub fn op_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        3 => (0..TAGS).prop_map(Op::Register),
        2 => (any::<u8>(), any::<u8>())
            .prop_map(|(target, w)| Op::Release { target, wrong_tag: w % 7 == 0 }),
    ]
}

pub fn runner(seed: u8, cases: u32) -> TestRunner {
    TestRunner::new_with_rng(
        Config {
            cases,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[seed; 32]),
    )
}

pub fn program() -> ProgramId {
    ProgramId::from_bytes([9; 32])
}

pub fn tag(n: u8) -> Tag {
    Tag::new([n + 1; 32], KeyEpoch::new(1))
}

/// A log under test plus the independent record of what was appended.
pub struct Sim {
    pub log: TagLog,
    pub leaves: Vec<Leaf>,
    /// `roots[size]` is the root of the first `size` leaves; `roots[0]` is the empty root.
    pub roots: Vec<MerkleRoot>,
}

pub enum Outcome {
    Appended,
    Rejected,
}

impl Sim {
    pub fn new() -> Sim {
        Sim {
            log: TagLog::new(program()),
            leaves: Vec::new(),
            roots: vec![merkle_root(&[])],
        }
    }

    fn leaf_for(&self, op: &Op) -> Leaf {
        let sig = Ed25519Signature::from_bytes(
            [u8::try_from(self.leaves.len() % 250).expect("small"); 64],
        );
        match *op {
            Op::Register(t) => Leaf::register(tag(t), sig),
            Op::Release { target, wrong_tag } => {
                let idx = usize::from(target) % (self.leaves.len() + 2);
                let referenced_tag = self.leaves.get(idx).map(|l| *l.tag());
                let t = match (referenced_tag, wrong_tag) {
                    (Some(t), false) => t,
                    (Some(t), true) => tag((t.value()[0] + 1) % TAGS),
                    (None, _) => tag(0),
                };
                Leaf::release(t, LeafIndex::new(u64::try_from(idx).expect("u64")), sig)
            }
        }
    }

    /// The registration state of the independent model: (tag, released) for register leaves.
    fn model_register(&self, idx: usize) -> Option<(Tag, bool)> {
        let leaf = self.leaves.get(idx)?;
        if leaf.leaf_type() != LeafType::Register {
            return None;
        }
        let released = self.leaves.iter().any(|l| {
            l.leaf_type() == LeafType::Release && usize::try_from(l.ref_index().get()) == Ok(idx)
        });
        Some((*leaf.tag(), released))
    }

    /// Errors the model accepts for `leaf`; empty when the model says the append is valid.
    fn model_expected(&self, leaf: &Leaf) -> Vec<&'static str> {
        match leaf.leaf_type() {
            LeafType::Register => {
                let active = (0..self.leaves.len())
                    .filter_map(|i| self.model_register(i))
                    .any(|(t, released)| t == *leaf.tag() && !released);
                if active {
                    vec!["registry.duplicate_registration"]
                } else {
                    Vec::new()
                }
            }
            LeafType::Release => {
                let idx = usize::try_from(leaf.ref_index().get()).expect("small");
                let mut errors = Vec::new();
                match self.model_register(idx) {
                    None => errors.push("registry.unknown_registration"),
                    Some((t, released)) => {
                        if t != *leaf.tag() {
                            errors.push("registry.release_tag_mismatch");
                        }
                        if released {
                            errors.push("registry.already_released");
                        }
                    }
                }
                errors
            }
        }
    }

    pub fn apply(&mut self, op: &Op) -> Outcome {
        let leaf = self.leaf_for(op);
        let expected = self.model_expected(&leaf);
        let before = self.log.clone();
        match self.log.check_append(&leaf) {
            Err(e) => {
                assert!(
                    expected.contains(&e.code()),
                    "unexpected rejection {e:?}, model accepts {expected:?}"
                );
                if let RegistryError::DuplicateRegistration {
                    winning_leaf_index,
                    tree_size,
                } = &e
                {
                    assert_eq!(
                        *tree_size,
                        TreeSize::new(u64::try_from(self.leaves.len()).expect("u64"))
                    );
                    let winner =
                        self.leaves[usize::try_from(winning_leaf_index.get()).expect("small")];
                    assert_eq!(winner.tag(), leaf.tag());
                    assert_eq!(winner.leaf_type(), LeafType::Register);
                }
                assert_eq!(self.log, before, "a rejected append changes nothing");
                assert_eq!(
                    self.log.size(),
                    TreeSize::new(u64::try_from(self.leaves.len()).expect("u64"))
                );
                Outcome::Rejected
            }
            Ok(index) => {
                assert!(
                    expected.is_empty(),
                    "model rejects with {expected:?} but the log accepted"
                );
                assert_eq!(self.log, before, "check_append is pure");
                assert_eq!(
                    index,
                    LeafIndex::new(u64::try_from(self.leaves.len()).expect("u64"))
                );
                self.leaves.push(leaf);
                let hashes: Vec<_> = self.leaves.iter().map(Leaf::leaf_hash).collect();
                let root = merkle_root(&hashes);
                self.roots.push(root);
                let size = TreeSize::new(u64::try_from(self.leaves.len()).expect("u64"));
                let now = Instant::from_millis(
                    1_700_000_000_000 + i64::try_from(self.leaves.len()).expect("i64"),
                );
                let events = self
                    .log
                    .record_appended(&leaf, index, size, root, None, now)
                    .expect("record_appended after a successful check_append");
                assert_eq!(events.len(), 1);
                assert_eq!(events[0].aggregate(), &AggregateId::TagLog(program()));
                assert_eq!(events[0].occurred_at(), now);
                match events[0].payload() {
                    EventPayload::RegistrationAppended(e) => {
                        assert_eq!(e.program_id, program());
                        assert_eq!(e.leaf_type, leaf.leaf_type());
                        assert_eq!(e.tag, *leaf.tag());
                        assert_eq!(e.leaf_index, index);
                        assert_eq!(e.tree_size, size);
                        assert_eq!(e.root, root);
                    }
                    other => panic!("unexpected event {other:?}"),
                }
                assert_eq!(self.log.size(), size);
                Outcome::Appended
            }
        }
    }
}
