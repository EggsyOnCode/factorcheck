//! FR-REG-04 (D-04, D-30, D-49.3): the domain `TagLog` aggregate rejects a register leaf whose tag is already
//! active with `RegistryError::DuplicateRegistration{winning_leaf_index, tree_size}`; nothing is written or
//! changed, and a replay of the same append returns the same rejection. A released tag may be registered
//! again (SRS 5.2). Release leaves must reference an active register leaf with the same tag.
//!
//! Expected API (frozen): `TagLog::{new, replay, program_id, registrations, active_tags, active_for,
//! registration, size, check_append, record_appended}`, `Registration::{leaf_index, tag, state}`.
//! Rulings: `check_append` is pure (`&self`); `record_appended` returns exactly one `RegistrationAppended`
//! event whose aggregate is `AggregateId::TagLog(program)` and whose instant is `now`; `record_appended` with
//! an index other than the next one returns an `Err`; `replay` reports a duplicate active register as
//! `UniquenessViolated` and other malformed histories with the same errors `check_append` gives. Error codes:
//! `registry.duplicate_registration`, `registry.unknown_registration`, `registry.already_released`,
//! `registry.release_tag_mismatch`, `registry.uniqueness_violated`. (`EpochMismatch` is not testable: the
//! aggregate has no current-epoch state in the frozen shape.)

use factorcheck_domain::events::{AggregateId, EventPayload};
use factorcheck_domain::registry::{merkle_root, RegistrationState, RegistryError, TagLog};
use factorcheck_domain::shared::{
    Ed25519Signature, Instant, KeyEpoch, Leaf, LeafIndex, LeafType, NodeHash, ProgramId,
    PurchaseId, Tag, TreeSize,
};

fn program() -> ProgramId {
    ProgramId::from_bytes([3; 32])
}

fn tag(n: u8) -> Tag {
    Tag::new([n; 32], KeyEpoch::new(1))
}

fn sig(n: u8) -> Ed25519Signature {
    Ed25519Signature::from_bytes([n; 64])
}

fn size(n: usize) -> TreeSize {
    TreeSize::new(u64::try_from(n).expect("u64"))
}

fn now() -> Instant {
    Instant::from_millis(1_700_000_000_000)
}

/// Two-phase append as the app runs it, with a simple in-test leaf store.
struct Harness {
    log: TagLog,
    leaves: Vec<Leaf>,
}

impl Harness {
    fn new() -> Harness {
        Harness {
            log: TagLog::new(program()),
            leaves: Vec::new(),
        }
    }

    fn append(&mut self, leaf: Leaf) -> Result<LeafIndex, RegistryError> {
        let index = self.log.check_append(&leaf)?;
        self.leaves.push(leaf);
        let hashes: Vec<NodeHash> = self.leaves.iter().map(Leaf::leaf_hash).collect();
        self.log
            .record_appended(
                &leaf,
                index,
                size(self.leaves.len()),
                merkle_root(&hashes),
                None,
                now(),
            )
            .expect("record_appended");
        Ok(index)
    }

    fn register(&mut self, t: u8) -> Result<LeafIndex, RegistryError> {
        self.append(Leaf::register(tag(t), sig(t)))
    }

    fn release(&mut self, t: u8, of: u64) -> Result<LeafIndex, RegistryError> {
        self.append(Leaf::release(tag(t), LeafIndex::new(of), sig(t)))
    }
}

#[test]
fn fr_reg_04_new_log_is_empty() {
    let log = TagLog::new(program());
    assert_eq!(log.program_id(), &program());
    assert_eq!(log.size(), TreeSize::new(0));
    assert!(log.registrations().is_empty());
    assert!(log.active_tags().is_empty());
    assert!(log.active_for(&tag(1)).is_none());
    assert!(log.registration(LeafIndex::new(0)).is_none());
    assert_eq!(log.latest_anchor(), (TreeSize::new(0), 0));
}

#[test]
fn fr_reg_04_first_register_gets_index_zero_and_becomes_active() {
    let mut h = Harness::new();
    assert_eq!(h.register(1), Ok(LeafIndex::new(0)));
    assert_eq!(h.register(2), Ok(LeafIndex::new(1)));
    assert_eq!(h.log.size(), size(2));
    let reg = h.log.active_for(&tag(1)).expect("active");
    assert_eq!(reg.leaf_index(), LeafIndex::new(0));
    assert_eq!(reg.tag(), &tag(1));
    assert_eq!(reg.state(), RegistrationState::Active);
    assert_eq!(
        h.log.registration(LeafIndex::new(1)).expect("reg").tag(),
        &tag(2)
    );
    assert_eq!(h.log.active_tags().get(&tag(2)), Some(&LeafIndex::new(1)));
}

#[test]
fn fr_reg_04_second_active_registration_is_rejected_with_the_winning_index() {
    let mut h = Harness::new();
    h.register(1).expect("first");
    h.register(2).expect("other tag");
    assert_eq!(
        h.register(1),
        Err(RegistryError::DuplicateRegistration {
            winning_leaf_index: LeafIndex::new(0),
            tree_size: size(2),
        })
    );
}

#[test]
fn fr_reg_04_rejection_changes_nothing_and_writes_no_leaf() {
    let mut h = Harness::new();
    h.register(1).expect("first");
    h.register(2).expect("second");
    let snapshot = h.log.clone();
    let leaf = Leaf::register(tag(1), sig(99));
    for _ in 0..3 {
        assert!(matches!(
            h.log.check_append(&leaf),
            Err(RegistryError::DuplicateRegistration { .. })
        ));
        assert_eq!(h.log, snapshot, "check_append is pure");
    }
    assert_eq!(h.log.size(), size(2));
    assert_eq!(h.log.active_tags().len(), 2);
    assert_eq!(h.log.registrations().len(), 2);
    assert_eq!(
        h.log.active_for(&tag(1)).expect("winner").leaf_index(),
        LeafIndex::new(0)
    );
}

#[test]
fn fr_reg_04_replay_of_a_rejected_append_returns_the_same_rejection() {
    let mut h = Harness::new();
    h.register(5).expect("winner");
    let leaf = Leaf::register(tag(5), sig(1));
    let first = h.log.check_append(&leaf);
    let second = h.log.check_append(&leaf);
    assert_eq!(first, second);
    assert_eq!(
        first,
        Err(RegistryError::DuplicateRegistration {
            winning_leaf_index: LeafIndex::new(0),
            tree_size: size(1),
        })
    );
    // the rejection does not depend on who signed
    assert_eq!(
        h.log.check_append(&Leaf::register(tag(5), sig(200))),
        first,
        "a different signer gets the same rejection"
    );
}

#[test]
fn fr_reg_04_duplicate_error_code_and_message() {
    let e = RegistryError::DuplicateRegistration {
        winning_leaf_index: LeafIndex::new(0),
        tree_size: TreeSize::new(1),
    };
    assert_eq!(e.code(), "registry.duplicate_registration");
    assert_eq!(
        RegistryError::UnknownRegistration.code(),
        "registry.unknown_registration"
    );
    assert_eq!(
        RegistryError::AlreadyReleased.code(),
        "registry.already_released"
    );
    assert_eq!(
        RegistryError::ReleaseTagMismatch.code(),
        "registry.release_tag_mismatch"
    );
    assert_eq!(
        RegistryError::UniquenessViolated.code(),
        "registry.uniqueness_violated"
    );
}

#[test]
fn fr_reg_04_tags_of_different_epochs_are_different_tags() {
    let mut h = Harness::new();
    h.append(Leaf::register(Tag::new([8; 32], KeyEpoch::new(1)), sig(1)))
        .expect("epoch 1");
    h.append(Leaf::register(Tag::new([8; 32], KeyEpoch::new(2)), sig(2)))
        .expect("epoch 2");
    assert_eq!(h.log.active_tags().len(), 2);
}

#[test]
fn fr_reg_04_released_tag_can_be_registered_again_with_a_new_leaf() {
    let mut h = Harness::new();
    assert_eq!(h.register(1), Ok(LeafIndex::new(0)));
    assert_eq!(h.release(1, 0), Ok(LeafIndex::new(1)));
    assert!(h.log.active_for(&tag(1)).is_none());
    assert_eq!(
        h.log.registration(LeafIndex::new(0)).expect("reg").state(),
        RegistrationState::Released
    );
    // re-financing appends a new register leaf; the old one is never re-activated (SRS 5.2)
    assert_eq!(h.register(1), Ok(LeafIndex::new(2)));
    assert_eq!(
        h.log.active_for(&tag(1)).expect("active").leaf_index(),
        LeafIndex::new(2)
    );
    assert_eq!(
        h.log.registration(LeafIndex::new(0)).expect("old").state(),
        RegistrationState::Released
    );
    // and a further duplicate names the new winner
    assert_eq!(
        h.register(1),
        Err(RegistryError::DuplicateRegistration {
            winning_leaf_index: LeafIndex::new(2),
            tree_size: size(3),
        })
    );
}

#[test]
fn fr_reg_04_release_rules() {
    let mut h = Harness::new();
    h.register(1).expect("0");
    h.register(2).expect("1");
    // unknown index
    assert_eq!(h.release(1, 7), Err(RegistryError::UnknownRegistration));
    // the registration's tag differs from the release leaf's tag
    assert_eq!(h.release(2, 0), Err(RegistryError::ReleaseTagMismatch));
    assert_eq!(h.log.size(), size(2), "rejections write nothing");
    // valid release
    assert_eq!(h.release(1, 0), Ok(LeafIndex::new(2)));
    // already released
    assert_eq!(h.release(1, 0), Err(RegistryError::AlreadyReleased));
    // a release leaf is not a register leaf: referencing it is unknown
    assert_eq!(h.release(1, 2), Err(RegistryError::UnknownRegistration));
    assert!(
        h.log.registration(LeafIndex::new(2)).is_none(),
        "only register leaves are registrations"
    );
    assert_eq!(h.log.registrations().len(), 2);
    // the untouched registration stays active
    assert_eq!(
        h.log.active_for(&tag(2)).expect("active").leaf_index(),
        LeafIndex::new(1)
    );
}

#[test]
fn fr_reg_04_record_appended_returns_the_registration_appended_event() {
    let mut log = TagLog::new(program());
    let leaf = Leaf::register(tag(4), sig(4));
    let index = log.check_append(&leaf).expect("ok");
    let root = merkle_root(&[leaf.leaf_hash()]);
    let purchase = PurchaseId::from_bytes([6; 16]);
    let at = Instant::from_millis(42);
    let events = log
        .record_appended(&leaf, index, size(1), root, Some(purchase), at)
        .expect("record");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].aggregate(), &AggregateId::TagLog(program()));
    assert_eq!(events[0].occurred_at(), at);
    match events[0].payload() {
        EventPayload::RegistrationAppended(e) => {
            assert_eq!(e.program_id, program());
            assert_eq!(e.purchase_id, Some(purchase));
            assert_eq!(e.leaf_type, LeafType::Register);
            assert_eq!(e.tag, tag(4));
            assert_eq!(e.leaf_index, LeafIndex::new(0));
            assert_eq!(e.tree_size, size(1));
            assert_eq!(e.root, root);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(log.size(), size(1));
    assert_eq!(
        log.active_for(&tag(4)).expect("active").leaf_index(),
        LeafIndex::new(0)
    );
}

#[test]
fn fr_reg_04_record_appended_for_a_release_marks_the_registration_released() {
    let mut h = Harness::new();
    h.register(1).expect("0");
    let rel = Leaf::release(tag(1), LeafIndex::new(0), sig(1));
    let index = h.log.check_append(&rel).expect("ok");
    h.leaves.push(rel);
    let hashes: Vec<NodeHash> = h.leaves.iter().map(Leaf::leaf_hash).collect();
    let events = h
        .log
        .record_appended(&rel, index, size(2), merkle_root(&hashes), None, now())
        .expect("record");
    match events[0].payload() {
        EventPayload::RegistrationAppended(e) => {
            assert_eq!(e.leaf_type, LeafType::Release);
            assert_eq!(e.purchase_id, None);
            assert_eq!(e.leaf_index, LeafIndex::new(1));
            assert_eq!(e.tag, tag(1));
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(
        h.log.registration(LeafIndex::new(0)).expect("reg").state(),
        RegistrationState::Released
    );
    assert!(h.log.active_for(&tag(1)).is_none());
}

#[test]
fn fr_reg_04_record_appended_with_the_wrong_index_is_an_error() {
    let mut log = TagLog::new(program());
    let leaf = Leaf::register(tag(1), sig(1));
    log.check_append(&leaf).expect("ok");
    let before = log.clone();
    let result = log.record_appended(
        &leaf,
        LeafIndex::new(5),
        size(1),
        merkle_root(&[leaf.leaf_hash()]),
        None,
        now(),
    );
    assert!(result.is_err());
    assert_eq!(log, before);
}

#[test]
fn fr_reg_04_replay_rebuilds_the_same_aggregate() {
    let mut h = Harness::new();
    h.register(1).expect("0");
    h.register(2).expect("1");
    h.release(1, 0).expect("2");
    h.register(1).expect("3");
    assert!(h.register(2).is_err());
    let rebuilt = TagLog::replay(program(), &h.leaves).expect("replay");
    assert_eq!(rebuilt, h.log);
    assert_eq!(TagLog::replay(program(), &[]), Ok(TagLog::new(program())));
}

#[test]
fn fr_reg_04_replay_of_a_log_with_two_active_registrations_for_one_tag_is_uniqueness_violated() {
    let leaves = [
        Leaf::register(tag(1), sig(1)),
        Leaf::register(tag(2), sig(2)),
        Leaf::register(tag(1), sig(3)),
    ];
    assert_eq!(
        TagLog::replay(program(), &leaves),
        Err(RegistryError::UniquenessViolated)
    );
}

#[test]
fn fr_reg_04_replay_rejects_a_release_of_an_unknown_registration() {
    let leaves = [Leaf::release(tag(1), LeafIndex::new(0), sig(1))];
    assert_eq!(
        TagLog::replay(program(), &leaves),
        Err(RegistryError::UnknownRegistration)
    );
}
