//! I4 (uniqueness): for every tag at most one registration is active at any log size. Random sequences of
//! register and release across tags, driven through the two-phase append against an independent model
//! (`common/oplog.rs`); rejection of a duplicate register (no leaf written) is an expected outcome (D-04).
//! Fixed seed (NFR-02). Also checks that the audit (FR-REG-10) and `TagLog::replay` agree with the
//! incremental aggregate after every step.
//!
//! Expected API (frozen): `TagLog::{new, replay, check_append, record_appended, active_for, active_tags,
//! registrations, size}`, `registry::audit`.

#[path = "common/oplog.rs"]
mod oplog;

use factorcheck_domain::registry::{audit, RegistrationState, TagLog};
use factorcheck_domain::shared::{LeafIndex, TreeSize};
use oplog::{op_strategy, program, runner, tag, Outcome, Sim, TAGS};
use proptest::prelude::*;

#[test]
fn i4_at_most_one_active_registration_per_tag_after_every_step() {
    let strategy = proptest::collection::vec(op_strategy(), 1..48);
    runner(4, 128)
        .run(&strategy, |ops| {
            let mut sim = Sim::new();
            for op in &ops {
                sim.apply(op);
                prop_assert_eq!(sim.roots.len(), sim.leaves.len() + 1);
                prop_assert_eq!(
                    sim.log.size(),
                    TreeSize::new(u64::try_from(sim.leaves.len()).expect("u64"))
                );

                // The aggregate's own view: one active registration per tag at most.
                let mut active_per_tag = std::collections::BTreeMap::new();
                for reg in sim.log.registrations().values() {
                    if reg.state() == RegistrationState::Active {
                        *active_per_tag.entry(*reg.tag()).or_insert(0usize) += 1;
                    }
                }
                for (t, n) in &active_per_tag {
                    prop_assert_eq!(*n, 1usize, "tag {:?} has {} active registrations", t, n);
                }
                prop_assert_eq!(active_per_tag.len(), sim.log.active_tags().len());
                for t in 0..TAGS {
                    let active = sim.log.active_for(&tag(t));
                    prop_assert_eq!(active.is_some(), active_per_tag.contains_key(&tag(t)));
                    if let Some(reg) = active {
                        prop_assert_eq!(reg.tag(), &tag(t));
                        prop_assert_eq!(
                            sim.log.active_tags().get(&tag(t)),
                            Some(&reg.leaf_index())
                        );
                    }
                }

                // The audit recomputes the same facts from the leaves alone.
                let findings = audit(&sim.leaves).expect("audit of a log built by the aggregate");
                prop_assert!(findings.duplicate_active_tags.is_empty());
                prop_assert_eq!(
                    findings.active_registrations,
                    u64::try_from(sim.log.active_tags().len()).expect("u64")
                );
                prop_assert_eq!(&findings.root, sim.roots.last().expect("root"));

                // Rebuilding from the stored leaves gives the same aggregate.
                let rebuilt = TagLog::replay(program(), &sim.leaves).expect("replay");
                prop_assert_eq!(&rebuilt, &sim.log);
            }
            Ok(())
        })
        .expect("property");
}

#[test]
fn i4_released_tag_can_be_registered_again_and_stays_unique() {
    let strategy = proptest::collection::vec(0..TAGS, 1..24);
    runner(14, 64)
        .run(&strategy, |tags| {
            let mut sim = Sim::new();
            for t in tags {
                // register, then release it (the next leaf index is the register leaf's index), repeat.
                let before = sim.leaves.len();
                if matches!(sim.apply(&oplog::Op::Register(t)), Outcome::Appended) {
                    let target = u8::try_from(before).expect("small");
                    let released = sim.apply(&oplog::Op::Release {
                        target,
                        wrong_tag: false,
                    });
                    prop_assert!(matches!(released, Outcome::Appended));
                    prop_assert!(sim.log.active_for(&tag(t)).is_none());
                }
            }
            let active = sim.log.active_tags();
            prop_assert!(
                active.is_empty(),
                "every registered tag was released again: {:?}",
                active
            );
            for reg in sim.log.registrations().values() {
                prop_assert_eq!(reg.state(), RegistrationState::Released);
                prop_assert!(
                    reg.leaf_index()
                        < LeafIndex::new(u64::try_from(sim.leaves.len()).expect("u64"))
                );
            }
            Ok(())
        })
        .expect("property");
}
