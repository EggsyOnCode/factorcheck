//! I6 and the liveness of FR-REG-09 under outages (D-s5-l5c-1). Three operators with their own keys and state
//! files share one append-only log and one chain (as the operators of one node do, D-s4-l4node-1). Random
//! sequences of growth, rounds (the application proposes the log head at chain nonce + 1; operators and chain may
//! be down; the publish may fail), operator restarts, lost state files and unauthenticated requests of any size.
//! Safety: every root any operator ever signed and every root ever anchored is the root of ONE history
//! (the reference log), and consecutive anchors verify with RFC 9162 consistency proofs. Liveness: whenever the
//! chain and at least two operators are up and the head is larger than the anchored size, the proposal of the
//! head is signed by at least two operators, whatever happened before. Fixed seed (NFR-02).

use crate::common::*;
use factorcheck_domain::registry::verify_consistency;
use factorcheck_domain::shared::{MerkleRoot, TreeSize};
use factorcheck_ports::TagLogStore;
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

const KEYS: [&str; 3] = [KEY_1, KEY_2, KEY_3];

#[derive(Debug, Clone)]
enum Step {
    Grow(u8),
    /// Bit i of `up` set: operator i is reachable; the chain may be down; the publish may fail.
    Round {
        up: u8,
        chain_up: bool,
        publish_ok: bool,
    },
    Restart(u8),
    LoseState(u8),
    /// Anybody asks operator `i` to sign a prefix of the log at some nonce (no authentication, D-s5-l5b-4).
    Request {
        operator: u8,
        size: u8,
        nonce_delta: u8,
    },
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        4 => (1u8..6).prop_map(Step::Grow),
        6 => (0u8..8, any::<bool>(), any::<bool>()).prop_map(|(up, chain_up, publish_ok)| Step::Round {
            up,
            chain_up,
            publish_ok
        }),
        2 => (0u8..3).prop_map(Step::Restart),
        2 => (0u8..3).prop_map(Step::LoseState),
        3 => (0u8..3, 1u8..40, 0u8..4).prop_map(|(operator, size, nonce_delta)| Step::Request {
            operator,
            size,
            nonce_delta
        }),
    ]
}

struct World {
    log: Arc<SwapLog>,
    reference: Arc<factorcheck_taglog::MemTagLog>,
    paths: Vec<PathBuf>,
    ops: Vec<TestOperator>,
    size: u64,
    /// Every (size, root) any operator signed.
    signed: BTreeSet<(u64, [u8; 32])>,
    /// The anchors the chain accepted, in order: (size, root, nonce).
    anchored: Vec<(u64, [u8; 32], u64)>,
}

impl World {
    fn new() -> World {
        let log = SwapLog::new(1, 1);
        let paths: Vec<PathBuf> = (0..3).map(|i| state_path(&format!("i6rec-{i}"))).collect();
        let ops = (0..3)
            .map(|i| operator_keyed(&log, &paths[i], KEYS[i]))
            .collect();
        World {
            log,
            reference: log_of(1, 400),
            paths,
            ops,
            size: 1,
            signed: BTreeSet::new(),
            anchored: Vec::new(),
        }
    }

    fn reopen(&mut self, i: usize) {
        self.ops[i] = operator_keyed(&self.log, &self.paths[i], KEYS[i]);
    }

    /// Asks operator `i`; records a signature. Returns the signer, if it signed.
    fn ask(&mut self, i: usize, size: u64, nonce: u64) -> Result<Option<Vec<u8>>, TestCaseError> {
        let r = propose_unpublished(&self.ops[i], &self.log, size, nonce);
        match r.status {
            200 => {
                self.signed.insert((size, self.log.root(size)));
                Ok(Some(unhex(json_of(&r)["signer"].as_str().expect("signer"))))
            }
            409 | 503 => Ok(None),
            other => Err(TestCaseError::fail(format!("status {other}: {}", r.body))),
        }
    }

    fn round(&mut self, up: u8, chain_up: bool, publish_ok: bool) -> Result<(), TestCaseError> {
        let chain = self.log.chain();
        let anchored_size = self.anchored.last().map_or(0, |a| a.0);
        if self.size <= anchored_size {
            return Ok(());
        }
        let nonce = chain.latest_nonce() + 1;
        chain.set_down(!chain_up);
        let mut signers: BTreeSet<Vec<u8>> = BTreeSet::new();
        let mut up_count = 0;
        for i in 0..3 {
            if up & (1 << i) == 0 {
                continue;
            }
            up_count += 1;
            let size = self.size;
            let answer = self.ask(i, size, nonce)?;
            if !chain_up {
                prop_assert!(
                    answer.is_none(),
                    "no signature while the chain is unreachable"
                );
            }
            signers.extend(answer);
        }
        chain.set_down(false);
        if chain_up && up_count >= 2 {
            prop_assert!(
                signers.len() >= 2,
                "liveness: head {} nonce {nonce} anchored {anchored_size}, {} signed",
                self.size,
                signers.len()
            );
        }
        if chain_up && publish_ok && signers.len() >= 2 {
            let root = self.log.root(self.size);
            chain.publish_raw(1, self.size, &root, nonce);
            self.anchored.push((self.size, root, nonce));
        }
        Ok(())
    }
}

fn check_safety(w: &World) -> Result<(), TestCaseError> {
    let all: Vec<(u64, [u8; 32])> = w
        .signed
        .iter()
        .copied()
        .chain(w.anchored.iter().map(|&(s, r, _)| (s, r)))
        .collect();
    for (size, root) in &all {
        prop_assert_eq!(
            *root,
            *w.reference
                .root_at(&program(), TreeSize::new(*size))
                .expect("reference root")
                .as_bytes(),
            "a signed or anchored root is not on the one history"
        );
    }
    for pair in w.anchored.windows(2) {
        prop_assert_eq!(pair[1].2, pair[0].2 + 1);
        prop_assert!(pair[1].0 > pair[0].0);
        let proof = w
            .reference
            .consistency(
                &program(),
                TreeSize::new(pair[0].0),
                TreeSize::new(pair[1].0),
            )
            .expect("proof");
        prop_assert!(verify_consistency(
            &proof,
            &MerkleRoot::from_bytes(pair[0].1),
            &MerkleRoot::from_bytes(pair[1].1)
        )
        .is_ok());
    }
    Ok(())
}

#[test]
fn i6_cosign_outages_failed_publishes_and_restarts_keep_one_history_and_stay_live() {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 20,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[56u8; 32]),
    );
    runner
        .run(
            &(proptest::collection::vec(step(), 1..26), 0u8..4),
            |(steps, down_at_end)| {
                let mut w = World::new();
                for step in steps {
                    match step {
                        Step::Grow(n) => {
                            w.size += u64::from(n);
                            w.log.grow_to(1, w.size);
                        }
                        Step::Round {
                            up,
                            chain_up,
                            publish_ok,
                        } => w.round(up, chain_up, publish_ok)?,
                        Step::Restart(i) => w.reopen(usize::from(i)),
                        Step::LoseState(i) => {
                            let _ = std::fs::remove_file(&w.paths[usize::from(i)]);
                            w.reopen(usize::from(i));
                        }
                        Step::Request {
                            operator,
                            size,
                            nonce_delta,
                        } => {
                            let size = u64::from(size).min(w.size);
                            let nonce = w.log.chain().latest_nonce() + u64::from(nonce_delta);
                            w.ask(usize::from(operator), size.max(1), nonce)?;
                        }
                    }
                    check_safety(&w)?;
                }
                // liveness after the storm: restart everything, at most one operator stays down, the chain is up,
                // a new leaf arrived: the head is signed by at least two operators and anchors
                for i in 0..3 {
                    w.reopen(i);
                }
                w.size += 1;
                w.log.grow_to(1, w.size);
                let up = if down_at_end == 3 {
                    0b111
                } else {
                    0b111 & !(1u8 << down_at_end)
                };
                let before = w.anchored.len();
                w.round(up, true, true)?;
                prop_assert_eq!(
                    w.anchored.len(),
                    before + 1,
                    "the next proposal is anchored"
                );
                check_safety(&w)
            },
        )
        .expect("property");
}
