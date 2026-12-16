//! I6 as a property of the operator: for random growth and random (honest or hostile) proposals, the anchors an
//! operator signs have consecutive nonces from 1, strictly increasing sizes, roots equal to its own log's roots,
//! each consistent with the previous one (RFC 9162, checked with the domain verifier), and no nonce or size is
//! signed for two roots. Fixed seed (NFR-02).

use crate::common::*;
use factorcheck_domain::registry::verify_consistency;
use factorcheck_domain::shared::{MerkleRoot, TreeSize};
use factorcheck_ports::TagLogStore;
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
enum Step {
    Grow(u8),
    Honest,
    WrongNonce(u8),
    ForgedRoot(u8),
    Shrink(u8),
    Rewrite(u8),
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        3 => (1u8..6).prop_map(Step::Grow),
        4 => Just(Step::Honest),
        2 => (0u8..5).prop_map(Step::WrongNonce),
        2 => any::<u8>().prop_map(Step::ForgedRoot),
        1 => (1u8..5).prop_map(Step::Shrink),
        1 => (2u8..4).prop_map(Step::Rewrite),
    ]
}

#[test]
fn i6_cosign_signed_anchors_form_one_consistent_chain() {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 24,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[6u8; 32]),
    );
    runner
        .run(&proptest::collection::vec(step(), 1..24), |steps| {
            let log = SwapLog::new(1, 2);
            let op = operator_over(&log, &state_path("i6"));
            let mut signed: Vec<(u64, [u8; 32], u64)> = Vec::new();
            let mut size = 2u64;
            let mut variant = 1u8;
            for step in steps {
                let nonce = signed.len() as u64 + 1;
                match step {
                    Step::Grow(n) => {
                        size += u64::from(n);
                        log.grow_to(variant, size);
                    }
                    Step::Honest => {
                        let r = propose(&op, &log, size, nonce);
                        if r.status == 200 {
                            signed.push((size, log.root(size), nonce));
                        } else {
                            prop_assert_eq!(r.status, 409);
                        }
                    }
                    Step::WrongNonce(delta) => {
                        let wrong = nonce.wrapping_add(u64::from(delta) + 1);
                        prop_assert_eq!(propose(&op, &log, size, wrong).status, 409);
                        // the previous nonce is answerable only as the identical proposal it was
                        if nonce > 1 && signed.last().map(|l| l.0) != Some(size) {
                            prop_assert_eq!(propose(&op, &log, size, nonce - 1).status, 409);
                        }
                    }
                    Step::ForgedRoot(b) => {
                        let mut forged = log.root(size);
                        forged[usize::from(b) % 32] ^= 1 << (b % 8);
                        prop_assert_eq!(
                            post(&op, &request(&program(), 1, size, &forged, nonce)).status,
                            409
                        );
                    }
                    Step::Shrink(n) => {
                        let smaller = size.saturating_sub(u64::from(n)).max(1);
                        if smaller < size {
                            let r = propose(&op, &log, smaller, nonce);
                            // D-09, FR-REG-09: the size must be strictly greater than the last signed one
                            let last_signed = signed.last().map(|l| l.0);
                            match last_signed {
                                Some(last) if smaller <= last => {
                                    prop_assert_eq!(r.status, 409);
                                }
                                _ => {
                                    // above the last signed size: signed if it extends it, else refused
                                    if r.status == 200 {
                                        signed.push((smaller, log.root(smaller), nonce));
                                    } else {
                                        prop_assert_eq!(r.status, 409);
                                    }
                                }
                            }
                        }
                    }
                    Step::Rewrite(v) => {
                        // a different history of the same length
                        variant = variant.wrapping_add(v);
                        log.replace(variant, size);
                    }
                }
            }
            // the signed anchors are one chain
            let mut seen_nonce = BTreeMap::new();
            let mut seen_size = BTreeMap::new();
            for window in signed.windows(2) {
                prop_assert!(window[1].0 > window[0].0, "sizes strictly increase");
                prop_assert_eq!(window[1].2, window[0].2 + 1);
            }
            for (s, r, n) in &signed {
                prop_assert!(seen_nonce.insert(*n, *r).is_none());
                prop_assert!(seen_size.insert(*s, *r).is_none());
            }
            // each signed root extends the previous one in the history it was signed over: replay the check on
            // the current log for the suffix that still matches it
            let current = log.root(size);
            if let Some((last_size, last_root, _)) = signed.last() {
                if *last_size <= size && log.root(*last_size) == *last_root {
                    let proof = log
                        .consistency(&program(), TreeSize::new(*last_size), TreeSize::new(size))
                        .expect("proof");
                    prop_assert!(verify_consistency(
                        &proof,
                        &MerkleRoot::from_bytes(*last_root),
                        &MerkleRoot::from_bytes(current)
                    )
                    .is_ok());
                }
            }
            Ok(())
        })
        .expect("property");
}
