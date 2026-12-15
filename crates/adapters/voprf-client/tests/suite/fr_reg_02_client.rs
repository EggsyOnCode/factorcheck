//! FR-REG-02: the factor client blinds the invoice key per RFC 9497, obtains evaluations from at least two
//! operators, verifies each DLEQ proof against that operator's share public key, discards failures, combines
//! with Lagrange coefficients and finalizes the tag. Operators here are fakes built on the voprf crate server.

use curve25519_dalek::scalar::Scalar;
use factorcheck_domain::shared::{InvoiceKey, KeyEpoch};
use factorcheck_ports::{
    BlindedElement, DleqProof, EnclaveIntentToken, EvaluatedElement, IntentToken, OperatorIndex,
    OprfOperator, PortError, SharePublicKey,
};
use factorcheck_voprf_client::{derive_tag, Intent, OperatorEndpoint, TagError, THRESHOLD};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use rand_core::{CryptoRng, RngCore};
use std::cell::RefCell;
use voprf::{Ristretto255, VoprfServer};

struct DetRng(u64);

impl RngCore for DetRng {
    fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for DetRng {}

fn scalar(rng: &mut DetRng) -> Scalar {
    let mut wide = [0u8; 64];
    rng.fill_bytes(&mut wide);
    Scalar::from_bytes_mod_order_wide(&wide)
}

fn epoch() -> KeyEpoch {
    KeyEpoch::new(3)
}

/// What a fake operator saw.
#[derive(Default)]
struct Seen {
    blinded: Vec<[u8; 32]>,
    factor_calls: usize,
    run_calls: usize,
}

/// Fake operator: the voprf crate server with its share as the key; may be told to fail.
struct FakeOperator {
    index: u8,
    server: VoprfServer<Ristretto255>,
    fail: Option<PortError>,
    rng: RefCell<DetRng>,
    seen: RefCell<Seen>,
}

impl FakeOperator {
    fn answer(&self, blinded: &BlindedElement) -> Result<(EvaluatedElement, DleqProof), PortError> {
        self.seen.borrow_mut().blinded.push(blinded.0);
        if let Some(e) = self.fail {
            return Err(e);
        }
        let element = voprf::BlindedElement::<Ristretto255>::deserialize(&blinded.0)
            .map_err(|_| PortError::InvalidArgument)?;
        let result = self
            .server
            .blind_evaluate(&mut *self.rng.borrow_mut(), &element);
        Ok((
            EvaluatedElement(
                result
                    .message
                    .serialize()
                    .as_slice()
                    .try_into()
                    .expect("32"),
            ),
            DleqProof(result.proof.serialize().as_slice().try_into().expect("64")),
        ))
    }

    fn published(&self) -> SharePublicKey {
        SharePublicKey {
            operator: OperatorIndex(self.index),
            epoch: epoch(),
            key: self.server.get_public_key().compress().to_bytes(),
        }
    }
}

impl OprfOperator for FakeOperator {
    fn share_key(&self, _epoch: KeyEpoch) -> Result<SharePublicKey, PortError> {
        Ok(self.published())
    }

    fn evaluate(
        &self,
        _intent: &IntentToken,
        blinded: &BlindedElement,
    ) -> Result<(EvaluatedElement, DleqProof), PortError> {
        self.seen.borrow_mut().factor_calls += 1;
        self.answer(blinded)
    }

    fn evaluate_for_run(
        &self,
        _intent: &EnclaveIntentToken,
        blinded: &BlindedElement,
    ) -> Result<(EvaluatedElement, DleqProof), PortError> {
        self.seen.borrow_mut().run_calls += 1;
        self.answer(blinded)
    }
}

struct Rig {
    whole: VoprfServer<Ristretto255>,
    ops: Vec<FakeOperator>,
}

/// Three operators holding Shamir shares (degree 1) of a random whole key. Test-only splitting.
fn rig(seed: u64) -> Rig {
    let mut rng = DetRng(seed);
    let key = scalar(&mut rng);
    let slope = scalar(&mut rng);
    let ops = (1u8..=3)
        .map(|x| {
            let share = key + slope * Scalar::from(u64::from(x));
            FakeOperator {
                index: x,
                server: VoprfServer::<Ristretto255>::new_with_key(share.as_bytes()).expect("share"),
                fail: None,
                rng: RefCell::new(DetRng(seed + u64::from(x))),
                seen: RefCell::new(Seen::default()),
            }
        })
        .collect();
    Rig {
        whole: VoprfServer::<Ristretto255>::new_with_key(key.as_bytes()).expect("key"),
        ops,
    }
}

fn expected_tag(r: &Rig, key: &InvoiceKey) -> [u8; 32] {
    let out = r.whole.evaluate(key.as_bytes()).expect("evaluate");
    out.as_slice()[..32].try_into().expect("32")
}

fn factor_intent() -> IntentToken {
    use factorcheck_domain::shared::{
        Ed25519Signature, FactorPseudonym, Instant, Nonce, PurchaseId,
    };
    IntentToken {
        factor: FactorPseudonym::from_bytes([1; 16]),
        purchase_id: PurchaseId::from_bytes([2; 16]),
        expiry: Instant::from_millis(1_800_000_000_000),
        nonce: Nonce::from_bytes([3; 16]),
        signature: Ed25519Signature::from_bytes([4; 64]),
    }
}

fn derive(
    r: &Rig,
    picks: &[usize],
    key: &InvoiceKey,
    seed: u64,
) -> Result<factorcheck_voprf_client::DerivedTag, TagError> {
    let token = factor_intent();
    let eps: Vec<OperatorEndpoint<'_>> = picks
        .iter()
        .map(|&i| OperatorEndpoint {
            operator: &r.ops[i],
            published: r.ops[i].published(),
        })
        .collect();
    derive_tag(
        key,
        epoch(),
        Intent::Factor(&token),
        &eps,
        &mut DetRng(seed),
    )
}

#[test]
fn fr_reg_02_client_threshold_is_two() {
    assert_eq!(THRESHOLD, 2);
}

#[test]
fn fr_reg_02_client_derives_the_whole_key_tag_from_two_operators() {
    let r = rig(1);
    let key = InvoiceKey::from_bytes([5; 32]);
    for picks in [[0usize, 1usize], [0, 2], [1, 2]] {
        let d = derive(&r, &picks, &key, 10).expect("derive");
        assert_eq!(
            *d.tag.value(),
            expected_tag(&r, &key),
            "operators {picks:?}"
        );
        assert_eq!(d.tag.epoch(), epoch());
        assert_eq!(
            d.used,
            picks
                .iter()
                .map(|&i| OperatorIndex(r.ops[i].index))
                .collect::<Vec<_>>()
        );
        assert!(d.discarded.is_empty() && d.failed.is_empty());
    }
}

#[test]
fn fr_reg_02_client_uses_all_three_operators_when_given_three() {
    let r = rig(2);
    let key = InvoiceKey::from_bytes([6; 32]);
    let d = derive(&r, &[0, 1, 2], &key, 11).expect("derive");
    assert_eq!(*d.tag.value(), expected_tag(&r, &key));
    assert_eq!(
        d.used,
        [OperatorIndex(1), OperatorIndex(2), OperatorIndex(3)]
    );
}

#[test]
fn fr_reg_02_client_blinds_so_operators_never_see_the_invoice_key_and_blinds_freshly() {
    let r = rig(3);
    let key = InvoiceKey::from_bytes([7; 32]);
    let a = derive(&r, &[0, 1], &key, 20).expect("first");
    let b = derive(&r, &[0, 1], &key, 21).expect("second");
    assert_eq!(a.tag, b.tag, "same invoice key, same tag");
    let seen = r.ops[0].seen.borrow();
    assert_eq!(seen.blinded.len(), 2);
    assert_ne!(
        seen.blinded[0], seen.blinded[1],
        "fresh blinding factor per derivation"
    );
    assert!(
        seen.blinded.iter().all(|x| x != key.as_bytes()),
        "the invoice key is never sent"
    );
    // Every operator receives the same blinded element within one derivation.
    assert_eq!(
        r.ops[0].seen.borrow().blinded[0],
        r.ops[1].seen.borrow().blinded[0]
    );
}

#[test]
fn fr_reg_02_client_discards_an_evaluation_that_fails_dleq_against_the_published_key() {
    let r = rig(4);
    let other = rig(99); // a different dealt key for the equivocating operator
    let key = InvoiceKey::from_bytes([8; 32]);
    let token = factor_intent();
    let eps = vec![
        OperatorEndpoint {
            operator: &r.ops[0],
            published: r.ops[0].published(),
        },
        // Answers with another key but the client holds operator 2's genuine published key.
        OperatorEndpoint {
            operator: &other.ops[1],
            published: r.ops[1].published(),
        },
        OperatorEndpoint {
            operator: &r.ops[2],
            published: r.ops[2].published(),
        },
    ];
    let d = derive_tag(&key, epoch(), Intent::Factor(&token), &eps, &mut DetRng(30))
        .expect("two verified remain");
    assert_eq!(d.discarded, [OperatorIndex(2)]);
    assert_eq!(d.used, [OperatorIndex(1), OperatorIndex(3)]);
    assert_eq!(*d.tag.value(), expected_tag(&r, &key));
}

#[test]
fn fr_reg_02_client_rejects_the_tag_when_fewer_than_two_evaluations_verify() {
    let r = rig(5);
    let other = rig(98);
    let key = InvoiceKey::from_bytes([9; 32]);
    let token = factor_intent();
    let eps = vec![
        OperatorEndpoint {
            operator: &r.ops[0],
            published: r.ops[0].published(),
        },
        OperatorEndpoint {
            operator: &other.ops[1],
            published: r.ops[1].published(),
        },
    ];
    match derive_tag(&key, epoch(), Intent::Factor(&token), &eps, &mut DetRng(31)) {
        Err(TagError::InsufficientShares {
            verified,
            discarded,
        }) => {
            assert_eq!(verified, 1);
            assert_eq!(discarded, [OperatorIndex(2)]);
        }
        other => panic!("expected InsufficientShares, got {other:?}"),
    }
}

#[test]
fn fr_reg_02_client_tolerates_one_operator_failing_and_reports_it() {
    let mut r = rig(6);
    r.ops[1].fail = Some(PortError::RateLimited);
    let key = InvoiceKey::from_bytes([10; 32]);
    let d = derive(&r, &[0, 1, 2], &key, 40).expect("operators 1 and 3 answer");
    assert_eq!(d.failed, [OperatorIndex(2)]);
    assert_eq!(d.used, [OperatorIndex(1), OperatorIndex(3)]);
    assert_eq!(*d.tag.value(), expected_tag(&r, &key));
}

#[test]
fn fr_reg_02_client_fails_when_two_operators_are_unavailable() {
    let mut r = rig(7);
    r.ops[0].fail = Some(PortError::Unavailable);
    r.ops[1].fail = Some(PortError::Timeout);
    let key = InvoiceKey::from_bytes([11; 32]);
    assert!(matches!(
        derive(&r, &[0, 1, 2], &key, 41),
        Err(TagError::InsufficientShares { verified: 1, .. })
    ));
    // A single operator is never enough, even if it verifies.
    assert!(matches!(
        derive(&r, &[2], &key, 42),
        Err(TagError::InsufficientShares { verified: 1, .. })
    ));
    assert!(matches!(
        derive(&r, &[], &key, 43),
        Err(TagError::InsufficientShares { verified: 0, .. })
    ));
}

#[test]
fn fr_reg_02_client_sends_factor_intents_to_evaluate_and_enclave_intents_to_evaluate_for_run() {
    use factorcheck_domain::shared::{
        Ed25519PublicKey, Ed25519Signature, HexBytes, Instant, Nonce, RunId,
    };
    use factorcheck_ports::{AttestationDoc, AttestationKind};
    let r = rig(8);
    let key = InvoiceKey::from_bytes([12; 32]);
    derive(&r, &[0, 1], &key, 50).expect("factor path");
    assert_eq!(
        (
            r.ops[0].seen.borrow().factor_calls,
            r.ops[0].seen.borrow().run_calls
        ),
        (1, 0)
    );

    let run_token = EnclaveIntentToken {
        run_id: RunId::from_bytes([1; 16]),
        declared_invoices: 2,
        expiry: Instant::from_millis(1_800_000_000_000),
        nonce: Nonce::from_bytes([2; 16]),
        enclave_key: Ed25519PublicKey::from_bytes([3; 32]),
        attestation: AttestationDoc {
            kind: AttestationKind::Simulated,
            document: HexBytes::new(vec![1]),
        },
        signature: Ed25519Signature::from_bytes([4; 64]),
    };
    let eps: Vec<OperatorEndpoint<'_>> = [0usize, 1]
        .iter()
        .map(|&i| OperatorEndpoint {
            operator: &r.ops[i],
            published: r.ops[i].published(),
        })
        .collect();
    let d = derive_tag(
        &key,
        epoch(),
        Intent::Enclave(&run_token),
        &eps,
        &mut DetRng(51),
    )
    .expect("run path");
    assert_eq!(*d.tag.value(), expected_tag(&r, &key));
    assert_eq!(
        (
            r.ops[0].seen.borrow().factor_calls,
            r.ops[0].seen.borrow().run_calls
        ),
        (1, 1)
    );
}

#[test]
fn fr_reg_03_voprf_client_re_exports_the_threshold_module() {
    use factorcheck_voprf_client::{
        combine_and_finalize, finalize_hash, lagrange_coefficients_at_zero, verify_share, Client,
        ShareEvaluation,
    };
    // Single operator holding the whole key (threshold 1) equals the voprf crate output (FR-REG-03).
    let r = rig(9);
    let input = b"re-export";
    let blind = Client::blind(input, &mut DetRng(60)).expect("blind");
    let blinded: [u8; 32] = blind.message.serialize().as_slice().try_into().expect("32");
    let element = voprf::BlindedElement::<Ristretto255>::deserialize(&blinded).expect("element");
    let result = r.whole.blind_evaluate(&mut DetRng(61), &element);
    let evaluation = ShareEvaluation {
        operator: 1,
        evaluated: result
            .message
            .serialize()
            .as_slice()
            .try_into()
            .expect("32"),
        proof: result.proof.serialize().as_slice().try_into().expect("64"),
    };
    let pk = r.whole.get_public_key().compress().to_bytes();
    let verified = verify_share(input, &blind.state, &evaluation, &pk).expect("verifies");
    let out = combine_and_finalize(input, &blind.state, &[verified], 1).expect("finalize");
    assert_eq!(
        out.as_slice(),
        r.whole.evaluate(input).expect("evaluate").as_slice()
    );
    assert_eq!(
        lagrange_coefficients_at_zero(&[1]).expect("l"),
        vec![Scalar::ONE]
    );
    assert_eq!(finalize_hash(input, &[0; 32]).len(), 64);
}

#[test]
fn i5_client_never_yields_a_tag_unless_two_operators_verify_against_published_keys() {
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 24,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[91; 32]),
    );
    runner
        .run(
            &(
                1u64..500,
                proptest::collection::vec(any::<u8>(), 32),
                0u8..8,
            ),
            |(seed, bytes, mask)| {
                let r = rig(seed);
                let other = rig(seed + 7000);
                let key = InvoiceKey::from_bytes(bytes.try_into().expect("32"));
                let token = factor_intent();
                // Each of the three operators is honest or answers with another key, per bit of `mask`.
                let eps: Vec<OperatorEndpoint<'_>> = (0..3)
                    .map(|i| OperatorEndpoint {
                        operator: if mask & (1 << i) != 0 {
                            &other.ops[i]
                        } else {
                            &r.ops[i]
                        },
                        published: r.ops[i].published(),
                    })
                    .collect();
                let honest = 3 - mask.count_ones();
                let result = derive_tag(
                    &key,
                    epoch(),
                    Intent::Factor(&token),
                    &eps,
                    &mut DetRng(seed),
                );
                if honest >= 2 {
                    let d = result.expect("two honest operators suffice");
                    prop_assert_eq!(*d.tag.value(), expected_tag(&r, &key));
                    prop_assert_eq!(d.discarded.len() as u32, 3 - honest);
                } else {
                    prop_assert!(
                        matches!(result, Err(TagError::InsufficientShares { .. })),
                        "no tag without two verified evaluations"
                    );
                }
                Ok(())
            },
        )
        .expect("property holds");
}
