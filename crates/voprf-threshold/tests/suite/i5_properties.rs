//! I5 (key consistency) and D-08 gate 3 as properties: for random keys, inputs and operator subsets, any
//! two verified shares give the whole-key output; a tampered evaluation never yields a tag.

use crate::common::{
    blind, evaluate, public_key_of, random_scalar, server_for, shamir_split, DetRng,
};
use factorcheck_voprf_threshold::{
    combine_and_finalize, verify_share, ShareEvaluation, ThresholdError,
};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

fn runner(seed: u8) -> TestRunner {
    TestRunner::new_with_rng(
        Config {
            cases: 24,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[seed; 32]),
    )
}

#[test]
fn i5_any_two_of_three_verified_shares_equal_the_whole_key_output() {
    runner(21)
        .run(
            &(
                any::<u64>(),
                proptest::collection::vec(any::<u8>(), 1..64),
                0usize..3,
            ),
            |(seed, input, skip)| {
                let mut rng = DetRng::new(seed);
                let key = random_scalar(&mut rng);
                let whole = server_for(&key);
                let shares = shamir_split(key, 2, 3, &mut rng);
                let (client, blinded) = blind(&input, &mut rng);
                let picks: Vec<_> = shares
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| *i != skip)
                    .map(|(_, s)| *s)
                    .collect();
                let mut v = Vec::new();
                for (idx, share) in picks {
                    let server = server_for(&share);
                    let eval = evaluate(idx, &server, &blinded, &mut rng);
                    v.push(
                        verify_share(&input, &client, &eval, &public_key_of(&server))
                            .expect("verifies"),
                    );
                }
                let out = combine_and_finalize(&input, &client, &v, 2).expect("combine");
                let expect: [u8; 64] = whole
                    .evaluate(&input)
                    .expect("evaluate")
                    .as_slice()
                    .try_into()
                    .expect("64");
                prop_assert_eq!(out, expect);
                Ok(())
            },
        )
        .expect("property holds");
}

#[test]
fn i5_a_tampered_evaluation_never_verifies_and_never_yields_a_tag() {
    runner(22)
        .run(
            &(
                any::<u64>(),
                proptest::collection::vec(any::<u8>(), 1..32),
                0usize..64,
                1u8..=255,
            ),
            |(seed, input, byte, flip)| {
                let mut rng = DetRng::new(seed);
                let key = random_scalar(&mut rng);
                let shares = shamir_split(key, 2, 3, &mut rng);
                let (client, blinded) = blind(&input, &mut rng);
                let (idx, share) = shares[0];
                let server = server_for(&share);
                let pk = public_key_of(&server);
                let genuine = evaluate(idx, &server, &blinded, &mut rng);
                prop_assert!(verify_share(&input, &client, &genuine, &pk).is_ok());

                // Flip one byte of the evaluation (0..32) or of the proof (32..96).
                let mut evaluation: ShareEvaluation = genuine.clone();
                let pos = byte % 96;
                if pos < 32 {
                    evaluation.evaluated[pos] ^= flip;
                } else {
                    evaluation.proof[pos - 32] ^= flip;
                }
                let result = verify_share(&input, &client, &evaluation, &pk);
                prop_assert!(
                    matches!(
                        result,
                        Err(ThresholdError::ProofVerification)
                            | Err(ThresholdError::InvalidEncoding)
                    ),
                    "tampered share must not verify"
                );
                Ok(())
            },
        )
        .expect("property holds");
}

#[test]
fn i5_fewer_than_two_verified_shares_never_yields_a_tag() {
    runner(23)
        .run(&any::<u64>(), |seed| {
            let mut rng = DetRng::new(seed);
            let key = random_scalar(&mut rng);
            let shares = shamir_split(key, 2, 3, &mut rng);
            let (client, blinded) = blind(b"k", &mut rng);
            let (idx, share) = shares[1];
            let server = server_for(&share);
            let eval = evaluate(idx, &server, &blinded, &mut rng);
            let one =
                verify_share(b"k", &client, &eval, &public_key_of(&server)).expect("verifies");
            prop_assert!(matches!(
                combine_and_finalize(b"k", &client, &[one], 2),
                Err(ThresholdError::InsufficientShares)
            ));
            Ok(())
        })
        .expect("property holds");
}
