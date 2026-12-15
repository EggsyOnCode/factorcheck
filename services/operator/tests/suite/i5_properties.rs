//! I5 (key consistency) through the operators: with keys dealt by the dev dealer, any two operators' verified
//! evaluations give the whole-key tag, and an operator that answers with a different key never verifies
//! against its published share key.

use crate::common::*;
use factorcheck_ports::OprfOperator;
use factorcheck_voprf_threshold::{combine_and_finalize, ThresholdError};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

fn runner(seed: u8) -> TestRunner {
    TestRunner::new_with_rng(
        Config {
            cases: 12,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[seed; 32]),
    )
}

#[test]
fn i5_any_two_dealt_operators_give_the_whole_key_tag_for_any_input() {
    runner(81)
        .run(
            &(
                1u64..1000,
                proptest::collection::vec(any::<u8>(), 1..48),
                0usize..3,
            ),
            |(seed, input, skip)| {
                let r = rig(seed, config);
                let (client, blinded) = blind(&input, &mut DetRng::new(seed));
                let token = intent(1, 1, T0 + 5 * MINUTE, 1);
                let mut verified = Vec::new();
                for (i, op) in r.operators.iter().enumerate().filter(|(i, _)| *i != skip) {
                    let out = op.evaluate(&token, &blinded).expect("evaluate");
                    verified.push(
                        verify_against_share_key(op, &input, &client, &out)
                            .expect("proof verifies"),
                    );
                    prop_assert_eq!(verified[verified.len() - 1].operator(), (i + 1) as u8);
                }
                let tag = combine_and_finalize(&input, &client, &verified, 2).expect("combine");
                prop_assert_eq!(tag, whole_key_output(&r.whole, &input));
                Ok(())
            },
        )
        .expect("property holds");
}

#[test]
fn i5_an_operator_using_another_key_never_verifies_against_its_published_share_key() {
    runner(82)
        .run(
            &(1u64..1000, proptest::collection::vec(any::<u8>(), 1..32)),
            |(seed, input)| {
                let honest = rig(seed, config);
                let rogue = rig(seed + 5000, config); // a different dealt key
                let (client, blinded) = blind(&input, &mut DetRng::new(seed));
                let token = intent(1, 1, T0 + 5 * MINUTE, 1);
                // Operator 2 of the rogue rig answers, but the client holds the honest operator 2's published key.
                let out = rogue.operators[1]
                    .evaluate(&token, &blinded)
                    .expect("rogue answers");
                let published = honest.operators[1].share_key(epoch()).expect("published");
                let evaluation = factorcheck_voprf_threshold::ShareEvaluation {
                    operator: 2,
                    evaluated: out.0 .0,
                    proof: out.1 .0,
                };
                let result = factorcheck_voprf_threshold::verify_share(
                    &input,
                    &client,
                    &evaluation,
                    &published.key,
                );
                prop_assert!(matches!(result, Err(ThresholdError::ProofVerification)));
                Ok(())
            },
        )
        .expect("property holds");
}
