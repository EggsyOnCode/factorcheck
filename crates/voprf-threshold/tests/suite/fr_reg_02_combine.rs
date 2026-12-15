//! FR-REG-02: verify each operator's DLEQ proof against its share public key, combine with Lagrange
//! coefficients at zero, finalize the tag. D-08 gate 3 (2 of 3 equals the whole key; tampering fails).

use crate::common::{
    blind, evaluate, public_key_of, random_scalar, server_for, shamir_split, DetRng,
};
use curve25519_dalek::scalar::Scalar;
use factorcheck_voprf_threshold::{
    combine_and_finalize, lagrange_coefficients_at_zero, verify_share, ShareEvaluation,
    ThresholdError, VerifiedShare,
};
use voprf::{Ristretto255, VoprfServer};

struct Setup {
    whole: VoprfServer<Ristretto255>,
    shares: Vec<(u8, VoprfServer<Ristretto255>, [u8; 32])>,
}

fn setup(seed: u64) -> (Setup, DetRng) {
    let mut rng = DetRng::new(seed);
    let key = random_scalar(&mut rng);
    let shares = shamir_split(key, 2, 3, &mut rng)
        .into_iter()
        .map(|(i, s)| {
            let server = server_for(&s);
            let pk = public_key_of(&server);
            (i, server, pk)
        })
        .collect();
    (
        Setup {
            whole: server_for(&key),
            shares,
        },
        rng,
    )
}

fn whole_key_output(s: &Setup, input: &[u8]) -> [u8; 64] {
    s.whole
        .evaluate(input)
        .expect("evaluate")
        .as_slice()
        .try_into()
        .expect("64")
}

fn verified(
    s: &Setup,
    rng: &mut DetRng,
    input: &[u8],
    client: &factorcheck_voprf_threshold::Client,
    blinded: &[u8; 32],
    picks: &[u8],
) -> Vec<VerifiedShare> {
    picks
        .iter()
        .map(|&i| {
            let (idx, server, pk) = &s.shares[usize::from(i) - 1];
            let eval = evaluate(*idx, server, blinded, rng);
            verify_share(input, client, &eval, pk).expect("verifies")
        })
        .collect()
}

#[test]
fn fr_reg_02_lagrange_coefficients_at_zero_for_each_pair() {
    let s = Scalar::from;
    let inv2 = s(2u64).invert();
    let cases: [(&[u8], Vec<Scalar>); 3] = [
        (&[1, 2], vec![s(2u64), -s(1u64)]),
        (&[1, 3], vec![s(3u64) * inv2, -inv2]),
        (&[2, 3], vec![s(3u64), -s(2u64)]),
    ];
    for (indices, expect) in cases {
        let got = lagrange_coefficients_at_zero(indices).expect("coefficients");
        assert_eq!(got, expect, "indices {indices:?}");
        assert_eq!(
            got.iter().sum::<Scalar>(),
            Scalar::ONE,
            "coefficients sum to one"
        );
    }
    assert_eq!(
        lagrange_coefficients_at_zero(&[2]).expect("single"),
        vec![Scalar::ONE]
    );
}

#[test]
fn fr_reg_02_lagrange_rejects_zero_index_duplicates_and_empty_sets() {
    assert!(matches!(
        lagrange_coefficients_at_zero(&[0, 1]),
        Err(ThresholdError::InvalidIndex)
    ));
    assert!(matches!(
        lagrange_coefficients_at_zero(&[2, 2]),
        Err(ThresholdError::DuplicateOperator)
    ));
    assert!(lagrange_coefficients_at_zero(&[]).is_err());
}

#[test]
fn fr_reg_03_two_of_three_shares_equal_the_whole_key_for_every_pair() {
    let (s, mut rng) = setup(10);
    let input = b"invoice-key-abc";
    let expect = whole_key_output(&s, input);
    for picks in [[1u8, 2], [1, 3], [2, 3]] {
        let (client, blinded) = blind(input, &mut rng);
        let v = verified(&s, &mut rng, input, &client, &blinded, &picks);
        let out = combine_and_finalize(input, &client, &v, 2).expect("combine");
        assert_eq!(out, expect, "pair {picks:?}");
    }
}

#[test]
fn fr_reg_02_three_shares_give_the_same_tag_as_two() {
    let (s, mut rng) = setup(11);
    let input = b"invoice-key-xyz";
    let (client, blinded) = blind(input, &mut rng);
    let v = verified(&s, &mut rng, input, &client, &blinded, &[3, 1, 2]);
    let out = combine_and_finalize(input, &client, &v, 2).expect("combine");
    assert_eq!(out, whole_key_output(&s, input));
}

#[test]
fn fr_reg_02_tag_is_independent_of_the_blinding_factor_and_depends_on_the_input() {
    let (s, mut rng) = setup(12);
    let mut tag = |input: &[u8]| {
        let (client, blinded) = blind(input, &mut rng);
        let v = verified(&s, &mut rng, input, &client, &blinded, &[1, 2]);
        combine_and_finalize(input, &client, &v, 2).expect("combine")
    };
    let a1 = tag(b"same");
    let a2 = tag(b"same");
    let b = tag(b"other");
    assert_eq!(a1, a2, "fresh blind, same tag");
    assert_ne!(a1, b, "different input, different tag");
}

#[test]
fn fr_reg_02_fewer_than_threshold_shares_is_rejected() {
    let (s, mut rng) = setup(13);
    let input = b"k";
    let (client, blinded) = blind(input, &mut rng);
    let v = verified(&s, &mut rng, input, &client, &blinded, &[2]);
    assert!(matches!(
        combine_and_finalize(input, &client, &v, 2),
        Err(ThresholdError::InsufficientShares)
    ));
    assert!(matches!(
        combine_and_finalize(input, &client, &[], 2),
        Err(ThresholdError::InsufficientShares)
    ));
}

#[test]
fn fr_reg_02_the_same_operator_twice_does_not_count_as_two() {
    let (s, mut rng) = setup(14);
    let input = b"k";
    let (client, blinded) = blind(input, &mut rng);
    let v = verified(&s, &mut rng, input, &client, &blinded, &[1, 1]);
    assert!(matches!(
        combine_and_finalize(input, &client, &v, 2),
        Err(ThresholdError::DuplicateOperator)
    ));
}

#[test]
fn fr_reg_02_operator_index_zero_is_rejected_at_verification() {
    let (s, mut rng) = setup(15);
    let input = b"k";
    let (client, blinded) = blind(input, &mut rng);
    let (_, server, pk) = &s.shares[0];
    let eval = evaluate(0, server, &blinded, &mut rng);
    assert!(matches!(
        verify_share(input, &client, &eval, pk),
        Err(ThresholdError::InvalidIndex)
    ));
}

#[test]
fn fr_reg_02_evaluation_verified_against_another_operators_share_key_is_rejected() {
    let (s, mut rng) = setup(16);
    let input = b"k";
    let (client, blinded) = blind(input, &mut rng);
    let (i1, server1, _) = &s.shares[0];
    let (_, _, pk2) = &s.shares[1];
    let eval = evaluate(*i1, server1, &blinded, &mut rng);
    assert!(matches!(
        verify_share(input, &client, &eval, pk2),
        Err(ThresholdError::ProofVerification)
    ));
}

#[test]
fn fr_reg_02_tampered_evaluation_element_fails_dleq_verification() {
    let (s, mut rng) = setup(17);
    let input = b"k";
    let (client, blinded) = blind(input, &mut rng);
    let (i1, server1, pk1) = &s.shares[0];
    let genuine = evaluate(*i1, server1, &blinded, &mut rng);
    // A valid ristretto255 element that is not the operator's evaluation: the evaluation of another input.
    let (_, other_blinded) = blind(b"another", &mut rng);
    let other = evaluate(*i1, server1, &other_blinded, &mut rng);
    let tampered = ShareEvaluation {
        evaluated: other.evaluated,
        ..genuine.clone()
    };
    assert!(matches!(
        verify_share(input, &client, &tampered, pk1),
        Err(ThresholdError::ProofVerification)
    ));
    // The untampered evaluation still verifies.
    assert!(verify_share(input, &client, &genuine, pk1).is_ok());
}

#[test]
fn fr_reg_02_tampered_proof_fails_verification() {
    let (s, mut rng) = setup(18);
    let input = b"k";
    let (client, blinded) = blind(input, &mut rng);
    let (i1, server1, pk1) = &s.shares[0];
    let mut eval = evaluate(*i1, server1, &blinded, &mut rng);
    eval.proof[33] ^= 0x01;
    assert!(verify_share(input, &client, &eval, pk1).is_err());
}

#[test]
fn fr_reg_02_malformed_element_encodings_are_rejected() {
    let (s, mut rng) = setup(19);
    let input = b"k";
    let (client, blinded) = blind(input, &mut rng);
    let (i1, server1, pk1) = &s.shares[0];
    let genuine = evaluate(*i1, server1, &blinded, &mut rng);

    let bad_eval = ShareEvaluation {
        evaluated: [0xff; 32],
        ..genuine.clone()
    };
    assert!(matches!(
        verify_share(input, &client, &bad_eval, pk1),
        Err(ThresholdError::InvalidEncoding)
    ));
    assert!(matches!(
        verify_share(input, &client, &genuine, &[0xff; 32]),
        Err(ThresholdError::InvalidEncoding)
    ));
}

#[test]
fn fr_reg_02_threshold_below_one_is_rejected() {
    let (s, mut rng) = setup(20);
    let input = b"k";
    let (client, blinded) = blind(input, &mut rng);
    let v = verified(&s, &mut rng, input, &client, &blinded, &[1, 2]);
    assert!(combine_and_finalize(input, &client, &v, 0).is_err());
}
