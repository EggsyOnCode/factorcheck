//! FR-REC-06 (D-01, D-10): `RatioBucket::classify` maps a ratio in basis points to the index of the bucket whose
//! inclusive upper bound it does not exceed; above the last bound is the open top bucket. The bounds must be
//! strictly increasing (`DomainError::InvalidValue` otherwise, D-s3-l3c-4); no bounds gives one open bucket.

use factorcheck_domain::shared::{DomainError, RatioBucket};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

const DEFAULT_BOUNDS: [u16; 3] = [500, 2000, 5000];

#[test]
fn fr_rec_06_default_buckets_follow_the_inclusive_bounds() {
    let table: [(u128, u8, Option<u16>); 11] = [
        (0, 0, Some(500)),
        (1, 0, Some(500)),
        (500, 0, Some(500)),
        (501, 1, Some(2000)),
        (2000, 1, Some(2000)),
        (2001, 2, Some(5000)),
        (5000, 2, Some(5000)),
        (5001, 3, None),
        (10_000, 3, None),
        (1_000_000, 3, None),
        (u128::MAX, 3, None),
    ];
    for (ratio, index, upper) in table {
        let bucket = RatioBucket::classify(ratio, &DEFAULT_BOUNDS).expect("classify");
        assert_eq!(bucket.index(), index, "ratio {ratio}");
        assert_eq!(bucket.upper_inclusive_bp(), upper, "ratio {ratio}");
    }
}

#[test]
fn fr_rec_06_custom_bounds_are_honoured() {
    let bounds = [100, 200];
    let at = |r: u128| RatioBucket::classify(r, &bounds).expect("classify");
    assert_eq!(
        (at(100).index(), at(100).upper_inclusive_bp()),
        (0, Some(100))
    );
    assert_eq!(
        (at(101).index(), at(101).upper_inclusive_bp()),
        (1, Some(200))
    );
    assert_eq!((at(201).index(), at(201).upper_inclusive_bp()), (2, None));
}

#[test]
fn fr_rec_06_a_single_bound_gives_two_buckets() {
    let low = RatioBucket::classify(10, &[10]).expect("classify");
    let high = RatioBucket::classify(11, &[10]).expect("classify");
    assert_eq!((low.index(), low.upper_inclusive_bp()), (0, Some(10)));
    assert_eq!((high.index(), high.upper_inclusive_bp()), (1, None));
}

#[test]
fn fr_rec_06_no_bounds_gives_one_open_bucket() {
    let bucket = RatioBucket::classify(7, &[]).expect("classify");
    assert_eq!((bucket.index(), bucket.upper_inclusive_bp()), (0, None));
}

#[test]
fn fr_rec_06_bounds_must_be_strictly_increasing() {
    for bounds in [vec![500, 500, 5000], vec![2000, 500], vec![500, 2000, 1999]] {
        assert_eq!(
            RatioBucket::classify(10, &bounds),
            Err(DomainError::InvalidValue),
            "{bounds:?}"
        );
    }
}

#[test]
fn fr_rec_06_buckets_are_ordered_by_index() {
    let a = RatioBucket::classify(1, &DEFAULT_BOUNDS).expect("classify");
    let b = RatioBucket::classify(9000, &DEFAULT_BOUNDS).expect("classify");
    assert!(a < b);
}

#[test]
fn fr_rec_06_classification_matches_a_brute_force_count_of_exceeded_bounds() {
    let config = Config {
        cases: 256,
        failure_persistence: None,
        ..Config::default()
    };
    let mut runner =
        TestRunner::new_with_rng(config, TestRng::from_seed(RngAlgorithm::ChaCha, &[11; 32]));
    let strategy = (
        proptest::collection::btree_set(1u16..=20_000, 0..6),
        prop_oneof![0u128..30_000, any::<u128>()],
    );
    runner
        .run(&strategy, |(bounds, ratio)| {
            let bounds: Vec<u16> = bounds.into_iter().collect();
            let bucket = RatioBucket::classify(ratio, &bounds).expect("classify");
            let exceeded = bounds.iter().filter(|b| ratio > u128::from(**b)).count();
            prop_assert_eq!(usize::from(bucket.index()), exceeded);
            prop_assert_eq!(bucket.upper_inclusive_bp(), bounds.get(exceeded).copied());
            Ok(())
        })
        .expect("property");
}
