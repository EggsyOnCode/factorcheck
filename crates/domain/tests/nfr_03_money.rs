//! NFR-03 (D-01, SRS 1.4): money is integer minor units in a checked i128; overflow and negative results are
//! errors, never wrapping; no floating point.
//!
//! Expected API (frozen): `Money::{new, usd, minor, currency, checked_add, checked_sub, saturating_sub,
//! signed_diff, mul_bp, prorate}`, `SignedMoney`, `MoneyError::{Negative, CurrencyMismatch, Overflow,
//! DivisionByZero}`. `checked_sub` below zero is `Negative`; `saturating_sub` clamps at zero; `mul_bp` computes
//! `floor/ceil(minor * bp / 10_000)`; `prorate` computes `floor/ceil(self * numerator / denominator)` with
//! `DivisionByZero` when the denominator is zero. `Rounding::Down` favors customer-side figures, `Up` factor-side
//! (D-01).

use factorcheck_domain::shared::{
    BasisPoints, Currency, DomainError, Money, MoneyError, Rounding, SignedMoney,
};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

fn usd(minor: i128) -> Money {
    Money::usd(minor).expect("non-negative")
}

fn bp(v: u16) -> BasisPoints {
    BasisPoints::new(v).expect("bp")
}

fn runner() -> TestRunner {
    TestRunner::new_with_rng(
        Config {
            cases: 512,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[9u8; 32]),
    )
}

#[test]
fn nfr_03_money_is_non_negative() {
    assert_eq!(Money::new(0, Currency::Usd).expect("zero").minor(), 0);
    assert_eq!(Money::usd(12_345).expect("ok").minor(), 12_345);
    assert_eq!(Money::usd(12_345).expect("ok").currency(), Currency::Usd);
    assert_eq!(Money::usd(i128::MAX).expect("max").minor(), i128::MAX);
    for neg in [-1i128, -100, i128::MIN] {
        let err = Money::new(neg, Currency::Usd).unwrap_err();
        assert_eq!(err, MoneyError::Negative);
        assert_eq!(err.code(), "shared.money.negative");
        assert_eq!(Money::usd(neg).unwrap_err(), MoneyError::Negative);
    }
}

#[test]
fn nfr_03_money_error_converts_into_domain_error_with_its_own_code() {
    let e: DomainError = MoneyError::Overflow.into();
    assert_eq!(e.code(), "shared.money.overflow");
    assert_eq!(
        MoneyError::CurrencyMismatch.code(),
        "shared.money.currency_mismatch"
    );
    assert_eq!(
        MoneyError::DivisionByZero.code(),
        "shared.money.division_by_zero"
    );
}

#[test]
fn nfr_03_checked_add_and_sub() {
    assert_eq!(usd(100).checked_add(&usd(250)).expect("sum"), usd(350));
    assert_eq!(usd(350).checked_sub(&usd(250)).expect("diff"), usd(100));
    assert_eq!(usd(5).checked_sub(&usd(5)).expect("zero"), usd(0));
    assert_eq!(
        usd(4).checked_sub(&usd(5)).unwrap_err(),
        MoneyError::Negative
    );
}

#[test]
fn nfr_03_checked_add_overflow_is_an_error_never_a_wrap() {
    let max = usd(i128::MAX);
    assert_eq!(max.checked_add(&usd(1)).unwrap_err(), MoneyError::Overflow);
    assert_eq!(max.checked_add(&max).unwrap_err(), MoneyError::Overflow);
    assert_eq!(usd(i128::MAX - 1).checked_add(&usd(1)).expect("fits"), max);
    assert_eq!(max.checked_add(&usd(0)).expect("fits"), max);
}

#[test]
fn nfr_03_saturating_sub_clamps_at_zero() {
    assert_eq!(usd(10).saturating_sub(&usd(3)).expect("ok"), usd(7));
    assert_eq!(usd(3).saturating_sub(&usd(10)).expect("ok"), usd(0));
    assert_eq!(usd(0).saturating_sub(&usd(0)).expect("ok"), usd(0));
    assert_eq!(
        usd(i128::MAX).saturating_sub(&usd(0)).expect("ok"),
        usd(i128::MAX)
    );
}

#[test]
fn nfr_03_signed_diff_can_be_negative_and_never_overflows_for_money_range() {
    let d = usd(3).signed_diff(&usd(10)).expect("diff");
    assert_eq!(d, SignedMoney::new(-7, Currency::Usd));
    assert_eq!(d.minor(), -7);
    assert_eq!(d.currency(), Currency::Usd);
    assert_eq!(usd(10).signed_diff(&usd(3)).expect("diff").minor(), 7);
    assert_eq!(usd(5).signed_diff(&usd(5)).expect("diff").minor(), 0);
    // i128::MAX - 0 fits; 0 - i128::MAX fits in i128 as well
    assert_eq!(
        usd(i128::MAX).signed_diff(&usd(0)).expect("fits").minor(),
        i128::MAX
    );
    assert_eq!(
        usd(0).signed_diff(&usd(i128::MAX)).expect("fits").minor(),
        -i128::MAX
    );
}

#[test]
fn nfr_03_mul_bp_rounding_table() {
    // (minor, bp, down, up)
    let cases: [(i128, u16, i128, i128); 8] = [
        (10_001, 5_000, 5_000, 5_001),
        (10_000, 5_000, 5_000, 5_000),
        (1, 1, 0, 1),
        (1, 10_000, 1, 1),
        (0, 7_777, 0, 0),
        (333, 3_333, 110, 111),             // 333 * 3333 / 10000 = 110.9889
        (999_999, 8_500, 849_999, 850_000), // 849_999.15
        (100, 0, 0, 0),
    ];
    for (minor, rate, down, up) in cases {
        let m = usd(minor);
        assert_eq!(
            m.mul_bp(bp(rate), Rounding::Down).expect("down"),
            usd(down),
            "{minor} {rate} down"
        );
        assert_eq!(
            m.mul_bp(bp(rate), Rounding::Up).expect("up"),
            usd(up),
            "{minor} {rate} up"
        );
    }
}

#[test]
fn nfr_03_mul_bp_never_wraps_near_the_i128_limit() {
    let r = usd(i128::MAX).mul_bp(bp(10_000), Rounding::Down);
    assert!(
        matches!(r, Ok(m) if m == usd(i128::MAX)) || r == Err(MoneyError::Overflow),
        "{r:?}"
    );
    let r = usd(i128::MAX).mul_bp(bp(9_999), Rounding::Up);
    assert!(r.is_ok() || r == Err(MoneyError::Overflow), "{r:?}");
    if let Ok(m) = r {
        assert!(m <= usd(i128::MAX));
    }
}

#[test]
fn nfr_03_prorate_rounding_table() {
    // I9: attributable = paid * face / approved
    // (self, numerator, denominator, down, up)
    let cases: [(i128, i128, i128, i128, i128); 6] = [
        (100, 1, 3, 33, 34),
        (100, 2, 3, 66, 67),
        (100, 3, 3, 100, 100),
        (100_000, 25_000, 100_000, 25_000, 25_000),
        (7, 0, 5, 0, 0),
        (123_456_789, 1_000, 3_000, 41_152_263, 41_152_263), // exact
    ];
    for (face, num, den, down, up) in cases {
        let (face_m, n, d) = (usd(face), usd(num), usd(den));
        assert_eq!(
            face_m.prorate(&n, &d, Rounding::Down).expect("down"),
            usd(down),
            "{face} {num}/{den}"
        );
        assert_eq!(
            face_m.prorate(&n, &d, Rounding::Up).expect("up"),
            usd(up),
            "{face} {num}/{den}"
        );
    }
}

#[test]
fn nfr_03_prorate_by_zero_denominator_is_division_by_zero() {
    for rounding in [Rounding::Down, Rounding::Up] {
        let err = usd(100).prorate(&usd(1), &usd(0), rounding).unwrap_err();
        assert_eq!(err, MoneyError::DivisionByZero);
    }
}

#[test]
fn nfr_03_prorate_does_not_wrap_on_huge_intermediate_products() {
    // self * numerator overflows i128 even though the quotient is small
    let r = usd(i128::MAX).prorate(&usd(i128::MAX), &usd(i128::MAX), Rounding::Down);
    assert!(
        matches!(r, Ok(m) if m == usd(i128::MAX)) || r == Err(MoneyError::Overflow),
        "{r:?}"
    );
}

#[test]
fn nfr_03_prop_add_then_sub_roundtrips_and_add_commutes() {
    let amount = 0i128..(i128::MAX / 4);
    runner()
        .run(&(amount.clone(), amount), |(a, b)| {
            let (ma, mb) = (usd(a), usd(b));
            let sum = ma.checked_add(&mb).expect("no overflow");
            prop_assert_eq!(sum, mb.checked_add(&ma).expect("sum"));
            prop_assert_eq!(sum.checked_sub(&mb), Ok(ma));
            prop_assert_eq!(sum.minor(), a + b);
            Ok(())
        })
        .expect("property holds");
}

#[test]
fn nfr_03_prop_sub_matches_signed_diff_and_saturating_sub() {
    runner()
        .run(&(any::<u64>(), any::<u64>()), |(a, b)| {
            let (ma, mb) = (usd(i128::from(a)), usd(i128::from(b)));
            let diff = ma.signed_diff(&mb).expect("diff").minor();
            prop_assert_eq!(diff, i128::from(a) - i128::from(b));
            if a >= b {
                prop_assert_eq!(ma.checked_sub(&mb), Ok(usd(diff)));
                prop_assert_eq!(ma.saturating_sub(&mb), Ok(usd(diff)));
            } else {
                prop_assert_eq!(ma.checked_sub(&mb), Err(MoneyError::Negative));
                prop_assert_eq!(ma.saturating_sub(&mb), Ok(usd(0)));
            }
            Ok(())
        })
        .expect("property holds");
}

#[test]
fn nfr_03_prop_mul_bp_down_up_bracket_the_exact_ratio() {
    runner()
        .run(
            &(0i128..1_000_000_000_000_000_000_000, 0u16..=10_000),
            |(minor, rate)| {
                let m = usd(minor);
                let down = m.mul_bp(bp(rate), Rounding::Down).expect("down").minor();
                let up = m.mul_bp(bp(rate), Rounding::Up).expect("up").minor();
                let exact_num = minor * i128::from(rate);
                prop_assert_eq!(down, exact_num / 10_000);
                prop_assert_eq!(up, (exact_num + 9_999) / 10_000);
                prop_assert!(up - down <= 1);
                prop_assert!(up <= minor || rate > 10_000);
                Ok(())
            },
        )
        .expect("property holds");
}

#[test]
fn nfr_03_prop_prorate_matches_integer_division() {
    runner()
        .run(
            &(0i128..1_000_000_000_000, 0i128..1_000_000, 1i128..1_000_000),
            |(face, num, den)| {
                let (f, n, d) = (usd(face), usd(num), usd(den));
                let down = f.prorate(&n, &d, Rounding::Down).expect("down").minor();
                let up = f.prorate(&n, &d, Rounding::Up).expect("up").minor();
                prop_assert_eq!(down, face * num / den);
                prop_assert_eq!(up, (face * num + den - 1) / den);
                Ok(())
            },
        )
        .expect("property holds");
}
