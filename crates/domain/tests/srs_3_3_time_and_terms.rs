//! SRS 1.4 / 3.3: Date, Instant, BasisPoints, FreshnessLimit (NFR-02: no clock reads; the domain gets `now`).
//!
//! Expected API (frozen): `Date::{from_days, from_ymd, days, to_iso, parse_iso}` (days since 1970-01-01,
//! proleptic Gregorian, ISO `YYYY-MM-DD` with zero padding), `Instant::{from_millis, millis, checked_add_millis,
//! date}` (`date` floors toward earlier days for negative instants), `BasisPoints::new` (0 to 10 000, else
//! `InvalidBasisPoints`), `FreshnessLimit::from_secs`.
//!
//! Provisional (D-s1-l1a-1): `FreshnessLimit::from_secs(0)` is `DomainError::InvalidValue`; any positive value is
//! valid.

use factorcheck_domain::shared::{BasisPoints, Date, DomainError, FreshnessLimit, Instant};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use serde::de::value::{Error as DeError, StrDeserializer, U16Deserializer, U64Deserializer};
use serde::de::IntoDeserializer;
use serde::Deserialize;

fn runner() -> TestRunner {
    TestRunner::new_with_rng(
        Config {
            cases: 512,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[5u8; 32]),
    )
}

// ---- Date -----------------------------------------------------------------------------------------

#[test]
fn srs_1_4_date_epoch_and_known_day_counts() {
    assert_eq!(Date::from_ymd(1970, 1, 1).expect("epoch").days(), 0);
    assert_eq!(Date::from_ymd(1970, 1, 2).expect("d").days(), 1);
    assert_eq!(Date::from_ymd(1969, 12, 31).expect("d").days(), -1);
    assert_eq!(Date::from_ymd(2000, 3, 1).expect("d").days(), 11017);
    assert_eq!(Date::from_ymd(9999, 12, 31).expect("d").days(), 2_932_896);
    assert_eq!(Date::from_ymd(1, 1, 1).expect("d").days(), -719_162);
    assert_eq!(
        Date::from_days(0).expect("d"),
        Date::from_ymd(1970, 1, 1).expect("e")
    );
}

#[test]
fn srs_1_4_date_rejects_calendar_dates_that_do_not_exist() {
    let bad: [(i32, u8, u8); 11] = [
        (2023, 2, 29),
        (1900, 2, 29),
        (2100, 2, 29),
        (2024, 2, 30),
        (2024, 4, 31),
        (2024, 13, 1),
        (2024, 0, 1),
        (2024, 1, 0),
        (2024, 1, 32),
        (2024, 6, 31),
        (2024, 11, 31),
    ];
    for (y, m, d) in bad {
        let err = Date::from_ymd(y, m, d).unwrap_err();
        assert_eq!(err, DomainError::InvalidDate, "{y}-{m}-{d}");
        assert_eq!(err.code(), "shared.invalid_date");
    }
}

#[test]
fn srs_1_4_date_leap_years() {
    assert!(Date::from_ymd(2000, 2, 29).is_ok());
    assert!(Date::from_ymd(2024, 2, 29).is_ok());
    assert!(Date::from_ymd(1996, 2, 29).is_ok());
    assert!(Date::from_ymd(2023, 2, 28).is_ok());
}

#[test]
fn srs_1_4_date_iso_formatting_and_parsing() {
    let d = Date::from_ymd(2024, 3, 7).expect("d");
    assert_eq!(d.to_iso(), "2024-03-07");
    assert_eq!(
        Date::from_ymd(1970, 1, 1).expect("d").to_iso(),
        "1970-01-01"
    );
    assert_eq!(Date::from_ymd(1, 1, 1).expect("d").to_iso(), "0001-01-01");
    assert_eq!(Date::parse_iso("2024-03-07").expect("parse"), d);
    for bad in [
        "",
        "2024-3-7",
        "2024/03/07",
        "24-03-07",
        "2024-03-07 ",
        " 2024-03-07",
        "2024-02-30",
        "2024-13-01",
        "2024-00-10",
        "2024-03-00",
        "20240307",
        "2024-03-07T00:00:00Z",
        "abcd-ef-gh",
        "2024-03-+7",
    ] {
        assert_eq!(
            Date::parse_iso(bad).unwrap_err(),
            DomainError::InvalidDate,
            "{bad:?}"
        );
    }
}

#[test]
fn srs_1_4_date_deserialization_goes_through_parse_iso() {
    let de: StrDeserializer<'_, DeError> = "2024-03-07".into_deserializer();
    assert_eq!(
        Date::deserialize(de).expect("valid"),
        Date::from_ymd(2024, 3, 7).expect("d")
    );
    let de: StrDeserializer<'_, DeError> = "2024-02-30".into_deserializer();
    assert!(Date::deserialize(de).is_err());
    assert_eq!(String::from(Date::from_days(0).expect("d")), "1970-01-01");
}

#[test]
fn srs_1_4_prop_date_days_iso_roundtrip_and_order() {
    runner()
        .run(&(-719_162i32..=2_932_896), |days| {
            let d = Date::from_days(days).expect("in range");
            prop_assert_eq!(d.days(), days);
            let iso = d.to_iso();
            prop_assert_eq!(iso.len(), 10);
            prop_assert_eq!(Date::parse_iso(&iso), Ok(d));
            let next = Date::from_days(days + 1);
            if days < 2_932_896 {
                let next = next.expect("next");
                prop_assert!(next > d);
                prop_assert!(next.to_iso() > iso);
            }
            Ok(())
        })
        .expect("property holds");
}

#[test]
fn srs_1_4_prop_date_ymd_agrees_with_days_for_valid_dates() {
    runner()
        .run(&(1i32..=9999, 1u8..=12, 1u8..=28), |(y, m, d)| {
            let date = Date::from_ymd(y, m, d).expect("valid");
            prop_assert_eq!(date.to_iso(), format!("{y:04}-{m:02}-{d:02}"));
            prop_assert_eq!(Date::from_days(date.days()), Ok(date));
            Ok(())
        })
        .expect("property holds");
}

// ---- Instant --------------------------------------------------------------------------------------

#[test]
fn srs_1_4_instant_is_utc_milliseconds() {
    assert_eq!(
        Instant::from_millis(1_700_000_000_123).millis(),
        1_700_000_000_123
    );
    assert!(Instant::from_millis(5) < Instant::from_millis(6));
}

#[test]
fn srs_1_4_instant_checked_add_millis_and_overflow() {
    let t = Instant::from_millis(1_000);
    assert_eq!(t.checked_add_millis(500).expect("ok").millis(), 1_500);
    assert_eq!(t.checked_add_millis(0).expect("ok"), t);
    assert!(Instant::from_millis(i64::MAX)
        .checked_add_millis(1)
        .is_err());
    assert!(Instant::from_millis(0)
        .checked_add_millis(u64::MAX)
        .is_err());
    assert_eq!(
        Instant::from_millis(i64::MAX - 1)
            .checked_add_millis(1)
            .expect("ok")
            .millis(),
        i64::MAX
    );
    assert_eq!(
        Instant::from_millis(-10)
            .checked_add_millis(10)
            .expect("ok")
            .millis(),
        0
    );
}

#[test]
fn srs_1_4_instant_date_is_the_utc_calendar_day_floored() {
    let epoch = Date::from_ymd(1970, 1, 1).expect("d");
    assert_eq!(Instant::from_millis(0).date().expect("d"), epoch);
    assert_eq!(Instant::from_millis(86_399_999).date().expect("d"), epoch);
    assert_eq!(
        Instant::from_millis(86_400_000).date().expect("d"),
        Date::from_ymd(1970, 1, 2).expect("d")
    );
    assert_eq!(
        Instant::from_millis(-1).date().expect("d"),
        Date::from_ymd(1969, 12, 31).expect("d")
    );
    assert_eq!(
        Instant::from_millis(-86_400_000).date().expect("d"),
        Date::from_ymd(1969, 12, 31).expect("d")
    );
    assert_eq!(
        Instant::from_millis(-86_400_001).date().expect("d"),
        Date::from_ymd(1969, 12, 30).expect("d")
    );
    // 2024-03-07T12:00:00Z
    assert_eq!(
        Instant::from_millis(1_709_812_800_000).date().expect("d"),
        Date::from_ymd(2024, 3, 7).expect("d")
    );
}

#[test]
fn srs_1_4_prop_instant_date_days_match_floor_division() {
    runner()
        .run(&(-4_000_000_000_000i64..4_000_000_000_000), |ms| {
            let d = Instant::from_millis(ms).date().expect("in range");
            prop_assert_eq!(i64::from(d.days()), ms.div_euclid(86_400_000));
            Ok(())
        })
        .expect("property holds");
}

// ---- BasisPoints ----------------------------------------------------------------------------------

#[test]
fn srs_3_3_basis_points_range_is_zero_to_ten_thousand() {
    assert_eq!(BasisPoints::new(0).expect("0").get(), 0);
    assert_eq!(BasisPoints::new(10_000).expect("max").get(), 10_000);
    assert_eq!(BasisPoints::new(9_999).expect("ok").get(), 9_999);
    for bad in [10_001u16, 20_000, u16::MAX] {
        let err = BasisPoints::new(bad).unwrap_err();
        assert_eq!(err, DomainError::InvalidBasisPoints, "{bad}");
        assert_eq!(err.code(), "shared.invalid_basis_points");
    }
}

#[test]
fn srs_3_3_basis_points_deserialization_goes_through_new() {
    let de: U16Deserializer<DeError> = 5_000u16.into_deserializer();
    assert_eq!(BasisPoints::deserialize(de).expect("ok").get(), 5_000);
    let de: U16Deserializer<DeError> = 10_001u16.into_deserializer();
    assert!(BasisPoints::deserialize(de).is_err());
    assert_eq!(u16::from(BasisPoints::new(42).expect("bp")), 42);
}

#[test]
fn srs_3_3_prop_basis_points_valid_iff_at_most_ten_thousand() {
    runner()
        .run(&any::<u16>(), |bp| {
            prop_assert_eq!(BasisPoints::new(bp).is_ok(), bp <= 10_000);
            Ok(())
        })
        .expect("property holds");
}

// ---- FreshnessLimit (I2) -----------------------------------------------------------------------------

#[test]
fn srs_3_3_freshness_limit_positive_seconds_valid_zero_invalid() {
    assert_eq!(
        FreshnessLimit::from_secs(86_400).expect("24h").secs(),
        86_400
    );
    assert_eq!(FreshnessLimit::from_secs(1).expect("1s").secs(), 1);
    assert_eq!(
        FreshnessLimit::from_secs(u64::MAX).expect("max").secs(),
        u64::MAX
    );
    assert_eq!(
        FreshnessLimit::from_secs(0).unwrap_err(),
        DomainError::InvalidValue
    );
    let de: U64Deserializer<DeError> = 3_600u64.into_deserializer();
    assert_eq!(FreshnessLimit::deserialize(de).expect("ok").secs(), 3_600);
    let de: U64Deserializer<DeError> = 0u64.into_deserializer();
    assert!(FreshnessLimit::deserialize(de).is_err());
    assert_eq!(u64::from(FreshnessLimit::from_secs(7).expect("7")), 7);
}
