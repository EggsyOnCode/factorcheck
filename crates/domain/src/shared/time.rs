//! Date, Instant and basis points (SRS 1.4, 3.3; NFR-02: the domain never reads the clock).

use super::{DomainError, BASIS_POINTS_MAX};
use serde::{Deserialize, Serialize};

/// Day count of 0001-01-01 and 9999-12-31, the supported range.
const MIN_DAYS: i32 = -719_162;
const MAX_DAYS: i32 = 2_932_896;
const MILLIS_PER_DAY: i64 = 86_400_000;

fn is_leap(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        2 if is_leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 of a valid proleptic Gregorian date (Hinnant's algorithm).
fn days_from_civil(year: i32, month: u8, day: u8) -> i32 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i32::from(month);
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + i32::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Inverse of [`days_from_civil`].
fn civil_from_days(days: i32) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i32::from(month <= 2);
    (
        year,
        u32::try_from(month).unwrap_or(1),
        u32::try_from(day).unwrap_or(1),
    )
}

/// Calendar day as days since 1970-01-01 (SRS 1.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Date {
    days: i32,
}

impl Date {
    /// From days since the Unix epoch.
    pub fn from_days(days: i32) -> Result<Date, DomainError> {
        if !(MIN_DAYS..=MAX_DAYS).contains(&days) {
            return Err(DomainError::InvalidDate);
        }
        Ok(Date { days })
    }

    /// From a proleptic Gregorian year, month (1 to 12) and day; `InvalidDate` if it does not exist.
    pub fn from_ymd(year: i32, month: u8, day: u8) -> Result<Date, DomainError> {
        if !(1..=9999).contains(&year)
            || !(1..=12).contains(&month)
            || day == 0
            || day > days_in_month(year, month)
        {
            return Err(DomainError::InvalidDate);
        }
        Date::from_days(days_from_civil(year, month, day))
    }

    /// Days since 1970-01-01.
    pub fn days(&self) -> i32 {
        self.days
    }

    /// Wire form `YYYY-MM-DD` (D-49.10).
    pub fn to_iso(&self) -> String {
        let (year, month, day) = civil_from_days(self.days);
        format!("{year:04}-{month:02}-{day:02}")
    }

    /// Parses `YYYY-MM-DD`; any other text is `InvalidDate`.
    pub fn parse_iso(text: &str) -> Result<Date, DomainError> {
        let bytes = text.as_bytes();
        if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
            return Err(DomainError::InvalidDate);
        }
        let number = |range: std::ops::Range<usize>| -> Result<u32, DomainError> {
            let part = &bytes[range];
            if !part.iter().all(u8::is_ascii_digit) {
                return Err(DomainError::InvalidDate);
            }
            Ok(part
                .iter()
                .fold(0u32, |acc, d| acc * 10 + u32::from(d - b'0')))
        };
        let year = i32::try_from(number(0..4)?).map_err(|_| DomainError::InvalidDate)?;
        let month = u8::try_from(number(5..7)?).map_err(|_| DomainError::InvalidDate)?;
        let day = u8::try_from(number(8..10)?).map_err(|_| DomainError::InvalidDate)?;
        Date::from_ymd(year, month, day)
    }
}

/// UTC instant in milliseconds since the Unix epoch (SRS 1.4). Always passed in; never read in the domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Instant {
    millis: i64,
}

impl Instant {
    /// Every i64 is a valid instant. The `Clock` adapters build instants from their millisecond reading
    /// (D-33).
    pub fn from_millis(millis: i64) -> Instant {
        Instant { millis }
    }

    /// Milliseconds since the Unix epoch, UTC.
    pub fn millis(&self) -> i64 {
        self.millis
    }

    /// `self + millis`; `InvalidValue` on overflow.
    pub fn checked_add_millis(&self, millis: u64) -> Result<Instant, DomainError> {
        let delta = i64::try_from(millis).map_err(|_| DomainError::InvalidValue)?;
        let sum = self
            .millis
            .checked_add(delta)
            .ok_or(DomainError::InvalidValue)?;
        Ok(Instant { millis: sum })
    }

    /// UTC calendar day containing this instant.
    pub fn date(&self) -> Result<Date, DomainError> {
        let days = self.millis.div_euclid(MILLIS_PER_DAY);
        let days = i32::try_from(days).map_err(|_| DomainError::InvalidDate)?;
        Date::from_days(days)
    }
}

/// Integer ratio in basis points, 0 to 10 000 (SRS 1.4, 3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "u16", into = "u16")]
pub struct BasisPoints {
    bp: u16,
}

impl BasisPoints {
    /// Fails with `InvalidBasisPoints` above 10 000 (SRS 3.3).
    pub fn new(bp: u16) -> Result<BasisPoints, DomainError> {
        if bp > BASIS_POINTS_MAX {
            return Err(DomainError::InvalidBasisPoints);
        }
        Ok(BasisPoints { bp })
    }

    /// The raw value, 0 to 10 000.
    pub fn get(&self) -> u16 {
        self.bp
    }
}

impl From<Date> for String {
    fn from(value: Date) -> String {
        value.to_iso()
    }
}

impl TryFrom<String> for Date {
    type Error = DomainError;

    fn try_from(text: String) -> Result<Date, DomainError> {
        Date::parse_iso(&text)
    }
}

impl From<BasisPoints> for u16 {
    fn from(value: BasisPoints) -> u16 {
        value.bp
    }
}

impl TryFrom<u16> for BasisPoints {
    type Error = DomainError;

    fn try_from(bp: u16) -> Result<BasisPoints, DomainError> {
        BasisPoints::new(bp)
    }
}
