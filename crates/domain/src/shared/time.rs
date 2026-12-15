//! Date, Instant and basis points (SRS 1.4, 3.3; NFR-02: the domain never reads the clock).

use super::DomainError;
use serde::{Deserialize, Serialize};

/// Calendar day as days since 1970-01-01 (SRS 1.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Date {
    days: i32,
}

impl Date {
    /// From days since the Unix epoch.
    pub fn from_days(_days: i32) -> Result<Date, DomainError> {
        todo!("L1a: SRS 1.4 Date")
    }

    /// From a proleptic Gregorian year, month (1 to 12) and day; `InvalidDate` if it does not exist.
    pub fn from_ymd(_year: i32, _month: u8, _day: u8) -> Result<Date, DomainError> {
        todo!("L1a: SRS 1.4 Date")
    }

    /// Days since 1970-01-01.
    pub fn days(&self) -> i32 {
        self.days
    }

    /// Wire form `YYYY-MM-DD` (D-49.10).
    pub fn to_iso(&self) -> String {
        todo!("L1a: SRS 1.4 Date")
    }

    /// Parses `YYYY-MM-DD`; any other text is `InvalidDate`.
    pub fn parse_iso(_text: &str) -> Result<Date, DomainError> {
        todo!("L1a: SRS 1.4 Date")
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
    pub fn checked_add_millis(&self, _millis: u64) -> Result<Instant, DomainError> {
        todo!("L1a: SRS 1.4 Instant")
    }

    /// UTC calendar day containing this instant.
    pub fn date(&self) -> Result<Date, DomainError> {
        todo!("L1a: SRS 1.4 Instant")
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
    pub fn new(_bp: u16) -> Result<BasisPoints, DomainError> {
        todo!("L1a: SRS 3.3 BasisPoints")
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
