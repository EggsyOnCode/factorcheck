//! Money (SRS 1.4, 3.3; D-01, NFR-03). Integer minor units in an i128, never a float.

use super::{BasisPoints, Currency, MoneyError, Rounding};
use serde::{Deserialize, Serialize};

/// Wire form of money: `minor` is a decimal string because an i128 does not fit a JSON number
/// (D-49.10, `docs/wire/encoding.md`).
#[derive(Serialize, Deserialize)]
struct MoneyWire {
    currency: Currency,
    minor: String,
}

/// Non-negative amount in minor units with its currency (D-01). Checked arithmetic only; a currency
/// mismatch is an error, overflow never wraps (NFR-03).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "MoneyWire", into = "MoneyWire")]
pub struct Money {
    minor: i128,
    currency: Currency,
}

impl Money {
    /// Fails with `MoneyError::Negative` for a negative amount (D-01).
    pub fn new(_minor: i128, _currency: Currency) -> Result<Money, MoneyError> {
        todo!("L1a: SRS 3.3 Money (D-01)")
    }

    /// USD shorthand for [`Money::new`].
    pub fn usd(_minor: i128) -> Result<Money, MoneyError> {
        todo!("L1a: SRS 3.3 Money (D-01)")
    }

    /// Amount in minor units (cents).
    pub fn minor(&self) -> i128 {
        self.minor
    }

    /// Currency of the amount.
    pub fn currency(&self) -> Currency {
        self.currency
    }

    /// Sum; `CurrencyMismatch` or `Overflow` on failure.
    pub fn checked_add(&self, _other: &Money) -> Result<Money, MoneyError> {
        todo!("L1a: NFR-03")
    }

    /// Difference; `Negative` when `other` exceeds `self`.
    pub fn checked_sub(&self, _other: &Money) -> Result<Money, MoneyError> {
        todo!("L1a: NFR-03")
    }

    /// Difference clamped at zero (used by ApprovedUnpaid, SRS 3.2: "never negative").
    pub fn saturating_sub(&self, _other: &Money) -> Result<Money, MoneyError> {
        todo!("L1a: SRS 3.2 ApprovedUnpaid")
    }

    /// Signed difference `self - other` (D-01 separate signed type).
    pub fn signed_diff(&self, _other: &Money) -> Result<SignedMoney, MoneyError> {
        todo!("L1a: D-01")
    }

    /// `self * bp / 10 000` with the given rounding; FR-FIN-05 uses `Rounding::Down` (D-01).
    pub fn mul_bp(&self, _bp: BasisPoints, _rounding: Rounding) -> Result<Money, MoneyError> {
        todo!("L1a: FR-FIN-05 (D-01)")
    }

    /// `self * numerator / denominator` with the given rounding, in checked i128. Attributable paid amount
    /// is `paid.prorate(face, approved, Up)` (D-01, I9). `DivisionByZero` when the denominator is zero.
    pub fn prorate(
        &self,
        _numerator: &Money,
        _denominator: &Money,
        _rounding: Rounding,
    ) -> Result<Money, MoneyError> {
        todo!("L1a: I9 (D-01)")
    }
}

/// Signed amount in minor units for deltas (D-01 "signed deltas use a separate checked type").
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "MoneyWire", into = "MoneyWire")]
pub struct SignedMoney {
    minor: i128,
    currency: Currency,
}

impl SignedMoney {
    /// Any i128 is valid.
    pub fn new(minor: i128, currency: Currency) -> SignedMoney {
        SignedMoney { minor, currency }
    }

    /// Signed amount in minor units.
    pub fn minor(&self) -> i128 {
        self.minor
    }

    /// Currency of the amount.
    pub fn currency(&self) -> Currency {
        self.currency
    }
}

impl From<Money> for MoneyWire {
    fn from(value: Money) -> MoneyWire {
        MoneyWire {
            currency: value.currency,
            minor: value.minor.to_string(),
        }
    }
}

impl TryFrom<MoneyWire> for Money {
    type Error = String;

    /// Deserialization goes through [`Money::new`], so a negative amount cannot be built from the wire.
    fn try_from(wire: MoneyWire) -> Result<Money, String> {
        let minor = wire.minor.parse::<i128>().map_err(|e| e.to_string())?;
        Money::new(minor, wire.currency).map_err(|e| e.to_string())
    }
}

impl From<SignedMoney> for MoneyWire {
    fn from(value: SignedMoney) -> MoneyWire {
        MoneyWire {
            currency: value.currency,
            minor: value.minor.to_string(),
        }
    }
}

impl TryFrom<MoneyWire> for SignedMoney {
    type Error = String;

    fn try_from(wire: MoneyWire) -> Result<SignedMoney, String> {
        let minor = wire.minor.parse::<i128>().map_err(|e| e.to_string())?;
        Ok(SignedMoney::new(minor, wire.currency))
    }
}
