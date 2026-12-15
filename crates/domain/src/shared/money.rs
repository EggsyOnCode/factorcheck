//! Money (SRS 1.4, 3.3; D-01, NFR-03). Integer minor units in an i128, never a float.

use super::{BasisPoints, Currency, MoneyError, Rounding, BASIS_POINTS_MAX};
use serde::{Deserialize, Serialize};

/// Wire form of money: `minor` is a decimal string because an i128 does not fit a JSON number
/// (D-49.10, `docs/wire/encoding.md`).
#[derive(Serialize, Deserialize)]
struct MoneyWire {
    currency: Currency,
    minor: String,
}

/// `numerator / denominator` for a non-negative numerator and positive denominator, rounded as asked.
fn div_round(numerator: i128, denominator: i128, rounding: Rounding) -> Result<i128, MoneyError> {
    if denominator == 0 {
        return Err(MoneyError::DivisionByZero);
    }
    let quotient = numerator / denominator;
    match rounding {
        Rounding::Down => Ok(quotient),
        Rounding::Up if numerator % denominator == 0 => Ok(quotient),
        Rounding::Up => quotient.checked_add(1).ok_or(MoneyError::Overflow),
    }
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
    pub fn new(minor: i128, currency: Currency) -> Result<Money, MoneyError> {
        if minor < 0 {
            return Err(MoneyError::Negative);
        }
        Ok(Money { minor, currency })
    }

    /// USD shorthand for [`Money::new`].
    pub fn usd(minor: i128) -> Result<Money, MoneyError> {
        Money::new(minor, Currency::Usd)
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
    pub fn checked_add(&self, other: &Money) -> Result<Money, MoneyError> {
        self.same_currency(other)?;
        let sum = self
            .minor
            .checked_add(other.minor)
            .ok_or(MoneyError::Overflow)?;
        Money::new(sum, self.currency)
    }

    /// Difference; `Negative` when `other` exceeds `self`.
    pub fn checked_sub(&self, other: &Money) -> Result<Money, MoneyError> {
        self.same_currency(other)?;
        let diff = self
            .minor
            .checked_sub(other.minor)
            .ok_or(MoneyError::Overflow)?;
        Money::new(diff, self.currency)
    }

    /// Difference clamped at zero (used by ApprovedUnpaid, SRS 3.2: "never negative").
    pub fn saturating_sub(&self, other: &Money) -> Result<Money, MoneyError> {
        self.same_currency(other)?;
        Money::new((self.minor - other.minor).max(0), self.currency)
    }

    /// Signed difference `self - other` (D-01 separate signed type).
    pub fn signed_diff(&self, other: &Money) -> Result<SignedMoney, MoneyError> {
        self.same_currency(other)?;
        let diff = self
            .minor
            .checked_sub(other.minor)
            .ok_or(MoneyError::Overflow)?;
        Ok(SignedMoney::new(diff, self.currency))
    }

    /// `self * bp / 10 000` with the given rounding; FR-FIN-05 uses `Rounding::Down` (D-01).
    pub fn mul_bp(&self, bp: BasisPoints, rounding: Rounding) -> Result<Money, MoneyError> {
        let product = self
            .minor
            .checked_mul(i128::from(bp.get()))
            .ok_or(MoneyError::Overflow)?;
        let quotient = div_round(product, i128::from(BASIS_POINTS_MAX), rounding)?;
        Money::new(quotient, self.currency)
    }

    /// `self * numerator / denominator` with the given rounding, in checked i128. Attributable paid amount
    /// is `paid.prorate(face, approved, Up)` (D-01, I9). `DivisionByZero` when the denominator is zero.
    pub fn prorate(
        &self,
        numerator: &Money,
        denominator: &Money,
        rounding: Rounding,
    ) -> Result<Money, MoneyError> {
        self.same_currency(numerator)?;
        self.same_currency(denominator)?;
        let product = self
            .minor
            .checked_mul(numerator.minor)
            .ok_or(MoneyError::Overflow)?;
        let quotient = div_round(product, denominator.minor, rounding)?;
        Money::new(quotient, self.currency)
    }

    fn same_currency(&self, other: &Money) -> Result<(), MoneyError> {
        if self.currency == other.currency {
            Ok(())
        } else {
            Err(MoneyError::CurrencyMismatch)
        }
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
