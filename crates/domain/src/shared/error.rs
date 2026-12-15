//! Shared domain errors (SRS 3.3, 6.4; D-01, D-14).
//!
//! `code()` strings are frozen and form the stable machine-readable error identity across transports
//! (docs/api.md).

/// Money arithmetic errors (D-01, NFR-03).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MoneyError {
    /// Money is non-negative (D-01).
    #[error("amount is negative")]
    Negative,
    /// Operands have different currencies (D-01).
    #[error("currency mismatch")]
    CurrencyMismatch,
    /// Checked i128 arithmetic overflowed; never wraps (NFR-03).
    #[error("arithmetic overflow")]
    Overflow,
    /// Division by zero in a proportional computation (D-01).
    #[error("division by zero")]
    DivisionByZero,
}

impl MoneyError {
    /// Stable code, `shared.money.<variant>`.
    pub fn code(&self) -> &'static str {
        match self {
            MoneyError::Negative => "shared.money.negative",
            MoneyError::CurrencyMismatch => "shared.money.currency_mismatch",
            MoneyError::Overflow => "shared.money.overflow",
            MoneyError::DivisionByZero => "shared.money.division_by_zero",
        }
    }
}

/// Error returned by value-object constructors (SRS 3.3: "validated in constructors returning
/// `Result<T, DomainError>`").
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DomainError {
    /// Not 9 ASCII digits, or an unknown kind (D-01).
    #[error("invalid customer id")]
    InvalidCustomerId,
    /// Empty, or longer than `MAX_REFERENCE_BYTES` (SRS 3.3).
    #[error("invalid reference")]
    InvalidReference,
    /// Outside 0 to 10 000 (SRS 3.3).
    #[error("invalid basis points")]
    InvalidBasisPoints,
    /// A calendar date that does not exist or is out of range (SRS 1.4).
    #[error("invalid date")]
    InvalidDate,
    /// A byte or hex string of the wrong length.
    #[error("invalid length")]
    InvalidLength,
    /// A string that is not valid hex.
    #[error("invalid hex")]
    InvalidHex,
    /// A string that is not a known variant of a string enum.
    #[error("unknown variant")]
    UnknownVariant,
    /// A structurally invalid composite value (for example a leaf whose type and reference disagree).
    #[error("invalid value")]
    InvalidValue,
    /// Money rule violation (D-01).
    #[error(transparent)]
    Money(#[from] MoneyError),
}

impl DomainError {
    /// Stable code, `shared.<variant>` (money errors keep their own `shared.money.*` codes).
    pub fn code(&self) -> &'static str {
        match self {
            DomainError::InvalidCustomerId => "shared.invalid_customer_id",
            DomainError::InvalidReference => "shared.invalid_reference",
            DomainError::InvalidBasisPoints => "shared.invalid_basis_points",
            DomainError::InvalidDate => "shared.invalid_date",
            DomainError::InvalidLength => "shared.invalid_length",
            DomainError::InvalidHex => "shared.invalid_hex",
            DomainError::UnknownVariant => "shared.unknown_variant",
            DomainError::InvalidValue => "shared.invalid_value",
            DomainError::Money(e) => e.code(),
        }
    }
}
