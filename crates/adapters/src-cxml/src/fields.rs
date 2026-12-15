//! Field-level parsing shared by the cXML adapter: amounts, dates, cardinality (FR-SRC-03, D-05).
//! No business rules: only syntax and the USD-only, at-most-2-decimals contract of the canonical records.

use crate::xml::Node;
use factorcheck_domain::shared::{Date, Money};
use factorcheck_ports::error::SourceError;

fn rejected(field: &str) -> SourceError {
    SourceError::RejectedField {
        field: field.to_string(),
    }
}

/// Exactly one candidate; none is `Malformed`, more than one is `AmbiguousField{field}`.
pub(crate) fn one<'a>(
    mut candidates: impl Iterator<Item = &'a Node>,
    field: &str,
) -> Result<&'a Node, SourceError> {
    let first = candidates.next().ok_or(SourceError::Malformed)?;
    if candidates.next().is_some() {
        return Err(SourceError::AmbiguousField {
            field: field.to_string(),
        });
    }
    Ok(first)
}

/// At most one candidate; more than one is `AmbiguousField{field}`.
pub(crate) fn at_most_one<'a>(
    mut candidates: impl Iterator<Item = &'a Node>,
    field: &str,
) -> Result<Option<&'a Node>, SourceError> {
    let first = candidates.next();
    if candidates.next().is_some() {
        return Err(SourceError::AmbiguousField {
            field: field.to_string(),
        });
    }
    Ok(first)
}

/// Exactly one structural element; none or several is `Malformed`.
pub(crate) fn unique<'a>(
    mut candidates: impl Iterator<Item = &'a Node>,
) -> Result<&'a Node, SourceError> {
    let first = candidates.next().ok_or(SourceError::Malformed)?;
    if candidates.next().is_some() {
        return Err(SourceError::Malformed);
    }
    Ok(first)
}

/// Date part (`YYYY-MM-DD`) of a date or timestamp, as written: no timezone conversion.
pub(crate) fn date(text: &str, field: &str) -> Result<Date, SourceError> {
    let day = text.split('T').next().unwrap_or_default();
    Date::parse_iso(day).map_err(|_| rejected(field))
}

/// USD amount in minor units from a decimal string: digits, optionally `.` and 1 or 2 digits. More than two
/// decimals is `TooManyDecimals`; sign, comma, exponent, empty or half-written forms are `RejectedField`.
pub(crate) fn amount(text: &str, field: &str) -> Result<Money, SourceError> {
    let (whole, frac) = text.split_once('.').unwrap_or((text, ""));
    let has_point = text.contains('.');
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if whole.is_empty() || !digits(whole) || !digits(frac) || (has_point && frac.is_empty()) {
        return Err(rejected(field));
    }
    if frac.len() > 2 {
        return Err(SourceError::TooManyDecimals {
            field: field.to_string(),
        });
    }
    let fold = |s: &str, init: i128| {
        s.bytes().try_fold(init, |acc, b| {
            acc.checked_mul(10)?.checked_add(i128::from(b - b'0'))
        })
    };
    let minor = fold(whole, 0)
        .and_then(|w| w.checked_mul(100))
        .and_then(|w| {
            let scaled = fold(frac, 0)?;
            let scaled = if frac.len() == 1 { scaled * 10 } else { scaled };
            w.checked_add(scaled)
        })
        .ok_or_else(|| rejected(field))?;
    Money::usd(minor).map_err(|_| rejected(field))
}

/// The `Money` element: `currency` attribute must be `USD` (field `currency`), text is the amount.
pub(crate) fn money(el: &Node, field: &str) -> Result<Money, SourceError> {
    let currency = el.attr("currency").ok_or(SourceError::Malformed)?;
    if currency != "USD" {
        return Err(rejected("currency"));
    }
    amount(&el.text, field)
}
