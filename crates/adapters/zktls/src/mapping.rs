//! Disclosed field text to canonical facts (FR-SRC-07, D-05; error shapes D-s3-l3b-4).

use factorcheck_domain::shared::{
    ContentHash, Currency, CustomerId, CustomerInvoiceRef, Date, InvoiceStatus, Money, PoNumber,
};
use factorcheck_ports::error::SourceError;
use factorcheck_ports::source::{CanonicalFact, InvoiceFact, StatusFact};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Schema field names of the portal adapter (docs/wire/adapter-yaml.md).
pub const REQUIRED_FIELDS: [&str; 4] =
    ["customer_invoice_ref", "po_no", "approved_amount", "status"];
const OPTIONAL_FIELDS: [&str; 3] = ["paid_amount", "paid_date", "remit_to"];

/// How disclosed field text becomes canonical facts (FR-SRC-07, D-05).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactMapping {
    /// Customer of every produced fact (from the normalization profile).
    pub customer: CustomerId,
    /// Currency of every amount (the portal shows decimal strings only).
    pub currency: Currency,
    /// Schema field name to JSONPath (`customer_invoice_ref`, `po_no`, `approved_amount`, `status`, and
    /// optional `paid_amount`, `paid_date`, `remit_to`).
    pub fields: BTreeMap<String, String>,
    /// Portal status text to invoice status.
    pub status_map: BTreeMap<String, InvoiceStatus>,
}

fn rejected(field: &str) -> SourceError {
    SourceError::RejectedField {
        field: field.to_string(),
    }
}

fn parse_amount(text: &str, field: &str, currency: Currency) -> Result<Money, SourceError> {
    let (whole, frac) = match text.split_once('.') {
        Some((whole, frac)) => (whole, frac),
        None => (text, ""),
    };
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if whole.is_empty()
        || !digits(whole)
        || !digits(frac)
        || (text.contains('.') && frac.is_empty())
    {
        return Err(rejected(field));
    }
    if frac.len() > 2 {
        return Err(SourceError::TooManyDecimals {
            field: field.to_string(),
        });
    }
    let mut minor: i128 = 0;
    for b in whole.bytes() {
        minor = minor
            .checked_mul(10)
            .and_then(|m| m.checked_add(i128::from(b - b'0')))
            .ok_or_else(|| rejected(field))?;
    }
    let mut cents: i128 = 0;
    for b in frac.bytes().chain(std::iter::repeat(b'0')).take(2) {
        cents = cents * 10 + i128::from(b - b'0');
    }
    let minor = minor
        .checked_mul(100)
        .and_then(|m| m.checked_add(cents))
        .ok_or_else(|| rejected(field))?;
    Money::new(minor, currency).map_err(|_| rejected(field))
}

fn parse_date(text: &str, field: &str) -> Result<Date, SourceError> {
    let b = text.as_bytes();
    let well_formed = b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit());
    if !well_formed {
        return Err(rejected(field));
    }
    let number = |range: std::ops::Range<usize>| text[range].parse::<u32>().ok();
    let (Some(year), Some(month), Some(day)) = (number(0..4), number(5..7), number(8..10)) else {
        return Err(rejected(field));
    };
    let year = i32::try_from(year).map_err(|_| rejected(field))?;
    let month = u8::try_from(month).map_err(|_| rejected(field))?;
    let day = u8::try_from(day).map_err(|_| rejected(field))?;
    Date::from_ymd(year, month, day).map_err(|_| rejected(field))
}

impl FactMapping {
    /// Facts of one page: `[Invoice, Status]` in that order. `disclosed` maps schema field name to the
    /// disclosed text. See the tests for the error cases (D-s3-l3b-4).
    pub fn facts(
        &self,
        disclosed: &BTreeMap<String, String>,
    ) -> Result<Vec<CanonicalFact>, SourceError> {
        for name in disclosed.keys() {
            if !REQUIRED_FIELDS.contains(&name.as_str())
                && !OPTIONAL_FIELDS.contains(&name.as_str())
            {
                return Err(rejected(name));
            }
        }
        let required = |name: &str| disclosed.get(name).ok_or(SourceError::Malformed);
        let reference = required("customer_invoice_ref")?;
        let po = required("po_no")?;
        let approved = required("approved_amount")?;
        let status = required("status")?;

        let customer_invoice_ref =
            CustomerInvoiceRef::new(reference).map_err(|_| rejected("customer_invoice_ref"))?;
        let po_no = PoNumber::new(po).map_err(|_| rejected("po_no"))?;
        let approved_amount = parse_amount(approved, "approved_amount", self.currency)?;
        let status = *self
            .status_map
            .get(status)
            .ok_or(SourceError::UnmappedStatus)?;
        let paid_amount = disclosed
            .get("paid_amount")
            .map(|t| parse_amount(t, "paid_amount", self.currency))
            .transpose()?;
        let paid_date = disclosed
            .get("paid_date")
            .map(|t| parse_date(t, "paid_date"))
            .transpose()?;
        let remit_to_hash = disclosed
            .get("remit_to")
            .map(|t| ContentHash::from_bytes(Sha256::digest(t.as_bytes()).into()));

        Ok(vec![
            CanonicalFact::Invoice(InvoiceFact {
                customer: self.customer,
                customer_invoice_ref: customer_invoice_ref.clone(),
                po_no: po_no.clone(),
                original_amount: None,
                approved_amount: Some(approved_amount),
                invoice_date: None,
                due_date: None,
            }),
            CanonicalFact::Status(StatusFact {
                customer: self.customer,
                customer_invoice_ref,
                po_no,
                status,
                paid_amount,
                paid_date,
                remit_to_hash,
            }),
        ])
    }
}
