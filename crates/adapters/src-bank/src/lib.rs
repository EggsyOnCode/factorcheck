//! Mock bank export adapter (FR-SRC-08, FR-SRC-10; D-05; provisional D-s1-l1d-1 to D-s1-l1d-3).
//! Format: `docs/wire/bank.md`. No business rules; ambiguous or rejected fields are adapter errors.

use factorcheck_domain::shared::{
    ContentHash, Date, EvidenceMethod, HexBytes, Instant, Money, ProofRef, SourceId, SourceType,
};
use factorcheck_ports::error::SourceError;
use factorcheck_ports::source::{
    BankFlow, CanonicalFact, EvidenceDraft, FetchScope, FlowDirection, SourceAdapter, SourceRecord,
};
use sha2::{Digest, Sha256};

const BANNER_PREFIX: &str = "# factorcheck-bank schema_version=";
const COLUMNS: [&str; 5] = [
    "date",
    "amount_minor",
    "direction",
    "counterparty_hash",
    "reference",
];

fn rejected(field: &str) -> SourceError {
    SourceError::RejectedField {
        field: field.to_string(),
    }
}

fn check_banner(line: &str) -> Result<(), SourceError> {
    let digits = line
        .strip_prefix(BANNER_PREFIX)
        .ok_or(SourceError::Malformed)?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SourceError::Malformed);
    }
    match digits.parse::<u64>() {
        Ok(1) => Ok(()),
        Ok(_) => Err(SourceError::UnsupportedSchemaVersion),
        Err(_) => Err(SourceError::Malformed),
    }
}

fn check_header(line: &str) -> Result<(), SourceError> {
    let names: Vec<&str> = line.split(',').collect();
    if names.iter().any(|n| n.is_empty()) {
        return Err(SourceError::Malformed);
    }
    if let Some(unknown) = names.iter().find(|n| !COLUMNS.contains(n)) {
        return Err(rejected(unknown));
    }
    if names == COLUMNS {
        Ok(())
    } else {
        Err(SourceError::Malformed)
    }
}

fn parse_amount(cell: &str) -> Result<Money, SourceError> {
    let (negative, digits) = match cell.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, cell),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SourceError::Malformed);
    }
    if negative {
        return Err(rejected("amount_minor"));
    }
    let minor = digits.parse::<i128>().map_err(|_| SourceError::Malformed)?;
    Money::usd(minor).map_err(|_| SourceError::Malformed)
}

fn parse_row(
    source_id: &SourceId,
    captured_at: Instant,
    line: &str,
) -> Result<SourceRecord, SourceError> {
    let cells: Vec<&str> = line.split(',').collect();
    let [date, amount, direction, hash, _reference] = cells[..] else {
        return Err(SourceError::Malformed);
    };
    let date = Date::parse_iso(date).map_err(|_| SourceError::Malformed)?;
    let amount = parse_amount(amount)?;
    let direction = match direction {
        "in" => FlowDirection::Inflow,
        "out" => FlowDirection::Outflow,
        _ => return Err(rejected("direction")),
    };
    if hash.len() != 64 {
        return Err(SourceError::Malformed);
    }
    let counterparty_hash = ContentHash::from_hex(hash).map_err(|_| SourceError::Malformed)?;
    let raw = line.as_bytes().to_vec();
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    Ok(SourceRecord {
        fact: CanonicalFact::BankFlow(BankFlow {
            date,
            amount,
            direction,
            counterparty_hash,
        }),
        evidence: EvidenceDraft {
            source_id: source_id.clone(),
            source_type: SourceType::Bank,
            method: EvidenceMethod::Unverified,
            captured_at,
            proof_ref: ProofRef::from_bytes(digest),
            paid_status_reported: false,
        },
        raw: HexBytes::new(raw),
    })
}

/// Parses a mock bank CSV export into one `BankFlow` record per row, in file order (FR-SRC-08). Any bad
/// row fails the whole export (FR-SRC-10).
pub fn parse_bank_csv(
    source_id: &SourceId,
    captured_at: Instant,
    export: &[u8],
) -> Result<Vec<SourceRecord>, SourceError> {
    let text = std::str::from_utf8(export).map_err(|_| SourceError::Malformed)?;
    let mut lines: Vec<&str> = text.split('\n').collect();
    if lines.last() == Some(&"") {
        lines.pop();
    }
    let mut it = lines.into_iter();
    check_banner(it.next().ok_or(SourceError::Malformed)?)?;
    check_header(it.next().ok_or(SourceError::Malformed)?)?;
    it.map(|line| parse_row(source_id, captured_at, line))
        .collect()
}

/// Bank source adapter over one export held in memory (D-s1-l1d-3).
#[derive(Debug, Clone)]
pub struct BankAdapter {
    source_id: SourceId,
    captured_at: Instant,
    export: Vec<u8>,
}

impl BankAdapter {
    /// Adapter for `export`, stamped with `captured_at`.
    pub fn new(source_id: SourceId, captured_at: Instant, export: Vec<u8>) -> BankAdapter {
        BankAdapter {
            source_id,
            captured_at,
            export,
        }
    }
}

impl SourceAdapter for BankAdapter {
    /// A bank export has no customer or invoice reference: the scope filters are ignored.
    fn fetch(&self, _scope: &FetchScope) -> Result<Vec<SourceRecord>, SourceError> {
        parse_bank_csv(&self.source_id, self.captured_at, &self.export)
    }

    fn paid_status_reported(&self) -> bool {
        false
    }
}
