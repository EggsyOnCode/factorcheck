//! Factor-book export adapter (FR-SRC-09, FR-SRC-10; D-05, D-49.21; provisional D-s1-l1d-3 to D-s1-l1d-5).
//! Formats: `docs/wire/factor-book.md` (CSV book, CSV receivables, JSON with `rows` and `receivables`).
//! No business rules; ambiguous or rejected fields are adapter errors, never guesses.

use factorcheck_domain::shared::{
    CustomerId, CustomerKind, Date, EvidenceMethod, HexBytes, Instant, InvoiceKey, Money, ProofRef,
    PurchaseId, SourceId, SourceType,
};
use factorcheck_ports::error::SourceError;
use factorcheck_ports::source::{
    CanonicalFact, EvidenceDraft, FactorBookRow, FetchScope, ReceivablesFact, SourceAdapter,
    SourceRecord,
};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

const BOOK_BANNER: &str = "# factorcheck-factor-book schema_version=";
const RECEIVABLES_BANNER: &str = "# factorcheck-receivables schema_version=";
const BOOK_COLUMNS: [&str; 6] = [
    "purchase_id",
    "invoice_key_ref",
    "face_minor",
    "outstanding_minor",
    "receipt_date",
    "receipt_minor",
];
const RECEIVABLES_COLUMNS: [&str; 5] = [
    "customer_id",
    "period_start",
    "period_end",
    "opening_minor",
    "closing_minor",
];

fn rejected(field: &str) -> SourceError {
    SourceError::RejectedField {
        field: field.to_string(),
    }
}

fn check_version(digits: &str) -> Result<(), SourceError> {
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SourceError::Malformed);
    }
    match digits.parse::<u64>() {
        Ok(1) => Ok(()),
        Ok(_) => Err(SourceError::UnsupportedSchemaVersion),
        Err(_) => Err(SourceError::Malformed),
    }
}

fn check_header(line: &str, columns: &[&str]) -> Result<(), SourceError> {
    let names: Vec<&str> = line.split(',').collect();
    if names.iter().any(|n| n.is_empty()) {
        return Err(SourceError::Malformed);
    }
    if let Some(unknown) = names.iter().find(|n| !columns.contains(n)) {
        return Err(rejected(unknown));
    }
    if names == columns {
        Ok(())
    } else {
        Err(SourceError::Malformed)
    }
}

fn parse_amount(cell: &str, field: &str) -> Result<Money, SourceError> {
    let (negative, digits) = match cell.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, cell),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SourceError::Malformed);
    }
    if negative {
        return Err(rejected(field));
    }
    let minor = digits.parse::<i128>().map_err(|_| SourceError::Malformed)?;
    Money::usd(minor).map_err(|_| SourceError::Malformed)
}

fn parse_date(cell: &str) -> Result<Date, SourceError> {
    Date::parse_iso(cell).map_err(|_| SourceError::Malformed)
}

fn parse_purchase_id(cell: &str) -> Result<PurchaseId, SourceError> {
    if cell.len() != 32 {
        return Err(SourceError::Malformed);
    }
    PurchaseId::from_hex(cell).map_err(|_| SourceError::Malformed)
}

fn parse_invoice_key(cell: &str) -> Result<InvoiceKey, SourceError> {
    if cell.len() != 64 {
        return Err(SourceError::Malformed);
    }
    InvoiceKey::from_hex(cell).map_err(|_| SourceError::Malformed)
}

fn parse_customer(cell: &str) -> Result<CustomerId, SourceError> {
    let kind = match cell.as_bytes().first() {
        Some(b'E') => CustomerKind::Ein,
        Some(b'D') => CustomerKind::Duns,
        _ => return Err(SourceError::Malformed),
    };
    CustomerId::new(kind, &cell[1..]).map_err(|_| SourceError::Malformed)
}

/// Receipt pair: both present or both empty; half-filled names the empty one (FR-SRC-10).
fn parse_receipt(
    date: Option<&str>,
    minor: Option<&str>,
) -> Result<(Option<Date>, Option<Money>), SourceError> {
    match (date, minor) {
        (None, None) => Ok((None, None)),
        (Some(d), Some(m)) => {
            let d = parse_date(d)?;
            let m = parse_amount(m, "receipt_minor")?;
            Ok((Some(d), Some(m)))
        }
        (Some(_), None) => Err(rejected("receipt_minor")),
        (None, Some(_)) => Err(rejected("receipt_date")),
    }
}

fn non_empty(cell: &str) -> Option<&str> {
    if cell.is_empty() {
        None
    } else {
        Some(cell)
    }
}

fn record(
    source_id: &SourceId,
    captured_at: Instant,
    fact: CanonicalFact,
    raw: Vec<u8>,
) -> SourceRecord {
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    SourceRecord {
        fact,
        evidence: EvidenceDraft {
            source_id: source_id.clone(),
            source_type: SourceType::FactorBook,
            method: EvidenceMethod::Unverified,
            captured_at,
            proof_ref: ProofRef::from_bytes(digest),
            paid_status_reported: false,
        },
        raw: HexBytes::new(raw),
    }
}

fn book_row(
    pid: &str,
    key: &str,
    face: &str,
    outstanding: &str,
    receipt_date: Option<&str>,
    receipt_minor: Option<&str>,
) -> Result<CanonicalFact, SourceError> {
    let purchase_id = parse_purchase_id(pid)?;
    let invoice_key_ref = parse_invoice_key(key)?;
    let face = parse_amount(face, "face_minor")?;
    let outstanding = parse_amount(outstanding, "outstanding_minor")?;
    let (receipt_date, receipt_amount) = parse_receipt(receipt_date, receipt_minor)?;
    Ok(CanonicalFact::FactorBookRow(FactorBookRow {
        purchase_id,
        invoice_key_ref,
        face,
        outstanding,
        receipt_date,
        receipt_amount,
    }))
}

fn receivables_row(
    customer: &str,
    start: &str,
    end: &str,
    opening: &str,
    closing: &str,
) -> Result<CanonicalFact, SourceError> {
    let customer = parse_customer(customer)?;
    let period_start = parse_date(start)?;
    let period_end = parse_date(end)?;
    let opening = parse_amount(opening, "opening_minor")?;
    let closing = parse_amount(closing, "closing_minor")?;
    if period_end.days() < period_start.days() {
        return Err(rejected("period_end"));
    }
    Ok(CanonicalFact::Receivables(ReceivablesFact {
        customer,
        period_start,
        period_end,
        opening,
        closing,
    }))
}

/// Data lines of a CSV export after banner and header checks.
fn csv_lines<'a>(
    bytes: &'a [u8],
    banner: &str,
    columns: &[&str],
) -> Result<Vec<&'a str>, SourceError> {
    let text = std::str::from_utf8(bytes).map_err(|_| SourceError::Malformed)?;
    let mut lines: Vec<&str> = text.split('\n').collect();
    if lines.last() == Some(&"") {
        lines.pop();
    }
    let mut it = lines.into_iter();
    let first = it.next().ok_or(SourceError::Malformed)?;
    check_version(first.strip_prefix(banner).ok_or(SourceError::Malformed)?)?;
    check_header(it.next().ok_or(SourceError::Malformed)?, columns)?;
    Ok(it.collect())
}

/// Parses the factor-book CSV (rows table) into `FactorBookRow` records in file order (FR-SRC-09).
pub fn parse_factor_book_csv(
    source_id: &SourceId,
    captured_at: Instant,
    bytes: &[u8],
) -> Result<Vec<SourceRecord>, SourceError> {
    csv_lines(bytes, BOOK_BANNER, &BOOK_COLUMNS)?
        .into_iter()
        .map(|line| {
            let cells: Vec<&str> = line.split(',').collect();
            let [pid, key, face, out, rd, rm] = cells[..] else {
                return Err(SourceError::Malformed);
            };
            let fact = book_row(pid, key, face, out, non_empty(rd), non_empty(rm))?;
            Ok(record(
                source_id,
                captured_at,
                fact,
                line.as_bytes().to_vec(),
            ))
        })
        .collect()
}

/// Parses the receivables CSV (D-49.21) into `Receivables` records in file order (FR-SRC-09).
pub fn parse_receivables_csv(
    source_id: &SourceId,
    captured_at: Instant,
    bytes: &[u8],
) -> Result<Vec<SourceRecord>, SourceError> {
    csv_lines(bytes, RECEIVABLES_BANNER, &RECEIVABLES_COLUMNS)?
        .into_iter()
        .map(|line| {
            let cells: Vec<&str> = line.split(',').collect();
            let [customer, start, end, opening, closing] = cells[..] else {
                return Err(SourceError::Malformed);
            };
            let fact = receivables_row(customer, start, end, opening, closing)?;
            Ok(record(
                source_id,
                captured_at,
                fact,
                line.as_bytes().to_vec(),
            ))
        })
        .collect()
}

fn reject_unknown_keys(obj: &Map<String, Value>, allowed: &[&str]) -> Result<(), SourceError> {
    match obj.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(k) => Err(rejected(k)),
        None => Ok(()),
    }
}

fn json_str<'a>(obj: &'a Map<String, Value>, key: &str) -> Result<&'a str, SourceError> {
    obj.get(key)
        .and_then(Value::as_str)
        .ok_or(SourceError::Malformed)
}

fn json_opt_str<'a>(
    obj: &'a Map<String, Value>,
    key: &str,
) -> Result<Option<&'a str>, SourceError> {
    obj.get(key)
        .map(|v| v.as_str().ok_or(SourceError::Malformed))
        .transpose()
}

fn json_objects<'a>(
    list: &'a Value,
    allowed: &[&str],
) -> Result<Vec<&'a Map<String, Value>>, SourceError> {
    let items = list.as_array().ok_or(SourceError::Malformed)?;
    items
        .iter()
        .map(|item| {
            let obj = item.as_object().ok_or(SourceError::Malformed)?;
            reject_unknown_keys(obj, allowed)?;
            Ok(obj)
        })
        .collect()
}

fn json_raw(obj: &Map<String, Value>) -> Result<Vec<u8>, SourceError> {
    serde_json::to_vec(obj).map_err(|_| SourceError::Malformed)
}

/// Parses the JSON export: `rows`, then the optional `receivables` array (FR-SRC-09, D-49.21).
pub fn parse_factor_book_json(
    source_id: &SourceId,
    captured_at: Instant,
    bytes: &[u8],
) -> Result<Vec<SourceRecord>, SourceError> {
    let text = std::str::from_utf8(bytes).map_err(|_| SourceError::Malformed)?;
    let doc: Value = serde_json::from_str(text).map_err(|_| SourceError::Malformed)?;
    let top = doc.as_object().ok_or(SourceError::Malformed)?;
    let version = top.get("schema_version").ok_or(SourceError::Malformed)?;
    match (version.as_u64(), version.as_i64()) {
        (Some(1), _) => {}
        (Some(_), _) | (_, Some(_)) => return Err(SourceError::UnsupportedSchemaVersion),
        _ => return Err(SourceError::Malformed),
    }
    reject_unknown_keys(top, &["schema_version", "rows", "receivables"])?;
    let rows = json_objects(
        top.get("rows").ok_or(SourceError::Malformed)?,
        &BOOK_COLUMNS,
    )?;
    let receivables = top
        .get("receivables")
        .map(|v| json_objects(v, &RECEIVABLES_COLUMNS))
        .transpose()?
        .unwrap_or_default();
    let mut out = Vec::with_capacity(rows.len() + receivables.len());
    for obj in rows {
        let fact = book_row(
            json_str(obj, "purchase_id")?,
            json_str(obj, "invoice_key_ref")?,
            json_str(obj, "face_minor")?,
            json_str(obj, "outstanding_minor")?,
            json_opt_str(obj, "receipt_date")?,
            json_opt_str(obj, "receipt_minor")?,
        )?;
        out.push(record(source_id, captured_at, fact, json_raw(obj)?));
    }
    for obj in receivables {
        let fact = receivables_row(
            json_str(obj, "customer_id")?,
            json_str(obj, "period_start")?,
            json_str(obj, "period_end")?,
            json_str(obj, "opening_minor")?,
            json_str(obj, "closing_minor")?,
        )?;
        out.push(record(source_id, captured_at, fact, json_raw(obj)?));
    }
    Ok(out)
}

#[derive(Debug, Clone)]
enum Export {
    Csv {
        book: Vec<u8>,
        receivables: Option<Vec<u8>>,
    },
    Json(Vec<u8>),
}

/// Factor-book source adapter over one export held in memory (D-s1-l1d-3).
#[derive(Debug, Clone)]
pub struct FactorBookAdapter {
    source_id: SourceId,
    captured_at: Instant,
    export: Export,
}

impl FactorBookAdapter {
    /// CSV export: the book file and the optional receivables file.
    pub fn from_csv(
        source_id: SourceId,
        captured_at: Instant,
        book: Vec<u8>,
        receivables: Option<Vec<u8>>,
    ) -> FactorBookAdapter {
        FactorBookAdapter {
            source_id,
            captured_at,
            export: Export::Csv { book, receivables },
        }
    }

    /// JSON export document.
    pub fn from_json(source_id: SourceId, captured_at: Instant, doc: Vec<u8>) -> FactorBookAdapter {
        FactorBookAdapter {
            source_id,
            captured_at,
            export: Export::Json(doc),
        }
    }
}

impl SourceAdapter for FactorBookAdapter {
    /// A factor-book export has no per-customer fetch: the scope filters are ignored.
    fn fetch(&self, _scope: &FetchScope) -> Result<Vec<SourceRecord>, SourceError> {
        match &self.export {
            Export::Csv { book, receivables } => {
                let mut out = parse_factor_book_csv(&self.source_id, self.captured_at, book)?;
                if let Some(rc) = receivables {
                    out.extend(parse_receivables_csv(
                        &self.source_id,
                        self.captured_at,
                        rc,
                    )?);
                }
                Ok(out)
            }
            Export::Json(doc) => parse_factor_book_json(&self.source_id, self.captured_at, doc),
        }
    }

    fn paid_status_reported(&self) -> bool {
        false
    }
}
