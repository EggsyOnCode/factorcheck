//! Scenario YAML loader over the frozen schema `testdata/scenarios/schema.md` (FR-SCN-02, D-13).
//!
//! Loading is two steps: serde reads the document into raw DTOs with `deny_unknown_fields` (unknown keys, missing
//! keys and wrong YAML types fail here), then a semantic pass validates patterns, enums, handles and ordering
//! and produces the typed model the runner replays.

use factorcheck_domain::financing::CloseReason;
use factorcheck_domain::shared::{Date, Instant};
use serde::de::{self, Visitor};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// What is wrong with a scenario file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScenarioErrorKind {
    /// Not parseable YAML, or a value of the wrong YAML type (for example a float for a minor-unit amount).
    Syntax,
    /// A key the schema does not define (unknown keys fail at load, schema.md section 1).
    UnknownKey,
    /// A required key is absent.
    MissingKey,
    /// A value outside its schema domain (pattern, enum, range, version, duplicate handle).
    InvalidValue,
    /// A timeline entry or expectation names an invoice, factor, customer, offer or actor that is not defined.
    UnknownHandle,
    /// Timeline `at` values decrease (entries are applied in file order and `at` is non-decreasing).
    OutOfOrder,
}

/// Load error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScenarioError {
    pub kind: ScenarioErrorKind,
    pub message: String,
}

impl std::fmt::Display for ScenarioError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.message)
    }
}

impl std::error::Error for ScenarioError {}

fn err(kind: ScenarioErrorKind, message: impl Into<String>) -> ScenarioError {
    ScenarioError {
        kind,
        message: message.into(),
    }
}

fn invalid(message: impl Into<String>) -> ScenarioError {
    err(ScenarioErrorKind::InvalidValue, message)
}

fn unknown(what: &str, handle: &str) -> ScenarioError {
    err(
        ScenarioErrorKind::UnknownHandle,
        format!("{what} `{handle}` is not defined"),
    )
}

fn missing(what: &str) -> ScenarioError {
    err(ScenarioErrorKind::MissingKey, format!("missing {what}"))
}

// ---- raw DTOs (the D-13 document) -------------------------------------------------------------------------

/// A minor-unit amount as written: only a YAML string is accepted, so a float or an integer is a syntax error.
#[derive(Debug, Clone)]
struct Amt(String);

impl<'de> Deserialize<'de> for Amt {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Amt, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Amt;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a decimal string of minor units")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Amt, E> {
                Ok(Amt(v.to_string()))
            }
        }
        deserializer.deserialize_any(V)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawScenario {
    schema_version: i64,
    id: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    description: Option<String>,
    customers: Vec<RawCustomer>,
    #[serde(default)]
    normalization_profiles: Vec<RawProfile>,
    program: RawProgram,
    factors: Vec<RawFactor>,
    invoices: Vec<RawInvoice>,
    #[serde(default)]
    supplier_behavior: Vec<RawBehavior>,
    timeline: Vec<RawEntry>,
    #[serde(default)]
    expect: Option<RawScenarioExpect>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCustomer {
    handle: String,
    customer_id: String,
    profile: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfile {
    customer_id: String,
    version: i64,
    transforms: Vec<RawTransform>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTransform {
    op: String,
    #[serde(default)]
    args: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProgram {
    key_epoch: i64,
    terms: RawTerms,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTerms {
    eligible_statuses: Vec<String>,
    min_grade: String,
    advance_rate_bp: i64,
    #[serde(default)]
    concentration_limit_bp: Option<i64>,
    #[serde(default)]
    remittance_window_business_days: Option<i64>,
    #[serde(default)]
    evidence_freshness_secs: Option<i64>,
    #[serde(default)]
    roll_forward_tolerance_minor: Option<Amt>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFactor {
    handle: String,
    #[serde(default)]
    label: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInvoice {
    handle: String,
    customer: String,
    customer_ref: String,
    po_no: String,
    supplier_number: String,
    original_minor: Amt,
    approved_minor: Amt,
    status: String,
    #[serde(default)]
    paid_minor: Option<Amt>,
    #[serde(default)]
    paid_date: Option<String>,
    #[serde(default)]
    route: Option<String>,
    #[serde(default)]
    tls: Option<String>,
    #[serde(default)]
    paid_status_reported: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBehavior {
    kind: String,
    #[serde(default)]
    invoice: Option<String>,
    #[serde(default)]
    claimed_minor: Option<Amt>,
    #[serde(default)]
    handle: Option<String>,
    #[serde(default)]
    customer: Option<String>,
    #[serde(default)]
    customer_ref: Option<String>,
    #[serde(default)]
    po_no: Option<String>,
    #[serde(default)]
    factors: Option<Vec<String>>,
    #[serde(default)]
    factor: Option<String>,
    #[serde(default)]
    supplier_number: Option<String>,
    #[serde(default)]
    credit_minor: Option<Amt>,
    #[serde(default)]
    guesses: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    at: String,
    actor: String,
    action: String,
    args: RawArgs,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    expect: Option<RawEntryExpect>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawArgs {
    #[serde(default)]
    invoice: Option<String>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    factor: Option<String>,
    #[serde(default)]
    face_minor: Option<Amt>,
    #[serde(default)]
    advance_minor: Option<Amt>,
    #[serde(default)]
    offer: Option<String>,
    #[serde(default)]
    amount_minor: Option<Amt>,
    #[serde(default)]
    date: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    event: Option<String>,
    #[serde(default)]
    period: Option<RawPeriod>,
    #[serde(default)]
    operator: Option<i64>,
    #[serde(default)]
    fault: Option<String>,
    #[serde(default)]
    guesses: Option<i64>,
    #[serde(default)]
    tls: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPeriod {
    start: String,
    end: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntryExpect {
    #[serde(default)]
    ok: Option<bool>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawScenarioExpect {
    #[serde(default)]
    tree_size_unchanged_after: Vec<String>,
    #[serde(default)]
    alerts: Vec<RawAlertExpect>,
    #[serde(default)]
    purchase_states: BTreeMap<String, String>,
    #[serde(default)]
    detection: Vec<RawDetectionExpect>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAlertExpect {
    kind: String,
    recipient: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDetectionExpect {
    fraud: String,
    point: String,
}

// ---- the validated model ----------------------------------------------------------------------------------

/// Transport of an invoice on the customer side (schema.md `route`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Route {
    Portal,
    Cxml,
    Ubl,
}

/// Source of an `ingest` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Source {
    Portal,
    Cxml,
    Ubl,
    Bank,
    FactorBook,
    Supplier,
}

/// Customer-side event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CustomerEvent {
    Approve,
    Schedule,
    Pay,
    PartialPay,
    Credit,
    Reject,
}

#[derive(Debug, Clone)]
pub(crate) struct CustomerDef {
    pub handle: String,
    pub digits: String,
    pub kind_is_ein: bool,
    pub version: u32,
}

#[derive(Debug, Clone)]
pub(crate) struct ProfileDef {
    pub digits: String,
    pub kind_is_ein: bool,
    pub version: u32,
    pub transforms: Vec<(String, Vec<String>)>,
}

#[derive(Debug, Clone)]
pub(crate) struct TermsDef {
    pub eligible: Vec<String>,
    pub min_grade: String,
    pub advance_rate_bp: u16,
    pub concentration_limit_bp: Option<u16>,
    pub remittance_window_business_days: Option<u32>,
    pub evidence_freshness_secs: Option<u64>,
    pub roll_forward_tolerance: i128,
}

#[derive(Debug, Clone)]
pub(crate) struct FactorDef {
    pub handle: String,
}

#[derive(Debug, Clone)]
pub(crate) struct InvoiceDef {
    pub handle: String,
    pub customer: String,
    pub customer_ref: String,
    pub po_no: String,
    pub original: i128,
    pub approved: i128,
    pub status: String,
    pub paid: Option<i128>,
    pub paid_date: Option<Date>,
    pub paid_status_reported: bool,
    /// The portal serves TLS 1.3 only (`tls: "1.3"`); false for TLS 1.2 and for non-portal routes.
    pub tls13: bool,
    /// False for an invoice only the supplier talks about (fabricate, F1): the customer has no record of it.
    pub in_truth: bool,
    /// Transport on the customer side: a `cxml` invoice is proved over the cXML network (D-s4-l4cxml-10).
    pub route: Route,
}

#[derive(Debug, Clone)]
pub(crate) enum Behavior {
    Inflate { invoice: String, claimed: i128 },
    Fabricate { handle: String },
    DoubleSale { invoice: String },
    Renumber { invoice: String },
    Dilute { invoice: String },
    Divert { invoice: String },
    RepayFromNewMoney { invoice: String },
    Enumerate,
}

#[derive(Debug, Clone)]
pub(crate) enum Action {
    Ingest {
        invoice: String,
        source: Source,
    },
    SubmitOffer {
        invoice: String,
        factor: String,
        face: i128,
        advance: i128,
    },
    Register {
        offer: String,
    },
    RecordReceipt {
        offer: String,
        amount: i128,
        date: Date,
    },
    CloseOffer {
        offer: String,
        reason: CloseReason,
    },
    CustomerEvent {
        invoice: String,
        event: CustomerEvent,
        amount: Option<i128>,
        date: Option<Date>,
    },
    Tick,
    ScheduleRun {
        start: Date,
        end: Date,
    },
    OperatorFault {
        operator: u8,
    },
    Probe {
        factor: String,
        guesses: u64,
    },
    SetPortalTls {
        invoice: String,
        tls13: bool,
    },
}

impl Action {
    /// The schema name of the action.
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Action::Ingest { .. } => "ingest",
            Action::SubmitOffer { .. } => "submit_offer",
            Action::Register { .. } => "register",
            Action::RecordReceipt { .. } => "record_receipt",
            Action::CloseOffer { .. } => "close_purchase",
            Action::CustomerEvent { .. } => "customer_event",
            Action::Tick => "tick",
            Action::ScheduleRun { .. } => "schedule_run",
            Action::OperatorFault { .. } => "operator_fault",
            Action::Probe { .. } => "probe",
            Action::SetPortalTls { .. } => "set_portal_tls",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum EntryExpect {
    Ok,
    Error(String),
}

#[derive(Debug, Clone)]
pub(crate) struct Entry {
    pub at: Instant,
    pub action: Action,
    pub id: Option<String>,
    pub expect: Option<EntryExpect>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ScenarioExpect {
    pub tree_size_unchanged_after: Vec<String>,
    pub alerts: Vec<(String, String)>,
    pub purchase_states: BTreeMap<String, String>,
    pub detection: Vec<(String, String)>,
}

/// A loaded, validated scenario (the D-13 DTO).
#[derive(Debug, Clone)]
pub struct Scenario {
    pub(crate) id: String,
    pub(crate) customers: Vec<CustomerDef>,
    pub(crate) profiles: Vec<ProfileDef>,
    pub(crate) key_epoch: u32,
    pub(crate) terms: TermsDef,
    pub(crate) factors: Vec<FactorDef>,
    pub(crate) invoices: Vec<InvoiceDef>,
    pub(crate) behaviors: Vec<Behavior>,
    pub(crate) timeline: Vec<Entry>,
    pub(crate) expect: ScenarioExpect,
}

// ---- semantic helpers -------------------------------------------------------------------------------------

fn is_handle(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn parse_minor(text: &str) -> Result<i128, ScenarioError> {
    let canonical = text == "0"
        || (!text.is_empty() && !text.starts_with('0') && text.bytes().all(|b| b.is_ascii_digit()));
    if !canonical {
        return Err(invalid(format!("amount `{text}` is not a decimal string")));
    }
    text.parse::<i128>()
        .map_err(|_| invalid(format!("amount `{text}` is out of range")))
}

fn amount(value: &Amt) -> Result<i128, ScenarioError> {
    parse_minor(&value.0)
}

fn parse_customer_id(text: &str) -> Result<(bool, String), ScenarioError> {
    let bytes = text.as_bytes();
    let kind = bytes.first().copied();
    if bytes.len() != 10
        || !matches!(kind, Some(b'E' | b'D'))
        || !bytes[1..].iter().all(u8::is_ascii_digit)
    {
        return Err(invalid(format!(
            "customer_id `{text}` is not [ED]nnnnnnnnn"
        )));
    }
    Ok((kind == Some(b'E'), text[1..].to_string()))
}

fn parse_profile(text: &str) -> Result<u32, ScenarioError> {
    let (slug, version) = text
        .split_once('@')
        .ok_or_else(|| invalid(format!("profile `{text}` is not <slug>@<version>")))?;
    let well_formed = is_handle(slug)
        && !version.starts_with('0')
        && !version.is_empty()
        && version.bytes().all(|b| b.is_ascii_digit());
    if !well_formed {
        return Err(invalid(format!("profile `{text}` is not <slug>@<version>")));
    }
    version
        .parse::<u32>()
        .map_err(|_| invalid(format!("profile version in `{text}` is out of range")))
}

fn parse_date(text: &str) -> Result<Date, ScenarioError> {
    let shaped = text.len() == 10
        && text.bytes().enumerate().all(|(i, b)| {
            if i == 4 || i == 7 {
                b == b'-'
            } else {
                b.is_ascii_digit()
            }
        });
    if !shaped {
        return Err(invalid(format!("date `{text}` is not YYYY-MM-DD")));
    }
    Date::parse_iso(text).map_err(|_| invalid(format!("date `{text}` is not a calendar date")))
}

/// `YYYY-MM-DDTHH:MM:SSZ` to an instant.
fn parse_instant(text: &str) -> Result<Instant, ScenarioError> {
    let bad = || invalid(format!("instant `{text}` is not YYYY-MM-DDTHH:MM:SSZ"));
    let bytes = text.as_bytes();
    let shaped = bytes.len() == 20
        && bytes[10] == b'T'
        && bytes[19] == b'Z'
        && bytes[13] == b':'
        && bytes[16] == b':'
        && [11, 12, 14, 15, 17, 18]
            .iter()
            .all(|i| bytes[*i].is_ascii_digit());
    if !shaped {
        return Err(bad());
    }
    let date = parse_date(&text[..10])?;
    let part = |range: std::ops::Range<usize>| text[range].parse::<i64>().map_err(|_| bad());
    let (hour, minute, second) = (part(11..13)?, part(14..16)?, part(17..19)?);
    if hour > 23 || minute > 59 || second > 59 {
        return Err(bad());
    }
    let seconds = i64::from(date.days())
        .checked_mul(86_400)
        .and_then(|d| d.checked_add(hour * 3600 + minute * 60 + second))
        .ok_or_else(bad)?;
    let millis = seconds.checked_mul(1000).ok_or_else(bad)?;
    Ok(Instant::from_millis(millis))
}

fn one_of(what: &str, value: &str, allowed: &[&str]) -> Result<(), ScenarioError> {
    if allowed.contains(&value) {
        Ok(())
    } else {
        Err(invalid(format!(
            "{what} `{value}` is not one of {allowed:?}"
        )))
    }
}

fn length_in(what: &str, value: &str, max: usize) -> Result<(), ScenarioError> {
    let n = value.chars().count();
    if n == 0 || n > max {
        return Err(invalid(format!("{what} must have 1 to {max} characters")));
    }
    Ok(())
}

fn classify(error: &serde_saphyr::Error) -> ScenarioError {
    let message = error.to_string();
    let kind = if message.contains("unknown field") {
        ScenarioErrorKind::UnknownKey
    } else if message.contains("missing field") {
        ScenarioErrorKind::MissingKey
    } else {
        ScenarioErrorKind::Syntax
    };
    err(kind, message)
}

fn route_of(raw: Option<&str>) -> Result<Route, ScenarioError> {
    match raw {
        None | Some("portal") => Ok(Route::Portal),
        Some("cxml") => Ok(Route::Cxml),
        Some("ubl") => Ok(Route::Ubl),
        Some(other) => Err(invalid(format!(
            "route `{other}` is not portal, cxml or ubl"
        ))),
    }
}

/// Handle sets of one scenario, filled while validating in document order.
#[derive(Default)]
struct Handles {
    factors: BTreeSet<String>,
    invoices: BTreeSet<String>,
    customers: BTreeSet<String>,
    offers: BTreeSet<String>,
    all_offers: BTreeSet<String>,
    ids: BTreeSet<String>,
}

impl Handles {
    /// All four kinds share one namespace (schema.md, FR-SCN-02).
    fn define(&mut self, handle: &str) -> Result<(), ScenarioError> {
        if !self.ids.insert(handle.to_string()) {
            return Err(invalid(format!("handle `{handle}` is defined twice")));
        }
        Ok(())
    }
    fn invoice(&self, handle: &str) -> Result<(), ScenarioError> {
        if self.invoices.contains(handle) {
            Ok(())
        } else {
            Err(unknown("invoice", handle))
        }
    }
    fn factor(&self, handle: &str) -> Result<(), ScenarioError> {
        if self.factors.contains(handle) {
            Ok(())
        } else {
            Err(unknown("factor", handle))
        }
    }
    fn customer(&self, handle: &str) -> Result<(), ScenarioError> {
        if self.customers.contains(handle) {
            Ok(())
        } else {
            Err(unknown("customer", handle))
        }
    }
    fn actor(&self, handle: &str) -> Result<(), ScenarioError> {
        let known = handle == "supplier"
            || handle == "system"
            || matches!(handle, "operator-1" | "operator-2" | "operator-3")
            || self.factors.contains(handle)
            || self.customers.contains(handle);
        if known {
            Ok(())
        } else {
            Err(unknown("actor", handle))
        }
    }
}

fn require<'a, T>(value: &'a Option<T>, what: &str) -> Result<&'a T, ScenarioError> {
    value.as_ref().ok_or_else(|| missing(what))
}

fn build_terms(raw: &RawTerms) -> Result<TermsDef, ScenarioError> {
    if raw.eligible_statuses.is_empty() {
        return Err(invalid("eligible_statuses needs at least one status"));
    }
    for status in &raw.eligible_statuses {
        status_name(status)?;
    }
    one_of("min_grade", &raw.min_grade, &["A", "B", "C"])?;
    let bp = |name: &str, value: i64| -> Result<u16, ScenarioError> {
        u16::try_from(value)
            .ok()
            .filter(|v| *v <= 10_000)
            .ok_or_else(|| invalid(format!("{name} must be 0 to 10000")))
    };
    let positive = |name: &str, value: i64| -> Result<u64, ScenarioError> {
        u64::try_from(value)
            .ok()
            .filter(|v| *v >= 1)
            .ok_or_else(|| invalid(format!("{name} must be at least 1")))
    };
    Ok(TermsDef {
        eligible: raw.eligible_statuses.clone(),
        min_grade: raw.min_grade.clone(),
        advance_rate_bp: bp("advance_rate_bp", raw.advance_rate_bp)?,
        concentration_limit_bp: raw
            .concentration_limit_bp
            .map(|v| bp("concentration_limit_bp", v))
            .transpose()?,
        remittance_window_business_days: raw
            .remittance_window_business_days
            .map(|v| {
                positive("remittance_window_business_days", v).and_then(|n| {
                    u32::try_from(n)
                        .map_err(|_| invalid("remittance_window_business_days too large"))
                })
            })
            .transpose()?,
        evidence_freshness_secs: raw
            .evidence_freshness_secs
            .map(|v| positive("evidence_freshness_secs", v))
            .transpose()?,
        roll_forward_tolerance: raw
            .roll_forward_tolerance_minor
            .as_ref()
            .map(amount)
            .transpose()?
            .unwrap_or(0),
    })
}

const STATUSES: [&str; 8] = [
    "unknown",
    "received",
    "approved",
    "scheduled",
    "partially_paid",
    "paid",
    "rejected",
    "credited",
];

fn status_name(value: &str) -> Result<(), ScenarioError> {
    one_of("status", value, &STATUSES)
}

fn build_invoice(raw: &RawInvoice, handles: &Handles) -> Result<InvoiceDef, ScenarioError> {
    handles.customer(&raw.customer)?;
    status_name(&raw.status)?;
    length_in("customer_ref", &raw.customer_ref, 64)?;
    length_in("po_no", &raw.po_no, 64)?;
    length_in("supplier_number", &raw.supplier_number, usize::MAX)?;
    let route = route_of(raw.route.as_deref())?;
    if let Some(tls) = &raw.tls {
        one_of("tls", tls, &["1.2", "1.3"])?;
    }
    if route == Route::Portal && raw.tls.is_none() {
        return Err(missing("tls of a portal invoice"));
    }
    Ok(InvoiceDef {
        handle: raw.handle.clone(),
        customer: raw.customer.clone(),
        customer_ref: raw.customer_ref.clone(),
        po_no: raw.po_no.clone(),
        original: amount(&raw.original_minor)?,
        approved: amount(&raw.approved_minor)?,
        status: raw.status.clone(),
        paid: raw.paid_minor.as_ref().map(amount).transpose()?,
        paid_date: raw.paid_date.as_deref().map(parse_date).transpose()?,
        paid_status_reported: raw.paid_status_reported.unwrap_or(route != Route::Cxml),
        tls13: raw.tls.as_deref() == Some("1.3"),
        in_truth: true,
        route,
    })
}

fn build_behavior(
    raw: &RawBehavior,
    handles: &mut Handles,
    invoices: &mut Vec<InvoiceDef>,
) -> Result<Behavior, ScenarioError> {
    one_of(
        "supplier_behavior kind",
        &raw.kind,
        &[
            "inflate",
            "fabricate",
            "double_sale",
            "renumber",
            "dilute",
            "divert_collections",
            "repay_from_new_money",
            "enumerate",
        ],
    )?;
    match raw.kind.as_str() {
        "inflate" => {
            let invoice = require(&raw.invoice, "inflate.invoice")?;
            let claimed = amount(require(&raw.claimed_minor, "inflate.claimed_minor")?)?;
            handles.invoice(invoice)?;
            Ok(Behavior::Inflate {
                invoice: invoice.clone(),
                claimed,
            })
        }
        "fabricate" => {
            let handle = require(&raw.handle, "fabricate.handle")?;
            let customer = require(&raw.customer, "fabricate.customer")?;
            let customer_ref = require(&raw.customer_ref, "fabricate.customer_ref")?;
            let po_no = require(&raw.po_no, "fabricate.po_no")?;
            let claimed = amount(require(&raw.claimed_minor, "fabricate.claimed_minor")?)?;
            if !is_handle(handle) {
                return Err(invalid(format!("handle `{handle}` is not [a-z0-9-]+")));
            }
            handles.customer(customer)?;
            length_in("customer_ref", customer_ref, 64)?;
            length_in("po_no", po_no, 64)?;
            handles.define(handle)?;
            handles.invoices.insert(handle.clone());
            invoices.push(InvoiceDef {
                handle: handle.clone(),
                customer: customer.clone(),
                customer_ref: customer_ref.clone(),
                po_no: po_no.clone(),
                original: claimed,
                approved: claimed,
                status: "approved".to_string(),
                paid: None,
                paid_date: None,
                paid_status_reported: true,
                tls13: false,
                in_truth: false,
                route: Route::Portal,
            });
            Ok(Behavior::Fabricate {
                handle: handle.clone(),
            })
        }
        "double_sale" => {
            let invoice = require(&raw.invoice, "double_sale.invoice")?;
            let factors = require(&raw.factors, "double_sale.factors")?;
            handles.invoice(invoice)?;
            if factors.len() < 2 {
                return Err(invalid("double_sale needs two or more factors"));
            }
            for factor in factors {
                handles.factor(factor)?;
            }
            Ok(Behavior::DoubleSale {
                invoice: invoice.clone(),
            })
        }
        "renumber" => {
            let invoice = require(&raw.invoice, "renumber.invoice")?;
            let number = require(&raw.supplier_number, "renumber.supplier_number")?;
            handles.invoice(invoice)?;
            length_in("supplier_number", number, usize::MAX)?;
            Ok(Behavior::Renumber {
                invoice: invoice.clone(),
            })
        }
        "dilute" => {
            let invoice = require(&raw.invoice, "dilute.invoice")?;
            amount(require(&raw.credit_minor, "dilute.credit_minor")?)?;
            handles.invoice(invoice)?;
            Ok(Behavior::Dilute {
                invoice: invoice.clone(),
            })
        }
        "divert_collections" => {
            let invoice = require(&raw.invoice, "divert_collections.invoice")?;
            handles.invoice(invoice)?;
            Ok(Behavior::Divert {
                invoice: invoice.clone(),
            })
        }
        "repay_from_new_money" => {
            let invoice = require(&raw.invoice, "repay_from_new_money.invoice")?;
            let factor = require(&raw.factor, "repay_from_new_money.factor")?;
            handles.invoice(invoice)?;
            handles.factor(factor)?;
            Ok(Behavior::RepayFromNewMoney {
                invoice: invoice.clone(),
            })
        }
        _ => {
            let factor = require(&raw.factor, "enumerate.factor")?;
            let guesses = *require(&raw.guesses, "enumerate.guesses")?;
            handles.factor(factor)?;
            if guesses < 0 {
                return Err(invalid("guesses must not be negative"));
            }
            Ok(Behavior::Enumerate)
        }
    }
}

fn build_action(raw: &RawEntry, handles: &Handles) -> Result<Action, ScenarioError> {
    one_of(
        "action",
        &raw.action,
        &[
            "ingest",
            "submit_offer",
            "register",
            "record_receipt",
            "close_purchase",
            "customer_event",
            "tick",
            "schedule_run",
            "operator_fault",
            "probe",
            "set_portal_tls",
        ],
    )?;
    let a = &raw.args;
    let offer = |name: &str| -> Result<String, ScenarioError> {
        let offer = require(&a.offer, &format!("{name}.offer"))?;
        if handles.offers.contains(offer) {
            Ok(offer.clone())
        } else {
            Err(unknown("offer", offer))
        }
    };
    let invoice = |name: &str| -> Result<String, ScenarioError> {
        let invoice = require(&a.invoice, &format!("{name}.invoice"))?;
        handles.invoice(invoice)?;
        Ok(invoice.clone())
    };
    match raw.action.as_str() {
        "ingest" => {
            let invoice = invoice("ingest")?;
            let source = require(&a.source, "ingest.source")?;
            let source = match source.as_str() {
                "portal" => Source::Portal,
                "cxml" => Source::Cxml,
                "ubl" => Source::Ubl,
                "bank" => Source::Bank,
                "factor_book" => Source::FactorBook,
                "supplier" => Source::Supplier,
                other => return Err(invalid(format!("source `{other}` is not a source"))),
            };
            Ok(Action::Ingest { invoice, source })
        }
        "submit_offer" => {
            let invoice = invoice("submit_offer")?;
            let factor = require(&a.factor, "submit_offer.factor")?;
            handles.factor(factor)?;
            Ok(Action::SubmitOffer {
                invoice,
                factor: factor.clone(),
                face: amount(require(&a.face_minor, "submit_offer.face_minor")?)?,
                advance: amount(require(&a.advance_minor, "submit_offer.advance_minor")?)?,
            })
        }
        "register" => Ok(Action::Register {
            offer: offer("register")?,
        }),
        "record_receipt" => Ok(Action::RecordReceipt {
            offer: offer("record_receipt")?,
            amount: amount(require(&a.amount_minor, "record_receipt.amount_minor")?)?,
            date: parse_date(require(&a.date, "record_receipt.date")?)?,
        }),
        "close_purchase" => {
            let reason = require(&a.reason, "close_purchase.reason")?;
            let reason = CloseReason::parse(reason)
                .ok_or_else(|| invalid(format!("reason `{reason}` is not a close reason")))?;
            Ok(Action::CloseOffer {
                offer: offer("close_purchase")?,
                reason,
            })
        }
        "customer_event" => {
            let invoice = invoice("customer_event")?;
            let event = require(&a.event, "customer_event.event")?;
            let event = match event.as_str() {
                "approve" => CustomerEvent::Approve,
                "schedule" => CustomerEvent::Schedule,
                "pay" => CustomerEvent::Pay,
                "partial_pay" => CustomerEvent::PartialPay,
                "credit" => CustomerEvent::Credit,
                "reject" => CustomerEvent::Reject,
                other => return Err(invalid(format!("event `{other}` is not a customer event"))),
            };
            Ok(Action::CustomerEvent {
                invoice,
                event,
                amount: a.amount_minor.as_ref().map(amount).transpose()?,
                date: a.date.as_deref().map(parse_date).transpose()?,
            })
        }
        "tick" => Ok(Action::Tick),
        "schedule_run" => {
            let period = require(&a.period, "schedule_run.period")?;
            Ok(Action::ScheduleRun {
                start: parse_date(&period.start)?,
                end: parse_date(&period.end)?,
            })
        }
        "operator_fault" => {
            let operator = *require(&a.operator, "operator_fault.operator")?;
            if !(1..=3).contains(&operator) {
                return Err(invalid("operator must be 1 to 3"));
            }
            one_of(
                "fault",
                require(&a.fault, "operator_fault.fault")?,
                &["equivocate"],
            )?;
            Ok(Action::OperatorFault {
                operator: u8::try_from(operator).map_err(|_| invalid("operator must be 1 to 3"))?,
            })
        }
        "probe" => {
            let factor = require(&a.factor, "probe.factor")?;
            handles.factor(factor)?;
            let guesses = *require(&a.guesses, "probe.guesses")?;
            Ok(Action::Probe {
                factor: factor.clone(),
                guesses: u64::try_from(guesses)
                    .map_err(|_| invalid("guesses must not be negative"))?,
            })
        }
        _ => {
            let invoice = invoice("set_portal_tls")?;
            let tls = require(&a.tls, "set_portal_tls.tls")?;
            one_of("tls", tls, &["1.2", "1.3"])?;
            Ok(Action::SetPortalTls {
                invoice,
                tls13: tls == "1.3",
            })
        }
    }
}

fn build_entry_expect(raw: &RawEntryExpect) -> Result<EntryExpect, ScenarioError> {
    match (raw.ok, &raw.error) {
        (Some(true), None) => Ok(EntryExpect::Ok),
        (None, Some(code)) => {
            let (head, tail) = code
                .split_once('.')
                .ok_or_else(|| invalid(format!("error code `{code}` is not <area>.<name>")))?;
            let shaped = !head.is_empty()
                && head.bytes().all(|b| b.is_ascii_lowercase())
                && !tail.is_empty()
                && tail
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b == b'_' || b == b'.');
            if !shaped {
                return Err(invalid(format!("error code `{code}` is not <area>.<name>")));
            }
            Ok(EntryExpect::Error(code.clone()))
        }
        _ => Err(invalid("expect needs exactly one of ok: true or error")),
    }
}

impl Scenario {
    /// Parses and validates a scenario document.
    pub fn from_yaml(yaml: &str) -> Result<Scenario, ScenarioError> {
        // The typed pass reports the first schema problem it meets, which can hide a later syntax error, so the
        // whole document is read once untyped first.
        serde_saphyr::from_str::<serde::de::IgnoredAny>(yaml)
            .map_err(|e| err(ScenarioErrorKind::Syntax, e.to_string()))?;
        let raw: RawScenario = serde_saphyr::from_str(yaml).map_err(|e| classify(&e))?;
        Scenario::validate(raw)
    }

    /// Reads a file and calls [`Scenario::from_yaml`].
    pub fn load(path: &Path) -> Result<Scenario, ScenarioError> {
        let text = std::fs::read_to_string(path).map_err(|e| {
            err(
                ScenarioErrorKind::Syntax,
                format!("{}: {e}", path.display()),
            )
        })?;
        Scenario::from_yaml(&text)
    }

    fn validate(raw: RawScenario) -> Result<Scenario, ScenarioError> {
        if raw.schema_version != 1 {
            return Err(invalid("schema_version must be 1"));
        }
        if !is_handle(&raw.id) {
            return Err(invalid(format!("id `{}` is not [a-z0-9-]+", raw.id)));
        }
        let _ = (&raw.title, &raw.description);
        let mut handles = Handles::default();

        let mut customers = Vec::new();
        for c in &raw.customers {
            if !is_handle(&c.handle) {
                return Err(invalid(format!("handle `{}` is not [a-z0-9-]+", c.handle)));
            }
            let (kind_is_ein, digits) = parse_customer_id(&c.customer_id)?;
            let version = parse_profile(&c.profile)?;
            handles.define(&c.handle)?;
            handles.customers.insert(c.handle.clone());
            customers.push(CustomerDef {
                handle: c.handle.clone(),
                digits,
                kind_is_ein,
                version,
            });
        }

        let mut profiles = Vec::new();
        for p in &raw.normalization_profiles {
            let (kind_is_ein, digits) = parse_customer_id(&p.customer_id)?;
            let version = u32::try_from(p.version)
                .ok()
                .filter(|v| *v >= 1)
                .ok_or_else(|| invalid("profile version must be at least 1"))?;
            let mut transforms = Vec::new();
            for t in &p.transforms {
                one_of(
                    "transform op",
                    &t.op,
                    &[
                        "trim",
                        "uppercase",
                        "strip_leading_zeros",
                        "remove_separators",
                        "regex_replace",
                    ],
                )?;
                transforms.push((t.op.clone(), t.args.clone()));
            }
            profiles.push(ProfileDef {
                digits,
                kind_is_ein,
                version,
                transforms,
            });
        }

        let key_epoch = u32::try_from(raw.program.key_epoch)
            .map_err(|_| invalid("key_epoch must be 0 or more"))?;
        let terms = build_terms(&raw.program.terms)?;

        if raw.factors.is_empty() {
            return Err(invalid("a scenario needs at least one factor"));
        }
        let mut factors = Vec::new();
        for f in &raw.factors {
            if !is_handle(&f.handle) {
                return Err(invalid(format!("handle `{}` is not [a-z0-9-]+", f.handle)));
            }
            let _ = &f.label;
            handles.define(&f.handle)?;
            handles.factors.insert(f.handle.clone());
            factors.push(FactorDef {
                handle: f.handle.clone(),
            });
        }

        let mut invoices = Vec::new();
        for i in &raw.invoices {
            if !is_handle(&i.handle) {
                return Err(invalid(format!("handle `{}` is not [a-z0-9-]+", i.handle)));
            }
            handles.define(&i.handle)?;
            handles.invoices.insert(i.handle.clone());
        }
        for i in &raw.invoices {
            invoices.push(build_invoice(i, &handles)?);
        }

        let mut behaviors = Vec::new();
        for b in &raw.supplier_behavior {
            behaviors.push(build_behavior(b, &mut handles, &mut invoices)?);
        }

        let mut timeline = Vec::new();
        let mut previous: Option<Instant> = None;
        for entry in &raw.timeline {
            let at = parse_instant(&entry.at)?;
            if previous.is_some_and(|p| at < p) {
                return Err(err(
                    ScenarioErrorKind::OutOfOrder,
                    format!("`at` {} is earlier than the entry before it", entry.at),
                ));
            }
            previous = Some(at);
            handles.actor(&entry.actor)?;
            let action = build_action(entry, &handles)?;
            let expect = entry.expect.as_ref().map(build_entry_expect).transpose()?;
            if let Some(id) = &entry.id {
                handles.define(id)?;
                if matches!(action, Action::SubmitOffer { .. }) {
                    handles.offers.insert(id.clone());
                }
            }
            timeline.push(Entry {
                at,
                action,
                id: entry.id.clone(),
                expect,
            });
        }
        // Offers declared anywhere are referable from `expect` (it is checked after the replay).
        for entry in raw.timeline.iter().filter(|e| e.action == "submit_offer") {
            if let Some(id) = &entry.id {
                handles.all_offers.insert(id.clone());
            }
        }

        let expect = match &raw.expect {
            Some(e) => Scenario::build_expect(e, &handles)?,
            None => ScenarioExpect::default(),
        };

        Ok(Scenario {
            id: raw.id,
            customers,
            profiles,
            key_epoch,
            terms,
            factors,
            invoices,
            behaviors,
            timeline,
            expect,
        })
    }

    fn build_expect(
        raw: &RawScenarioExpect,
        handles: &Handles,
    ) -> Result<ScenarioExpect, ScenarioError> {
        let mut out = ScenarioExpect::default();
        for id in &raw.tree_size_unchanged_after {
            if !handles.ids.contains(id) {
                return Err(unknown("entry id", id));
            }
            out.tree_size_unchanged_after.push(id.clone());
        }
        for a in &raw.alerts {
            if a.recipient != "supplier" {
                handles.factor(&a.recipient)?;
            }
            out.alerts.push((a.recipient.clone(), a.kind.clone()));
        }
        for (offer, state) in &raw.purchase_states {
            if !handles.all_offers.contains(offer) {
                return Err(unknown("offer", offer));
            }
            one_of(
                "purchase state",
                state,
                &[
                    "offered",
                    "verified",
                    "registered",
                    "active",
                    "rejected",
                    "withdrawn",
                    "repurchased",
                    "defaulted",
                    "settled",
                ],
            )?;
            out.purchase_states.insert(offer.clone(), state.clone());
        }
        for d in &raw.detection {
            one_of("fraud", &d.fraud, &["F1", "F2", "F3", "F4"])?;
            one_of(
                "detection point",
                &d.point,
                &[
                    "before_funding",
                    "at_reconciliation",
                    "after_default",
                    "undetected",
                ],
            )?;
            out.detection.push((d.fraud.clone(), d.point.clone()));
        }
        Ok(out)
    }

    /// The scenario `id`.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Number of timeline entries.
    pub fn timeline_len(&self) -> usize {
        self.timeline.len()
    }

    /// Effective `paid_status_reported` of an invoice by handle: the explicit value, else `false` for a `cxml`
    /// route and `true` otherwise (D-47). `None` for an unknown handle.
    pub fn paid_status_reported(&self, invoice: &str) -> Option<bool> {
        self.invoices
            .iter()
            .find(|i| i.handle == invoice)
            .map(|i| i.paid_status_reported)
    }
}
