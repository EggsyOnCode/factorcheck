//! FR-SRC-05, FR-SRC-10 (spirit): UBL 2.1 Invoice, CreditNote and Peppol ApplicationResponse adapter (lane L1c;
//! D-26, D-47, provisional decisions of the test author).
//!
//! Expected adapter shape (provisional): `UblAdapter::new(UblConfig { source_id, customer, captured_at },
//! documents: Vec<Vec<u8>>)`. Invoice gives an `Invoice` record (PayableAmount, IssueDate, DueDate,
//! OrderReference/ID), CreditNote gives a `Credit` record (credited invoice = BillingReference/
//! InvoiceDocumentReference/ID, amount = PayableAmount, credit_date = IssueDate), ApplicationResponse gives one
//! `Status` record per DocumentResponse (code = Response/ResponseCode, invoice = DocumentReference/ID, PO number
//! joined from the Invoice documents of the same batch). Namespace-aware (prefixes are free). Evidence is
//! `CustomerNetwork` / `Unverified`, `paid_status_reported == true`; `raw` is the whole document, `proof_ref` its
//! SHA-256. Error mapping as in the cXML adapter tests; unknown response code `UnknownPeppolCode`.

use factorcheck_domain::shared::{
    CustomerId, CustomerInvoiceRef, CustomerKind, Date, EvidenceMethod, Instant, InvoiceStatus,
    Money, PoNumber, SourceId, SourceType,
};
use factorcheck_ports::error::SourceError;
use factorcheck_ports::source::{
    CanonicalFact, CreditFact, FetchScope, InvoiceFact, SourceAdapter, SourceRecord, StatusFact,
};
use factorcheck_src_ubl::{UblAdapter, UblConfig};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use sha2::{Digest, Sha256};

const CAPTURED_MS: i64 = 1_773_100_000_000;

const NS_INV: &str = "urn:oasis:names:specification:ubl:schema:xsd:Invoice-2";
const NS_CN: &str = "urn:oasis:names:specification:ubl:schema:xsd:CreditNote-2";
const NS_AR: &str = "urn:oasis:names:specification:ubl:schema:xsd:ApplicationResponse-2";
const NS_CAC: &str = "urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2";
const NS_CBC: &str = "urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2";

fn config() -> UblConfig {
    UblConfig {
        source_id: SourceId::new("peppol-ap").expect("source id"),
        customer: CustomerId::new(CustomerKind::Duns, "123456789").expect("customer"),
        captured_at: Instant::from_millis(CAPTURED_MS),
    }
}

fn fixture(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../../../testdata/ubl/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("fixture {path}: {e}"))
}

fn scope() -> FetchScope {
    FetchScope {
        source_id: SourceId::new("peppol-ap").expect("source id"),
        customer: None,
        references: vec![],
        since: None,
    }
}

fn fetch_with(scope: &FetchScope, docs: Vec<Vec<u8>>) -> Result<Vec<SourceRecord>, SourceError> {
    UblAdapter::new(config(), docs).fetch(scope)
}

fn fetch(docs: Vec<Vec<u8>>) -> Result<Vec<SourceRecord>, SourceError> {
    fetch_with(&scope(), docs)
}

fn fetch_names(names: &[&str]) -> Result<Vec<SourceRecord>, SourceError> {
    fetch(names.iter().map(|n| fixture(n)).collect())
}

fn usd(minor: i128) -> Money {
    Money::usd(minor).expect("money")
}

fn iref(s: &str) -> CustomerInvoiceRef {
    CustomerInvoiceRef::new(s).expect("ref")
}

fn po(s: &str) -> PoNumber {
    PoNumber::new(s).expect("po")
}

fn date(y: i32, m: u8, d: u8) -> Date {
    Date::from_ymd(y, m, d).expect("date")
}

fn invoice_of(rec: &SourceRecord) -> &InvoiceFact {
    match &rec.fact {
        CanonicalFact::Invoice(i) => i,
        other => panic!("expected invoice fact, got {other:?}"),
    }
}

fn credit_of(rec: &SourceRecord) -> &CreditFact {
    match &rec.fact {
        CanonicalFact::Credit(c) => c,
        other => panic!("expected credit fact, got {other:?}"),
    }
}

fn status_of(rec: &SourceRecord) -> &StatusFact {
    match &rec.fact {
        CanonicalFact::Status(s) => s,
        other => panic!("expected status fact, got {other:?}"),
    }
}

fn amount_el(currency: &str, text: &str) -> String {
    format!("<cbc:PayableAmount currencyID=\"{currency}\">{text}</cbc:PayableAmount>")
}

/// Invoice with every part controllable; `ids` and `orders` and `totals` are inserted verbatim.
fn invoice_xml(
    ids: &[&str],
    issue: &str,
    due: Option<&str>,
    orders: &[&str],
    totals: &[String],
) -> Vec<u8> {
    let ids: String = ids
        .iter()
        .map(|i| format!("<cbc:ID>{i}</cbc:ID>"))
        .collect();
    let due = due
        .map(|d| format!("<cbc:DueDate>{d}</cbc:DueDate>"))
        .unwrap_or_default();
    let orders: String = orders
        .iter()
        .map(|o| format!("<cac:OrderReference><cbc:ID>{o}</cbc:ID></cac:OrderReference>"))
        .collect();
    let totals: String = totals
        .iter()
        .map(|t| format!("<cac:LegalMonetaryTotal>{t}</cac:LegalMonetaryTotal>"))
        .collect();
    format!(
        "<?xml version=\"1.0\"?><Invoice xmlns=\"{NS_INV}\" xmlns:cac=\"{NS_CAC}\" xmlns:cbc=\"{NS_CBC}\">\
{ids}<cbc:IssueDate>{issue}</cbc:IssueDate>{due}{orders}{totals}</Invoice>"
    )
    .into_bytes()
}

fn simple_invoice(amount: &str) -> Vec<u8> {
    invoice_xml(
        &["INV-2001"],
        "2026-03-10",
        Some("2026-04-09"),
        &["PO-9001"],
        &[amount_el("USD", amount)],
    )
}

fn credit_xml(
    own_id: &str,
    credited: &[&str],
    issue: &str,
    orders: &[&str],
    total: &str,
) -> Vec<u8> {
    let credited: String = credited
        .iter()
        .map(|c| {
            format!(
                "<cac:BillingReference><cac:InvoiceDocumentReference><cbc:ID>{c}</cbc:ID></cac:InvoiceDocumentReference></cac:BillingReference>"
            )
        })
        .collect();
    let orders: String = orders
        .iter()
        .map(|o| format!("<cac:OrderReference><cbc:ID>{o}</cbc:ID></cac:OrderReference>"))
        .collect();
    format!(
        "<?xml version=\"1.0\"?><CreditNote xmlns=\"{NS_CN}\" xmlns:cac=\"{NS_CAC}\" xmlns:cbc=\"{NS_CBC}\">\
<cbc:ID>{own_id}</cbc:ID><cbc:IssueDate>{issue}</cbc:IssueDate>{orders}{credited}\
<cac:LegalMonetaryTotal>{total}</cac:LegalMonetaryTotal></CreditNote>"
    )
    .into_bytes()
}

fn ar_xml(codes: &[&str], invoice_id: &str) -> Vec<u8> {
    let responses: String = codes
        .iter()
        .map(|c| {
            format!(
                "<cac:DocumentResponse><cac:Response><cbc:ResponseCode listID=\"UNCL4343OpSubset\">{c}</cbc:ResponseCode></cac:Response>\
<cac:DocumentReference><cbc:ID>{invoice_id}</cbc:ID></cac:DocumentReference></cac:DocumentResponse>"
            )
        })
        .collect();
    format!(
        "<?xml version=\"1.0\"?><ApplicationResponse xmlns=\"{NS_AR}\" xmlns:cac=\"{NS_CAC}\" xmlns:cbc=\"{NS_CBC}\">\
<cbc:ID>IR-1</cbc:ID><cbc:IssueDate>2026-03-12</cbc:IssueDate>{responses}</ApplicationResponse>"
    )
    .into_bytes()
}

fn runner() -> TestRunner {
    TestRunner::new_with_rng(
        Config {
            cases: 128,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[47u8; 32]),
    )
}

// ---- FR-SRC-05: Invoice ------------------------------------------------------------------------------

#[test]
fn fr_src_05_ubl_invoice_maps_to_invoice_fact() {
    let recs = fetch_names(&["invoice.xml"]).expect("fetch");
    assert_eq!(recs.len(), 1);
    let inv = invoice_of(&recs[0]);
    assert_eq!(inv.customer, config().customer);
    assert_eq!(inv.customer_invoice_ref, iref("INV-2001"));
    assert_eq!(inv.po_no, po("PO-9001"));
    assert_eq!(inv.original_amount, Some(usd(250_000)));
    assert_eq!(inv.approved_amount, None);
    assert_eq!(inv.invoice_date, Some(date(2026, 3, 10)));
    assert_eq!(inv.due_date, Some(date(2026, 4, 9)));
}

#[test]
fn fr_src_05_invoice_without_due_date_has_none() {
    let xml = invoice_xml(
        &["INV-1"],
        "2026-03-10",
        None,
        &["PO-1"],
        &[amount_el("USD", "1.00")],
    );
    let recs = fetch(vec![xml]).expect("fetch");
    assert_eq!(invoice_of(&recs[0]).due_date, None);
}

#[test]
fn fr_src_05_evidence_draft_is_unverified_customer_network_and_reports_payment() {
    let recs = fetch_names(&[
        "invoice.xml",
        "credit_note.xml",
        "application_response_pd.xml",
    ])
    .expect("fetch");
    assert_eq!(recs.len(), 3);
    for r in &recs {
        assert_eq!(r.evidence.source_id, config().source_id);
        assert_eq!(r.evidence.source_type, SourceType::CustomerNetwork);
        assert_eq!(r.evidence.method, EvidenceMethod::Unverified);
        assert_eq!(r.evidence.captured_at, Instant::from_millis(CAPTURED_MS));
        assert!(r.evidence.paid_status_reported);
    }
    assert!(UblAdapter::new(config(), vec![]).paid_status_reported());
}

#[test]
fn fr_src_05_raw_is_the_whole_document_and_proof_ref_is_its_sha256() {
    for name in ["invoice.xml", "credit_note.xml"] {
        let bytes = fixture(name);
        let recs = fetch(vec![bytes.clone()]).expect(name);
        assert_eq!(recs[0].raw.as_slice(), bytes.as_slice());
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        assert_eq!(recs[0].evidence.proof_ref.as_bytes(), &digest, "{name}");
    }
}

#[test]
fn fr_src_05_namespace_prefixes_do_not_matter() {
    let xml = format!(
        "<?xml version=\"1.0\"?><inv:Invoice xmlns:inv=\"{NS_INV}\" xmlns:c=\"{NS_CAC}\" xmlns:b=\"{NS_CBC}\">\
<b:ID>INV-7</b:ID><b:IssueDate>2026-01-02</b:IssueDate>\
<c:OrderReference><b:ID>PO-7</b:ID></c:OrderReference>\
<c:LegalMonetaryTotal><b:PayableAmount currencyID=\"USD\">12.34</b:PayableAmount></c:LegalMonetaryTotal></inv:Invoice>"
    )
    .into_bytes();
    let recs = fetch(vec![xml]).expect("fetch");
    let inv = invoice_of(&recs[0]);
    assert_eq!(inv.customer_invoice_ref, iref("INV-7"));
    assert_eq!(inv.po_no, po("PO-7"));
    assert_eq!(inv.original_amount, Some(usd(1234)));
}

#[test]
fn fr_src_05_invoice_line_level_ids_and_amounts_are_not_mistaken_for_header_fields() {
    // The fixture has InvoiceLine/ID = 1 and line amounts; the header ID and PayableAmount must win.
    let recs = fetch_names(&["invoice.xml"]).expect("fetch");
    assert_eq!(invoice_of(&recs[0]).customer_invoice_ref, iref("INV-2001"));
    assert_eq!(invoice_of(&recs[0]).original_amount, Some(usd(250_000)));
}

// ---- FR-SRC-05: CreditNote ---------------------------------------------------------------------------

#[test]
fn fr_src_05_credit_note_maps_to_credit_fact() {
    let recs = fetch_names(&["credit_note.xml"]).expect("fetch");
    assert_eq!(recs.len(), 1);
    let c = credit_of(&recs[0]);
    assert_eq!(c.customer, config().customer);
    assert_eq!(c.customer_invoice_ref, iref("INV-2001"));
    assert_eq!(c.po_no, po("PO-9001"));
    assert_eq!(c.amount, usd(30_000));
    assert_eq!(c.credit_date, date(2026, 3, 20));
}

#[test]
fn fr_src_05_credit_note_without_billing_reference_is_malformed() {
    let xml = credit_xml(
        "CN-1",
        &[],
        "2026-03-20",
        &["PO-1"],
        &amount_el("USD", "1.00"),
    );
    assert_eq!(
        fetch(vec![xml]).expect_err("no ref"),
        SourceError::Malformed
    );
}

#[test]
fn fr_src_05_credit_note_with_two_billing_references_is_ambiguous() {
    let xml = credit_xml(
        "CN-1",
        &["INV-1", "INV-2"],
        "2026-03-20",
        &["PO-1"],
        &amount_el("USD", "1.00"),
    );
    assert_eq!(
        fetch(vec![xml]).expect_err("two refs"),
        SourceError::AmbiguousField {
            field: "customer_invoice_ref".to_string()
        }
    );
}

#[test]
fn fr_src_05_credit_note_field_errors() {
    let bad_date = credit_xml(
        "CN-1",
        &["INV-1"],
        "2026-02-30",
        &["PO-1"],
        &amount_el("USD", "1.00"),
    );
    assert_eq!(
        fetch(vec![bad_date]).expect_err("date"),
        SourceError::RejectedField {
            field: "credit_date".to_string()
        }
    );
    let dec = credit_xml(
        "CN-1",
        &["INV-1"],
        "2026-03-20",
        &["PO-1"],
        &amount_el("USD", "1.005"),
    );
    assert_eq!(
        fetch(vec![dec]).expect_err("dec"),
        SourceError::TooManyDecimals {
            field: "amount".to_string()
        }
    );
    let eur = credit_xml(
        "CN-1",
        &["INV-1"],
        "2026-03-20",
        &["PO-1"],
        &amount_el("EUR", "1.00"),
    );
    assert_eq!(
        fetch(vec![eur]).expect_err("eur"),
        SourceError::RejectedField {
            field: "currency".to_string()
        }
    );
    let no_po = credit_xml(
        "CN-1",
        &["INV-1"],
        "2026-03-20",
        &[],
        &amount_el("USD", "1.00"),
    );
    assert_eq!(fetch(vec![no_po]).expect_err("po"), SourceError::Malformed);
}

// ---- FR-SRC-05 / D-26: ApplicationResponse status table ----------------------------------------------

#[test]
fn fr_src_05_peppol_status_table_d26() {
    let table = [
        ("AB", InvoiceStatus::Received),
        ("IP", InvoiceStatus::Received),
        ("UQ", InvoiceStatus::Received),
        ("CA", InvoiceStatus::Received),
        ("RE", InvoiceStatus::Rejected),
        ("AP", InvoiceStatus::Approved),
        ("PD", InvoiceStatus::Paid),
    ];
    for (code, want) in table {
        let recs = fetch(vec![simple_invoice("25.00"), ar_xml(&[code], "INV-2001")]).expect(code);
        assert_eq!(recs.len(), 2, "code {code}");
        assert_eq!(status_of(&recs[1]).status, want, "code {code}");
    }
}

#[test]
fn fr_src_05_ca_stays_non_approved_and_no_code_maps_to_unknown() {
    for code in ["AB", "IP", "UQ", "CA", "RE", "AP", "PD"] {
        let recs = fetch(vec![simple_invoice("25.00"), ar_xml(&[code], "INV-2001")]).expect(code);
        let s = status_of(&recs[1]).status;
        assert_ne!(s, InvoiceStatus::Unknown, "code {code}");
        if code == "CA" {
            assert_ne!(s, InvoiceStatus::Approved);
        }
    }
}

#[test]
fn fr_src_05_unrecognised_response_codes_are_an_adapter_error() {
    for code in ["XX", "ab", "Ap", "PAID", "", " AP", "AP ", "SQ", "ZZ"] {
        let err =
            fetch(vec![simple_invoice("25.00"), ar_xml(&[code], "INV-2001")]).expect_err(code);
        assert_eq!(err, SourceError::UnknownPeppolCode, "code {code:?}");
    }
}

#[test]
fn fr_src_05_application_response_fixtures_ap_pd_re() {
    let recs = fetch_names(&[
        "invoice.xml",
        "application_response_ap.xml",
        "application_response_pd.xml",
        "application_response_re.xml",
    ])
    .expect("fetch");
    assert_eq!(recs.len(), 4);
    let statuses: Vec<InvoiceStatus> = recs[1..].iter().map(|r| status_of(r).status).collect();
    assert_eq!(
        statuses,
        [
            InvoiceStatus::Approved,
            InvoiceStatus::Paid,
            InvoiceStatus::Rejected
        ]
    );
    for r in &recs[1..] {
        let s = status_of(r);
        assert_eq!(s.customer, config().customer);
        assert_eq!(s.customer_invoice_ref, iref("INV-2001"));
        assert_eq!(s.po_no, po("PO-9001"));
    }
}

#[test]
fn fr_src_05_pd_response_discloses_no_amount_date_or_remit_to() {
    let recs = fetch(vec![simple_invoice("25.00"), ar_xml(&["PD"], "INV-2001")]).expect("fetch");
    let s = status_of(&recs[1]);
    assert_eq!(s.paid_amount, None);
    assert_eq!(s.paid_date, None);
    assert_eq!(s.remit_to_hash, None);
}

#[test]
fn fr_src_05_application_response_evidence_and_raw() {
    let bytes = fixture("application_response_ap.xml");
    let recs = fetch(vec![fixture("invoice.xml"), bytes.clone()]).expect("fetch");
    assert_eq!(recs[1].raw.as_slice(), bytes.as_slice());
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    assert_eq!(recs[1].evidence.proof_ref.as_bytes(), &digest);
}

#[test]
fn fr_src_05_one_status_record_per_document_response() {
    let recs = fetch(vec![
        simple_invoice("25.00"),
        ar_xml(&["IP", "AP"], "INV-2001"),
    ])
    .expect("fetch");
    assert_eq!(recs.len(), 3);
    assert_eq!(status_of(&recs[1]).status, InvoiceStatus::Received);
    assert_eq!(status_of(&recs[2]).status, InvoiceStatus::Approved);
}

#[test]
fn fr_src_05_response_without_code_or_reference_is_malformed() {
    let no_code = format!(
        "<?xml version=\"1.0\"?><ApplicationResponse xmlns=\"{NS_AR}\" xmlns:cac=\"{NS_CAC}\" xmlns:cbc=\"{NS_CBC}\">\
<cac:DocumentResponse><cac:Response/><cac:DocumentReference><cbc:ID>INV-2001</cbc:ID></cac:DocumentReference></cac:DocumentResponse></ApplicationResponse>"
    )
    .into_bytes();
    assert_eq!(
        fetch(vec![simple_invoice("1.00"), no_code]).expect_err("code"),
        SourceError::Malformed
    );
    let no_ref = format!(
        "<?xml version=\"1.0\"?><ApplicationResponse xmlns=\"{NS_AR}\" xmlns:cac=\"{NS_CAC}\" xmlns:cbc=\"{NS_CBC}\">\
<cac:DocumentResponse><cac:Response><cbc:ResponseCode>AP</cbc:ResponseCode></cac:Response></cac:DocumentResponse></ApplicationResponse>"
    )
    .into_bytes();
    assert_eq!(
        fetch(vec![simple_invoice("1.00"), no_ref]).expect_err("ref"),
        SourceError::Malformed
    );
}

#[test]
fn fr_src_05_response_with_two_codes_is_ambiguous() {
    let xml = format!(
        "<?xml version=\"1.0\"?><ApplicationResponse xmlns=\"{NS_AR}\" xmlns:cac=\"{NS_CAC}\" xmlns:cbc=\"{NS_CBC}\">\
<cac:DocumentResponse><cac:Response><cbc:ResponseCode>AP</cbc:ResponseCode></cac:Response>\
<cac:Response><cbc:ResponseCode>RE</cbc:ResponseCode></cac:Response>\
<cac:DocumentReference><cbc:ID>INV-2001</cbc:ID></cac:DocumentReference></cac:DocumentResponse></ApplicationResponse>"
    )
    .into_bytes();
    assert_eq!(
        fetch(vec![simple_invoice("1.00"), xml]).expect_err("two codes"),
        SourceError::AmbiguousField {
            field: "response_code".to_string()
        }
    );
}

#[test]
fn fr_src_05_response_for_unknown_invoice_cannot_resolve_po() {
    let err = fetch(vec![simple_invoice("1.00"), ar_xml(&["AP"], "INV-0000")]).expect_err("join");
    assert_eq!(
        err,
        SourceError::RejectedField {
            field: "po_no".to_string()
        }
    );
}

#[test]
fn fr_src_05_response_joins_po_regardless_of_document_order() {
    let recs = fetch(vec![ar_xml(&["AP"], "INV-2001"), simple_invoice("1.00")]).expect("fetch");
    assert_eq!(status_of(&recs[0]).po_no, po("PO-9001"));
}

#[test]
fn fr_src_05_same_invoice_id_with_different_po_numbers_is_ambiguous() {
    let a = invoice_xml(
        &["INV-2001"],
        "2026-03-10",
        None,
        &["PO-A"],
        &[amount_el("USD", "1.00")],
    );
    let b = invoice_xml(
        &["INV-2001"],
        "2026-03-10",
        None,
        &["PO-B"],
        &[amount_el("USD", "1.00")],
    );
    assert_eq!(
        fetch(vec![a, b, ar_xml(&["AP"], "INV-2001")]).expect_err("ambiguous"),
        SourceError::AmbiguousField {
            field: "po_no".to_string()
        }
    );
}

#[test]
fn fr_src_05_missing_pd_means_received_or_approved_stays_and_no_paid_is_invented() {
    let recs = fetch(vec![simple_invoice("25.00"), ar_xml(&["AP"], "INV-2001")]).expect("fetch");
    for r in &recs {
        if let CanonicalFact::Status(s) = &r.fact {
            assert_eq!(s.status, InvoiceStatus::Approved);
        }
        assert!(r.evidence.paid_status_reported);
    }
}

// ---- FR-SRC-05 / FR-SRC-10: invoice field errors ------------------------------------------------------

#[test]
fn fr_src_05_missing_required_invoice_fields_are_malformed() {
    let no_id = invoice_xml(
        &[],
        "2026-03-10",
        None,
        &["PO-1"],
        &[amount_el("USD", "1.00")],
    );
    assert_eq!(fetch(vec![no_id]).expect_err("id"), SourceError::Malformed);
    let no_po = invoice_xml(
        &["INV-1"],
        "2026-03-10",
        None,
        &[],
        &[amount_el("USD", "1.00")],
    );
    assert_eq!(fetch(vec![no_po]).expect_err("po"), SourceError::Malformed);
    let no_total = invoice_xml(&["INV-1"], "2026-03-10", None, &["PO-1"], &[]);
    assert_eq!(
        fetch(vec![no_total]).expect_err("total"),
        SourceError::Malformed
    );
}

#[test]
fn fr_src_05_ambiguous_invoice_fields_surface_as_errors_not_guesses() {
    let two_ids = invoice_xml(
        &["INV-1", "INV-2"],
        "2026-03-10",
        None,
        &["PO-1"],
        &[amount_el("USD", "1.00")],
    );
    assert_eq!(
        fetch(vec![two_ids]).expect_err("ids"),
        SourceError::AmbiguousField {
            field: "customer_invoice_ref".to_string()
        }
    );
    let two_po = invoice_xml(
        &["INV-1"],
        "2026-03-10",
        None,
        &["PO-1", "PO-2"],
        &[amount_el("USD", "1.00")],
    );
    assert_eq!(
        fetch(vec![two_po]).expect_err("po"),
        SourceError::AmbiguousField {
            field: "po_no".to_string()
        }
    );
    let two_totals = invoice_xml(
        &["INV-1"],
        "2026-03-10",
        None,
        &["PO-1"],
        &[amount_el("USD", "1.00"), amount_el("USD", "2.00")],
    );
    assert_eq!(
        fetch(vec![two_totals]).expect_err("totals"),
        SourceError::AmbiguousField {
            field: "original_amount".to_string()
        }
    );
}

#[test]
fn fr_src_05_currency_and_decimal_and_date_errors_name_the_field() {
    let eur = invoice_xml(
        &["INV-1"],
        "2026-03-10",
        None,
        &["PO-1"],
        &[amount_el("EUR", "1.00")],
    );
    assert_eq!(
        fetch(vec![eur]).expect_err("eur"),
        SourceError::RejectedField {
            field: "currency".to_string()
        }
    );
    let dec = invoice_xml(
        &["INV-1"],
        "2026-03-10",
        None,
        &["PO-1"],
        &[amount_el("USD", "1.005")],
    );
    assert_eq!(
        fetch(vec![dec]).expect_err("dec"),
        SourceError::TooManyDecimals {
            field: "original_amount".to_string()
        }
    );
    let bad_issue = invoice_xml(
        &["INV-1"],
        "2026-02-30",
        None,
        &["PO-1"],
        &[amount_el("USD", "1.00")],
    );
    assert_eq!(
        fetch(vec![bad_issue]).expect_err("issue"),
        SourceError::RejectedField {
            field: "invoice_date".to_string()
        }
    );
    let bad_due = invoice_xml(
        &["INV-1"],
        "2026-03-10",
        Some("tomorrow"),
        &["PO-1"],
        &[amount_el("USD", "1.00")],
    );
    assert_eq!(
        fetch(vec![bad_due]).expect_err("due"),
        SourceError::RejectedField {
            field: "due_date".to_string()
        }
    );
}

#[test]
fn fr_src_05_unparseable_amounts_are_rejected() {
    for amount in ["", "abc", "-5.00", "1,250.00", "1e3", "+5.00", "5.", ".50"] {
        let err = fetch(vec![simple_invoice(amount)]).expect_err(amount);
        assert_eq!(
            err,
            SourceError::RejectedField {
                field: "original_amount".to_string()
            },
            "amount {amount:?}"
        );
    }
}

#[test]
fn fr_src_05_amount_forms_with_zero_one_two_decimals_parse_exactly() {
    for (text, minor) in [
        ("0", 0i128),
        ("7", 700),
        ("7.5", 750),
        ("7.05", 705),
        ("2500.00", 250_000),
    ] {
        let recs = fetch(vec![simple_invoice(text)]).expect(text);
        assert_eq!(
            invoice_of(&recs[0]).original_amount,
            Some(usd(minor)),
            "{text}"
        );
    }
}

#[test]
fn fr_src_05_unsupported_or_broken_documents_are_malformed() {
    let order = format!(
        "<?xml version=\"1.0\"?><Order xmlns=\"urn:oasis:names:specification:ubl:schema:xsd:Order-2\" xmlns:cbc=\"{NS_CBC}\"><cbc:ID>1</cbc:ID></Order>"
    )
    .into_bytes();
    for bad in [b"junk".to_vec(), b"".to_vec(), b"<Invoice>".to_vec(), order] {
        assert_eq!(fetch(vec![bad]).expect_err("bad"), SourceError::Malformed);
    }
}

#[test]
fn fr_src_05_elements_in_the_wrong_namespace_are_not_matched() {
    // Same local names, no UBL namespaces: not a UBL document.
    let xml = b"<Invoice><ID>INV-1</ID><IssueDate>2026-03-10</IssueDate></Invoice>".to_vec();
    assert_eq!(fetch(vec![xml]).expect_err("ns"), SourceError::Malformed);
}

#[test]
fn fr_src_05_entity_declarations_are_rejected_as_malformed() {
    let xml = format!(
        "<?xml version=\"1.0\"?><!DOCTYPE Invoice [<!ENTITY x \"PO-1\">]><Invoice xmlns=\"{NS_INV}\" xmlns:cac=\"{NS_CAC}\" xmlns:cbc=\"{NS_CBC}\">\
<cbc:ID>INV-1</cbc:ID><cbc:IssueDate>2026-03-10</cbc:IssueDate><cac:OrderReference><cbc:ID>&x;</cbc:ID></cac:OrderReference>\
<cac:LegalMonetaryTotal><cbc:PayableAmount currencyID=\"USD\">1.00</cbc:PayableAmount></cac:LegalMonetaryTotal></Invoice>"
    )
    .into_bytes();
    assert_eq!(fetch(vec![xml]).expect_err("xxe"), SourceError::Malformed);
}

// ---- scope, determinism, properties ------------------------------------------------------------------

#[test]
fn fr_src_05_fetch_is_deterministic_and_keeps_document_order() {
    let docs = || {
        vec![
            fixture("invoice.xml"),
            fixture("credit_note.xml"),
            fixture("application_response_ap.xml"),
        ]
    };
    let a = fetch(docs()).expect("a");
    assert_eq!(a, fetch(docs()).expect("b"));
    assert!(matches!(a[0].fact, CanonicalFact::Invoice(_)));
    assert!(matches!(a[1].fact, CanonicalFact::Credit(_)));
    assert!(matches!(a[2].fact, CanonicalFact::Status(_)));
}

#[test]
fn fr_src_05_empty_document_set_gives_no_records() {
    assert_eq!(fetch(vec![]).expect("fetch"), vec![]);
}

#[test]
fn fr_src_05_scope_references_and_customer_filter_records() {
    let other = invoice_xml(
        &["INV-5555"],
        "2026-03-10",
        None,
        &["PO-5"],
        &[amount_el("USD", "5.00")],
    );
    let docs = vec![fixture("invoice.xml"), other];
    let mut sc = scope();
    sc.references = vec![iref("INV-5555")];
    let recs = fetch_with(&sc, docs.clone()).expect("fetch");
    assert_eq!(recs.len(), 1);
    assert_eq!(invoice_of(&recs[0]).customer_invoice_ref, iref("INV-5555"));

    let mut sc = scope();
    sc.customer = Some(CustomerId::new(CustomerKind::Duns, "987654321").expect("other"));
    assert_eq!(fetch_with(&sc, docs).expect("fetch"), vec![]);
}

#[test]
fn fr_src_05_property_amount_text_round_trips_to_minor_units() {
    let mut runner = runner();
    runner
        .run(&(0u64..100_000_000_000_000u64), |minor| {
            let text = format!("{}.{:02}", minor / 100, minor % 100);
            let recs = fetch(vec![simple_invoice(&text)])
                .map_err(|e| proptest::test_runner::TestCaseError::fail(format!("{e:?}")))?;
            proptest::prop_assert_eq!(
                invoice_of(&recs[0]).original_amount,
                Some(Money::usd(i128::from(minor)).expect("money"))
            );
            Ok(())
        })
        .expect("property");
}

#[test]
fn fr_src_05_property_only_the_seven_peppol_codes_are_accepted() {
    let known = ["AB", "IP", "UQ", "CA", "RE", "AP", "PD"];
    let mut runner = runner();
    runner
        .run(&"[A-Za-z]{0,3}", |code| {
            let res = fetch(vec![simple_invoice("1.00"), ar_xml(&[&code], "INV-2001")]);
            if known.contains(&code.as_str()) {
                proptest::prop_assert!(res.is_ok());
            } else {
                proptest::prop_assert_eq!(
                    res.expect_err("unknown"),
                    SourceError::UnknownPeppolCode
                );
            }
            Ok(())
        })
        .expect("property");
}
