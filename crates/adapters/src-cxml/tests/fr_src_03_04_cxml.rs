//! FR-SRC-03, FR-SRC-04, FR-SRC-10 (spirit): cXML adapter (lane L1c; D-26, D-47, D-s1-l1c provisional).
//!
//! Expected adapter shape (provisional, recorded by the test author):
//! `CxmlAdapter::new(CxmlConfig { source_id, customer, captured_at }, documents: Vec<Vec<u8>>)`; one `fetch`
//! parses every document in order. InvoiceDetailRequest gives one `Invoice` record; StatusUpdateRequest gives one
//! `Status` record per InvoiceStatus, its PO number joined from the invoice documents of the same batch by the
//! raw invoice id. `raw` is the whole document, `proof_ref` its SHA-256. Evidence is `CustomerNetwork` /
//! `Unverified` with `paid_status_reported == false`. Errors: missing element or attribute `Malformed`; more than
//! one candidate `AmbiguousField`; bad value `RejectedField`; > 2 decimals `TooManyDecimals`; status type outside
//! approved, paid, rejected `UnmappedStatus`.

use factorcheck_domain::shared::{
    CustomerId, CustomerInvoiceRef, CustomerKind, Date, EvidenceMethod, Instant, InvoiceStatus,
    Money, PoNumber, SourceId, SourceType,
};
use factorcheck_ports::error::SourceError;
use factorcheck_ports::source::{CanonicalFact, FetchScope, SourceAdapter, SourceRecord};
use factorcheck_src_cxml::{CxmlAdapter, CxmlConfig};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use sha2::{Digest, Sha256};

const CAPTURED_MS: i64 = 1_773_000_000_000;

fn config() -> CxmlConfig {
    CxmlConfig {
        source_id: SourceId::new("cxml-net").expect("source id"),
        customer: CustomerId::new(CustomerKind::Duns, "123456789").expect("customer"),
        captured_at: Instant::from_millis(CAPTURED_MS),
    }
}

fn fixture(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/../../../testdata/cxml/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("fixture {path}: {e}"))
}

fn scope() -> FetchScope {
    FetchScope {
        source_id: SourceId::new("cxml-net").expect("source id"),
        customer: None,
        references: vec![],
        since: None,
    }
}

fn fetch_with(scope: &FetchScope, docs: Vec<Vec<u8>>) -> Result<Vec<SourceRecord>, SourceError> {
    CxmlAdapter::new(config(), docs).fetch(scope)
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

/// Builds an InvoiceDetailRequest with the given parts (all inserted verbatim).
fn invoice_xml(
    invoice_id: &str,
    order_ids: &[&str],
    gross_blocks: &[&str],
    date_attr: &str,
) -> Vec<u8> {
    let orders: String = order_ids
        .iter()
        .map(|o| {
            format!(
                "<InvoiceDetailOrder><InvoiceDetailOrderInfo><OrderReference orderID=\"{o}\"/></InvoiceDetailOrderInfo></InvoiceDetailOrder>"
            )
        })
        .collect();
    let gross: String = gross_blocks
        .iter()
        .map(|g| format!("<GrossAmount>{g}</GrossAmount>"))
        .collect();
    format!(
        "<?xml version=\"1.0\"?><cXML payloadID=\"p\" timestamp=\"2026-03-05T10:00:00-05:00\"><Header/><Request><InvoiceDetailRequest>\
<InvoiceDetailRequestHeader invoiceID=\"{invoice_id}\" invoiceDate=\"{date_attr}\"/>{orders}\
<InvoiceDetailSummary>{gross}</InvoiceDetailSummary></InvoiceDetailRequest></Request></cXML>"
    )
    .into_bytes()
}

fn money_el(currency: &str, amount: &str) -> String {
    format!("<Money currency=\"{currency}\">{amount}</Money>")
}

fn simple_invoice(amount: &str) -> Vec<u8> {
    invoice_xml(
        "INV-1001",
        &["PO-7788"],
        &[&money_el("USD", amount)],
        "2026-03-05T10:00:00-05:00",
    )
}

fn status_xml(status_type: &str, invoice_ids: &[&str], extra: &str) -> Vec<u8> {
    let infos: String = invoice_ids
        .iter()
        .map(|i| {
            format!("<InvoiceIDInfo invoiceID=\"{i}\" invoiceDate=\"2026-03-05T10:00:00-05:00\"/>")
        })
        .collect();
    format!(
        "<?xml version=\"1.0\"?><cXML payloadID=\"s\" timestamp=\"2026-03-10T09:00:00-05:00\"><Header/><Request><StatusUpdateRequest>\
<DocumentReference payloadID=\"p\"/><Status code=\"200\" text=\"OK\"/>\
<InvoiceStatus type=\"{status_type}\">{infos}{extra}</InvoiceStatus></StatusUpdateRequest></Request></cXML>"
    )
    .into_bytes()
}

fn only_invoice(rec: &SourceRecord) -> &factorcheck_ports::source::InvoiceFact {
    match &rec.fact {
        CanonicalFact::Invoice(i) => i,
        other => panic!("expected invoice fact, got {other:?}"),
    }
}

fn only_status(rec: &SourceRecord) -> &factorcheck_ports::source::StatusFact {
    match &rec.fact {
        CanonicalFact::Status(s) => s,
        other => panic!("expected status fact, got {other:?}"),
    }
}

fn runner() -> TestRunner {
    TestRunner::new_with_rng(
        Config {
            cases: 128,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[31u8; 32]),
    )
}

// ---- FR-SRC-03: InvoiceDetailRequest ----------------------------------------------------------------

#[test]
fn fr_src_03_invoice_detail_request_maps_to_invoice_fact() {
    let recs = fetch_names(&["invoice_detail_request.xml"]).expect("fetch");
    assert_eq!(recs.len(), 1);
    let inv = only_invoice(&recs[0]);
    assert_eq!(inv.customer, config().customer);
    assert_eq!(inv.customer_invoice_ref, iref("INV-1001"));
    assert_eq!(inv.po_no, po("PO-7788"));
    assert_eq!(inv.original_amount, Some(usd(125_050)));
    assert_eq!(inv.approved_amount, None);
    assert_eq!(inv.invoice_date, Some(date(2026, 3, 5)));
    assert_eq!(inv.due_date, None);
}

#[test]
fn fr_src_03_invoice_evidence_draft_is_unverified_customer_network_without_grade() {
    let recs = fetch_names(&["invoice_detail_request.xml"]).expect("fetch");
    let ev = &recs[0].evidence;
    assert_eq!(ev.source_id, config().source_id);
    assert_eq!(ev.source_type, SourceType::CustomerNetwork);
    assert_eq!(ev.method, EvidenceMethod::Unverified);
    assert_eq!(ev.captured_at, Instant::from_millis(CAPTURED_MS));
}

#[test]
fn fr_src_03_raw_is_the_whole_document_and_proof_ref_is_its_sha256() {
    let bytes = fixture("invoice_detail_request.xml");
    let recs = fetch(vec![bytes.clone()]).expect("fetch");
    assert_eq!(recs[0].raw.as_slice(), bytes.as_slice());
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    assert_eq!(recs[0].evidence.proof_ref.as_bytes(), &digest);
}

#[test]
fn fr_src_03_status_update_approved_maps_to_approved() {
    let recs =
        fetch_names(&["invoice_detail_request.xml", "status_update_approved.xml"]).expect("fetch");
    assert_eq!(recs.len(), 2);
    let st = only_status(&recs[1]);
    assert_eq!(st.status, InvoiceStatus::Approved);
    assert_eq!(st.customer, config().customer);
    assert_eq!(st.customer_invoice_ref, iref("INV-1001"));
    assert_eq!(st.po_no, po("PO-7788"));
    assert_eq!(st.paid_amount, None);
    assert_eq!(st.paid_date, None);
    assert_eq!(st.remit_to_hash, None);
}

#[test]
fn fr_src_03_status_update_rejected_maps_to_rejected() {
    let recs =
        fetch_names(&["invoice_detail_request.xml", "status_update_rejected.xml"]).expect("fetch");
    assert_eq!(only_status(&recs[1]).status, InvoiceStatus::Rejected);
}

#[test]
fn fr_src_03_status_update_paid_maps_to_paid_with_amount_and_date() {
    let recs =
        fetch_names(&["invoice_detail_request.xml", "status_update_paid.xml"]).expect("fetch");
    let st = only_status(&recs[1]);
    assert_eq!(st.status, InvoiceStatus::Paid);
    assert_eq!(st.paid_amount, Some(usd(125_050)));
    assert_eq!(st.paid_date, Some(date(2026, 4, 2)));
}

#[test]
fn fr_src_03_status_table_is_approved_paid_rejected_only() {
    let table = [
        ("approved", InvoiceStatus::Approved),
        ("paid", InvoiceStatus::Paid),
        ("rejected", InvoiceStatus::Rejected),
    ];
    for (ty, want) in table {
        let recs = fetch(vec![
            simple_invoice("10.00"),
            status_xml(ty, &["INV-1001"], ""),
        ])
        .expect("fetch");
        assert_eq!(only_status(&recs[1]).status, want, "type {ty}");
    }
}

#[test]
fn fr_src_03_unmapped_status_type_is_an_adapter_error() {
    for ty in ["processing", "reconciled", "Paid", ""] {
        let err = fetch(vec![
            simple_invoice("10.00"),
            status_xml(ty, &["INV-1001"], ""),
        ])
        .expect_err(ty);
        assert_eq!(err, SourceError::UnmappedStatus, "type {ty:?}");
    }
}

#[test]
fn fr_src_03_doctype_with_external_system_id_is_accepted_and_not_fetched() {
    // The synthetic fixtures carry the usual cXML DOCTYPE SYSTEM line; real hubs send it.
    let text = String::from_utf8(fixture("invoice_detail_request.xml")).expect("utf8");
    assert!(text.contains("<!DOCTYPE cXML SYSTEM"));
    assert_eq!(
        fetch_names(&["invoice_detail_request.xml"])
            .expect("fetch")
            .len(),
        1
    );
}

#[test]
fn fr_src_03_entity_declarations_in_an_internal_subset_are_rejected_as_malformed() {
    let xml = b"<?xml version=\"1.0\"?><!DOCTYPE cXML [<!ENTITY x \"PO-1\">]><cXML><Header/><Request><InvoiceDetailRequest>\
<InvoiceDetailRequestHeader invoiceID=\"INV-1\" invoiceDate=\"2026-03-05\"/>\
<InvoiceDetailOrder><InvoiceDetailOrderInfo><OrderReference orderID=\"&x;\"/></InvoiceDetailOrderInfo></InvoiceDetailOrder>\
<InvoiceDetailSummary><GrossAmount><Money currency=\"USD\">1.00</Money></GrossAmount></InvoiceDetailSummary>\
</InvoiceDetailRequest></Request></cXML>"
        .to_vec();
    assert_eq!(fetch(vec![xml]).expect_err("xxe"), SourceError::Malformed);
}

#[test]
fn fr_src_03_non_xml_and_wrong_root_are_malformed() {
    for bad in [
        b"not xml at all".to_vec(),
        b"".to_vec(),
        b"<cXML><Header/>".to_vec(),
        b"<Other><Request/></Other>".to_vec(),
        b"<cXML><Header/><Request><OrderRequest/></Request></cXML>".to_vec(),
    ] {
        assert_eq!(fetch(vec![bad]).expect_err("bad"), SourceError::Malformed);
    }
}

#[test]
fn fr_src_03_missing_required_fields_are_malformed() {
    let no_id = b"<cXML><Header/><Request><InvoiceDetailRequest><InvoiceDetailRequestHeader invoiceDate=\"2026-03-05\"/>\
<InvoiceDetailOrder><InvoiceDetailOrderInfo><OrderReference orderID=\"PO-1\"/></InvoiceDetailOrderInfo></InvoiceDetailOrder>\
<InvoiceDetailSummary><GrossAmount><Money currency=\"USD\">1.00</Money></GrossAmount></InvoiceDetailSummary>\
</InvoiceDetailRequest></Request></cXML>"
        .to_vec();
    assert_eq!(
        fetch(vec![no_id]).expect_err("no id"),
        SourceError::Malformed
    );

    let no_po = invoice_xml("INV-1", &[], &[&money_el("USD", "1.00")], "2026-03-05");
    assert_eq!(
        fetch(vec![no_po]).expect_err("no po"),
        SourceError::Malformed
    );

    let no_gross = invoice_xml("INV-1", &["PO-1"], &[], "2026-03-05");
    assert_eq!(
        fetch(vec![no_gross]).expect_err("no gross"),
        SourceError::Malformed
    );
}

#[test]
fn fr_src_03_ambiguous_invoice_fields_surface_as_errors_not_guesses() {
    let two_po = invoice_xml(
        "INV-1",
        &["PO-1", "PO-2"],
        &[&money_el("USD", "1.00")],
        "2026-03-05",
    );
    assert_eq!(
        fetch(vec![two_po]).expect_err("two po"),
        SourceError::AmbiguousField {
            field: "po_no".to_string()
        }
    );
    let two_gross = invoice_xml(
        "INV-1",
        &["PO-1"],
        &[&money_el("USD", "1.00"), &money_el("USD", "2.00")],
        "2026-03-05",
    );
    assert_eq!(
        fetch(vec![two_gross]).expect_err("two gross"),
        SourceError::AmbiguousField {
            field: "original_amount".to_string()
        }
    );
}

#[test]
fn fr_src_03_non_usd_currency_is_rejected_with_the_field_name() {
    let xml = invoice_xml(
        "INV-1",
        &["PO-1"],
        &[&money_el("EUR", "1.00")],
        "2026-03-05",
    );
    assert_eq!(
        fetch(vec![xml]).expect_err("eur"),
        SourceError::RejectedField {
            field: "currency".to_string()
        }
    );
}

#[test]
fn fr_src_03_more_than_two_decimals_is_too_many_decimals() {
    for amount in ["100.505", "0.001", "1250.5000001"] {
        let err = fetch(vec![simple_invoice(amount)]).expect_err(amount);
        assert_eq!(
            err,
            SourceError::TooManyDecimals {
                field: "original_amount".to_string()
            },
            "amount {amount}"
        );
    }
}

#[test]
fn fr_src_03_unparseable_amounts_are_rejected() {
    for amount in [
        "", "abc", "-5.00", "1,250.00", "1e3", "+5.00", "5.", ".50", " ",
    ] {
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
fn fr_src_03_amount_forms_with_zero_one_two_decimals_parse_exactly() {
    let table = [
        ("0", 0i128),
        ("0.00", 0),
        ("7", 700),
        ("7.5", 750),
        ("7.05", 705),
        ("1250.50", 125_050),
        ("99999999999.99", 9_999_999_999_999),
    ];
    for (text, minor) in table {
        let recs = fetch(vec![simple_invoice(text)]).expect(text);
        assert_eq!(
            only_invoice(&recs[0]).original_amount,
            Some(usd(minor)),
            "{text}"
        );
    }
}

#[test]
fn fr_src_03_invalid_invoice_date_is_rejected() {
    for bad in ["2026-02-30", "not-a-date", "2026-13-01T00:00:00", ""] {
        let xml = invoice_xml("INV-1", &["PO-1"], &[&money_el("USD", "1.00")], bad);
        assert_eq!(
            fetch(vec![xml]).expect_err(bad),
            SourceError::RejectedField {
                field: "invoice_date".to_string()
            },
            "date {bad:?}"
        );
    }
}

#[test]
fn fr_src_03_invoice_date_keeps_the_calendar_date_as_written() {
    // No timezone conversion: the date part of the timestamp is the invoice date.
    for (attr, want) in [
        ("2026-03-05T23:30:00-08:00", date(2026, 3, 5)),
        ("2026-03-05T00:30:00+09:00", date(2026, 3, 5)),
        ("2026-03-05", date(2026, 3, 5)),
    ] {
        let xml = invoice_xml("INV-1", &["PO-1"], &[&money_el("USD", "1.00")], attr);
        let recs = fetch(vec![xml]).expect(attr);
        assert_eq!(only_invoice(&recs[0]).invoice_date, Some(want), "{attr}");
    }
}

#[test]
fn fr_src_03_status_without_a_matching_invoice_cannot_resolve_po_and_is_rejected() {
    let err = fetch(vec![status_xml("approved", &["INV-9999"], "")]).expect_err("no join");
    assert_eq!(
        err,
        SourceError::RejectedField {
            field: "po_no".to_string()
        }
    );
    let err = fetch(vec![
        status_xml("approved", &["INV-9999"], ""),
        simple_invoice("1.00"),
    ])
    .expect_err("other invoice only");
    assert_eq!(
        err,
        SourceError::RejectedField {
            field: "po_no".to_string()
        }
    );
}

#[test]
fn fr_src_03_status_joins_po_regardless_of_document_order() {
    let recs = fetch(vec![
        status_xml("approved", &["INV-1001"], ""),
        simple_invoice("1.00"),
    ])
    .expect("fetch");
    assert_eq!(only_status(&recs[0]).po_no, po("PO-7788"));
}

#[test]
fn fr_src_03_same_invoice_id_with_different_po_numbers_is_ambiguous() {
    let a = invoice_xml(
        "INV-1001",
        &["PO-A"],
        &[&money_el("USD", "1.00")],
        "2026-03-05",
    );
    let b = invoice_xml(
        "INV-1001",
        &["PO-B"],
        &[&money_el("USD", "1.00")],
        "2026-03-05",
    );
    let err = fetch(vec![a, b, status_xml("approved", &["INV-1001"], "")]).expect_err("ambiguous");
    assert_eq!(
        err,
        SourceError::AmbiguousField {
            field: "po_no".to_string()
        }
    );
}

#[test]
fn fr_src_03_status_with_two_invoice_id_infos_is_ambiguous() {
    let err = fetch(vec![
        simple_invoice("1.00"),
        status_xml("approved", &["INV-1001", "INV-1002"], ""),
    ])
    .expect_err("two ids");
    assert_eq!(
        err,
        SourceError::AmbiguousField {
            field: "customer_invoice_ref".to_string()
        }
    );
}

#[test]
fn fr_src_03_status_without_invoice_id_info_is_malformed() {
    let err = fetch(vec![
        simple_invoice("1.00"),
        status_xml("approved", &[], ""),
    ])
    .expect_err("no id");
    assert_eq!(err, SourceError::Malformed);
}

#[test]
fn fr_src_03_paid_status_amount_and_date_validation() {
    let bad_amount = "<PartialAmount><Money currency=\"USD\">1.234</Money></PartialAmount>";
    let err = fetch(vec![
        simple_invoice("1.00"),
        status_xml("paid", &["INV-1001"], bad_amount),
    ])
    .expect_err("dec");
    assert_eq!(
        err,
        SourceError::TooManyDecimals {
            field: "paid_amount".to_string()
        }
    );
    let bad_date = "<PaymentInformation paymentDate=\"2026-02-30\"/>";
    let err = fetch(vec![
        simple_invoice("1.00"),
        status_xml("paid", &["INV-1001"], bad_date),
    ])
    .expect_err("date");
    assert_eq!(
        err,
        SourceError::RejectedField {
            field: "paid_date".to_string()
        }
    );
}

#[test]
fn fr_src_03_fetch_is_deterministic_and_keeps_document_order() {
    let docs = || {
        vec![
            fixture("invoice_detail_request.xml"),
            fixture("status_update_approved.xml"),
            fixture("status_update_paid.xml"),
        ]
    };
    let a = fetch(docs()).expect("a");
    let b = fetch(docs()).expect("b");
    assert_eq!(a, b);
    let kinds: Vec<&str> = a
        .iter()
        .map(|r| match &r.fact {
            CanonicalFact::Invoice(_) => "invoice",
            CanonicalFact::Status(_) => "status",
            _ => "other",
        })
        .collect();
    assert_eq!(kinds, ["invoice", "status", "status"]);
    assert_eq!(only_status(&a[1]).status, InvoiceStatus::Approved);
    assert_eq!(only_status(&a[2]).status, InvoiceStatus::Paid);
}

#[test]
fn fr_src_03_empty_document_set_gives_no_records() {
    assert_eq!(fetch(vec![]).expect("fetch"), vec![]);
}

#[test]
fn fr_src_03_scope_references_filter_records_by_customer_invoice_ref() {
    let other = invoice_xml(
        "INV-5555",
        &["PO-5"],
        &[&money_el("USD", "5.00")],
        "2026-03-05",
    );
    let docs = vec![fixture("invoice_detail_request.xml"), other];
    let mut sc = scope();
    sc.references = vec![iref("INV-5555")];
    let recs = fetch_with(&sc, docs.clone()).expect("fetch");
    assert_eq!(recs.len(), 1);
    assert_eq!(
        only_invoice(&recs[0]).customer_invoice_ref,
        iref("INV-5555")
    );
    sc.references = vec![];
    assert_eq!(fetch_with(&sc, docs).expect("fetch").len(), 2);
}

#[test]
fn fr_src_03_scope_for_another_customer_yields_nothing() {
    let mut sc = scope();
    sc.customer = Some(CustomerId::new(CustomerKind::Duns, "987654321").expect("other"));
    assert_eq!(
        fetch_with(&sc, vec![fixture("invoice_detail_request.xml")]).expect("fetch"),
        vec![]
    );
    sc.customer = Some(config().customer);
    assert_eq!(
        fetch_with(&sc, vec![fixture("invoice_detail_request.xml")])
            .expect("fetch")
            .len(),
        1
    );
}

#[test]
fn fr_src_03_property_amount_text_round_trips_to_minor_units() {
    let mut runner = runner();
    runner
        .run(&(0u64..100_000_000_000_000u64), |minor| {
            let text = format!("{}.{:02}", minor / 100, minor % 100);
            let recs = fetch(vec![simple_invoice(&text)])
                .map_err(|e| proptest::test_runner::TestCaseError::fail(format!("{e:?}")))?;
            proptest::prop_assert_eq!(
                only_invoice(&recs[0]).original_amount,
                Some(Money::usd(i128::from(minor)).expect("money"))
            );
            Ok(())
        })
        .expect("property");
}

#[test]
fn fr_src_03_property_three_or_more_decimals_always_rejected() {
    let mut runner = runner();
    runner
        .run(&(0u64..1_000_000u64, 1u32..1000u32), |(whole, frac)| {
            let text = format!("{whole}.{frac:03}");
            let err = fetch(vec![simple_invoice(&text)]).expect_err("decimals");
            proptest::prop_assert_eq!(
                err,
                SourceError::TooManyDecimals {
                    field: "original_amount".to_string()
                }
            );
            Ok(())
        })
        .expect("property");
}

// ---- FR-SRC-04: missing Paid is Unknown payment state, not unpaid (D-47) ------------------------------

#[test]
fn fr_src_04_cxml_adapter_declares_paid_status_not_reported() {
    assert!(!CxmlAdapter::new(config(), vec![]).paid_status_reported());
}

#[test]
fn fr_src_04_every_evidence_draft_mirrors_paid_status_reported_false() {
    let recs = fetch_names(&[
        "invoice_detail_request.xml",
        "status_update_approved.xml",
        "status_update_rejected.xml",
        "status_update_paid.xml",
    ])
    .expect("fetch");
    assert_eq!(recs.len(), 4);
    for r in &recs {
        assert!(!r.evidence.paid_status_reported);
    }
}

#[test]
fn fr_src_04_no_paid_status_means_no_paid_fact_and_no_fabricated_status() {
    // Invoice and an approval only: the adapter must not invent Paid, PartiallyPaid or a payment amount.
    let recs =
        fetch_names(&["invoice_detail_request.xml", "status_update_approved.xml"]).expect("fetch");
    for r in &recs {
        if let CanonicalFact::Status(s) = &r.fact {
            assert_ne!(s.status, InvoiceStatus::Paid);
            assert_ne!(s.status, InvoiceStatus::PartiallyPaid);
            assert_eq!(s.paid_amount, None);
            assert_eq!(s.paid_date, None);
        }
    }
}

#[test]
fn fr_src_04_invoice_alone_yields_no_status_record() {
    // A missing status is absence of a fact (status Unknown downstream), never a made-up unpaid record.
    let recs = fetch_names(&["invoice_detail_request.xml"]).expect("fetch");
    assert_eq!(recs.len(), 1);
    assert!(matches!(recs[0].fact, CanonicalFact::Invoice(_)));
}

#[test]
fn fr_src_04_adapter_never_emits_unknown_or_received_for_a_known_cxml_status() {
    let recs = fetch(vec![
        simple_invoice("1.00"),
        status_xml("approved", &["INV-1001"], ""),
    ])
    .expect("fetch");
    assert_eq!(only_status(&recs[1]).status, InvoiceStatus::Approved);
}

// ---- FR-SRC-10 (spirit): no business rules, no grading -----------------------------------------------

#[test]
fn fr_src_03_adapter_applies_no_business_rules_to_amount_or_status_order() {
    // A Paid update arriving before any approval, and a zero amount, are passed through as written.
    let recs = fetch(vec![
        simple_invoice("0.00"),
        status_xml("paid", &["INV-1001"], ""),
    ])
    .expect("fetch");
    assert_eq!(only_invoice(&recs[0]).original_amount, Some(usd(0)));
    assert_eq!(only_status(&recs[1]).status, InvoiceStatus::Paid);
}
