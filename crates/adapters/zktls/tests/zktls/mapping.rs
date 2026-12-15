//! FR-SRC-07 (amended D-05): facts from disclosed fields. Amounts are decimal strings with at most 2 decimals,
//! an unmapped status is an adapter error, `remit_to` is delivered as SHA-256 of the raw string only.
//! Provisional D-s3-l3b-4 (shapes the spec leaves open): a missing required field is `Malformed`; a value that is
//! present but not usable is `RejectedField { field }`; a disclosed key outside the schema is `RejectedField`.

use super::common::{customer, date, iref, po, status_map, usd};
use factorcheck_domain::shared::{ContentHash, Currency, InvoiceStatus};
use factorcheck_ports::error::SourceError;
use factorcheck_ports::source::{CanonicalFact, InvoiceFact, StatusFact};
use factorcheck_zktls::FactMapping;
use proptest::test_runner::{Config, RngAlgorithm, TestCaseError, TestRng, TestRunner};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

fn mapping() -> FactMapping {
    let paths = [
        ("customer_invoice_ref", "$.invoice.number"),
        ("po_no", "$.invoice.poNumber"),
        ("approved_amount", "$.invoice.approvedAmount"),
        ("status", "$.invoice.status"),
        ("paid_amount", "$.invoice.payment.amount"),
        ("paid_date", "$.invoice.payment.date"),
        ("remit_to", "$.invoice.payment.account"),
    ];
    let srs_map = [
        ("RCVD", InvoiceStatus::Received),
        ("APPRV", InvoiceStatus::Approved),
        ("SCHED", InvoiceStatus::Scheduled),
        ("PART", InvoiceStatus::PartiallyPaid),
        ("PD", InvoiceStatus::Paid),
        ("REJ", InvoiceStatus::Rejected),
    ];
    FactMapping {
        customer: customer(),
        currency: Currency::Usd,
        fields: paths
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        status_map: srs_map
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    }
}

fn disclosed(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

const REQUIRED: [(&str, &str); 4] = [
    ("customer_invoice_ref", "INV-1001"),
    ("po_no", "PO-77"),
    ("approved_amount", "1250.50"),
    ("status", "APPRV"),
];

fn with(extra: &[(&str, &str)]) -> BTreeMap<String, String> {
    let mut m = disclosed(&REQUIRED);
    for (k, v) in extra {
        m.insert(k.to_string(), v.to_string());
    }
    m
}

fn invoice_of(facts: &[CanonicalFact]) -> &InvoiceFact {
    match &facts[0] {
        CanonicalFact::Invoice(i) => i,
        other => panic!("first fact must be the invoice fact, got {other:?}"),
    }
}

fn status_of(facts: &[CanonicalFact]) -> &StatusFact {
    match &facts[1] {
        CanonicalFact::Status(s) => s,
        other => panic!("second fact must be the status fact, got {other:?}"),
    }
}

fn sha(text: &str) -> ContentHash {
    ContentHash::from_bytes(Sha256::digest(text.as_bytes()).into())
}

#[test]
fn fr_src_07_required_fields_give_an_invoice_fact_then_a_status_fact() {
    let facts = mapping().facts(&with(&[])).expect("facts");
    assert_eq!(facts.len(), 2);
    assert_eq!(
        invoice_of(&facts),
        &InvoiceFact {
            customer: customer(),
            customer_invoice_ref: iref("INV-1001"),
            po_no: po("PO-77"),
            original_amount: None,
            approved_amount: Some(usd(125_050)),
            invoice_date: None,
            due_date: None,
        }
    );
    assert_eq!(
        status_of(&facts),
        &StatusFact {
            customer: customer(),
            customer_invoice_ref: iref("INV-1001"),
            po_no: po("PO-77"),
            status: InvoiceStatus::Approved,
            paid_amount: None,
            paid_date: None,
            remit_to_hash: None,
        }
    );
}

#[test]
fn fr_src_07_optional_payment_fields_fill_the_status_fact() {
    let m = with(&[
        ("status", "PD"),
        ("paid_amount", "980.00"),
        ("paid_date", "2026-04-04"),
        ("remit_to", "ACME PAYMENTS LLC"),
    ]);
    let facts = mapping().facts(&m).expect("facts");
    let s = status_of(&facts);
    assert_eq!(s.status, InvoiceStatus::Paid);
    assert_eq!(s.paid_amount, Some(usd(98_000)));
    assert_eq!(s.paid_date, Some(date(2026, 4, 4)));
    assert_eq!(s.remit_to_hash, Some(sha("ACME PAYMENTS LLC")));
}

#[test]
fn fr_src_07_remit_to_is_the_sha256_of_the_raw_string_and_never_the_string() {
    for raw in ["ACME PAYMENTS LLC", "  padded  ", "Zürich Bank ✓", "a"] {
        let facts = mapping().facts(&with(&[("remit_to", raw)])).expect("facts");
        assert_eq!(status_of(&facts).remit_to_hash, Some(sha(raw)), "{raw:?}");
        let shown = format!("{facts:?}");
        assert!(
            !shown.contains(raw.trim()) || raw.trim().len() < 2,
            "raw string leaked in {shown}"
        );
    }
}

#[test]
fn fr_src_07_every_status_of_the_srs_map_maps() {
    for (text, want) in [
        ("RCVD", InvoiceStatus::Received),
        ("APPRV", InvoiceStatus::Approved),
        ("SCHED", InvoiceStatus::Scheduled),
        ("PART", InvoiceStatus::PartiallyPaid),
        ("PD", InvoiceStatus::Paid),
        ("REJ", InvoiceStatus::Rejected),
    ] {
        let facts = mapping().facts(&with(&[("status", text)])).expect("facts");
        assert_eq!(status_of(&facts).status, want, "{text}");
    }
}

#[test]
fn fr_src_07_a_status_without_a_status_map_entry_is_an_adapter_error() {
    for text in ["WEIRD", "apprv", "Apprv", "", "APPRV ", "approved"] {
        assert_eq!(
            mapping().facts(&with(&[("status", text)])),
            Err(SourceError::UnmappedStatus),
            "{text:?}"
        );
    }
}

#[test]
fn fr_src_07_the_status_map_decides_the_meaning_not_the_adapter() {
    let mut m = mapping();
    m.status_map = status_map();
    let facts = m.facts(&with(&[("status", "approved")])).expect("facts");
    assert_eq!(status_of(&facts).status, InvoiceStatus::Approved);
    m.status_map
        .insert("approved".to_string(), InvoiceStatus::Scheduled);
    let facts = m.facts(&with(&[("status", "approved")])).expect("facts");
    assert_eq!(status_of(&facts).status, InvoiceStatus::Scheduled);
}

#[test]
fn fr_src_07_amounts_parse_to_minor_units() {
    for (text, minor) in [
        ("1250", 125_000),
        ("1250.5", 125_050),
        ("1250.50", 125_050),
        ("0.00", 0),
        ("0", 0),
        ("0.07", 7),
        ("179.84", 17_984),
        ("9271.25", 927_125),
        ("00012.30", 1_230),
    ] {
        let facts = mapping()
            .facts(&with(&[("approved_amount", text)]))
            .expect(text);
        assert_eq!(
            invoice_of(&facts).approved_amount,
            Some(usd(minor)),
            "{text}"
        );
    }
}

#[test]
fn fr_src_07_more_than_two_decimals_is_an_adapter_error_naming_the_field() {
    for text in ["10.001", "10.500", "0.005", "1250.505", "1.000"] {
        assert_eq!(
            mapping().facts(&with(&[("approved_amount", text)])),
            Err(SourceError::TooManyDecimals {
                field: "approved_amount".to_string()
            }),
            "{text}"
        );
        assert_eq!(
            mapping().facts(&with(&[("paid_amount", text)])),
            Err(SourceError::TooManyDecimals {
                field: "paid_amount".to_string()
            }),
            "{text}"
        );
    }
}

#[test]
fn fr_src_07_unusable_amounts_are_rejected_fields() {
    let huge = format!("{}.00", "9".repeat(45));
    for text in [
        "",
        "abc",
        "-1.00",
        "+1.00",
        "1,250.00",
        "1e3",
        " 1.00",
        "1.00 ",
        "1.2.3",
        "$5",
        huge.as_str(),
    ] {
        assert_eq!(
            mapping().facts(&with(&[("approved_amount", text)])),
            Err(SourceError::RejectedField {
                field: "approved_amount".to_string()
            }),
            "{text:?}"
        );
    }
}

#[test]
fn fr_src_07_unusable_dates_are_rejected_fields() {
    for text in [
        "",
        "2026-13-01",
        "2026-02-30",
        "04/04/2026",
        "2026-4-4",
        "yesterday",
    ] {
        assert_eq!(
            mapping().facts(&with(&[("paid_date", text)])),
            Err(SourceError::RejectedField {
                field: "paid_date".to_string()
            }),
            "{text:?}"
        );
    }
}

#[test]
fn fr_src_07_a_missing_required_field_is_malformed() {
    for (name, _) in REQUIRED {
        let mut m = with(&[]);
        m.remove(name);
        assert_eq!(mapping().facts(&m), Err(SourceError::Malformed), "{name}");
    }
}

#[test]
fn fr_src_07_a_disclosed_key_outside_the_schema_is_rejected() {
    assert_eq!(
        mapping().facts(&with(&[("currency", "USD")])),
        Err(SourceError::RejectedField {
            field: "currency".to_string()
        })
    );
}

#[test]
fn fr_src_07_empty_reference_or_po_text_is_a_rejected_field() {
    assert_eq!(
        mapping().facts(&with(&[("customer_invoice_ref", "")])),
        Err(SourceError::RejectedField {
            field: "customer_invoice_ref".to_string()
        })
    );
    assert_eq!(
        mapping().facts(&with(&[("po_no", "")])),
        Err(SourceError::RejectedField {
            field: "po_no".to_string()
        })
    );
}

fn runner() -> TestRunner {
    TestRunner::new_with_rng(
        Config {
            cases: 128,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[23u8; 32]),
    )
}

#[test]
fn fr_src_07_property_two_decimal_text_round_trips_to_minor_units() {
    let mut runner = runner();
    runner
        .run(&(0u64..100_000_000_000_000u64), |minor| {
            let text = format!("{}.{:02}", minor / 100, minor % 100);
            let facts = mapping()
                .facts(&with(&[("approved_amount", &text)]))
                .map_err(|e| TestCaseError::fail(format!("{e:?}")))?;
            proptest::prop_assert_eq!(
                invoice_of(&facts).approved_amount,
                Some(usd(i128::from(minor)))
            );
            Ok(())
        })
        .expect("property");
}

#[test]
fn fr_src_07_property_three_or_more_decimals_are_always_rejected() {
    let mut runner = runner();
    runner
        .run(
            &(0u64..1_000_000u64, 0u32..1000u32, 1u8..4u8),
            |(whole, frac, extra)| {
                let text = format!("{whole}.{frac:03}{}", "7".repeat(usize::from(extra) - 1));
                let err = mapping()
                    .facts(&with(&[("approved_amount", &text)]))
                    .expect_err("decimals");
                proptest::prop_assert_eq!(
                    err,
                    SourceError::TooManyDecimals {
                        field: "approved_amount".to_string()
                    }
                );
                Ok(())
            },
        )
        .expect("property");
}
