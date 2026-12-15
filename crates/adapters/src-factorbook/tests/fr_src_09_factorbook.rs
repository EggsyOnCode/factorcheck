//! FR-SRC-09 (D-05, D-49.21, D-s1-l1d-2..5): factor-book CSV and JSON exports, schema version 1, plus the
//! receivables table (I10). Format in `docs/wire/factor-book.md`.
//!
//! Expected API of `factorcheck_src_factorbook` (NOT frozen in Stage 0; provisional D-s1-l1d-4, lane L1d
//! implements it). `id` is `&SourceId`, `at` is `Instant`:
//!   pub fn parse_factor_book_csv(id, at, bytes: &[u8]) -> Result<Vec<SourceRecord>, SourceError>   // rows
//!   pub fn parse_receivables_csv(id, at, bytes: &[u8])    -> Result<Vec<SourceRecord>, SourceError>   // receivables
//!   pub fn parse_factor_book_json(id, at, bytes: &[u8])   -> Result<Vec<SourceRecord>, SourceError>   // rows, then receivables
//!   pub struct FactorBookAdapter;  impl SourceAdapter for FactorBookAdapter
//!   FactorBookAdapter::from_csv(source_id: SourceId, captured_at: Instant, book: Vec<u8>,
//!       receivables: Option<Vec<u8>>) -> FactorBookAdapter
//!   FactorBookAdapter::from_json(source_id: SourceId, captured_at: Instant, doc: Vec<u8>) -> FactorBookAdapter
//! Records come in file order, `FactorBookRow` facts first, then `Receivables` facts. Evidence: source type
//! `FactorBook`, method `Unverified`, `captured_at` as given, `paid_status_reported` false, `raw` the exact data
//! line (CSV, no newline) or the compact JSON serialization of the row object (JSON; it parses back to the input
//! object), `proof_ref` = SHA-256 of `raw`. `fetch` ignores the scope filters (D-s1-l1d-3).
//! Errors: see the FR-SRC-10 test file for the full table (this file covers the happy paths and schema version).

use factorcheck_domain::shared::{
    CustomerId, CustomerKind, Date, EvidenceMethod, Instant, InvoiceKey, Money, ProofRef,
    PurchaseId, SourceId, SourceType,
};
use factorcheck_ports::error::SourceError;
use factorcheck_ports::source::{
    CanonicalFact, FactorBookRow, FetchScope, ReceivablesFact, SourceAdapter, SourceRecord,
};
use factorcheck_src_factorbook::{
    parse_factor_book_csv, parse_factor_book_json, parse_receivables_csv, FactorBookAdapter,
};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

const BOOK_BANNER: &str = "# factorcheck-factor-book schema_version=1\n";
const BOOK_HEADER: &str =
    "purchase_id,invoice_key_ref,face_minor,outstanding_minor,receipt_date,receipt_minor\n";
const REC_BANNER: &str = "# factorcheck-receivables schema_version=1\n";
const REC_HEADER: &str = "customer_id,period_start,period_end,opening_minor,closing_minor\n";

fn sid() -> SourceId {
    SourceId::new("factor-book-1").expect("source id")
}

fn at() -> Instant {
    Instant::from_millis(1_780_000_000_000)
}

fn fixture(name: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata/factorbook")
        .join(name);
    std::fs::read(p).expect("fixture")
}

fn sha(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn usd(m: i128) -> Money {
    Money::usd(m).expect("money")
}

fn date(y: i32, m: u8, d: u8) -> Date {
    Date::from_ymd(y, m, d).expect("date")
}

fn pid(first: u8) -> PurchaseId {
    let mut b = [0u8; 16];
    for (i, x) in b.iter_mut().enumerate() {
        *x = first + i as u8;
    }
    PurchaseId::from_bytes(b)
}

fn key(seed: &str) -> InvoiceKey {
    InvoiceKey::from_bytes(sha(seed.as_bytes()))
}

fn row(rec: &SourceRecord) -> &FactorBookRow {
    match &rec.fact {
        CanonicalFact::FactorBookRow(r) => r,
        other => panic!("expected FactorBookRow, got {other:?}"),
    }
}

fn rcv(rec: &SourceRecord) -> &ReceivablesFact {
    match &rec.fact {
        CanonicalFact::Receivables(r) => r,
        other => panic!("expected Receivables, got {other:?}"),
    }
}

fn expected_rows() -> Vec<FactorBookRow> {
    vec![
        FactorBookRow {
            purchase_id: pid(0x00),
            invoice_key_ref: key("k1"),
            face: usd(100_000),
            outstanding: usd(80_000),
            receipt_date: Some(date(2026, 3, 4)),
            receipt_amount: Some(usd(20_000)),
        },
        FactorBookRow {
            purchase_id: pid(0x10),
            invoice_key_ref: key("k2"),
            face: usd(250_050),
            outstanding: usd(250_050),
            receipt_date: None,
            receipt_amount: None,
        },
        FactorBookRow {
            purchase_id: pid(0x20),
            invoice_key_ref: key("k3"),
            face: usd(0),
            outstanding: usd(0),
            receipt_date: Some(date(2026, 4, 1)),
            receipt_amount: Some(usd(0)),
        },
    ]
}

fn expected_receivables() -> Vec<ReceivablesFact> {
    vec![
        ReceivablesFact {
            customer: CustomerId::new(CustomerKind::Ein, "123456789").expect("ein"),
            period_start: date(2026, 1, 1),
            period_end: date(2026, 3, 31),
            opening: usd(500_000),
            closing: usd(430_000),
        },
        ReceivablesFact {
            customer: CustomerId::new(CustomerKind::Duns, "987654321").expect("duns"),
            period_start: date(2026, 1, 1),
            period_end: date(2026, 3, 31),
            opening: usd(0),
            closing: usd(12_000),
        },
    ]
}

fn runner() -> TestRunner {
    TestRunner::new_with_rng(
        Config {
            cases: 128,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[9u8; 32]),
    )
}

#[test]
fn fr_src_09_csv_fixture_yields_rows_in_order() {
    let recs = parse_factor_book_csv(&sid(), at(), &fixture("book_v1.csv")).expect("parse");
    let got: Vec<FactorBookRow> = recs.iter().map(|r| row(r).clone()).collect();
    assert_eq!(got, expected_rows());
}

#[test]
fn fr_src_09_receivables_csv_fixture() {
    let recs = parse_receivables_csv(&sid(), at(), &fixture("receivables_v1.csv")).expect("parse");
    let got: Vec<ReceivablesFact> = recs.iter().map(|r| rcv(r).clone()).collect();
    assert_eq!(got, expected_receivables());
}

#[test]
fn fr_src_09_json_fixture_yields_rows_then_receivables() {
    let recs = parse_factor_book_json(&sid(), at(), &fixture("book_v1.json")).expect("parse");
    assert_eq!(recs.len(), 5);
    let rows: Vec<FactorBookRow> = recs[..3].iter().map(|r| row(r).clone()).collect();
    assert_eq!(rows, expected_rows());
    let rcvs: Vec<ReceivablesFact> = recs[3..].iter().map(|r| rcv(r).clone()).collect();
    assert_eq!(rcvs, expected_receivables());
}

#[test]
fn fr_src_09_csv_and_json_exports_give_identical_facts() {
    let mut csv = parse_factor_book_csv(&sid(), at(), &fixture("book_v1.csv")).expect("csv");
    csv.extend(parse_receivables_csv(&sid(), at(), &fixture("receivables_v1.csv")).expect("csv"));
    let json = parse_factor_book_json(&sid(), at(), &fixture("book_v1.json")).expect("json");
    let facts = |v: &[SourceRecord]| v.iter().map(|r| r.fact.clone()).collect::<Vec<_>>();
    assert_eq!(facts(&csv), facts(&json));
}

#[test]
fn fr_src_09_json_without_receivables_member_yields_rows_only() {
    let text = format!(
        r#"{{"schema_version":1,"rows":[{{"purchase_id":"{}","invoice_key_ref":"{}","face_minor":"5","outstanding_minor":"5"}}]}}"#,
        pid(0).to_hex(),
        key("k1").to_hex()
    );
    let recs = parse_factor_book_json(&sid(), at(), text.as_bytes()).expect("parse");
    assert_eq!(recs.len(), 1);
    assert_eq!(row(&recs[0]).receipt_date, None);
    assert_eq!(row(&recs[0]).receipt_amount, None);
}

#[test]
fn fr_src_09_csv_without_receivables_file_is_rows_only() {
    let adapter = FactorBookAdapter::from_csv(sid(), at(), fixture("book_v1.csv"), None);
    let recs = adapter.fetch(&scope()).expect("fetch");
    assert_eq!(recs.len(), 3);
}

#[test]
fn fr_src_09_evidence_is_factor_book_c_source_with_raw_line_and_hash() {
    let book = fixture("book_v1.csv");
    let recs = parse_factor_book_csv(&sid(), at(), &book).expect("parse");
    let text = String::from_utf8(book).expect("utf8");
    let lines: Vec<&str> = text.lines().skip(2).collect();
    for (rec, line) in recs.iter().zip(lines) {
        let ev = &rec.evidence;
        assert_eq!(ev.source_id, sid());
        assert_eq!(ev.source_type, SourceType::FactorBook);
        assert_eq!(ev.method, EvidenceMethod::Unverified);
        assert_eq!(ev.captured_at, at());
        assert!(!ev.paid_status_reported);
        assert_eq!(rec.raw.as_slice(), line.as_bytes());
        assert_eq!(ev.proof_ref, ProofRef::from_bytes(sha(line.as_bytes())));
    }
}

#[test]
fn fr_src_09_receivables_csv_evidence_raw_is_the_line() {
    let rc = fixture("receivables_v1.csv");
    let recs = parse_receivables_csv(&sid(), at(), &rc).expect("parse");
    let text = String::from_utf8(rc).expect("utf8");
    for (rec, line) in recs.iter().zip(text.lines().skip(2)) {
        assert_eq!(rec.raw.as_slice(), line.as_bytes());
        assert_eq!(
            rec.evidence.proof_ref,
            ProofRef::from_bytes(sha(line.as_bytes()))
        );
        assert_eq!(rec.evidence.source_type, SourceType::FactorBook);
    }
}

#[test]
fn fr_src_09_json_raw_is_the_row_object_and_proof_ref_hashes_it() {
    let doc = fixture("book_v1.json");
    let recs = parse_factor_book_json(&sid(), at(), &doc).expect("parse");
    let input: serde_json::Value = serde_json::from_slice(&doc).expect("json");
    let mut objects: Vec<&serde_json::Value> =
        input["rows"].as_array().expect("rows").iter().collect();
    objects.extend(input["receivables"].as_array().expect("receivables").iter());
    assert_eq!(objects.len(), recs.len());
    for (rec, obj) in recs.iter().zip(objects) {
        let back: serde_json::Value =
            serde_json::from_slice(rec.raw.as_slice()).expect("raw is json");
        assert_eq!(&back, obj);
        assert_eq!(
            rec.evidence.proof_ref,
            ProofRef::from_bytes(sha(rec.raw.as_slice()))
        );
        assert_eq!(rec.evidence.source_type, SourceType::FactorBook);
    }
}

fn scope() -> FetchScope {
    FetchScope {
        source_id: sid(),
        customer: None,
        references: vec![],
        since: None,
    }
}

#[test]
fn fr_src_09_adapter_fetch_csv_rows_then_receivables() {
    let adapter = FactorBookAdapter::from_csv(
        sid(),
        at(),
        fixture("book_v1.csv"),
        Some(fixture("receivables_v1.csv")),
    );
    assert!(!adapter.paid_status_reported());
    let recs = adapter.fetch(&scope()).expect("fetch");
    assert_eq!(recs.len(), 5);
    assert!(matches!(recs[2].fact, CanonicalFact::FactorBookRow(_)));
    assert!(matches!(recs[3].fact, CanonicalFact::Receivables(_)));
    let narrowed = FetchScope {
        since: Some(Instant::from_millis(i64::MAX / 2)),
        ..scope()
    };
    assert_eq!(adapter.fetch(&narrowed).expect("fetch"), recs);
}

#[test]
fn fr_src_09_adapter_fetch_json_matches_parse() {
    let adapter = FactorBookAdapter::from_json(sid(), at(), fixture("book_v1.json"));
    let got = adapter.fetch(&scope()).expect("fetch");
    assert_eq!(
        got,
        parse_factor_book_json(&sid(), at(), &fixture("book_v1.json")).expect("parse")
    );
}

#[test]
fn fr_src_09_schema_version_other_than_1_is_unsupported() {
    for v in ["0", "2", "10"] {
        let book = format!("# factorcheck-factor-book schema_version={v}\n{BOOK_HEADER}");
        assert_eq!(
            parse_factor_book_csv(&sid(), at(), book.as_bytes()),
            Err(SourceError::UnsupportedSchemaVersion),
            "book {v}"
        );
        let rc = format!("# factorcheck-receivables schema_version={v}\n{REC_HEADER}");
        assert_eq!(
            parse_receivables_csv(&sid(), at(), rc.as_bytes()),
            Err(SourceError::UnsupportedSchemaVersion),
            "receivables {v}"
        );
        let json = format!(r#"{{"schema_version":{v},"rows":[]}}"#);
        assert_eq!(
            parse_factor_book_json(&sid(), at(), json.as_bytes()),
            Err(SourceError::UnsupportedSchemaVersion),
            "json {v}"
        );
    }
}

#[test]
fn fr_src_09_header_only_files_are_empty() {
    let book = format!("{BOOK_BANNER}{BOOK_HEADER}");
    assert_eq!(
        parse_factor_book_csv(&sid(), at(), book.as_bytes()),
        Ok(vec![])
    );
    let rc = format!("{REC_BANNER}{REC_HEADER}");
    assert_eq!(
        parse_receivables_csv(&sid(), at(), rc.as_bytes()),
        Ok(vec![])
    );
    assert_eq!(
        parse_factor_book_json(&sid(), at(), br#"{"schema_version":1,"rows":[]}"#),
        Ok(vec![])
    );
}

#[test]
fn fr_src_09_receivables_cover_both_customer_kinds_and_zero_amounts() {
    let rc = format!(
        "{REC_BANNER}{REC_HEADER}D000000001,2026-04-01,2026-04-01,0,0\nE000000000,2026-04-01,2026-06-30,7,0\n"
    );
    let recs = parse_receivables_csv(&sid(), at(), rc.as_bytes()).expect("parse");
    assert_eq!(rcv(&recs[0]).customer.kind(), CustomerKind::Duns);
    assert_eq!(rcv(&recs[0]).period_start, rcv(&recs[0]).period_end);
    assert_eq!(rcv(&recs[1]).customer.kind(), CustomerKind::Ein);
    assert_eq!(rcv(&recs[1]).opening, usd(7));
}

#[test]
fn fr_src_09_property_csv_roundtrip() {
    let one = (
        proptest::array::uniform16(any::<u8>()),
        proptest::array::uniform32(any::<u8>()),
        0i128..=i128::MAX / 4,
        0i128..=i128::MAX / 4,
        proptest::option::of((0i32..3_000_000, 0i128..=i128::MAX / 4)),
    );
    runner()
        .run(&proptest::collection::vec(one, 0..10), |rows| {
            let mut text = format!("{BOOK_BANNER}{BOOK_HEADER}");
            let mut lines = vec![];
            for (p, k, face, out, receipt) in &rows {
                let (rd, ra) = match receipt {
                    Some((d, a)) => (Date::from_days(*d).expect("d").to_iso(), a.to_string()),
                    None => (String::new(), String::new()),
                };
                let line = format!(
                    "{},{},{},{},{},{}",
                    PurchaseId::from_bytes(*p).to_hex(),
                    InvoiceKey::from_bytes(*k).to_hex(),
                    face,
                    out,
                    rd,
                    ra
                );
                text.push_str(&line);
                text.push('\n');
                lines.push(line);
            }
            let recs = parse_factor_book_csv(&sid(), at(), text.as_bytes()).expect("parse");
            prop_assert_eq!(recs.len(), rows.len());
            for (rec, ((p, k, face, out, receipt), line)) in
                recs.iter().zip(rows.iter().zip(&lines))
            {
                let r = row(rec);
                prop_assert_eq!(r.purchase_id.as_bytes(), p);
                prop_assert_eq!(r.invoice_key_ref.as_bytes(), k);
                prop_assert_eq!(r.face.minor(), *face);
                prop_assert_eq!(r.outstanding.minor(), *out);
                prop_assert_eq!(r.receipt_date.map(|d| d.days()), receipt.map(|(d, _)| d));
                prop_assert_eq!(r.receipt_amount.map(|a| a.minor()), receipt.map(|(_, a)| a));
                prop_assert_eq!(rec.raw.as_slice(), line.as_bytes());
            }
            Ok(())
        })
        .expect("property");
}

#[test]
fn fr_src_09_property_csv_and_json_agree() {
    let one = (
        proptest::array::uniform16(any::<u8>()),
        proptest::array::uniform32(any::<u8>()),
        0i128..=i128::MAX / 4,
        0i128..=i128::MAX / 4,
        proptest::option::of((0i32..3_000_000, 0i128..=i128::MAX / 4)),
    );
    runner()
        .run(&proptest::collection::vec(one, 0..10), |rows| {
            let mut csv = format!("{BOOK_BANNER}{BOOK_HEADER}");
            let mut objs = vec![];
            for (p, k, face, out, receipt) in &rows {
                let ph = PurchaseId::from_bytes(*p).to_hex();
                let kh = InvoiceKey::from_bytes(*k).to_hex();
                let mut o = serde_json::json!({
                    "purchase_id": ph, "invoice_key_ref": kh,
                    "face_minor": face.to_string(), "outstanding_minor": out.to_string(),
                });
                let (rd, ra) = match receipt {
                    Some((d, a)) => {
                        let ds = Date::from_days(*d).expect("d").to_iso();
                        o["receipt_date"] = ds.clone().into();
                        o["receipt_minor"] = a.to_string().into();
                        (ds, a.to_string())
                    }
                    None => (String::new(), String::new()),
                };
                csv.push_str(&format!("{ph},{kh},{face},{out},{rd},{ra}\n"));
                objs.push(o);
            }
            let json = serde_json::json!({"schema_version": 1, "rows": objs}).to_string();
            let a = parse_factor_book_csv(&sid(), at(), csv.as_bytes()).expect("csv");
            let b = parse_factor_book_json(&sid(), at(), json.as_bytes()).expect("json");
            let facts = |v: &[SourceRecord]| v.iter().map(|r| r.fact.clone()).collect::<Vec<_>>();
            prop_assert_eq!(facts(&a), facts(&b));
            Ok(())
        })
        .expect("property");
}
