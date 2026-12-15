//! FR-SRC-08 (D-05, D-s1-l1d-1..3): the mock bank export adapter. Format in `docs/wire/bank.md`.
//!
//! Expected API of `factorcheck_src_bank` (NOT frozen in Stage 0; provisional D-s1-l1d-1, lane L1d implements it):
//!   pub fn parse_bank_csv(source_id: &SourceId, captured_at: Instant, export: &[u8])
//!       -> Result<Vec<SourceRecord>, SourceError>
//!   pub struct BankAdapter;  impl BankAdapter { pub fn new(source_id: SourceId, captured_at: Instant,
//!       export: Vec<u8>) -> BankAdapter }  impl SourceAdapter for BankAdapter
//! Each data row yields one `SourceRecord` in file order: fact `CanonicalFact::BankFlow`, evidence source type
//! `Bank`, method `Unverified`, `captured_at` as given, `paid_status_reported` false (D-s1-l1d-2), `raw` the exact
//! bytes of the data line (no newline), `proof_ref` the SHA-256 of `raw` (FR-ZK-05). `fetch` ignores the scope
//! filters (a bank export has no customer or invoice reference; D-s1-l1d-3) and parses the export it holds.
//! Errors (FR-SRC-10, never a guess): first line not `# factorcheck-bank schema_version=<digits>` is `Malformed`;
//! a version other than 1 is `UnsupportedSchemaVersion`; a header with an unknown column name is
//! `RejectedField{field: <column>}`; a header that lacks a column, reorders them or has a wrong column count in
//! a row is `Malformed`; a non-integer or empty amount, bad date, bad hash, non-UTF-8 is `Malformed`; a negative
//! amount is `RejectedField{"amount_minor"}`; a direction other than `in` or `out` is
//! `RejectedField{"direction"}`. Errors never carry values.

use factorcheck_domain::shared::{
    ContentHash, Date, EvidenceMethod, Instant, Money, ProofRef, SourceId, SourceType,
};
use factorcheck_ports::error::SourceError;
use factorcheck_ports::source::{
    BankFlow, CanonicalFact, FetchScope, FlowDirection, SourceAdapter, SourceRecord,
};
use factorcheck_src_bank::{parse_bank_csv, BankAdapter};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

const BANNER: &str = "# factorcheck-bank schema_version=1\n";
const HEADER: &str = "date,amount_minor,direction,counterparty_hash,reference\n";
const ACME: &str = "0a8e6815850150bcd45bde5a125a14e304255386ce58b9cefc56ed905e5a75d4";
const GLOBEX: &str = "60f25a22905f4a8738a73db2daa5a1cb88f26f524b04e2e0a14a843f94d22e16";

fn sid() -> SourceId {
    SourceId::new("bank-main").expect("source id")
}

fn at() -> Instant {
    Instant::from_millis(1_780_000_000_000)
}

fn parse(text: &str) -> Result<Vec<SourceRecord>, SourceError> {
    parse_bank_csv(&sid(), at(), text.as_bytes())
}

fn doc(rows: &[&str]) -> String {
    let mut s = format!("{BANNER}{HEADER}");
    for r in rows {
        s.push_str(r);
        s.push('\n');
    }
    s
}

fn flow(rec: &SourceRecord) -> &BankFlow {
    match &rec.fact {
        CanonicalFact::BankFlow(f) => f,
        other => panic!("expected BankFlow, got {other:?}"),
    }
}

fn sha(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn fixture() -> Vec<u8> {
    let p =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/bank/statement_v1.csv");
    std::fs::read(p).expect("fixture")
}

fn runner() -> TestRunner {
    TestRunner::new_with_rng(
        Config {
            cases: 128,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[8u8; 32]),
    )
}

#[test]
fn fr_src_08_fixture_yields_inflows_and_outflows_in_file_order() {
    let recs = parse_bank_csv(&sid(), at(), &fixture()).expect("parse");
    assert_eq!(recs.len(), 3);
    let expect = [
        ((2026, 3, 4), 20_000, FlowDirection::Inflow, ACME),
        ((2026, 3, 5), 5_000, FlowDirection::Outflow, GLOBEX),
        ((2026, 3, 6), 100_000, FlowDirection::Inflow, ACME),
    ];
    for (rec, ((y, m, d), minor, dir, hash)) in recs.iter().zip(expect) {
        let f = flow(rec);
        assert_eq!(f.date, Date::from_ymd(y, m, d).expect("date"));
        assert_eq!(f.amount, Money::usd(minor).expect("money"));
        assert_eq!(f.direction, dir);
        assert_eq!(
            f.counterparty_hash,
            ContentHash::from_hex(hash).expect("hash")
        );
    }
}

#[test]
fn fr_src_08_counterparty_hash_is_carried_as_is() {
    let recs = parse(&doc(&[&format!("2026-01-02,1,in,{ACME},x")])).expect("parse");
    assert_eq!(
        flow(&recs[0]).counterparty_hash.as_bytes(),
        &sha(b"ACME PAYMENTS LLC")
    );
}

#[test]
fn fr_src_08_evidence_is_bank_source_with_raw_row_and_content_hash() {
    let row = format!("2026-03-04,20000,in,{ACME},INV-1001 settlement");
    let recs = parse(&doc(&[&row])).expect("parse");
    let ev = &recs[0].evidence;
    assert_eq!(ev.source_id, sid());
    assert_eq!(ev.source_type, SourceType::Bank);
    assert_eq!(ev.method, EvidenceMethod::Unverified);
    assert_eq!(ev.captured_at, at());
    assert!(!ev.paid_status_reported);
    assert_eq!(recs[0].raw.as_slice(), row.as_bytes());
    assert_eq!(ev.proof_ref, ProofRef::from_bytes(sha(row.as_bytes())));
}

#[test]
fn fr_src_08_adapter_fetch_matches_parse_and_ignores_scope_filters() {
    let adapter = BankAdapter::new(sid(), at(), fixture());
    assert!(!adapter.paid_status_reported());
    let scope = FetchScope {
        source_id: sid(),
        customer: None,
        references: vec![],
        since: None,
    };
    let got = adapter.fetch(&scope).expect("fetch");
    assert_eq!(
        got,
        parse_bank_csv(&sid(), at(), &fixture()).expect("parse")
    );
    let narrowed = FetchScope {
        since: Some(Instant::from_millis(i64::MAX / 2)),
        ..scope
    };
    assert_eq!(adapter.fetch(&narrowed).expect("fetch"), got);
}

#[test]
fn fr_src_08_adapter_fetch_surfaces_parse_errors() {
    let adapter = BankAdapter::new(sid(), at(), b"garbage".to_vec());
    let scope = FetchScope {
        source_id: sid(),
        customer: None,
        references: vec![],
        since: None,
    };
    assert_eq!(adapter.fetch(&scope), Err(SourceError::Malformed));
}

#[test]
fn fr_src_08_header_only_export_is_empty_and_final_newline_is_optional() {
    assert_eq!(parse(&doc(&[])), Ok(vec![]));
    let no_final_nl = format!("{BANNER}{HEADER}2026-03-04,5,out,{ACME},r");
    let recs = parse(&no_final_nl).expect("parse");
    assert_eq!(recs.len(), 1);
    assert_eq!(flow(&recs[0]).direction, FlowDirection::Outflow);
}

#[test]
fn fr_src_08_unsupported_schema_version() {
    for v in ["0", "2", "99"] {
        let text = format!("# factorcheck-bank schema_version={v}\n{HEADER}");
        assert_eq!(
            parse(&text),
            Err(SourceError::UnsupportedSchemaVersion),
            "v{v}"
        );
    }
}

#[test]
fn fr_src_08_missing_or_garbled_banner_is_malformed() {
    for text in [
        String::new(),
        HEADER.to_string(),
        format!("# factorcheck-bank\n{HEADER}"),
        format!("# factorcheck-bank schema_version=x\n{HEADER}"),
        format!("# factorcheck-factor-book schema_version=1\n{HEADER}"),
    ] {
        assert_eq!(parse(&text), Err(SourceError::Malformed), "{text:?}");
    }
}

#[test]
fn fr_src_08_unknown_header_column_is_rejected_field() {
    let text = format!("{BANNER}date,amount_minor,direction,counterparty_hash,reference,memo\n");
    assert_eq!(
        parse(&text),
        Err(SourceError::RejectedField {
            field: "memo".into()
        })
    );
}

#[test]
fn fr_src_08_missing_or_reordered_header_is_malformed() {
    for header in [
        "date,amount_minor,direction,counterparty_hash",
        "amount_minor,date,direction,counterparty_hash,reference",
        "",
    ] {
        let text = format!("{BANNER}{header}\n");
        assert_eq!(parse(&text), Err(SourceError::Malformed), "{header}");
    }
}

#[test]
fn fr_src_08_wrong_column_count_is_malformed() {
    for row in [
        format!("2026-03-04,20000,in,{ACME}"),
        format!("2026-03-04,20000,in,{ACME},ref,extra"),
    ] {
        assert_eq!(parse(&doc(&[&row])), Err(SourceError::Malformed), "{row}");
    }
}

#[test]
fn fr_src_08_bad_direction_is_rejected_field() {
    for d in ["IN", "inflow", "credit", "", "+", "In"] {
        let row = format!("2026-03-04,1,{d},{ACME},r");
        assert_eq!(
            parse(&doc(&[&row])),
            Err(SourceError::RejectedField {
                field: "direction".into()
            }),
            "{d:?}"
        );
    }
}

#[test]
fn fr_src_08_negative_amount_is_rejected_field() {
    let row = format!("2026-03-04,-5,out,{ACME},r");
    assert_eq!(
        parse(&doc(&[&row])),
        Err(SourceError::RejectedField {
            field: "amount_minor".into()
        })
    );
}

#[test]
fn fr_src_08_non_integer_amount_is_malformed_never_rounded() {
    for a in [
        "", "abc", "1.5", "100.00", "1e3", " 7", "7 ", "+7", "0x10", "1,5",
    ] {
        let row = format!("2026-03-04,{a},in,{ACME},r");
        assert_eq!(parse(&doc(&[&row])), Err(SourceError::Malformed), "{a:?}");
    }
}

#[test]
fn fr_src_08_amount_beyond_i128_is_malformed() {
    let row = format!("2026-03-04,{}0,in,{ACME},r", i128::MAX);
    assert_eq!(parse(&doc(&[&row])), Err(SourceError::Malformed));
}

#[test]
fn fr_src_08_bad_date_is_malformed() {
    for d in [
        "2026-02-30",
        "2026-13-01",
        "20260304",
        "04/03/2026",
        "",
        "2026-3-4",
    ] {
        let row = format!("{d},1,in,{ACME},r");
        assert_eq!(parse(&doc(&[&row])), Err(SourceError::Malformed), "{d:?}");
    }
}

#[test]
fn fr_src_08_bad_counterparty_hash_is_malformed() {
    let short = &ACME[..62];
    let nonhex = format!("{}zz", &ACME[..62]);
    for h in [
        short.to_string(),
        nonhex,
        String::new(),
        format!("{ACME}00"),
    ] {
        let row = format!("2026-03-04,1,in,{h},r");
        assert_eq!(parse(&doc(&[&row])), Err(SourceError::Malformed), "{h}");
    }
}

#[test]
fn fr_src_08_non_utf8_export_is_malformed() {
    let mut bytes = doc(&[]).into_bytes();
    bytes.extend_from_slice(b"2026-03-04,1,in,");
    bytes.extend_from_slice(&[0xff, 0xfe]);
    assert_eq!(
        parse_bank_csv(&sid(), at(), &bytes),
        Err(SourceError::Malformed)
    );
}

#[test]
fn fr_src_08_blank_line_between_rows_is_malformed() {
    let text = format!("{BANNER}{HEADER}\n2026-03-04,1,in,{ACME},r\n");
    assert_eq!(parse(&text), Err(SourceError::Malformed));
}

#[test]
fn fr_src_08_applies_no_business_rules() {
    // zero amounts, repeated rows, unsorted dates and a far-future date are carried, not filtered.
    let a = format!("2026-03-06,0,in,{ACME},r");
    let b = format!("2026-03-01,7,out,{GLOBEX},r");
    let recs = parse(&doc(&[&a, &a, &b, &format!("2999-12-31,1,in,{ACME},r")])).expect("parse");
    assert_eq!(recs.len(), 4);
    assert_eq!(flow(&recs[0]), flow(&recs[1]));
    assert_eq!(flow(&recs[2]).amount.minor(), 7);
    assert_eq!(flow(&recs[0]).amount.minor(), 0);
}

#[test]
fn fr_src_08_errors_carry_field_names_never_values() {
    let secret = "-98765";
    let row = format!("2026-03-04,{secret},in,{ACME},r");
    let err = parse(&doc(&[&row])).unwrap_err();
    assert!(!format!("{err:?}{err}").contains("98765"));
    assert_eq!(err.code(), "source.rejected_field");
}

#[test]
fn fr_src_08_property_render_then_parse_roundtrips() {
    let row = (
        0i32..3_000_000,
        0i128..=i128::MAX / 2,
        any::<bool>(),
        proptest::array::uniform32(any::<u8>()),
        "[A-Za-z0-9 ._-]{0,20}",
    );
    runner()
        .run(&proptest::collection::vec(row, 0..12), |rows| {
            let mut text = format!("{BANNER}{HEADER}");
            let mut lines = vec![];
            for (days, minor, inflow, hash, reference) in &rows {
                let date = Date::from_days(*days).expect("date");
                let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
                let line = format!(
                    "{},{},{},{},{}",
                    date.to_iso(),
                    minor,
                    if *inflow { "in" } else { "out" },
                    hex,
                    reference
                );
                text.push_str(&line);
                text.push('\n');
                lines.push(line);
            }
            let recs = parse(&text).expect("parse");
            prop_assert_eq!(recs.len(), rows.len());
            for (rec, ((days, minor, inflow, hash, _), line)) in
                recs.iter().zip(rows.iter().zip(&lines))
            {
                let f = flow(rec);
                prop_assert_eq!(f.date.days(), *days);
                prop_assert_eq!(f.amount.minor(), *minor);
                prop_assert_eq!(
                    f.direction,
                    if *inflow {
                        FlowDirection::Inflow
                    } else {
                        FlowDirection::Outflow
                    }
                );
                prop_assert_eq!(f.counterparty_hash.as_bytes(), hash);
                prop_assert_eq!(rec.raw.as_slice(), line.as_bytes());
                prop_assert_eq!(rec.evidence.proof_ref.as_bytes(), &sha(line.as_bytes()));
            }
            Ok(())
        })
        .expect("property");
}

#[test]
fn fr_src_08_property_parse_is_deterministic_and_never_panics_on_noise() {
    runner()
        .run(&proptest::collection::vec(any::<u8>(), 0..200), |bytes| {
            let a = parse_bank_csv(&sid(), at(), &bytes);
            let b = parse_bank_csv(&sid(), at(), &bytes);
            prop_assert_eq!(a, b);
            Ok(())
        })
        .expect("property");
}
