//! FR-SRC-10 (D-05, D-s1-l1d-5): adapters apply no business rules; a rejected or ambiguous field is an adapter
//! error, never a guess. Covers the factor-book adapter here and the bank adapter in
//! `crates/adapters/src-bank/tests/fr_src_10_no_guessing.rs`. API as in `fr_src_09_factorbook.rs`.
//!
//! Error table (provisional D-s1-l1d-5, field names are schema names, never values):
//!   banner missing or not `# factorcheck-<kind> schema_version=<digits>`        Malformed
//!   version other than 1                                                          UnsupportedSchemaVersion
//!   CSV header or JSON key outside the schema (unknown column or key)             RejectedField{<name>}
//!   CSV header missing a column or reordered; wrong cell count; missing JSON key;
//!     JSON `rows` not an array; JSON `*_minor` not a string; `null` member;
//!     not valid JSON; not UTF-8; blank line                                        Malformed
//!   hex of the wrong length or alphabet; bad date; bad customer id;
//!     amount not a plain decimal integer (sign, point, exponent, space, empty)     Malformed
//!   negative amount                                                               RejectedField{<amount column>}
//!   half-filled receipt (date xor amount)                                         RejectedField{<the empty one>}
//!   period_end before period_start                                                RejectedField{"period_end"}
//! A value that is merely unusual but schema-valid (outstanding above face, receipt above outstanding, receipt
//! with a zero outstanding, duplicate purchase ids) is carried as is: no business rule.

use factorcheck_domain::shared::{Instant, SourceId};
use factorcheck_ports::error::SourceError;
use factorcheck_ports::source::{CanonicalFact, SourceRecord};
use factorcheck_src_factorbook::{
    parse_factor_book_csv, parse_factor_book_json, parse_receivables_csv,
};

const PID: &str = "000102030405060708090a0b0c0d0e0f";
const KEY: &str = "5f4dcc3b5aa765d61d8327deb882cf995f4dcc3b5aa765d61d8327deb882cf99";
const BOOK_BANNER: &str = "# factorcheck-factor-book schema_version=1\n";
const BOOK_HEADER: &str =
    "purchase_id,invoice_key_ref,face_minor,outstanding_minor,receipt_date,receipt_minor\n";
const REC_BANNER: &str = "# factorcheck-receivables schema_version=1\n";
const REC_HEADER: &str = "customer_id,period_start,period_end,opening_minor,closing_minor\n";

fn sid() -> SourceId {
    SourceId::new("fb").expect("id")
}

fn at() -> Instant {
    Instant::from_millis(1)
}

fn book(rows: &[String]) -> Result<Vec<SourceRecord>, SourceError> {
    let mut s = format!("{BOOK_BANNER}{BOOK_HEADER}");
    for r in rows {
        s.push_str(r);
        s.push('\n');
    }
    parse_factor_book_csv(&sid(), at(), s.as_bytes())
}

fn one(face: &str, out: &str, rd: &str, ra: &str) -> Result<Vec<SourceRecord>, SourceError> {
    book(&[format!("{PID},{KEY},{face},{out},{rd},{ra}")])
}

fn rcv(rows: &[&str]) -> Result<Vec<SourceRecord>, SourceError> {
    let mut s = format!("{REC_BANNER}{REC_HEADER}");
    for r in rows {
        s.push_str(r);
        s.push('\n');
    }
    parse_receivables_csv(&sid(), at(), s.as_bytes())
}

fn rejected(field: &str) -> Result<Vec<SourceRecord>, SourceError> {
    Err(SourceError::RejectedField {
        field: field.into(),
    })
}

fn json_row(extra: &str) -> String {
    format!(
        r#"{{"schema_version":1,"rows":[{{"purchase_id":"{PID}","invoice_key_ref":"{KEY}","face_minor":"10","outstanding_minor":"10"{extra}}}]}}"#
    )
}

fn pj(text: &str) -> Result<Vec<SourceRecord>, SourceError> {
    parse_factor_book_json(&sid(), at(), text.as_bytes())
}

#[test]
fn fr_src_10_half_filled_receipt_is_rejected_field() {
    assert_eq!(one("10", "10", "2026-03-04", ""), rejected("receipt_minor"));
    assert_eq!(one("10", "10", "", "5"), rejected("receipt_date"));
    assert_eq!(
        pj(&json_row(r#","receipt_date":"2026-03-04""#)),
        rejected("receipt_minor")
    );
    assert_eq!(
        pj(&json_row(r#","receipt_minor":"5""#)),
        rejected("receipt_date")
    );
}

#[test]
fn fr_src_10_negative_amounts_are_rejected_fields() {
    assert_eq!(one("-1", "10", "", ""), rejected("face_minor"));
    assert_eq!(one("10", "-1", "", ""), rejected("outstanding_minor"));
    assert_eq!(
        one("10", "10", "2026-03-04", "-1"),
        rejected("receipt_minor")
    );
    assert_eq!(
        rcv(&["E123456789,2026-01-01,2026-03-31,-1,5"]),
        rejected("opening_minor")
    );
    assert_eq!(
        rcv(&["E123456789,2026-01-01,2026-03-31,5,-1"]),
        rejected("closing_minor")
    );
    assert_eq!(
        pj(&json_row("").replace(r#""face_minor":"10""#, r#""face_minor":"-10""#)),
        rejected("face_minor")
    );
}

#[test]
fn fr_src_10_non_integer_or_decorated_amounts_are_malformed_never_rounded() {
    for a in [
        "", "1.5", "100.00", "1e3", " 7", "7 ", "+7", "0x10", "1,5", "abc", "٣",
    ] {
        assert_eq!(
            one(a, "10", "", ""),
            Err(SourceError::Malformed),
            "face {a:?}"
        );
        assert_eq!(
            one("10", a, "", ""),
            Err(SourceError::Malformed),
            "out {a:?}"
        );
    }
    assert_eq!(
        one("10", "10", "2026-03-04", "1.5"),
        Err(SourceError::Malformed)
    );
}

#[test]
fn fr_src_10_bad_hex_and_dates_are_malformed() {
    let short_pid = &PID[..30];
    let short_key = &KEY[..62];
    let bad_rows = [
        format!("{short_pid},{KEY},1,1,,"),
        format!("{PID}00,{KEY},1,1,,"),
        format!("{}zz,{KEY},1,1,,", &PID[..30]),
        format!("{PID},{short_key},1,1,,"),
        format!("{PID},{KEY}00,1,1,,"),
        format!("{PID},{}g,1,1,,", &KEY[..63]),
        format!("{PID},{KEY},1,1,2026-02-30,5"),
        format!("{PID},{KEY},1,1,2026-3-4,5"),
        format!("{PID},{KEY},1,1,04/03/2026,5"),
    ];
    for r in bad_rows {
        assert_eq!(
            book(std::slice::from_ref(&r)),
            Err(SourceError::Malformed),
            "{r}"
        );
    }
}

#[test]
fn fr_src_10_unknown_column_or_key_is_rejected_field() {
    let text = format!("{BOOK_BANNER}purchase_id,invoice_key_ref,face_minor,outstanding_minor,receipt_date,receipt_minor,note\n");
    assert_eq!(
        parse_factor_book_csv(&sid(), at(), text.as_bytes()),
        rejected("note")
    );
    let rc =
        format!("{REC_BANNER}customer_id,period_start,period_end,opening_minor,closing_minor,x\n");
    assert_eq!(
        parse_receivables_csv(&sid(), at(), rc.as_bytes()),
        rejected("x")
    );
    assert_eq!(pj(&json_row(r#","memo":"x""#)), rejected("memo"));
    assert_eq!(
        pj(&json_row("").replace(r#""rows""#, r#""extra":1,"rows""#)),
        rejected("extra")
    );
}

#[test]
fn fr_src_10_missing_reordered_or_miscounted_columns_are_malformed() {
    for header in [
        "purchase_id,invoice_key_ref,face_minor,outstanding_minor,receipt_date",
        "invoice_key_ref,purchase_id,face_minor,outstanding_minor,receipt_date,receipt_minor",
        "",
    ] {
        let text = format!("{BOOK_BANNER}{header}\n");
        assert_eq!(
            parse_factor_book_csv(&sid(), at(), text.as_bytes()),
            Err(SourceError::Malformed),
            "{header}"
        );
    }
    assert_eq!(
        book(&[format!("{PID},{KEY},1,1,")]),
        Err(SourceError::Malformed)
    );
    assert_eq!(
        book(&[format!("{PID},{KEY},1,1,,,")]),
        Err(SourceError::Malformed)
    );
}

#[test]
fn fr_src_10_missing_banner_and_garbled_banner_are_malformed() {
    for text in [
        String::new(),
        BOOK_HEADER.to_string(),
        format!("# factorcheck-factor-book\n{BOOK_HEADER}"),
        format!("# factorcheck-factor-book schema_version=\n{BOOK_HEADER}"),
        format!("# factorcheck-factor-book schema_version=1.0\n{BOOK_HEADER}"),
        format!("# factorcheck-receivables schema_version=1\n{BOOK_HEADER}"),
    ] {
        assert_eq!(
            parse_factor_book_csv(&sid(), at(), text.as_bytes()),
            Err(SourceError::Malformed),
            "{text:?}"
        );
    }
    let wrong = format!("{BOOK_BANNER}{REC_HEADER}");
    assert_eq!(
        parse_receivables_csv(&sid(), at(), wrong.as_bytes()),
        Err(SourceError::Malformed)
    );
}

#[test]
fn fr_src_10_bad_receivables_fields() {
    for r in [
        "X123456789,2026-01-01,2026-03-31,1,1",
        "E12345678,2026-01-01,2026-03-31,1,1",
        "E1234567890,2026-01-01,2026-03-31,1,1",
        "e123456789,2026-01-01,2026-03-31,1,1",
        "E12345678a,2026-01-01,2026-03-31,1,1",
        "E123456789,2026-13-01,2026-03-31,1,1",
        "E123456789,2026-01-01,2026-02-30,1,1",
        "E123456789,2026-01-01,2026-03-31,1.5,1",
        "E123456789,2026-01-01,2026-03-31,1,",
        "E123456789,2026-01-01,2026-03-31,1",
    ] {
        assert_eq!(rcv(&[r]), Err(SourceError::Malformed), "{r}");
    }
    assert_eq!(
        rcv(&["E123456789,2026-04-01,2026-03-31,1,1"]),
        rejected("period_end")
    );
}

#[test]
fn fr_src_10_json_shape_errors_are_malformed() {
    let cases = [
        String::new(),
        "not json".to_string(),
        "[]".to_string(),
        r#"{"rows":[]}"#.to_string(),
        r#"{"schema_version":"1","rows":[]}"#.to_string(),
        r#"{"schema_version":1.0,"rows":[]}"#.to_string(),
        r#"{"schema_version":1,"rows":{}}"#.to_string(),
        r#"{"schema_version":1}"#.to_string(),
        // `*_minor` as a JSON number, never a string.
        json_row("").replace(r#""face_minor":"10""#, r#""face_minor":10"#),
        // null is never used for an absent value.
        json_row(r#","receipt_date":null,"receipt_minor":null"#),
        // missing required key.
        json_row("").replace(r#""face_minor":"10","#, ""),
        // receivables not an array.
        json_row("").replace("}]}", r#"}],"receivables":{}}"#),
    ];
    for c in cases {
        assert_eq!(pj(&c), Err(SourceError::Malformed), "{c}");
    }
}

#[test]
fn fr_src_10_non_utf8_and_blank_lines_are_malformed() {
    let mut bytes = format!("{BOOK_BANNER}{BOOK_HEADER}").into_bytes();
    bytes.extend_from_slice(&[0xff, 0xfe, b'\n']);
    assert_eq!(
        parse_factor_book_csv(&sid(), at(), &bytes),
        Err(SourceError::Malformed)
    );
    let text = format!("{BOOK_BANNER}{BOOK_HEADER}\n{PID},{KEY},1,1,,\n");
    assert_eq!(
        parse_factor_book_csv(&sid(), at(), text.as_bytes()),
        Err(SourceError::Malformed)
    );
    assert_eq!(
        parse_factor_book_json(&sid(), at(), &[0xff, 0xfe]),
        Err(SourceError::Malformed)
    );
}

#[test]
fn fr_src_10_one_bad_row_fails_the_whole_export_no_partial_result() {
    let good = format!("{PID},{KEY},1,1,,");
    let bad = format!("{PID},{KEY},x,1,,");
    assert_eq!(
        book(&[good.clone(), bad, good]),
        Err(SourceError::Malformed)
    );
}

#[test]
fn fr_src_10_no_business_rules_unusual_but_valid_values_pass_through() {
    // outstanding above face, receipt above outstanding, receipt on a zero-outstanding purchase,
    // a receipt date before nothing in particular, and a duplicated purchase id.
    let rows = [
        format!("{PID},{KEY},10,500,,"),
        format!("{PID},{KEY},10,0,2026-03-04,99999"),
        format!("{PID},{KEY},10,0,1970-01-01,1"),
    ];
    let recs = book(&rows).expect("no rules applied");
    assert_eq!(recs.len(), 3);
    let CanonicalFact::FactorBookRow(r) = &recs[0].fact else {
        panic!("row")
    };
    assert_eq!(r.outstanding.minor(), 500);
    assert_eq!(r.face.minor(), 10);
}

#[test]
fn fr_src_10_errors_carry_field_names_never_values() {
    let err = one("-98765", "10", "", "").unwrap_err();
    assert_eq!(err.code(), "source.rejected_field");
    assert!(!format!("{err:?}{err}").contains("98765"));
    let err = one("98765.5", "10", "", "").unwrap_err();
    assert_eq!(err.code(), "source.malformed");
    assert!(!format!("{err:?}{err}").contains("98765"));
}

#[test]
fn fr_src_10_error_codes_match_the_wire_doc() {
    assert_eq!(
        parse_factor_book_csv(
            &sid(),
            at(),
            b"# factorcheck-factor-book schema_version=3\n"
        )
        .unwrap_err()
        .code(),
        "source.unsupported_schema_version"
    );
    assert_eq!(
        parse_factor_book_csv(&sid(), at(), b"").unwrap_err().code(),
        "source.malformed"
    );
}
