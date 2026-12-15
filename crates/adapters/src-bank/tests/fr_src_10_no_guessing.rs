//! FR-SRC-10 (D-s1-l1d-5): the bank adapter applies no business rules and never guesses. The error table is in
//! `crates/adapters/src-factorbook/tests/fr_src_10_no_guessing.rs`; bank specifics are in the `fr_src_08` file.

use factorcheck_domain::shared::{Instant, SourceId};
use factorcheck_ports::error::SourceError;
use factorcheck_ports::source::{CanonicalFact, FlowDirection};
use factorcheck_src_bank::parse_bank_csv;

const HASH: &str = "0a8e6815850150bcd45bde5a125a14e304255386ce58b9cefc56ed905e5a75d4";

fn parse(rows: &[String]) -> Result<Vec<factorcheck_ports::source::SourceRecord>, SourceError> {
    let mut s = String::from(
        "# factorcheck-bank schema_version=1\ndate,amount_minor,direction,counterparty_hash,reference\n",
    );
    for r in rows {
        s.push_str(r);
        s.push('\n');
    }
    parse_bank_csv(
        &SourceId::new("bank").expect("id"),
        Instant::from_millis(1),
        s.as_bytes(),
    )
}

#[test]
fn fr_src_10_bank_ambiguous_direction_is_an_error_not_a_guess() {
    for d in ["", "in/out", "both", "IN", "Out", "1", "-"] {
        assert_eq!(
            parse(&[format!("2026-03-04,5,{d},{HASH},r")]),
            Err(SourceError::RejectedField {
                field: "direction".into()
            }),
            "{d:?}"
        );
    }
}

#[test]
fn fr_src_10_bank_unknown_column_is_rejected_field() {
    let text =
        "# factorcheck-bank schema_version=1\ndate,amount,direction,counterparty_hash,reference\n";
    assert_eq!(
        parse_bank_csv(
            &SourceId::new("b").expect("id"),
            Instant::from_millis(1),
            text.as_bytes()
        ),
        Err(SourceError::RejectedField {
            field: "amount".into()
        })
    );
}

#[test]
fn fr_src_10_bank_one_bad_row_fails_the_export() {
    let good = format!("2026-03-04,5,in,{HASH},r");
    let bad = format!("2026-03-04,5.00,in,{HASH},r");
    assert_eq!(
        parse(&[good.clone(), bad, good]),
        Err(SourceError::Malformed)
    );
}

#[test]
fn fr_src_10_bank_no_business_rules_on_amounts_or_pairs() {
    // a refund-looking outflow equal to an inflow is not netted, matched or dropped.
    let recs = parse(&[
        format!("2026-03-04,1000000000000,in,{HASH},r"),
        format!("2026-03-04,1000000000000,out,{HASH},r"),
    ])
    .expect("parse");
    assert_eq!(recs.len(), 2);
    let dirs: Vec<FlowDirection> = recs
        .iter()
        .map(|r| match &r.fact {
            CanonicalFact::BankFlow(f) => f.direction,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(dirs, [FlowDirection::Inflow, FlowDirection::Outflow]);
}
