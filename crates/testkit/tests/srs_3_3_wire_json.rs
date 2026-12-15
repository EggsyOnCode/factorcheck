//! SRS 1.4 / 3.3 / 3.4, `docs/wire/encoding.md`: JSON forms of the shared value objects and event payloads
//! (lane L1a). Lives in the testkit crate because the domain's dev-dependencies are limited to proptest (NFR-04).
//!
//! Frozen shapes: fixed bytes are lowercase hex strings; `Tag` is `{"value": hex32, "epoch": n}`; `Money` is
//! `{"currency": "USD", "minor": "<i128 decimal string>"}`; `Date` is `YYYY-MM-DD`; `Instant` and `BasisPoints` are
//! integers; deserialization re-runs the validating constructors. (`CustomerId` is the frozen struct form
//! `{"kind": "ein", "digits": "123456789"}`, per `crates/domain/src/shared/refs.rs`; the encoding table's
//! `E123456789` string form disagrees with it and is reported to the orchestrator, not tested here.)

use factorcheck_domain::events::EventPayload;
use factorcheck_domain::shared::{
    BasisPoints, Currency, CustomerId, CustomerInvoiceRef, CustomerKind, Date, Instant, InvoiceKey,
    KeyEpoch, Money, ParticipantId, PoNumber, SignedMoney, Tag,
};
use serde_json::{json, Value};

fn roundtrip<T>(value: &T) -> T
where
    T: serde::Serialize + serde::de::DeserializeOwned,
{
    let text = serde_json::to_string(value).expect("serialize");
    serde_json::from_str(&text).expect("deserialize")
}

#[test]
fn srs_3_3_wire_money_is_currency_and_decimal_string() {
    let m = Money::new(12_345, Currency::Usd).expect("money");
    assert_eq!(
        serde_json::to_value(m).expect("ser"),
        json!({"currency": "USD", "minor": "12345"})
    );
    assert_eq!(roundtrip(&m), m);
    let big = Money::usd(i128::MAX).expect("max");
    let v = serde_json::to_value(big).expect("ser");
    assert_eq!(v["minor"], json!("170141183460469231731687303715884105727"));
    assert_eq!(roundtrip(&big), big);
}

#[test]
fn srs_3_3_wire_money_rejects_negative_overflowing_and_non_numeric_minor() {
    for bad in [
        json!({"currency": "USD", "minor": "-1"}),
        json!({"currency": "USD", "minor": "170141183460469231731687303715884105728"}),
        json!({"currency": "USD", "minor": "12.5"}),
        json!({"currency": "USD", "minor": "abc"}),
        json!({"currency": "EUR", "minor": "1"}),
        json!({"currency": "USD", "minor": 5}),
    ] {
        assert!(
            serde_json::from_value::<Money>(bad.clone()).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn srs_3_3_wire_signed_money_allows_negative_minor() {
    let s = SignedMoney::new(-7, Currency::Usd);
    assert_eq!(
        serde_json::to_value(s).expect("ser"),
        json!({"currency": "USD", "minor": "-7"})
    );
    assert_eq!(roundtrip(&s), s);
}

#[test]
fn srs_3_3_wire_customer_id_roundtrips_and_validates() {
    let id = CustomerId::new(CustomerKind::Duns, "000000042").expect("id");
    assert_eq!(
        serde_json::to_value(id).expect("ser"),
        json!({"kind": "duns", "digits": "000000042"})
    );
    assert_eq!(roundtrip(&id), id);
    for bad in [
        json!({"kind": "ein", "digits": "12345"}),
        json!({"kind": "ssn", "digits": "123456789"}),
        json!({"kind": "ein", "digits": "12345678x"}),
    ] {
        assert!(
            serde_json::from_value::<CustomerId>(bad.clone()).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn srs_3_3_wire_references_are_plain_strings_validated_on_input() {
    let r = CustomerInvoiceRef::new("INV-1").expect("ref");
    assert_eq!(serde_json::to_value(&r).expect("ser"), json!("INV-1"));
    assert_eq!(roundtrip(&r), r);
    let p = PoNumber::new("PO-1").expect("po");
    assert_eq!(serde_json::to_value(&p).expect("ser"), json!("PO-1"));
    assert!(serde_json::from_value::<PoNumber>(json!("")).is_err());
    assert!(serde_json::from_value::<CustomerInvoiceRef>(json!("a\u{1f}b")).is_err());
    assert!(serde_json::from_value::<CustomerInvoiceRef>(json!("R".repeat(65))).is_err());
}

#[test]
fn srs_3_3_wire_fixed_bytes_are_lowercase_hex_and_accept_uppercase_input() {
    let id = ParticipantId::from_bytes([0xab; 16]);
    assert_eq!(
        serde_json::to_value(id).expect("ser"),
        json!("ab".repeat(16))
    );
    let upper: ParticipantId =
        serde_json::from_value(json!("AB".repeat(16))).expect("upper accepted");
    assert_eq!(upper, id);
    assert!(serde_json::from_value::<ParticipantId>(json!("ab")).is_err());
    assert!(serde_json::from_value::<ParticipantId>(json!(5)).is_err());
    let key = InvoiceKey::from_bytes([1; 32]);
    assert_eq!(roundtrip(&key), key);
}

#[test]
fn srs_3_3_wire_tag_is_value_and_epoch() {
    let tag = Tag::new([0x0f; 32], KeyEpoch::new(4));
    assert_eq!(
        serde_json::to_value(tag).expect("ser"),
        json!({"value": "0f".repeat(32), "epoch": 4})
    );
    assert_eq!(roundtrip(&tag), tag);
    assert!(serde_json::from_value::<Tag>(json!({"value": "0f", "epoch": 4})).is_err());
}

#[test]
fn srs_1_4_wire_date_instant_and_basis_points() {
    let d = Date::from_ymd(2024, 3, 7).expect("d");
    assert_eq!(serde_json::to_value(d).expect("ser"), json!("2024-03-07"));
    assert_eq!(roundtrip(&d), d);
    assert!(serde_json::from_value::<Date>(json!("2024-02-30")).is_err());
    let i = Instant::from_millis(1_700_000_000_123);
    assert_eq!(
        serde_json::to_value(i).expect("ser"),
        json!(1_700_000_000_123i64)
    );
    assert_eq!(roundtrip(&i), i);
    let bp = BasisPoints::new(8_500).expect("bp");
    assert_eq!(serde_json::to_value(bp).expect("ser"), json!(8_500));
    assert!(serde_json::from_value::<BasisPoints>(json!(10_001)).is_err());
    assert!(serde_json::from_value::<BasisPoints>(json!(-1)).is_err());
    assert!(serde_json::from_value::<BasisPoints>(json!(1.5)).is_err());
}

fn payload_json_cases() -> Vec<Value> {
    let h16 = "01".repeat(16);
    let h32 = "02".repeat(32);
    let tag = json!({"value": "04".repeat(32), "epoch": 2});
    let bucket = json!({"index": 1, "upper_inclusive_bp": 2000});
    vec![
        json!({"CustomerFactRecorded": {"program_id": h32, "invoice_key": h32, "evidence_id": h16,
            "grade": "B", "status": "approved"}}),
        json!({"EvidenceVerified": {"evidence_id": h16, "grade": "A"}}),
        json!({"EvidenceRejected": {"evidence_id": h16, "reason": "session_stale"}}),
        json!({"OfferSubmitted": {"purchase_id": h16, "program_id": h32, "factor": h16, "evidence_ids": [h16]}}),
        json!({"RegistrationAppended": {"program_id": h32, "purchase_id": h16, "leaf_type": "register",
            "tag": tag, "leaf_index": 0, "tree_size": 1, "root": h32}}),
        json!({"DuplicateDetected": {"program_id": h32, "winning_leaf_index": 0, "tag": tag,
            "rejected_purchase_id": h16, "attempted_at": 5, "tree_size_at_rejection": 1}}),
        json!({"PurchaseActivated": {"purchase_id": h16, "program_id": h32, "factor": h16, "tag": tag,
            "face": {"currency": "USD", "minor": "1000"}, "advance": {"currency": "USD", "minor": "800"}}}),
        json!({"PurchaseClosed": {"purchase_id": h16, "program_id": h32, "outcome": "rejected",
            "reject_reason": "duplicate_tag", "registration": null}}),
        json!({"AnchorPublished": {"program_id": h32, "epoch": 1, "size": 3, "root": h32, "nonce": 9,
            "tx_ref": "0xabc"}}),
        json!({"ReconciliationPublished": {"run_id": h16, "program_id": h32,
            "result_digest": vec![5u8; 32], "simulated": false}}),
        json!({"OverAdvanceDetected": {"run_id": h16, "customer": h16, "bucket": bucket}}),
        json!({"RemittanceBreakDetected": {"run_id": h16, "customer": h16, "bucket": bucket}}),
        json!({"RollForwardBreakDetected": {"run_id": h16, "customer": h16, "bucket": bucket}}),
    ]
}

#[test]
fn srs_3_4_wire_every_event_payload_roundtrips_and_reports_its_name() {
    let cases = payload_json_cases();
    assert_eq!(cases.len(), 13);
    for case in cases {
        let expected_name = case
            .as_object()
            .expect("object")
            .keys()
            .next()
            .expect("key")
            .clone();
        let payload: EventPayload =
            serde_json::from_value(case.clone()).unwrap_or_else(|e| panic!("{case}: {e}"));
        assert_eq!(payload.name(), expected_name);
        let again: EventPayload = roundtrip(&payload);
        assert_eq!(again, payload);
    }
}

#[test]
fn srs_3_4_wire_event_payload_rejects_unknown_variants_and_invalid_fields() {
    assert!(serde_json::from_value::<EventPayload>(json!({"Nope": {}})).is_err());
    assert!(serde_json::from_value::<EventPayload>(
        json!({"EvidenceVerified": {"evidence_id": "zz", "grade": "A"}})
    )
    .is_err());
    assert!(serde_json::from_value::<EventPayload>(
        json!({"EvidenceVerified": {"evidence_id": "01".repeat(16), "grade": "Z"}})
    )
    .is_err());
}
