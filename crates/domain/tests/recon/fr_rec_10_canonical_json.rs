//! FR-REC-10, FR-REC-06, FR-ALR-01, FR-ALR-02 (D-10, D-28, `docs/wire/canonical-json.md`): the canonical JSON of
//! `RunOutput`: sorted keys, no whitespace, integers only, `null` never used, alert objects per the kind table
//! (including the D-04 inclusion-proof content), alert array sorted ascending by the canonical bytes of each
//! element, identifier arrays ascending by hex. `digest()` is SHA-256 of those bytes. The expected strings are
//! written out by hand from the wire document.

use crate::common::*;
use factorcheck_domain::reconciliation::{AlertContent, AlertKind, RunOutput};
use factorcheck_domain::shared::{
    InclusionProof, Instant, LeafIndex, NodeHash, RatioBucket, TreeSize,
};
use sha2::{Digest, Sha256};

const RUN: &str = "01010101010101010101010101010101";
const PROGRAM: &str = "0202020202020202020202020202020202020202020202020202020202020202";
const RECIPIENT: &str = "03030303030303030303030303030303";

fn head(alerts: &str, simulated: bool) -> String {
    format!(
        "{{\"alerts\":[{alerts}],\"period\":{{\"end\":\"2026-03-31\",\"start\":\"2026-03-01\"}},\"program_id\":\"{PROGRAM}\",\"recipient\":\"{RECIPIENT}\",\"run_id\":\"{RUN}\",\"simulated\":{simulated}}}"
    )
}

fn output(alerts: Vec<AlertContent>, simulated: bool) -> RunOutput {
    RunOutput {
        run_id: run_id(),
        program_id: program(),
        period: period(),
        recipient: who(3),
        simulated,
        alerts,
    }
}

fn text(out: &RunOutput) -> String {
    String::from_utf8(out.to_canonical_json()).expect("utf-8")
}

fn bucket(ratio: u128) -> RatioBucket {
    RatioBucket::classify(ratio, &[500, 2000, 5000]).expect("bucket")
}

fn customer_hex() -> String {
    pseudo(1).to_hex()
}

fn tag_json(n: u8) -> String {
    format!(
        "{{\"epoch\":1,\"value\":\"{}\"}}",
        tag(n)
            .value()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}

#[test]
fn fr_rec_10_an_empty_output_is_run_completed_no_alerts() {
    assert_eq!(text(&output(vec![], false)), head("", false));
}

#[test]
fn fr_rec_09_simulated_is_a_boolean_member() {
    assert_eq!(text(&output(vec![], true)), head("", true));
}

#[test]
fn fr_rec_10_canonical_form_has_no_whitespace_no_null_and_no_trailing_newline() {
    let out = output(
        vec![AlertContent::OverAdvance {
            customer: pseudo(1),
            purchase_ids: vec![pid(1)],
            bucket: bucket(10),
        }],
        false,
    );
    let t = text(&out);
    assert!(
        !t.contains(' ') && !t.contains('\n') && !t.contains("null"),
        "{t}"
    );
    assert!(t.starts_with('{') && t.ends_with('}'));
}

#[test]
fn fr_rec_06_over_advance_alert_object() {
    let out = output(
        vec![AlertContent::OverAdvance {
            customer: pseudo(1),
            purchase_ids: vec![pid(9), pid(3)],
            bucket: bucket(3572),
        }],
        false,
    );
    let alert = format!(
        "{{\"bucket\":{{\"index\":2,\"upper_inclusive_bp\":5000}},\"customer\":\"{}\",\"kind\":\"over_advance_detected\",\"purchase_ids\":[\"{}\",\"{}\"]}}",
        customer_hex(),
        "03".repeat(16),
        "09".repeat(16)
    );
    assert_eq!(text(&out), head(&alert, false));
}

#[test]
fn fr_rec_06_the_open_top_bucket_has_no_upper_bound_member() {
    let out = output(
        vec![AlertContent::RollForwardBreak {
            customer: pseudo(1),
            bucket: bucket(9000),
        }],
        false,
    );
    let alert = format!(
        "{{\"bucket\":{{\"index\":3}},\"customer\":\"{}\",\"kind\":\"roll_forward_break_detected\"}}",
        customer_hex()
    );
    assert_eq!(text(&out), head(&alert, false));
}

#[test]
fn fr_rec_06_remittance_and_concentration_alert_objects() {
    let c = customer_hex();
    let ids = format!("[\"{}\"]", "01".repeat(16));
    let b = "{\"index\":1,\"upper_inclusive_bp\":2000}";
    let remit = format!("{{\"bucket\":{b},\"customer\":\"{c}\",\"kind\":\"remittance_break_detected\",\"purchase_ids\":{ids}}}");
    let conc = format!("{{\"bucket\":{b},\"customer\":\"{c}\",\"kind\":\"concentration_limit_breach\",\"purchase_ids\":{ids}}}");
    let out = output(
        vec![
            AlertContent::RemittanceBreak {
                customer: pseudo(1),
                purchase_ids: vec![pid(1)],
                bucket: bucket(1000),
            },
            AlertContent::ConcentrationBreach {
                customer: pseudo(1),
                purchase_ids: vec![pid(1)],
                bucket: bucket(1000),
            },
        ],
        false,
    );
    // both objects start `{"bucket":..,"customer":..,"kind":"c` and `..."r`; the sort puts concentration first
    assert_eq!(text(&out), head(&format!("{conc},{remit}"), false));
}

#[test]
fn fr_rec_08_early_repayment_and_unknown_alert_objects() {
    let c = customer_hex();
    let ids = format!("[\"{}\"]", "01".repeat(16));
    let early = format!(
        "{{\"customer\":\"{c}\",\"kind\":\"early_repayment_flag\",\"purchase_ids\":{ids}}}"
    );
    let unknown =
        format!("{{\"customer\":\"{c}\",\"kind\":\"remittance_unknown\",\"purchase_ids\":{ids}}}");
    let out = output(
        vec![
            AlertContent::RemittanceUnknown {
                customer: pseudo(1),
                purchase_ids: vec![pid(1)],
            },
            AlertContent::EarlyRepayment {
                customer: pseudo(1),
                purchase_ids: vec![pid(1)],
            },
        ],
        false,
    );
    assert_eq!(text(&out), head(&format!("{early},{unknown}"), false));
}

#[test]
fn fr_alr_01_rejected_factor_object_carries_the_inclusion_proof_and_horizon() {
    // D-04 (a): own purchase ID, tag, winning leaf index, inclusion proof for that leaf, no-release horizon
    let out = output(
        vec![AlertContent::DuplicateRejected {
            purchase_id: pid(2),
            tag: tag(1),
            winning_leaf_index: LeafIndex::new(4),
            inclusion_proof: InclusionProof {
                leaf_index: LeafIndex::new(4),
                tree_size: TreeSize::new(9),
                path: vec![
                    NodeHash::from_bytes([0xa1; 32]),
                    NodeHash::from_bytes([0xb2; 32]),
                ],
            },
            no_release_through: TreeSize::new(9),
        }],
        false,
    );
    let alert = format!(
        "{{\"inclusion_proof\":{{\"leaf_index\":4,\"path\":[\"{}\",\"{}\"],\"tree_size\":9}},\"kind\":\"duplicate_detected\",\"no_release_through\":9,\"purchase_id\":\"{}\",\"tag\":{},\"variant\":\"rejected\",\"winning_leaf_index\":4}}",
        "a1".repeat(32),
        "b2".repeat(32),
        "02".repeat(16),
        tag_json(1)
    );
    assert_eq!(text(&out), head(&alert, false));
}

#[test]
fn fr_alr_01_winning_factor_object_carries_tag_own_leaf_and_attempt_time() {
    // D-04 (b)
    let out = output(
        vec![AlertContent::DuplicateWinner {
            tag: tag(1),
            leaf_index: LeafIndex::new(4),
            attempted_at: Instant::from_millis(1_800_000_000_500),
        }],
        false,
    );
    let alert = format!(
        "{{\"attempted_at\":1800000000500,\"kind\":\"duplicate_detected\",\"leaf_index\":4,\"tag\":{},\"variant\":\"winner\"}}",
        tag_json(1)
    );
    assert_eq!(text(&out), head(&alert, false));
}

#[test]
fn fr_alr_02_supplier_objects_carry_no_factor_identity() {
    // D-29: duplicate notice has the tag and attempt time only; other notices type, pseudonym and bucket
    let dup = AlertContent::DuplicateSupplier {
        tag: tag(1),
        attempted_at: Instant::from_millis(77),
    };
    let notice = AlertContent::SupplierNotice {
        kind: AlertKind::OverAdvanceDetected,
        customer: pseudo(1),
        bucket: Some(bucket(10)),
    };
    let bare = AlertContent::SupplierNotice {
        kind: AlertKind::EarlyRepaymentFlag,
        customer: pseudo(1),
        bucket: None,
    };
    let c = customer_hex();
    let dup_json = format!(
        "{{\"attempted_at\":77,\"kind\":\"duplicate_detected\",\"tag\":{},\"variant\":\"supplier\"}}",
        tag_json(1)
    );
    let notice_json = format!(
        "{{\"bucket\":{{\"index\":0,\"upper_inclusive_bp\":500}},\"customer\":\"{c}\",\"kind\":\"over_advance_detected\",\"variant\":\"supplier\"}}"
    );
    let bare_json = format!(
        "{{\"customer\":\"{c}\",\"kind\":\"early_repayment_flag\",\"variant\":\"supplier\"}}"
    );
    let out = output(vec![dup, notice, bare], false);
    // sorted by canonical bytes: `{"attempted_at"` < `{"bucket"` < `{"customer"`
    assert_eq!(
        text(&out),
        head(&format!("{dup_json},{notice_json},{bare_json}"), false)
    );
}

#[test]
fn fr_rec_06_an_explicit_run_completed_alert_object() {
    let out = output(vec![AlertContent::RunCompleted], false);
    assert_eq!(text(&out), head("{\"kind\":\"run_completed\"}", false));
}

#[test]
fn fr_rec_10_alerts_are_sorted_by_canonical_bytes_whatever_the_input_order() {
    let over = AlertContent::OverAdvance {
        customer: pseudo(1),
        purchase_ids: vec![pid(1)],
        bucket: bucket(10),
    };
    let early = AlertContent::EarlyRepayment {
        customer: pseudo(1),
        purchase_ids: vec![pid(1)],
    };
    let a = text(&output(vec![over.clone(), early.clone()], false));
    let b = text(&output(vec![early, over], false));
    assert_eq!(a, b);
    assert!(a.find("over_advance_detected") < a.find("early_repayment_flag"));
}

#[test]
fn fr_rec_10_identifier_arrays_are_ascending_by_hex() {
    let out = output(
        vec![AlertContent::EarlyRepayment {
            customer: pseudo(1),
            purchase_ids: vec![pid(0xff), pid(0x10), pid(0x02)],
        }],
        false,
    );
    let t = text(&out);
    let expected = format!(
        "\"purchase_ids\":[\"{}\",\"{}\",\"{}\"]",
        "02".repeat(16),
        "10".repeat(16),
        "ff".repeat(16)
    );
    assert!(t.contains(&expected), "{t}");
}

#[test]
fn fr_rec_10_the_digest_is_sha256_of_the_canonical_json() {
    let out = output(
        vec![AlertContent::EarlyRepayment {
            customer: pseudo(1),
            purchase_ids: vec![pid(1)],
        }],
        false,
    );
    let expected = Sha256::digest(out.to_canonical_json());
    assert_eq!(out.digest().as_bytes().as_slice(), expected.as_slice());
}

#[test]
fn fr_rec_10_the_digest_covers_every_field() {
    let base = output(vec![], false);
    let simulated = output(vec![], true);
    let mut other_recipient = output(vec![], false);
    other_recipient.recipient = who(4);
    let mut other_period = output(vec![], false);
    other_period.period.end = date(2026, 4, 30);
    let with_alert = output(vec![AlertContent::RunCompleted], false);
    let digests = [
        base.digest(),
        simulated.digest(),
        other_recipient.digest(),
        other_period.digest(),
        with_alert.digest(),
    ];
    for i in 0..digests.len() {
        for j in (i + 1)..digests.len() {
            assert_ne!(digests[i], digests[j], "{i} vs {j}");
        }
    }
}

#[test]
fn fr_rec_10_equal_outputs_have_equal_bytes_and_digests() {
    let mk = || {
        output(
            vec![AlertContent::OverAdvance {
                customer: pseudo(1),
                purchase_ids: vec![pid(2), pid(1)],
                bucket: bucket(700),
            }],
            true,
        )
    };
    assert_eq!(mk().to_canonical_json(), mk().to_canonical_json());
    assert_eq!(mk().digest(), mk().digest());
}
