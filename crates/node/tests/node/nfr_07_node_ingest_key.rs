//! NFR-07 / FR-API-03 at node level (D-s4-l4tight-1): one idempotency key is bound to one ingest request. The
//! same request replays; another batch of the same length under that key is `app.idempotency_key_reuse`.

use crate::common::*;
use serde_json::json;

fn post_ingest(fx: &Fixture, records: &serde_json::Value, key: &str) -> Resp {
    fx.post(
        &fx.supplier,
        &format!("/v1/programs/{}/evidence", fx.program),
        &json!({"records": records}),
        key,
    )
}

#[test]
fn nfr_07_node_an_identical_ingest_repeat_replays_the_stored_answer() {
    let fx = Fixture::world();
    let records = serde_json::to_value(evidence_records()).expect("json");
    let first = post_ingest(&fx, &records, "ingest-same");
    assert_eq!(first.status, 201, "{}", first.text());
    let again = post_ingest(&fx, &records, "ingest-same");
    assert_eq!(again.status, 201, "{}", again.text());
    assert_eq!(again.json(), first.json());
    assert_eq!(again.header("Idempotent-Replay"), Some("true"));
}

#[test]
fn nfr_07_node_another_batch_of_equal_length_under_the_same_key_is_key_reuse() {
    let fx = Fixture::world();
    let records = serde_json::to_value(evidence_records()).expect("json");
    let list = records.as_array().expect("array");
    assert!(list.len() >= 2, "the fixture holds several records");
    assert_ne!(list[0]["fact"], list[list.len() - 1]["fact"]);
    let first = post_ingest(&fx, &records, "ingest-bound");
    assert_eq!(first.status, 201, "{}", first.text());
    let mut other = list.clone();
    other.reverse();
    let reused = post_ingest(&fx, &json!(other), "ingest-bound");
    assert_eq!(reused.status, 422, "{}", reused.text());
    assert_eq!(reused.code(), "app.idempotency_key_reuse");
    assert_ne!(
        reused.json(),
        first.json(),
        "never the first batch's answer"
    );
}
