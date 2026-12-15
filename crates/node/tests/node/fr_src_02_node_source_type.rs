//! FR-SRC-02 (D-s4-l4enclavefacts-3): the source type of a source is the node's configuration for its source id
//! (a portal adapter is a customer portal), never what a record or a sealed evidence item claims. The routed
//! verifier rejects a different claim, on both routes: the application route (`POST /v1/evidence/{id}/verify`,
//! 422 with a `verify.*` code) and the in-enclave route (the item is ignored). Before this, the claimed type
//! decided the grade (`assign_grade(method, claimed type)`).

use crate::common::*;
use crate::fr_rec_03_node_enclave::{
    assert_ignored, assert_over_advance, genuine_items, run_with, world_with,
};
use factorcheck_domain::shared::SourceType;
use serde_json::json;

fn ingest_as(fx: &Fixture, source_type: SourceType) -> Vec<String> {
    let mut records = evidence_records().clone();
    for r in &mut records {
        r.evidence.source_type = source_type;
    }
    let r = fx.post(
        &fx.supplier,
        &format!("/v1/programs/{}/evidence", fx.program),
        &json!({ "records": records }),
        &fx.key("ingest-source-type"),
    );
    assert_eq!(r.status, 201, "ingest {}", r.text());
    let mut ids: Vec<String> = r.json()["evidence_ids"]
        .as_array()
        .expect("ids")
        .iter()
        .map(|v| v.as_str().expect("hex").to_string())
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

#[test]
fn fr_src_02_node_app_route_the_configured_source_type_verifies_as_grade_a() {
    let fx = world_with(&Opts::new());
    let ids = ingest_as(&fx, SourceType::CustomerPortal);
    for id in &ids {
        let r = fx.post(
            &fx.supplier,
            &format!("/v1/evidence/{id}/verify"),
            &json!({}),
            &fx.key("verify"),
        );
        assert_eq!(r.status, 200, "{}", r.text());
        assert_eq!(r.json()["grade"], "A");
    }
}

#[test]
fn fr_src_02_node_app_route_a_claimed_source_type_other_than_the_configured_one_is_rejected() {
    for claimed in [
        SourceType::Bank,
        SourceType::SupplierSystem,
        SourceType::FactorBook,
        SourceType::CustomerNetwork,
    ] {
        let fx = world_with(&Opts::new());
        let ids = ingest_as(&fx, claimed);
        assert!(!ids.is_empty());
        for id in &ids {
            let r = fx.post(
                &fx.supplier,
                &format!("/v1/evidence/{id}/verify"),
                &json!({}),
                &fx.key("verify"),
            );
            assert_eq!(r.status, 422, "{claimed:?}: {}", r.text());
            assert!(r.code().starts_with("verify."), "{claimed:?}: {}", r.code());
        }
    }
}

#[test]
fn fr_src_02_node_enclave_route_a_claimed_source_type_other_than_the_configured_one_is_ignored() {
    // CustomerNetwork would also be grade A for a zkTLS proof, so only the comparison with the configuration
    // can reject it.
    let fx = world_with(&Opts::new());
    assert_over_advance(&run_with(&fx, genuine_items(), |_| {}));
    for claimed in [
        SourceType::CustomerNetwork,
        SourceType::Bank,
        SourceType::SupplierSystem,
    ] {
        let fx = world_with(&Opts::new());
        let items = genuine_items()
            .into_iter()
            .map(|mut i| {
                i.source_type = claimed;
                i
            })
            .collect();
        assert_ignored(&run_with(&fx, items, |_| {}));
    }
}
