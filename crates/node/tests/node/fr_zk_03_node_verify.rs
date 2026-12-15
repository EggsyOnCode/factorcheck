//! FR-ZK-03 through the node's application route (lane l4nodetests; D-s4-l4node-5 and -13): `POST
//! /v1/evidence/{id}/verify` on a real node decides whether presented evidence is trusted. Each rejection below
//! has a positive control (the same node, the genuine evidence, answered 200), so dropping any one of the checks
//! of `crates/node/src/verify.rs` (the route lookup, the host, the field names, the notary key, the roots, the
//! method guard) turns exactly one of these tests red. Every code is the documented `verify.*` code of
//! `docs/api.md` section 5, answered with HTTP 422.

use crate::common::*;
use factorcheck_domain::shared::{EvidenceMethod, ProofRef, SourceId};
use factorcheck_ports::SourceRecord;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::PathBuf;

const TWO_DAYS_MS: i64 = 2 * 86_400_000;

/// A directory with one adapter file derived from the shipped `portal-a.yaml` by `edit`.
fn adapters_variant(label: &str, edit: impl Fn(&str) -> String) -> PathBuf {
    let dir = scratch_dir(label);
    let text = std::fs::read_to_string(repo_root().join("config/adapters/portal-a.yaml"))
        .expect("shipped adapter");
    let edited = edit(&text);
    assert_ne!(
        edited, text,
        "the variant must differ from the shipped file"
    );
    std::fs::write(dir.join("portal-a.yaml"), edited).expect("write adapter");
    dir
}

fn ingest_records(fx: &Fixture, records: &[SourceRecord]) -> Vec<String> {
    let r = fx.post(
        &fx.supplier,
        &format!("/v1/programs/{}/evidence", fx.program),
        &json!({ "records": records }),
        &fx.key("ingest"),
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

fn verify(fx: &Fixture, id: &str) -> Resp {
    fx.post(
        &fx.supplier,
        &format!("/v1/evidence/{id}/verify"),
        &json!({}),
        &fx.key("verify"),
    )
}

/// Every evidence id of the genuine record set verified: returns the codes of the answers (empty on 200).
fn verify_all(fx: &Fixture, ids: &[String]) -> Vec<(u16, String)> {
    ids.iter()
        .map(|id| {
            let r = verify(fx, id);
            (r.status, r.code())
        })
        .collect()
}

fn assert_all_rejected_with(fx: &Fixture, ids: &[String], code: &str) {
    assert!(!ids.is_empty());
    for (status, got) in verify_all(fx, ids) {
        assert_eq!(status, 422, "rejection is 422, got {status} {got}");
        assert_eq!(got, code);
    }
}

fn world_with(opts: &Opts) -> Fixture {
    let mut fx = Fixture::try_start(opts).expect("node starts");
    fx.bootstrap();
    fx
}

fn with_raw(record: &SourceRecord, raw: Vec<u8>) -> SourceRecord {
    let mut r = record.clone();
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    r.evidence.proof_ref = ProofRef::from_bytes(digest);
    r.raw = factorcheck_domain::shared::HexBytes::new(raw);
    r
}

#[test]
fn fr_zk_03_node_app_route_genuine_evidence_is_verified_as_grade_a() {
    let fx = world_with(&Opts::new());
    let ids = fx.ingest();
    for id in &ids {
        let r = verify(&fx, id);
        assert_eq!(r.status, 200, "{}", r.text());
        assert_eq!(r.json()["state"], "verified");
        assert_eq!(r.json()["grade"], "A");
    }
}

#[test]
fn fr_zk_03_node_app_route_a_source_with_no_configuration_is_server_name_mismatch() {
    // No source is configured at all: the router has no route for any source id.
    let mut opts = Opts::new();
    opts.with_source = false;
    let fx = world_with(&opts);
    let ids = fx.ingest();
    assert_all_rejected_with(&fx, &ids, "verify.server_name_mismatch");
}

#[test]
fn fr_zk_03_node_app_route_a_record_naming_another_source_is_server_name_mismatch() {
    // `portal-a` is configured; the same proof filed under `portal-z` has no route and must not borrow portal-a's.
    let fx = world_with(&Opts::new());
    let mut records = evidence_records().clone();
    for r in &mut records {
        r.evidence.source_id = SourceId::new("portal-z").expect("source id");
    }
    let ids = ingest_records(&fx, &records);
    assert_all_rejected_with(&fx, &ids, "verify.server_name_mismatch");
}

#[test]
fn fr_zk_03_node_app_route_a_certificate_chain_under_an_unlisted_ca_is_rejected() {
    let mut opts = Opts::new();
    opts.roots = Some(env().other_ca_pem.clone());
    let fx = world_with(&opts);
    let ids = fx.ingest();
    for (status, code) in verify_all(&fx, &ids) {
        assert_eq!(status, 422, "{code}");
        // The chain does not lead to a listed root: the documented code is the notary-or-chain signature code.
        assert!(
            code.starts_with("verify."),
            "an unlisted CA is a verify.* rejection, got {code}"
        );
        assert_ne!(code, "verify.session_stale");
    }
    // And the record is recorded as rejected, never left pending or verified.
    let view = fx.get(&fx.supplier, &format!("/v1/evidence/{}", ids[0]));
    assert_eq!(view.json()["state"], "rejected", "{}", view.text());
}

#[test]
fn fr_zk_03_node_app_route_a_wrong_notary_key_is_notary_signature_invalid() {
    let other = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    let mut opts = Opts::new();
    opts.notary_key = Some(hex(other.verifying_key().as_bytes()));
    let fx = world_with(&opts);
    let ids = fx.ingest();
    assert_all_rejected_with(&fx, &ids, "verify.notary_signature_invalid");
}

#[test]
fn fr_zk_03_node_app_route_a_wrong_expected_host_is_server_name_mismatch() {
    let dir = adapters_variant("zk03-host", |t| {
        t.replace("host: portal-a.test", "host: portal-evil.test")
    });
    let mut opts = Opts::new();
    opts.adapters_dir = Some(dir);
    let fx = world_with(&opts);
    let ids = fx.ingest();
    assert_all_rejected_with(&fx, &ids, "verify.server_name_mismatch");
}

#[test]
fn fr_zk_03_node_app_route_a_stale_presentation_is_session_stale() {
    let fx = world_with(&Opts::new());
    let ids = fx.ingest();
    // The default freshness limit is 24 hours; two days later the same session is stale.
    fx.clock.advance(TWO_DAYS_MS);
    assert_all_rejected_with(&fx, &ids, "verify.session_stale");
}

#[test]
fn fr_zk_03_node_app_route_a_presentation_missing_an_expected_field_is_fields_mismatch() {
    // The adapter now expects a sixth field the presentation never disclosed.
    let dir = adapters_variant("zk03-missing", |t| {
        t.replace(
            "  remit_to: $.remit_to\n",
            "  remit_to: $.remit_to\n  paid_amount: $.amount\n",
        )
    });
    let mut opts = Opts::new();
    opts.adapters_dir = Some(dir);
    let fx = world_with(&opts);
    let ids = fx.ingest();
    assert_all_rejected_with(&fx, &ids, "verify.fields_mismatch");
}

#[test]
fn fr_zk_03_node_app_route_a_presentation_disclosing_an_extra_field_is_fields_mismatch() {
    // The adapter no longer expects `remit_to`, which the presentation does disclose.
    let dir = adapters_variant("zk03-extra", |t| t.replace("  remit_to: $.remit_to\n", ""));
    let mut opts = Opts::new();
    opts.adapters_dir = Some(dir);
    let fx = world_with(&opts);
    let ids = fx.ingest();
    assert_all_rejected_with(&fx, &ids, "verify.fields_mismatch");
}

#[test]
fn fr_zk_03_node_app_route_a_signed_message_proof_is_malformed_proof_until_a_verifier_exists() {
    // D-s4-l4node-5 / -13: no signed-message verifier exists yet, so such evidence is never trusted. The same
    // genuine bytes filed as a signed message (or any method but a zkTLS presentation) must be refused.
    for method in [
        EvidenceMethod::SignedMessage,
        EvidenceMethod::EnclaveConnector,
        EvidenceMethod::Unverified,
    ] {
        let fx = world_with(&Opts::new());
        let mut records = evidence_records().clone();
        for r in &mut records {
            r.evidence.method = method;
        }
        let ids = ingest_records(&fx, &records);
        assert_all_rejected_with(&fx, &ids, "verify.malformed_proof");
    }
}

#[test]
fn fr_zk_03_node_app_route_bytes_that_are_not_a_presentation_are_malformed_proof() {
    let fx = world_with(&Opts::new());
    let genuine = &evidence_records()[0];
    for raw in [
        b"not a presentation".to_vec(),
        vec![0u8; 3],
        vec![0xFFu8; 64],
    ] {
        let ids = ingest_records(&fx, &[with_raw(genuine, raw)]);
        assert_all_rejected_with(&fx, &ids, "verify.malformed_proof");
    }
}

#[test]
fn fr_zk_03_node_app_route_a_rejected_record_stays_rejected_and_cannot_back_an_offer() {
    let mut opts = Opts::new();
    opts.notary_key = Some(hex(&[0x33; 32]));
    let fx = world_with(&opts);
    let ids = fx.ingest();
    assert_all_rejected_with(&fx, &ids, "verify.notary_signature_invalid");
    let view = fx.get(&fx.supplier, &format!("/v1/evidence/{}", ids[0]));
    assert_eq!(view.json()["state"], "rejected");
    // A second verify answers the stored state, it does not flip to verified.
    let again = verify(&fx, &ids[0]);
    assert_ne!(again.json()["state"], "verified");
    let offer = fx.offer_response(&fx.f1);
    assert_ne!(offer.status, 201, "{}", offer.text());
}

#[test]
fn fr_zk_03_node_app_route_any_single_byte_change_of_a_presentation_is_never_verified() {
    // Property (fixed seed, NFR-02): flipping one byte anywhere in the genuine presentation must never give a
    // verified record, whatever the byte.
    let fx = world_with(&Opts::new());
    let genuine = evidence_records()[0].clone();
    let len = genuine.raw.as_slice().len();
    let mut runner = TestRunner::new_with_rng(
        Config {
            cases: 24,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x5A; 32]),
    );
    runner
        .run(&(0..len, 1u8..=255u8), |(at, delta)| {
            let mut raw = genuine.raw.as_slice().to_vec();
            raw[at] ^= delta;
            let ids = ingest_records(&fx, &[with_raw(&genuine, raw)]);
            for id in &ids {
                let r = verify(&fx, id);
                proptest::prop_assert_eq!(r.status, 422, "byte {} ^ {}: {}", at, delta, r.text());
                proptest::prop_assert!(r.code().starts_with("verify."), "{}", r.code());
            }
            Ok(())
        })
        .expect("no flipped presentation verifies");
}
