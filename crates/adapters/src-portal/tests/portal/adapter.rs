//! FR-SRC-06 (grade A only with a presentation or connector fetch), FR-SRC-07 (second portal from config only,
//! end to end) and FR-ZK-05 (content-addressed proof reference) for the portal adapter, against real MPC-TLS
//! sessions with the local notary and the TLS 1.2-only mock portal.
//!
//! Expected behaviour: `fetch` runs one session per reference in `FetchScope::references` (in order); each yields
//! `[Invoice, Status]` records sharing `raw` (the presentation) and `proof_ref` (SHA-256 of `raw`); evidence is
//! `CustomerPortal` / `ZkTlsPresentation`, `captured_at` the session time, `paid_status_reported` the config's;
//! an empty `references` list yields no records and opens no connection.

use super::common::*;
use factorcheck_domain::evidence::assign_grade;
use factorcheck_domain::shared::{
    ContentHash, EvidenceGrade, EvidenceMethod, InvoiceStatus, ProofRef, SourceType,
};
use factorcheck_ports::error::SourceError;
use factorcheck_ports::source::{CanonicalFact, SourceAdapter, SourceRecord};
use factorcheck_zktls::inspect;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

struct Run {
    started_ms: i64,
    finished_ms: i64,
    records: Vec<SourceRecord>,
}

/// Portal a: INV-1001 (approved) and INV-1002 (paid), two sessions, fetched once per binary.
fn run_a() -> &'static Run {
    static RUN: OnceLock<Run> = OnceLock::new();
    RUN.get_or_init(|| {
        let started_ms = now_ms();
        let records = adapter("portal-a", env().portal12)
            .fetch(&scope("portal-a", &["INV-1001", "INV-1002"]))
            .expect("fetch portal-a");
        Run {
            started_ms,
            finished_ms: now_ms(),
            records,
        }
    })
}

/// Portal b: INV-1002 (paid), one session, fetched once per binary.
fn run_b() -> &'static Run {
    static RUN: OnceLock<Run> = OnceLock::new();
    RUN.get_or_init(|| {
        let started_ms = now_ms();
        let records = adapter("portal-b", env().portal12)
            .fetch(&scope("portal-b", &["INV-1002"]))
            .expect("fetch portal-b");
        Run {
            started_ms,
            finished_ms: now_ms(),
            records,
        }
    })
}

fn sha(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn invoice_fact(rec: &SourceRecord) -> &factorcheck_ports::source::InvoiceFact {
    match &rec.fact {
        CanonicalFact::Invoice(i) => i,
        other => panic!("expected an invoice fact, got {other:?}"),
    }
}

fn status_fact(rec: &SourceRecord) -> &factorcheck_ports::source::StatusFact {
    match &rec.fact {
        CanonicalFact::Status(s) => s,
        other => panic!("expected a status fact, got {other:?}"),
    }
}

#[test]
fn fr_src_06_one_invoice_and_one_status_record_per_reference_in_order() {
    let recs = &run_a().records;
    assert_eq!(recs.len(), 4);
    assert_eq!(
        invoice_fact(&recs[0]).customer_invoice_ref,
        iref("INV-1001")
    );
    assert_eq!(status_fact(&recs[1]).customer_invoice_ref, iref("INV-1001"));
    assert_eq!(
        invoice_fact(&recs[2]).customer_invoice_ref,
        iref("INV-1002")
    );
    assert_eq!(status_fact(&recs[3]).customer_invoice_ref, iref("INV-1002"));
}

#[test]
fn fr_src_06_evidence_is_a_zktls_presentation_of_the_customer_portal_and_grades_a() {
    let run = run_a();
    for rec in &run.records {
        let ev = &rec.evidence;
        assert_eq!(ev.source_id.as_str(), "portal-a");
        assert_eq!(ev.source_type, SourceType::CustomerPortal);
        assert_eq!(ev.method, EvidenceMethod::ZkTlsPresentation);
        assert_eq!(assign_grade(ev.method, ev.source_type), EvidenceGrade::A);
        assert!(ev.paid_status_reported);
        let t = ev.captured_at.millis();
        let floor = run.started_ms.div_euclid(1000) * 1000 - 2_000;
        assert!(
            t >= floor && t <= run.finished_ms + 2_000,
            "captured_at {t}"
        );
    }
}

#[test]
fn fr_src_06_the_raw_bytes_are_a_presentation_that_verifies_under_the_configured_notary() {
    let run = run_a();
    let info = inspect(run.records[0].raw.as_slice(), &env().notary_key).expect("presentation");
    assert_eq!(info.server_name, "portal-a.test");
    assert_eq!(info.tls_version, "1.2");
    assert_eq!(info.session_time, run.records[0].evidence.captured_at);
}

#[test]
fn fr_src_06_raw_never_contains_credentials_or_undisclosed_page_values() {
    for rec in &run_a().records {
        let raw = rec.raw.as_slice();
        for hidden in [
            TOKEN,
            TRACKER,
            "Authorization",
            "Bearer",
            "Cookie",
            "session=",
            "due_date",
            "2026-04-04",
        ] {
            assert!(!contains(raw, hidden.as_bytes()), "raw contains {hidden:?}");
        }
    }
}

#[test]
fn fr_zk_05_proof_ref_is_the_sha256_of_the_presentation_and_records_of_one_page_share_it() {
    let recs = &run_a().records;
    for rec in recs {
        assert_eq!(
            rec.evidence.proof_ref,
            ProofRef::from_bytes(sha(rec.raw.as_slice()))
        );
    }
    assert_eq!(recs[0].raw, recs[1].raw);
    assert_eq!(recs[0].evidence.proof_ref, recs[1].evidence.proof_ref);
    assert_eq!(recs[2].raw, recs[3].raw);
    assert_ne!(
        recs[0].raw, recs[2].raw,
        "each reference is its own session"
    );
    assert_ne!(recs[0].evidence.proof_ref, recs[2].evidence.proof_ref);
}

#[test]
fn fr_src_06_portal_a_facts_for_the_approved_invoice() {
    let recs = &run_a().records;
    let inv = invoice_fact(&recs[0]);
    assert_eq!(inv.customer, customer());
    assert_eq!(inv.po_no, po("PO-77"));
    assert_eq!(inv.approved_amount, Some(usd(125_050)));
    assert_eq!(inv.original_amount, None);
    let st = status_fact(&recs[1]);
    assert_eq!(st.status, InvoiceStatus::Approved);
    assert_eq!(st.paid_amount, None);
    assert_eq!(
        st.remit_to_hash,
        Some(ContentHash::from_bytes(sha(b"ACME PAYMENTS LLC")))
    );
}

#[test]
fn fr_src_06_portal_a_facts_for_the_paid_invoice() {
    let recs = &run_a().records;
    assert_eq!(invoice_fact(&recs[2]).po_no, po("PO-78"));
    assert_eq!(invoice_fact(&recs[2]).approved_amount, Some(usd(98_000)));
    assert_eq!(status_fact(&recs[3]).status, InvoiceStatus::Paid);
}

#[test]
fn fr_src_06_paid_status_reported_follows_the_config() {
    let a = adapter("portal-a", env().portal12);
    let b = adapter("portal-b", env().portal12);
    assert!(a.paid_status_reported());
    assert!(!b.paid_status_reported());
}

#[test]
fn fr_src_06_an_empty_scope_yields_no_records_and_opens_no_connection() {
    let a = adapter("portal-a", closed_port_addr());
    assert_eq!(a.fetch(&scope("portal-a", &[])), Ok(vec![]));
}

#[test]
fn fr_src_06_an_unreachable_portal_is_unavailable() {
    let a = adapter("portal-a", closed_port_addr());
    assert_eq!(
        a.fetch(&scope("portal-a", &["INV-1001"])),
        Err(SourceError::Unavailable)
    );
}

#[test]
fn fr_src_06_a_presentation_not_signed_by_the_configured_notary_key_yields_no_records() {
    let mut rt = runtime(env().portal12);
    let other = ed25519_dalek::SigningKey::from_bytes(&OTHER_SEED).verifying_key();
    rt.notary_key = factorcheck_domain::shared::Ed25519PublicKey::from_bytes(other.to_bytes());
    let a = adapter_with(shipped("portal-a"), rt);
    assert!(a.fetch(&scope("portal-a", &["INV-1001"])).is_err());
}

#[test]
fn fr_src_07_second_portal_runs_from_its_config_file_alone() {
    let run = run_b();
    assert_eq!(run.records.len(), 2);
    for rec in &run.records {
        let ev = &rec.evidence;
        assert_eq!(ev.source_id.as_str(), "portal-b");
        assert_eq!(ev.source_type, SourceType::CustomerPortal);
        assert_eq!(ev.method, EvidenceMethod::ZkTlsPresentation);
        assert!(
            !ev.paid_status_reported,
            "portal-b.yaml says paid_status_reported: false"
        );
        assert_eq!(ev.proof_ref, ProofRef::from_bytes(sha(rec.raw.as_slice())));
        let t = ev.captured_at.millis();
        assert!(
            t >= run.started_ms.div_euclid(1000) * 1000 - 2_000 && t <= run.finished_ms + 2_000
        );
    }
    let info = inspect(run.records[0].raw.as_slice(), &env().notary_key).expect("presentation");
    assert_eq!(
        info.server_name, "portal-b.test",
        "the expected host comes from the file"
    );
    let inv = invoice_fact(&run.records[0]);
    assert_eq!(inv.customer_invoice_ref, iref("INV-1002"));
    assert_eq!(inv.po_no, po("PO-78"));
    let st = status_fact(&run.records[1]);
    assert_eq!(st.status, InvoiceStatus::Paid);
    assert_eq!(st.paid_amount, Some(usd(98_000)));
    assert_eq!(st.paid_date, None);
    assert_eq!(
        st.remit_to_hash, None,
        "portal-b does not map remit_to, so it is not disclosed"
    );
    assert!(!contains(
        run.records[0].raw.as_slice(),
        b"ACME PAYMENTS LLC"
    ));
}

#[test]
fn fr_src_07_the_two_portals_use_the_same_code_and_differ_only_by_config() {
    let a = shipped("portal-a");
    let b = shipped("portal-b");
    assert_ne!(a, b);
    assert_ne!(a.adapter, b.adapter);
    assert_ne!(a.host, b.host);
}
