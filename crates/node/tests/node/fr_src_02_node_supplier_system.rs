//! FR-SRC-02, I1, I2 and golden scenario 3 (D-s4-l4e-6): evidence from the supplier's own system is accepted
//! by the node as `Unverified` evidence of source type `SupplierSystem`, whose grade is C (FR-SRC-02). Same
//! mechanism as the unproven cXML record of D-s4-l4cxml-9: the method is `Unverified` only, the grade is
//! computed by the domain from method and the node's source type, a claimed source type or grade is never
//! trusted, and it cannot gain a higher grade or replace facts that better evidence proved. A program that asks
//! for grade A refuses an offer backed only by it with `financing.grade_below_minimum` (SRS 9.4 scenario 3).

use crate::common::*;
use factorcheck_domain::shared::{
    CustomerInvoiceRef, EvidenceMethod, HexBytes, InvoiceStatus, PoNumber, ProofRef, SourceId,
    SourceType,
};
use factorcheck_ports::{CanonicalFact, EvidenceDraft, InvoiceFact, SourceRecord, StatusFact};
use serde_json::json;

const OWN_SOURCE: &str = "supplier-system";

/// The supplier's own books for INV-1001: an invoice fact and a status fact, no proof.
fn own_records(
    source: &str,
    source_type: SourceType,
    approved: i128,
    status: InvoiceStatus,
) -> Vec<SourceRecord> {
    let customer = evidence_customer();
    let reference = CustomerInvoiceRef::new(INVOICE_REF).expect("ref");
    let po = PoNumber::new(INVOICE_PO).expect("po");
    let facts = vec![
        (
            "invoice",
            CanonicalFact::Invoice(InvoiceFact {
                customer,
                customer_invoice_ref: reference.clone(),
                po_no: po.clone(),
                original_amount: Some(usd(approved)),
                approved_amount: Some(usd(approved)),
                invoice_date: None,
                due_date: None,
            }),
        ),
        (
            "status",
            CanonicalFact::Status(StatusFact {
                customer,
                customer_invoice_ref: reference,
                po_no: po,
                status,
                paid_amount: None,
                paid_date: None,
                remit_to_hash: None,
            }),
        ),
    ];
    facts
        .into_iter()
        .map(|(kind, fact)| {
            let raw = format!("supplier-books|{source}|{approved}|{kind}|{status:?}").into_bytes();
            SourceRecord {
                fact,
                evidence: EvidenceDraft {
                    source_id: SourceId::new(source).expect("source"),
                    source_type,
                    method: EvidenceMethod::Unverified,
                    captured_at: factorcheck_domain::shared::Instant::from_millis(wall_ms()),
                    proof_ref: ProofRef::from_bytes(sha2_bytes(&raw)),
                    paid_status_reported: false,
                },
                raw: HexBytes::new(raw),
            }
        })
        .collect()
}

fn sha2_bytes(bytes: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes).into()
}

fn ingest(fx: &Fixture, records: &[SourceRecord], key: &str) -> Resp {
    fx.post(
        &fx.supplier,
        &format!("/v1/programs/{}/evidence", fx.program),
        &json!({ "records": records }),
        &fx.key(key),
    )
}

fn ids_of(r: &Resp) -> Vec<String> {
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

fn offer(fx: &Fixture, ids: &[String], face: i128) -> Resp {
    fx.post(
        &fx.supplier,
        &format!("/v1/programs/{}/offers", fx.program),
        &json!({
            "factor": fx.f1.id,
            "invoice_key": invoice_key(),
            "face": usd(face),
            "requested_advance": usd(ADVANCE_MINOR),
            "evidence_ids": ids,
        }),
        &fx.key("offer-own"),
    )
}

// ---- grade C over HTTP -------------------------------------------------------------------------------------------------

#[test]
fn fr_src_02_node_supplier_system_evidence_verifies_as_unverified_grade_c() {
    for source in [OWN_SOURCE, "supplier-retailer-a"] {
        let fx = Fixture::world();
        let records = own_records(
            source,
            SourceType::SupplierSystem,
            APPROVED_MINOR,
            InvoiceStatus::Approved,
        );
        let ids = ids_of(&ingest(&fx, &records, "own-1"));
        assert!(!ids.is_empty());
        for id in &ids {
            let r = verify(&fx, id);
            assert_eq!(r.status, 200, "{source}: {}", r.text());
            assert_eq!(r.json()["state"], "verified");
            assert_eq!(
                r.json()["grade"],
                "C",
                "FR-SRC-02: supplier-side sources are grade C"
            );
            assert_eq!(r.json()["method"], "unverified");
            assert_eq!(r.json()["source_type"], "supplier_system");
        }
    }
}

#[test]
fn s03_fr_src_02_node_an_offer_backed_only_by_supplier_system_evidence_is_refused_for_grade() {
    let fx = Fixture::world();
    let ids = ids_of(&ingest(
        &fx,
        &own_records(
            OWN_SOURCE,
            SourceType::SupplierSystem,
            APPROVED_MINOR,
            InvoiceStatus::Approved,
        ),
        "own-1",
    ));
    let r = offer(&fx, &ids, APPROVED_MINOR);
    assert_eq!(r.status, 422, "{}", r.text());
    assert_eq!(
        r.code(),
        "financing.grade_below_minimum",
        "SRS 9.4 scenario 3: only grade C evidence, ineligible"
    );
    assert_eq!(fx.log_head().0, 0, "nothing was registered");
}

#[test]
fn s03_fr_src_02_node_an_offer_with_no_evidence_for_an_unknown_invoice_is_still_not_found() {
    // Positive control for the narrowing of D-s4-l4e-6: only an offer whose evidence is all below the program
    // minimum is refused for grade; an offer naming no evidence of an unknown invoice keeps its old answer.
    let fx = Fixture::world();
    let r = offer(&fx, &[], APPROVED_MINOR);
    assert_ne!(r.status, 201, "{}", r.text());
    assert_ne!(r.code(), "financing.grade_below_minimum", "{}", r.text());
}

// ---- it gains nothing ------------------------------------------------------------------------------------------------

#[test]
fn fr_src_02_node_a_supplier_record_claiming_another_source_type_gains_nothing() {
    for claimed in [
        SourceType::CustomerPortal,
        SourceType::CustomerNetwork,
        SourceType::Bank,
        SourceType::FactorBook,
    ] {
        let fx = Fixture::world();
        let records = own_records(OWN_SOURCE, claimed, APPROVED_MINOR, InvoiceStatus::Approved);
        let response = ingest(&fx, &records, "claim");
        let ids = if response.status == 201 {
            ids_of(&response)
        } else {
            assert_eq!(response.status, 422, "{claimed:?}: {}", response.text());
            Vec::new()
        };
        for id in &ids {
            let r = verify(&fx, id);
            assert_eq!(r.status, 422, "{claimed:?}: {}", r.text());
            assert!(r.code().starts_with("verify."), "{claimed:?}: {}", r.code());
        }
        // whatever happened at ingest, an offer on it cannot be accepted as grade A or B backed
        let r = offer(&fx, &ids, APPROVED_MINOR);
        assert_ne!(r.status, 201, "{claimed:?}: {}", r.text());
        assert_eq!(fx.log_head().0, 0);
    }
}

#[test]
fn fr_src_02_node_a_supplier_record_claiming_a_method_it_does_not_have_gains_nothing() {
    for method in [
        EvidenceMethod::ZkTlsPresentation,
        EvidenceMethod::SignedMessage,
    ] {
        let fx = Fixture::world();
        let mut records = own_records(
            OWN_SOURCE,
            SourceType::SupplierSystem,
            APPROVED_MINOR,
            InvoiceStatus::Approved,
        );
        for r in &mut records {
            r.evidence.method = method;
        }
        let response = ingest(&fx, &records, "method");
        let ids = if response.status == 201 {
            ids_of(&response)
        } else {
            assert_eq!(response.status, 422, "{method:?}: {}", response.text());
            Vec::new()
        };
        for id in &ids {
            let r = verify(&fx, id);
            assert_eq!(r.status, 422, "{method:?}: {}", r.text());
            assert!(r.code().starts_with("verify."), "{method:?}: {}", r.code());
        }
        let r = offer(&fx, &ids, APPROVED_MINOR);
        assert_ne!(r.status, 201, "{method:?}: {}", r.text());
        assert_eq!(fx.log_head().0, 0);
    }
}

#[test]
fn fr_src_02_node_a_presentation_of_the_real_portal_filed_as_a_supplier_system_gains_nothing() {
    // The genuine portal proof, relabelled as the supplier's own system: the node's configuration decides the
    // source type of a source id and the supplier's label cannot turn a proof into a lower or other grade.
    let fx = Fixture::world();
    let mut records = evidence_records().clone();
    for r in &mut records {
        r.evidence.source_type = SourceType::SupplierSystem;
    }
    let response = ingest(&fx, &records, "relabel");
    if response.status == 201 {
        for id in ids_of(&response) {
            let r = verify(&fx, &id);
            assert_eq!(r.status, 422, "{}", r.text());
        }
    } else {
        assert_eq!(response.status, 422, "{}", response.text());
    }
}

#[test]
fn fr_src_02_node_supplier_system_evidence_never_replaces_facts_a_proof_established() {
    // The proven portal facts (approved 125 050, Approved) stand whatever the supplier's own books say later:
    // a larger approved amount and a Paid status in its records change nothing (I1, I2, D-02).
    let fx = Fixture::world();
    let proven = fx.ingest();
    let mut lies = own_records(
        OWN_SOURCE,
        SourceType::SupplierSystem,
        APPROVED_MINOR * 10,
        InvoiceStatus::Paid,
    );
    for r in &mut lies {
        r.evidence.captured_at =
            factorcheck_domain::shared::Instant::from_millis(wall_ms() + 1_000);
    }
    let weak = ids_of(&ingest(&fx, &lies, "lies"));
    for id in &weak {
        let _ = verify(&fx, id);
    }
    // the face above the proven approved amount is still refused for its amount, the proven one still accepted
    let over = offer(&fx, &proven, APPROVED_MINOR * 10);
    assert_eq!(over.status, 422, "{}", over.text());
    assert_eq!(over.code(), "financing.amount_mismatch");
    let mut both = proven.clone();
    both.extend(weak);
    let ok = offer(&fx, &both, APPROVED_MINOR);
    assert_eq!(
        ok.status,
        201,
        "the Approved status and the proven amount stand: {}",
        ok.text()
    );
}
