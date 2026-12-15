//! Golden scenarios 2 and 12 at component level (SRS 9.4; FR-ZK-04, FR-SRC-06; D-05, D-26).
//!
//! S02 inflated invoice: offered at USD 9,271.25 while the customer portal shows USD 179.84 approved. At
//! component level the portal adapter must deliver the customer-side approved amount as grade A evidence, so that
//! the offer (USD 9,271.25) is above it and is rejected by the financing rule (FR-FIN-03, domain lane).
//! S12 TLS 1.3-only portal: ErrUnsupportedTls (`source.unsupported_tls`); the same invoice verifies through the
//! cXML route.

use super::common::*;
use factorcheck_domain::evidence::assign_grade;
use factorcheck_domain::shared::{
    CustomerId, CustomerKind, EvidenceGrade, EvidenceMethod, Instant, InvoiceStatus, SourceId,
    SourceType,
};
use factorcheck_mock_cxml_network::{Config as CxmlServerConfig, Document, Server as CxmlServer};
use factorcheck_mock_portal::{sample_invoices, Invoice, TlsMode};
use factorcheck_ports::error::SourceError;
use factorcheck_ports::source::{CanonicalFact, SourceAdapter, SourceRecord};
use factorcheck_src_cxml::{CxmlAdapter, CxmlConfig};
use factorcheck_zktls::inspect;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};

fn inflated_invoice() -> Invoice {
    Invoice {
        invoice_id: "INV-2001".to_string(),
        status: "approved".to_string(),
        amount: "179.84".to_string(),
        currency: "USD".to_string(),
        customer_reference: "PO-9001".to_string(),
        due_date: "2026-04-04".to_string(),
        remit_to: "ACME PAYMENTS LLC".to_string(),
    }
}

#[test]
fn s02_portal_shows_the_approved_amount_below_the_offered_amount_as_grade_a_evidence() {
    let addr = start_portal(vec![inflated_invoice()], TlsMode::Tls12Only);
    let recs = adapter("portal-a", addr)
        .fetch(&scope("portal-a", &["INV-2001"]))
        .expect("fetch");
    assert_eq!(recs.len(), 2);
    let CanonicalFact::Invoice(inv) = &recs[0].fact else {
        panic!("first record must be the invoice fact")
    };
    let approved = inv.approved_amount.expect("approved amount disclosed");
    assert_eq!(approved, usd(17_984));
    let offered = usd(927_125);
    assert_eq!(approved.currency(), offered.currency());
    assert!(
        offered.minor() > approved.minor(),
        "the offer exceeds the approved amount"
    );
    assert_eq!(offered.minor() - approved.minor(), 909_141);
    for rec in &recs {
        assert_eq!(rec.evidence.method, EvidenceMethod::ZkTlsPresentation);
        assert_eq!(rec.evidence.source_type, SourceType::CustomerPortal);
        assert_eq!(
            assign_grade(rec.evidence.method, rec.evidence.source_type),
            EvidenceGrade::A
        );
    }
    let info = inspect(recs[0].raw.as_slice(), &env().notary_key).expect("presentation verifies");
    assert_eq!(info.server_name, "portal-a.test");
}

#[test]
fn s12_tls13_only_portal_fails_with_unsupported_tls() {
    let addr = start_portal(sample_invoices(), TlsMode::Tls13Only);
    let err = adapter("portal-a", addr)
        .fetch(&scope("portal-a", &["INV-1001"]))
        .expect_err("a TLS 1.3-only portal cannot be notarized");
    assert_eq!(err, SourceError::UnsupportedTls);
    assert_eq!(err.code(), "source.unsupported_tls");
}

fn http_get(addr: SocketAddr, path: &str) -> Vec<u8> {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: cxml.test\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .expect("write");
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).expect("read");
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("header terminator");
    assert!(raw.starts_with(b"HTTP/1.1 200"), "status line of {path}");
    raw[split + 4..].to_vec()
}

fn cxml_documents_for_the_portal_invoice() -> Vec<Document> {
    let inv = &sample_invoices()[0];
    assert_eq!(inv.invoice_id, "INV-1001");
    let read = |name: &str| {
        let p = repo_root().join("testdata/cxml").join(name);
        std::fs::read_to_string(&p)
            .unwrap_or_else(|e| panic!("{}: {e}", p.display()))
            .replace("PO-7788", &inv.customer_reference)
            .into_bytes()
    };
    ["invoice_detail_request.xml", "status_update_approved.xml"]
        .iter()
        .map(|name| Document {
            name: name.to_string(),
            body: read(name),
        })
        .collect()
}

#[test]
fn s12_the_same_invoice_reaches_the_pipeline_through_the_cxml_route() {
    let portal = &sample_invoices()[0];
    let server = CxmlServer::start(CxmlServerConfig {
        port: 0,
        documents: cxml_documents_for_the_portal_invoice(),
    })
    .expect("start cxml service");
    let docs: Vec<Vec<u8>> = ["invoice_detail_request.xml", "status_update_approved.xml"]
        .iter()
        .map(|n| http_get(server.addr(), &format!("/documents/{n}")))
        .collect();
    let adapter = CxmlAdapter::new(
        CxmlConfig {
            source_id: SourceId::new("cxml-net").expect("source id"),
            customer: CustomerId::new(CustomerKind::Ein, "123456789").expect("customer"),
            captured_at: Instant::from_millis(now_ms()),
        },
        docs,
    );
    let recs: Vec<SourceRecord> = adapter
        .fetch(&scope("cxml-net", &[]))
        .expect("the cXML route delivers the invoice");
    server.shutdown();

    let invoice = recs
        .iter()
        .find_map(|r| match &r.fact {
            CanonicalFact::Invoice(i) => Some(i),
            _ => None,
        })
        .expect("invoice fact");
    let status = recs
        .iter()
        .find_map(|r| match &r.fact {
            CanonicalFact::Status(s) => Some(s),
            _ => None,
        })
        .expect("status fact");
    // The same invoice the TLS 1.3-only portal could not prove.
    assert_eq!(invoice.customer_invoice_ref.as_str(), portal.invoice_id);
    assert_eq!(invoice.po_no.as_str(), portal.customer_reference);
    assert_eq!(invoice.original_amount, Some(usd(125_050)));
    assert_eq!(portal.amount, "1250.50");
    assert_eq!(status.customer_invoice_ref.as_str(), portal.invoice_id);
    assert_eq!(status.status, InvoiceStatus::Approved);
    for rec in &recs {
        assert_eq!(rec.evidence.source_type, SourceType::CustomerNetwork);
    }
}

#[test]
fn s12_the_unsupported_tls_error_is_distinct_from_an_unreachable_portal() {
    let unreachable = adapter("portal-a", closed_port_addr())
        .fetch(&scope("portal-a", &["INV-1001"]))
        .expect_err("unreachable");
    assert_eq!(unreachable, SourceError::Unavailable);
    assert_ne!(unreachable, SourceError::UnsupportedTls);
    assert_ne!(unreachable.code(), SourceError::UnsupportedTls.code());
}
