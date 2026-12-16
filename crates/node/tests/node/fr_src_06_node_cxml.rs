//! L4cxml through the composed node (FR-SRC-06, FR-SRC-02, FR-SRC-03, FR-SRC-04, FR-ZK-01, FR-ZK-02, FR-ZK-03,
//! FR-REC-03, FR-REC-07; D-47, D-s4-l4cxml-1 to D-s4-l4cxml-9). A supplier proves a cXML message served by the mock
//! cXML network over its authenticated TLS 1.2 session (real notary, real MPC-TLS, TLS mock network behind a
//! session token); the composed node, configured from `config/adapters/cxml/cxml-network.yaml`, verifies it,
//! derives the facts from the PROVEN bytes with the src-cxml parser, grades it A over a CustomerNetwork source,
//! and it leads to an active purchase over real HTTP. The same message without a presentation stays grade B.
//! Both routes are exercised: the application route (`POST /v1/evidence/{id}/verify`) and the in-enclave route
//! (reconciliation), through the one routed verifier.
//!
//! Expected node behaviour (D-s4-l4cxml-9): a `kind: cxml_network` file under `<adapters_dir>/cxml/` is a source of
//! the node (`sources: - adapter: cxml-network ...`); the portal loader keeps reading `<adapters_dir>/*.yaml`
//! only, so a node whose adapters_dir has no `cxml/` directory behaves as before. A cXML source routes to
//! `CxmlPresentationVerifier` (source type CustomerNetwork, `paid_status_reported` false) and its
//! `Node::fetch` runs `CxmlNetworkAdapter`.

use crate::common::*;
use crate::fr_rec_03_node_enclave::{
    assert_ignored, assert_over_advance, honest_claim, item_of, run_claim, run_with, world_with,
};
use factorcheck_domain::reconciliation::EvidenceItem;
use factorcheck_domain::shared::{
    CustomerInvoiceRef, Date, EvidenceMethod, InvoiceStatus, Money, SourceId, SourceType,
};
use factorcheck_mock_cxml_network::{Config as NetConfig, Document, Server as NetServer};
use factorcheck_mock_portal::certs::{Ca, DEFAULT_NAMES};
use factorcheck_mock_portal::{Tls, TlsMode};
use factorcheck_ports::{CanonicalFact, FetchScope, SourceAdapter, SourceError, SourceRecord};
use factorcheck_src_cxml::{CxmlAdapter, CxmlConfig};
use serde_json::json;
use std::net::SocketAddr;
use std::sync::OnceLock;

const CXML_SOURCE: &str = "cxml-network";
const CXML_TOKEN: &str = "cxml-net-token-9001";
const CXML_SECRET: &str = "cxml-shared-secret-7";
const CXML_CREDENTIALS_ENV: &str = "FACTORCHECK_TEST_CXML_CREDENTIALS";

fn cxml(sender_extra: &str, requests: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<cXML payloadID=\"20260305100000.1@network.example.test\" timestamp=\"2026-03-05T10:00:00-05:00\" version=\"1.2.067\">\n  <Header>\n    <From><Credential domain=\"NetworkID\"><Identity>SUPPLIER-0001</Identity></Credential></From>\n    <To><Credential domain=\"DUNS\"><Identity>123456789</Identity></Credential></To>\n    <Sender><Credential domain=\"NetworkID\"><Identity>NETWORK-HUB</Identity>{sender_extra}</Credential></Sender>\n  </Header>\n  <Request deploymentMode=\"test\">\n{requests}\n  </Request>\n</cXML>\n"
    )
}

fn invoice(id: &str, po: &str, gross: &str) -> String {
    format!(
        "    <InvoiceDetailRequest>\n      <InvoiceDetailRequestHeader invoiceID=\"{id}\" purpose=\"standard\" operation=\"new\" invoiceDate=\"2026-03-05T10:00:00-05:00\" invoiceOrigin=\"supplier\"/>\n      <InvoiceDetailOrder><InvoiceDetailOrderInfo><OrderReference orderID=\"{po}\"/></InvoiceDetailOrderInfo></InvoiceDetailOrder>\n      <InvoiceDetailSummary><GrossAmount><Money currency=\"USD\">{gross}</Money></GrossAmount></InvoiceDetailSummary>\n    </InvoiceDetailRequest>"
    )
}

fn status(id: &str, kind: &str) -> String {
    format!(
        "    <StatusUpdateRequest>\n      <Status code=\"200\" text=\"OK\"/>\n      <InvoiceStatus type=\"{kind}\"><InvoiceIDInfo invoiceID=\"{id}\" invoiceDate=\"2026-03-05T10:00:00-05:00\"/></InvoiceStatus>\n    </StatusUpdateRequest>"
    )
}

/// The message the network shows the supplier for INV-1001: the invoice and the customer's approval, and (as a
/// cXML network does) no payment.
fn approved_message() -> String {
    cxml(
        "",
        &format!(
            "{}\n{}",
            invoice("INV-1001", INVOICE_PO, "1250.50"),
            status("INV-1001", "approved")
        ),
    )
}

struct CxmlEnv {
    net: SocketAddr,
    ca_pem: String,
}

fn cxml_env() -> &'static CxmlEnv {
    static ENV: OnceLock<CxmlEnv> = OnceLock::new();
    ENV.get_or_init(|| {
        let _ = env();
        let ca = Ca::generate().expect("ca");
        let leaf = ca.issue_server(DEFAULT_NAMES).expect("leaf");
        let doc = |name: &str, body: String| Document {
            name: name.to_string(),
            body: body.into_bytes(),
        };
        let server = NetServer::start_tls(
            NetConfig {
                port: 0,
                documents: vec![
                    doc("INV-1001.xml", approved_message()),
                    doc(
                        "CRED.xml",
                        cxml(
                            &format!("<SharedSecret>{CXML_SECRET}</SharedSecret>"),
                            &format!(
                                "{}\n{}",
                                invoice("INV-1001", INVOICE_PO, "1250.50"),
                                status("INV-1001", "approved")
                            ),
                        ),
                    ),
                ],
            },
            Tls {
                mode: TlsMode::Tls12Only,
                cert_pem: leaf.cert_pem,
                key_pem: leaf.key_pem,
            },
            CXML_TOKEN.to_string(),
        )
        .expect("start the mock cXML network");
        let net = server.addr();
        let _ = Box::leak(Box::new(server));
        std::env::set_var(
            CXML_CREDENTIALS_ENV,
            json!([
                ["Authorization", format!("Bearer {CXML_TOKEN}")],
                ["Cookie", format!("session={CXML_TOKEN}")]
            ])
            .to_string(),
        );
        CxmlEnv {
            net,
            ca_pem: ca.cert_pem(),
        }
    })
}

fn cxml_opts() -> Opts {
    let c = cxml_env();
    let mut opts = Opts::new();
    opts.with_source = false;
    opts.roots = Some(c.ca_pem.clone());
    opts.extra = format!(
        "sources:\n  - adapter: {CXML_SOURCE}\n    server_addr: {}\n    currency: USD\n    credentials_env: {CXML_CREDENTIALS_ENV}\n",
        c.net
    );
    opts
}

fn cxml_scope(reference: &str) -> FetchScope {
    FetchScope {
        source_id: SourceId::new(CXML_SOURCE).expect("source"),
        customer: None,
        references: vec![CustomerInvoiceRef::new(reference).expect("ref")],
        since: None,
    }
}

fn node_world() -> Fixture {
    world_with(&cxml_opts())
}

/// The supplier's proof: the node's own cXML source proves the network view of INV-1001 (one MPC session per
/// test binary).
fn proven_records(fx: &Fixture) -> Vec<SourceRecord> {
    static RECORDS: OnceLock<Vec<SourceRecord>> = OnceLock::new();
    RECORDS
        .get_or_init(|| {
            fx.node()
                .fetch(&cxml_scope("INV-1001"))
                .expect("the supplier proves the network view of INV-1001")
        })
        .clone()
}

fn ingest(fx: &Fixture, records: &[SourceRecord]) -> Resp {
    fx.post(
        &fx.supplier,
        &format!("/v1/programs/{}/evidence", fx.program),
        &json!({ "records": records }),
        &fx.key("ingest-cxml"),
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
        &fx.key("verify-cxml"),
    )
}

fn offer(fx: &Fixture, ids: &[String]) -> Resp {
    fx.post(
        &fx.supplier,
        &format!("/v1/programs/{}/offers", fx.program),
        &json!({
            "factor": fx.f1.id,
            "invoice_key": invoice_key(),
            "face": usd(APPROVED_MINOR),
            "requested_advance": usd(ADVANCE_MINOR),
            "evidence_ids": ids,
        }),
        &fx.key("offer-cxml"),
    )
}

/// The same message with no presentation: what the src-cxml parser makes of the served bytes, `Unverified`.
fn unproven_records() -> Vec<SourceRecord> {
    CxmlAdapter::new(
        CxmlConfig {
            source_id: SourceId::new(CXML_SOURCE).expect("source"),
            customer: evidence_customer(),
            captured_at: factorcheck_domain::shared::Instant::from_millis(wall_ms()),
        },
        vec![approved_message().into_bytes()],
    )
    .fetch(&cxml_scope("INV-1001"))
    .expect("parses")
}

// ---- the application route -----------------------------------------------------------------------------------------

#[test]
fn fr_src_06_node_cxml_the_supplier_proves_the_message_and_the_node_verifies_it_as_grade_a() {
    let fx = node_world();
    let records = proven_records(&fx);
    assert_eq!(records.len(), 2, "an invoice fact and a status fact");
    for r in &records {
        assert_eq!(r.evidence.source_type, SourceType::CustomerNetwork);
        assert_eq!(r.evidence.method, EvidenceMethod::ZkTlsPresentation);
        assert!(!r.evidence.paid_status_reported, "D-47");
    }
    let ids = ids_of(&ingest(&fx, &records));
    assert!(!ids.is_empty());
    for id in &ids {
        let r = verify(&fx, id);
        assert_eq!(r.status, 200, "{}", r.text());
        assert_eq!(r.json()["state"], "verified");
        assert_eq!(
            r.json()["grade"],
            "A",
            "a presentation over a CustomerNetwork source"
        );
        assert_eq!(r.json()["method"], "zk_tls_presentation");
    }
}

#[test]
fn fr_src_06_node_cxml_proven_evidence_leads_to_an_active_purchase_over_http() {
    let fx = node_world();
    let ids = ids_of(&ingest(&fx, &proven_records(&fx)));
    let r = offer(&fx, &ids);
    assert_eq!(r.status, 201, "{}", r.text());
    let purchase = r.json()["purchase_id"].as_str().expect("id").to_string();
    assert_eq!(fx.purchase_state(&fx.f1, &purchase), "verified");
    let registered = fx.register_through_operators(&fx.f1, &purchase);
    assert_eq!(registered.status, 201, "{}", registered.text());
    assert_eq!(fx.purchase_state(&fx.f1, &purchase), "active");
}

#[test]
fn fr_src_06_node_cxml_the_facts_come_from_the_proven_bytes_the_approval_included() {
    // The network message states approval of the gross amount 1250.50; an offer above it is refused, one at it
    // is accepted (D-s4-l4cxml-6): the approved amount is the proven one, not a typed one.
    let fx = node_world();
    let ids = ids_of(&ingest(&fx, &proven_records(&fx)));
    let over = fx.post(
        &fx.supplier,
        &format!("/v1/programs/{}/offers", fx.program),
        &json!({
            "factor": fx.f1.id,
            "invoice_key": invoice_key(),
            "face": usd(APPROVED_MINOR + 1),
            "requested_advance": usd(ADVANCE_MINOR),
            "evidence_ids": ids,
        }),
        &fx.key("offer-over"),
    );
    assert_eq!(over.status, 422, "{}", over.text());
    assert_eq!(over.code(), "financing.amount_mismatch");
    assert_eq!(offer(&fx, &ids).status, 201);
}

#[test]
fn fr_src_06_node_cxml_the_same_message_without_a_presentation_stays_grade_b_and_cannot_finance() {
    let fx = node_world();
    let records = unproven_records();
    assert!(records
        .iter()
        .all(|r| r.evidence.method == EvidenceMethod::Unverified));
    let ids = ids_of(&ingest(&fx, &records));
    // Grade B over a customer-side source (FR-SRC-02), checked on the evidence itself.
    for id in &ids {
        assert_eq!(verify(&fx, id).json()["grade"], "B");
    }
    // The unproven records carry no approved amount (D-s4-l4cxml-6), and the offer checks amount, then status,
    // then grade (D-s2-l2a-3): it is refused at the amount, so a grade-A program cannot be reached.
    let r = offer(&fx, &ids);
    assert_eq!(r.status, 422, "{}", r.text());
    assert_eq!(r.code(), "financing.amount_mismatch");
    assert_eq!(
        fx.log_head().0,
        0,
        "nothing was registered, so nothing can have become active"
    );
}

#[test]
fn fr_src_06_node_cxml_a_proven_and_an_unproven_copy_of_one_message_never_mix_up_grades() {
    // Ingesting the unproven copy first and the proven one after still gives a purchase backed by grade A only
    // through the proven evidence ids.
    let fx = node_world();
    let weak = ids_of(&ingest(&fx, &unproven_records()));
    for id in &weak {
        assert_eq!(verify(&fx, id).json()["grade"], "B");
    }
    let r = offer(&fx, &weak);
    assert_eq!(r.status, 422, "{}", r.text());
    assert_eq!(
        r.code(),
        "financing.amount_mismatch",
        "D-s4-l4cxml-6, D-s2-l2a-3"
    );
    let strong = ids_of(&ingest(&fx, &proven_records(&fx)));
    assert_eq!(offer(&fx, &strong).status, 201);
}

type Lie = (&'static str, Box<dyn Fn(&mut CanonicalFact)>);

#[test]
fn fr_zk_03_node_cxml_a_falsified_fact_beside_a_genuine_presentation_is_refused() {
    let fx = node_world();
    let genuine = proven_records(&fx);
    let lies: Vec<Lie> = vec![
        (
            "a larger original amount",
            Box::new(|f| {
                if let CanonicalFact::Invoice(i) = f {
                    i.original_amount = Some(Money::usd(999_999).expect("m"));
                }
            }),
        ),
        (
            "an approved amount the message never stated",
            Box::new(|f| {
                if let CanonicalFact::Invoice(i) = f {
                    i.approved_amount = Some(Money::usd(999_999).expect("m"));
                }
            }),
        ),
        (
            "another PO",
            Box::new(|f| {
                if let CanonicalFact::Invoice(i) = f {
                    i.po_no = factorcheck_domain::shared::PoNumber::new("PO-1").expect("po");
                }
            }),
        ),
        (
            "a Paid status",
            Box::new(|f| {
                if let CanonicalFact::Status(s) = f {
                    s.status = InvoiceStatus::Paid;
                }
            }),
        ),
    ];
    for (what, lie) in lies {
        let mut records = genuine.clone();
        for r in &mut records {
            lie(&mut r.fact);
        }
        let r = ingest(&fx, &records);
        assert_eq!(r.status, 422, "{what}: {}", r.text());
        assert_eq!(r.code(), "verify.fields_mismatch", "{what}");
    }
}

#[test]
fn fr_src_02_node_cxml_a_presentation_claimed_under_another_source_type_or_source_is_refused() {
    let fx = node_world();
    let genuine = proven_records(&fx);
    // Claimed as a portal: the source is a cXML network by configuration (D-s4-l4enclavefacts-3).
    let mut as_portal = genuine.clone();
    for r in &mut as_portal {
        r.evidence.source_type = SourceType::CustomerPortal;
    }
    let ids = ids_of(&ingest(&fx, &as_portal));
    for id in &ids {
        let r = verify(&fx, id);
        assert_eq!(r.status, 422);
        assert_eq!(r.code(), "verify.server_name_mismatch");
    }
    // Filed under a source the node does not know.
    let fx = node_world();
    let mut elsewhere = genuine;
    for r in &mut elsewhere {
        r.evidence.source_id = SourceId::new("cxml-other").expect("id");
    }
    for id in ids_of(&ingest(&fx, &elsewhere)) {
        let r = verify(&fx, &id);
        assert_eq!(r.status, 422);
        assert_eq!(r.code(), "verify.server_name_mismatch");
    }
}

#[test]
fn fr_zk_03_node_cxml_the_roots_and_the_notary_key_are_the_nodes_own() {
    let genuine = {
        let fx = node_world();
        proven_records(&fx)
    };
    let mut wrong_ca = cxml_opts();
    wrong_ca.roots = Some(env().other_ca_pem.clone());
    let fx = world_with(&wrong_ca);
    for id in ids_of(&ingest(&fx, &genuine)) {
        let r = verify(&fx, &id);
        assert_eq!(
            (r.status, r.code()),
            (422, "verify.server_name_mismatch".to_string())
        );
    }
    let mut wrong_key = cxml_opts();
    wrong_key.notary_key = Some(hex(&[0x33; 32]));
    let fx = world_with(&wrong_key);
    for id in ids_of(&ingest(&fx, &genuine)) {
        let r = verify(&fx, &id);
        assert_eq!(
            (r.status, r.code()),
            (422, "verify.notary_signature_invalid".to_string())
        );
    }
}

#[test]
fn fr_zk_02_node_cxml_no_secret_reaches_a_record_a_log_or_a_response() {
    let fx = node_world();
    let records = proven_records(&fx);
    let mut seen = String::new();
    for r in &records {
        let raw = r.raw.as_slice();
        for secret in [CXML_TOKEN, CXML_SECRET, "Bearer"] {
            assert!(
                !raw.windows(secret.len()).any(|w| w == secret.as_bytes()),
                "{secret:?} in a presentation"
            );
        }
        seen.push_str(&format!("{:?}", r.evidence));
    }
    let ids = ids_of(&ingest(&fx, &records));
    for id in &ids {
        seen.push_str(&verify(&fx, id).text());
        seen.push_str(&fx.get(&fx.supplier, &format!("/v1/evidence/{id}")).text());
    }
    seen.push_str(&fx.logs.text());
    seen.push_str(&fx.warnings.text());
    for secret in [CXML_TOKEN, CXML_SECRET] {
        assert!(!seen.contains(secret), "{secret:?} leaked");
    }
}

#[test]
fn fr_src_06_node_cxml_a_message_with_a_shared_secret_is_never_proved() {
    let fx = node_world();
    let err = fx
        .node()
        .fetch(&cxml_scope("CRED"))
        .expect_err("a body with a credential is refused");
    assert_eq!(
        err,
        SourceError::RejectedField {
            field: "credential".to_string()
        }
    );
}

#[test]
fn fr_src_06_node_cxml_a_node_without_a_cxml_directory_or_with_an_invalid_file_behaves_as_stated() {
    // No `cxml/` directory in adapters_dir: portal-only nodes start as before; naming the cXML source then fails.
    let dir = scratch_dir("cxml-nodir");
    std::fs::copy(
        repo_root().join("config/adapters/portal-a.yaml"),
        dir.join("portal-a.yaml"),
    )
    .expect("copy");
    let mut portal_only = Opts::new();
    portal_only.adapters_dir = Some(dir.clone());
    assert!(Fixture::try_start(&portal_only).is_ok());
    let mut names_cxml = cxml_opts();
    names_cxml.adapters_dir = Some(dir);
    assert!(Fixture::try_start(&names_cxml).is_err());
    // An invalid cXML file stops startup (FR-SRC-07, NFR-13).
    let dir = scratch_dir("cxml-bad");
    std::fs::create_dir_all(dir.join("cxml")).expect("dir");
    std::fs::write(
        dir.join("cxml/bad.yaml"),
        "adapter: cxml-network\nkind: cxml_network\nunknown_key: 1\n",
    )
    .expect("write");
    let mut bad = cxml_opts();
    bad.adapters_dir = Some(dir);
    assert!(Fixture::try_start(&bad).is_err());
}

// ---- the in-enclave route (reconciliation) --------------------------------------------------------------------------

fn items(fx: &Fixture) -> Vec<EvidenceItem> {
    proven_records(fx).iter().map(item_of).collect()
}

fn d(day: u8) -> Date {
    Date::from_ymd(2025, 10, day).expect("date")
}

#[test]
fn fr_rec_03_node_cxml_enclave_route_a_proven_message_makes_the_invoice_usable() {
    // The proven approved amount (125 050) is below the purchase's outstanding 200 000: over-advance, which the
    // enclave only raises for a usable invoice.
    let fx = node_world();
    assert_over_advance(&run_with(&fx, items(&fx), |_| {}));
}

#[test]
fn fr_rec_03_node_cxml_enclave_route_a_message_without_a_presentation_is_not_usable() {
    let fx = node_world();
    let weak: Vec<EvidenceItem> = unproven_records().iter().map(item_of).collect();
    assert_ignored(&run_with(&fx, weak, |_| {}));
}

#[test]
fn fr_rec_03_node_cxml_enclave_route_a_proof_claimed_as_a_portals_is_ignored() {
    let fx = node_world();
    let claimed = items(&fx)
        .into_iter()
        .map(|mut i| {
            i.source_type = SourceType::CustomerPortal;
            i
        })
        .collect();
    assert_ignored(&run_with(&fx, claimed, |_| {}));
}

#[test]
fn fr_rec_07_node_cxml_enclave_route_a_missing_paid_status_is_unknown_never_a_break() {
    // The factor already received 5 on a purchase whose invoice the network shows approved and never paid. A source
    // that reports payment would make that an early-repayment flag (the portal control in fr_rec_03_node_enclave);
    // cXML declares `paid_status_reported = false` (D-47), so the payment state is Unknown: the factor gets the
    // Unknown notice and no break and no early-repayment flag (FR-REC-07, FR-SRC-04).
    let fx = node_world();
    let outcome = run_claim(&fx, items(&fx), &honest_claim(), Some((d(15), 5)), |_| {});
    assert_eq!(outcome.0, "published");
    assert!(
        outcome.1.iter().any(|k| k == "remittance_unknown"),
        "Unknown is reported: {:?}",
        outcome.1
    );
    for forbidden in ["remittance_break_detected", "early_repayment_flag"] {
        assert!(
            outcome.1.iter().all(|k| k != forbidden),
            "{forbidden} must not be raised from a source that never reports Paid: {:?}",
            outcome.1
        );
    }
}

#[test]
fn fr_rec_07_node_cxml_enclave_route_a_supplier_cannot_claim_the_source_reports_payment() {
    // The item says paid_status_reported = true; the node's configuration for the cXML source says false.
    let fx = node_world();
    let claimed = items(&fx)
        .into_iter()
        .map(|mut i| {
            i.paid_status_reported = true;
            i
        })
        .collect();
    let outcome = run_claim(&fx, claimed, &honest_claim(), Some((d(15), 5)), |_| {});
    assert_eq!(outcome.0, "published");
    assert!(
        outcome.1.iter().any(|k| k == "remittance_unknown"),
        "{:?}",
        outcome.1
    );
    assert!(
        outcome.1.iter().all(|k| k != "early_repayment_flag"),
        "{:?}",
        outcome.1
    );
}
