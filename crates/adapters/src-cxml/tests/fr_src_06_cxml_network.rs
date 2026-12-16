//! L4cxml: cXML network evidence over zkTLS (FR-SRC-06, FR-SRC-03, FR-SRC-04, FR-SRC-02, FR-ZK-01, FR-ZK-03; D-47,
//! D-s4-l4cxml-1 to D-s4-l4cxml-8). Everything is real: the notary, an MPC-TLS session with the mock cXML network
//! over TLS 1.2 behind a session token, the zkTLS prover and the verifier.
//!
//! Expected API (scaffold committed by the test author, `crates/adapters/src-cxml/src/network.rs`):
//! `CxmlNetworkConfig::{parse, load_dir, request_path, resolve_customer}`, `CxmlNetworkRuntime`,
//! `CxmlNetworkAdapter::new(config, runtime, clock)` (a `SourceAdapter`), `CxmlPresentationVerifier::new(customer,
//! roots_pem)` (an `EvidenceVerifier`). Behaviour pinned here:
//! - The verifier checks the presentation as `factorcheck_zktls::DocumentVerifier` does, parses the PROVEN body
//!   with the parser of `CxmlAdapter` and returns its facts in document order (Invoice first, then Status), the
//!   session time as `captured_at`, SHA-256 of the proof bytes as `proof_ref`, method ZkTlsPresentation.
//! - D-s4-l4cxml-6: the customer's Approved or Paid InvoiceStatus in the same proven message approves the
//!   gross amount, so the Invoice fact then has `approved_amount == original_amount`; otherwise it is `None`.
//! - D-s4-l4cxml-7: one Invoice and at most one Status per presentation, both naming the same invoice; a status
//!   without its invoice in the message (no PO to join), two statuses, or two invoices is `FieldsMismatch`.
//!   Parser `Malformed` is `MalformedProof`; every other parser error is `FieldsMismatch`.
//! - `Expectation.expected_fields` must be empty for this source (a document has no field map);
//!   `notary_key == None` is `NotarySignatureInvalid`, `expected_host == None` is `ServerNameMismatch`; a method
//!   other than ZkTlsPresentation is `MalformedProof`.
//! - The adapter proves `/documents/<ref>.xml` per requested reference, returns one record per fact, each
//!   `CustomerNetwork` / `ZkTlsPresentation` / `paid_status_reported == false`, `raw` the presentation; a
//!   presentation that fails verification is `SourceError::Malformed` (as the portal adapter, D-s3-l3b-11).
//! - D-s4-l4cxml-5: the network file never says `paid_status_reported: true` (cXML does not report Paid).

use factorcheck_domain::evidence::assign_grade;
use factorcheck_domain::shared::{
    CustomerId, CustomerInvoiceRef, CustomerKind, Date, Ed25519PublicKey, EvidenceGrade,
    EvidenceMethod, FreshnessLimit, Instant, InvoiceStatus, Money, PoNumber, SourceId, SourceType,
};
use factorcheck_mock_cxml_network::{Config, Document, Server};
use factorcheck_mock_portal::certs::{Ca, DEFAULT_NAMES};
use factorcheck_mock_portal::{Tls, TlsMode};
use factorcheck_ports::clock::Clock;
use factorcheck_ports::error::{SourceError, VerifyError};
use factorcheck_ports::source::{
    CanonicalFact, FetchScope, InvoiceFact, SourceAdapter, SourceRecord, StatusFact,
};
use factorcheck_ports::verify::{EvidenceVerifier, Expectation, ProofBlob};
use factorcheck_src_cxml::{
    CxmlAdapter, CxmlConfig, CxmlNetworkAdapter, CxmlNetworkConfig, CxmlNetworkRuntime,
    CxmlPresentationVerifier,
};
use factorcheck_zktls::{DocumentRequest, Prover, ProverConfig};
#[path = "../../zktls/tests/zktls/evil_prover.rs"]
mod evil_prover;
#[path = "../../zktls/tests/zktls/forge_docs.rs"]
mod forge_docs;
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

const TOKEN: &str = "net-token-4711";
const SECRET: &str = "s3cr3t-shared-4242";
const NOTARY_SEED: [u8; 32] = [7u8; 32];
const HOST: &str = "cxml.test";
const SOURCE: &str = "cxml-network";

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn now_ms() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("fits")
}

struct WallClock;
impl Clock for WallClock {
    fn now(&self) -> Instant {
        Instant::from_millis(now_ms())
    }
}

// ---- documents ------------------------------------------------------------------------------------------------

fn cxml(sender_extra: &str, requests: &str, prolog: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{prolog}<cXML payloadID=\"20260305100000.1@network.example.test\" timestamp=\"2026-03-05T10:00:00-05:00\" version=\"1.2.067\">\n  <Header>\n    <From><Credential domain=\"NetworkID\"><Identity>SUPPLIER-0001</Identity></Credential></From>\n    <To><Credential domain=\"DUNS\"><Identity>123456789</Identity></Credential></To>\n    <Sender><Credential domain=\"NetworkID\"><Identity>NETWORK-HUB</Identity>{sender_extra}</Credential></Sender>\n  </Header>\n  <Request deploymentMode=\"test\">\n{requests}\n  </Request>\n</cXML>\n"
    )
}

fn invoice(id: &str, po: &str, gross: &str) -> String {
    format!(
        "    <InvoiceDetailRequest>\n      <InvoiceDetailRequestHeader invoiceID=\"{id}\" purpose=\"standard\" operation=\"new\" invoiceDate=\"2026-03-05T10:00:00-05:00\" invoiceOrigin=\"supplier\"/>\n      <InvoiceDetailOrder><InvoiceDetailOrderInfo><OrderReference orderID=\"{po}\"/></InvoiceDetailOrderInfo></InvoiceDetailOrder>\n      <InvoiceDetailSummary><GrossAmount><Money currency=\"USD\">{gross}</Money></GrossAmount></InvoiceDetailSummary>\n    </InvoiceDetailRequest>"
    )
}

fn status(id: &str, kind: &str, paid: Option<(&str, &str)>) -> String {
    let payment = paid
        .map(|(amount, date)| {
            format!(
                "<PartialAmount><Money currency=\"USD\">{amount}</Money></PartialAmount><PaymentInformation paymentDate=\"{date}\"/>"
            )
        })
        .unwrap_or_default();
    format!(
        "    <StatusUpdateRequest>\n      <Status code=\"200\" text=\"OK\"/>\n      <InvoiceStatus type=\"{kind}\"><InvoiceIDInfo invoiceID=\"{id}\" invoiceDate=\"2026-03-05T10:00:00-05:00\"/>{payment}</InvoiceStatus>\n    </StatusUpdateRequest>"
    )
}

fn documents() -> Vec<(&'static str, String)> {
    let both = |inv: String, st: String| cxml("", &format!("{inv}\n{st}"), "");
    vec![
        // Genuine messages that echo supplier text holding a nested forged document (D-s4-l4cxml-14).
        ("FORGE-CDATA.xml", forge_docs::genuine_cdata()),
        ("FORGE-COMMENT.xml", forge_docs::genuine_comment()),
        ("FORGE-HEAD.xml", forge_docs::genuine_fake_head()),
        (
            "INV-1001.xml",
            both(
                invoice("INV-1001", "PO-77", "1250.50"),
                status("INV-1001", "approved", None),
            ),
        ),
        (
            "INV-1002.xml",
            cxml("", &invoice("INV-1002", "PO-78", "99.99"), ""),
        ),
        (
            "INV-1003.xml",
            both(
                invoice("INV-1003", "PO-79", "1250.50"),
                status("INV-1003", "paid", Some(("1250.50", "2026-04-02"))),
            ),
        ),
        (
            "INV-1004.xml",
            both(
                invoice("INV-1004", "PO-80", "10.00"),
                status("INV-1004", "rejected", None),
            ),
        ),
        (
            "STATUS-ONLY.xml",
            cxml("", &status("INV-1001", "approved", None), ""),
        ),
        (
            "STATUS-OTHER.xml",
            both(
                invoice("INV-1001", "PO-77", "1250.50"),
                status("INV-2000", "approved", None),
            ),
        ),
        (
            "TWO-STATUS.xml",
            cxml(
                "",
                &format!(
                    "{}\n{}\n{}",
                    invoice("INV-1001", "PO-77", "1250.50"),
                    status("INV-1001", "approved", None),
                    status("INV-1001", "rejected", None)
                ),
                "",
            ),
        ),
        (
            "TWO-INVOICES.xml",
            cxml(
                "",
                &format!(
                    "{}\n{}",
                    invoice("INV-1001", "PO-77", "1250.50"),
                    invoice("INV-1002", "PO-78", "99.99")
                ),
                "",
            ),
        ),
        (
            "NOTES.xml",
            cxml(
                "",
                &format!(
                    "    <!-- supplier note: status paid -->\n{}\n{}\n    <![CDATA[<InvoiceStatus type=\"paid\"/>]]>",
                    invoice("INV-1001", "PO-77", "1250.50"),
                    status("INV-1001", "approved", None)
                ),
                "",
            ),
        ),
        (
            "XXE.xml",
            both(
                invoice("INV-1001", "PO-77", "1250.50"),
                status("INV-1001", "approved", None),
            )
            .replacen(
                "<cXML ",
                "<!DOCTYPE cXML [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>\n<cXML ",
                1,
            ),
        ),
        (
            "CRED.xml",
            cxml(
                &format!("<SharedSecret>{SECRET}</SharedSecret>"),
                &format!(
                    "{}\n{}",
                    invoice("INV-1001", "PO-77", "1250.50"),
                    status("INV-1001", "approved", None)
                ),
                "",
            ),
        ),
    ]
}

fn served(name: &str) -> Vec<u8> {
    documents()
        .into_iter()
        .find(|(n, _)| *n == name)
        .unwrap_or_else(|| panic!("document {name}"))
        .1
        .into_bytes()
}

// ---- the environment ----------------------------------------------------------------------------------------

struct Env {
    notary_addr: SocketAddr,
    notary_key: Ed25519PublicKey,
    net: SocketAddr,
    ca_pem: String,
}

fn start_net(ca: &Ca, mode: TlsMode) -> SocketAddr {
    let leaf = ca.issue_server(DEFAULT_NAMES).expect("leaf");
    let server = Server::start_tls(
        Config {
            port: 0,
            documents: documents()
                .into_iter()
                .map(|(name, body)| Document {
                    name: name.to_string(),
                    body: body.into_bytes(),
                })
                .collect(),
        },
        Tls {
            mode,
            cert_pem: leaf.cert_pem,
            key_pem: leaf.key_pem,
        },
        TOKEN.to_string(),
    )
    .expect("start the mock cXML network");
    let addr = server.addr();
    let _ = Box::leak(Box::new(server));
    addr
}

fn env() -> &'static Env {
    static ENV: OnceLock<Env> = OnceLock::new();
    ENV.get_or_init(|| {
        let notary = factorcheck_notary::Server::start(factorcheck_notary::Config {
            port: 0,
            signing_seed: NOTARY_SEED,
        })
        .expect("notary");
        let notary_addr = notary.addr();
        let notary_key = Ed25519PublicKey::from_bytes(notary.public_key());
        let _ = Box::leak(Box::new(notary));
        let ca = Ca::generate().expect("ca");
        let net = start_net(&ca, TlsMode::Tls12Only);
        Env {
            notary_addr,
            notary_key,
            net,
            ca_pem: ca.cert_pem(),
        }
    })
}

/// A TLS 1.3-only network under the same CA.
fn net13() -> SocketAddr {
    static NET: OnceLock<SocketAddr> = OnceLock::new();
    *NET.get_or_init(|| {
        // The CA of `env()` is not kept as an object, so this network has its own CA and the test that uses it
        // gives the prover that CA's roots.
        let ca = Ca::generate().expect("ca");
        let addr = start_net(&ca, TlsMode::Tls13Only);
        let _ = CA13.set(ca.cert_pem());
        addr
    })
}

static CA13: OnceLock<String> = OnceLock::new();

fn customer() -> CustomerId {
    CustomerId::new(CustomerKind::Duns, "123456789").expect("customer")
}

fn freshness() -> FreshnessLimit {
    FreshnessLimit::from_secs(86_400).expect("freshness")
}

fn network_yaml(path: &str) -> String {
    format!(
        "adapter: {SOURCE}\nkind: cxml_network\nhost: {HOST}\ntls: \"1.2\"\nrequest:\n  method: GET\n  path: {path}\ndisclosure: response\npaid_status_reported: false\nnormalization_profile: retailer-a@3\n"
    )
}

fn config() -> CxmlNetworkConfig {
    CxmlNetworkConfig::parse(&network_yaml("/documents/{customer_invoice_ref}.xml"))
        .expect("parses")
}

fn runtime() -> CxmlNetworkRuntime {
    let e = env();
    CxmlNetworkRuntime {
        customer: customer(),
        server_addr: e.net,
        credentials: vec![
            ("Authorization".to_string(), format!("Bearer {TOKEN}")),
            ("Cookie".to_string(), format!("session={TOKEN}")),
        ],
        freshness: freshness(),
        notary_addr: e.notary_addr,
        notary_key: e.notary_key,
        trusted_root_pem: e.ca_pem.clone(),
    }
}

fn adapter_with(runtime: CxmlNetworkRuntime) -> CxmlNetworkAdapter {
    CxmlNetworkAdapter::new(config(), runtime, Box::new(WallClock))
}

fn scope(refs: &[&str]) -> FetchScope {
    FetchScope {
        source_id: SourceId::new(SOURCE).expect("source"),
        customer: None,
        references: refs
            .iter()
            .map(|r| CustomerInvoiceRef::new(r).expect("ref"))
            .collect(),
        since: None,
    }
}

/// An honest presentation of `/documents/<name>`, produced by the real prover (one session per name).
fn proof(name: &str) -> Vec<u8> {
    static CACHE: OnceLock<std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>> =
        OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    if let Some(found) = cache.lock().expect("cache").get(name) {
        return found.clone();
    }
    let e = env();
    let bytes = Prover::new(ProverConfig {
        notary_addr: e.notary_addr,
        trusted_root_pem: e.ca_pem.clone(),
    })
    .prove_document(&DocumentRequest {
        server_name: HOST.to_string(),
        server_addr: e.net,
        method: "GET".to_string(),
        path: format!("/documents/{name}"),
        credentials: runtime().credentials,
    })
    .unwrap_or_else(|err| panic!("prove {name}: {err:?}"));
    cache
        .lock()
        .expect("cache")
        .insert(name.to_string(), bytes.clone());
    bytes
}

fn expectation() -> Expectation {
    let e = env();
    Expectation {
        source_id: SourceId::new(SOURCE).expect("source"),
        source_type: SourceType::CustomerNetwork,
        expected_host: Some(HOST.to_string()),
        expected_fields: vec![],
        notary_key: Some(e.notary_key),
        signer_key: None,
        now: Instant::from_millis(now_ms()),
        freshness: freshness(),
    }
}

fn blob(bytes: Vec<u8>) -> ProofBlob {
    ProofBlob {
        method: EvidenceMethod::ZkTlsPresentation,
        bytes,
    }
}

fn verifier() -> CxmlPresentationVerifier {
    CxmlPresentationVerifier::new(customer(), &env().ca_pem)
}

fn verify_doc(name: &str) -> Result<factorcheck_ports::verify::VerifiedFacts, VerifyError> {
    verifier().verify(&blob(proof(name)), &expectation())
}

/// What the existing parser says about `body` (the unproven route), as facts in order.
fn parsed_facts(body: &[u8]) -> Vec<CanonicalFact> {
    CxmlAdapter::new(
        CxmlConfig {
            source_id: SourceId::new(SOURCE).expect("source"),
            customer: customer(),
            captured_at: Instant::from_millis(0),
        },
        vec![body.to_vec()],
    )
    .fetch(&scope(&[]))
    .expect("the parser accepts the body")
    .into_iter()
    .map(|r| r.fact)
    .collect()
}

fn usd(minor: i128) -> Money {
    Money::usd(minor).expect("money")
}

fn invoice_fact(facts: &[CanonicalFact]) -> &InvoiceFact {
    facts
        .iter()
        .find_map(|f| match f {
            CanonicalFact::Invoice(i) => Some(i),
            _ => None,
        })
        .expect("an invoice fact")
}

fn status_fact(facts: &[CanonicalFact]) -> &StatusFact {
    facts
        .iter()
        .find_map(|f| match f {
            CanonicalFact::Status(s) => Some(s),
            _ => None,
        })
        .expect("a status fact")
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

// ---- FR-SRC-06: the configuration of a cXML network ------------------------------------------------------------

#[test]
fn fr_src_06_cxml_shipped_network_file_parses() {
    let path = root().join("config/adapters/cxml/cxml-network.yaml");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let c = CxmlNetworkConfig::parse(&text).expect("the shipped network file parses");
    assert_eq!(c.adapter.as_str(), SOURCE);
    assert_eq!(c.host, HOST);
    assert_eq!(c.method, "GET");
    assert_eq!(c.path, "/documents/{customer_invoice_ref}.xml");
    assert!(!c.paid_status_reported, "cXML does not report Paid (D-47)");
    assert!(
        text.lines().any(|l| l.trim() == "disclosure: response"),
        "the whole response is disclosed (D-s4-l4cxml-14)"
    );
    assert_eq!(c.normalization_profile, "retailer-a@3");
    assert!(
        c.resolve_customer(&root().join("config/normalization"))
            .is_ok(),
        "the profile it names exists"
    );
}

#[test]
fn fr_src_06_cxml_config_rejects_every_invalid_file() {
    let good = network_yaml("/documents/{customer_invoice_ref}.xml");
    assert!(CxmlNetworkConfig::parse(&good).is_ok());
    let cases: Vec<(&str, String)> = vec![
        ("an unknown top-level key", format!("{good}extra: 1\n")),
        (
            "the portal kind",
            good.replace("cxml_network", "portal_zktls"),
        ),
        ("TLS 1.3", good.replace("tls: \"1.2\"", "tls: \"1.3\"")),
        ("POST", good.replace("method: GET", "method: POST")),
        (
            "a path without a slash",
            good.replace("path: /documents", "path: documents"),
        ),
        (
            "a path with a space",
            good.replace("/documents/", "/doc uments/"),
        ),
        (
            "an unknown template variable",
            good.replace("{customer_invoice_ref}", "{other}"),
        ),
        (
            "a host with a port",
            good.replace("host: cxml.test", "host: cxml.test:443"),
        ),
        (
            "an empty host",
            good.replace("host: cxml.test", "host: \"\""),
        ),
        (
            "a disclosure other than the whole response",
            good.replace("disclosure: response", "disclosure: fields"),
        ),
        (
            "the body-only disclosure of D-s4-l4cxml-1 (amended by D-s4-l4cxml-14)",
            good.replace("disclosure: response", "disclosure: body"),
        ),
        (
            "no disclosure key",
            good.replace("disclosure: response\n", ""),
        ),
        (
            "a field map (a cXML body has none)",
            format!("{good}fields:\n  po_no: $.x\n"),
        ),
        (
            "a status map (the parser maps cXML statuses)",
            format!("{good}status_map: {{ a: Paid }}\n"),
        ),
        (
            "a profile reference without a version",
            good.replace("retailer-a@3", "retailer-a"),
        ),
        (
            "an empty adapter name",
            good.replace("adapter: cxml-network", "adapter: \"\""),
        ),
        ("not YAML", "adapter: [".to_string()),
        ("an empty file", String::new()),
        (
            "paid_status_reported true (D-s4-l4cxml-5)",
            good.replace("paid_status_reported: false", "paid_status_reported: true"),
        ),
    ];
    for (what, text) in cases {
        assert_eq!(
            CxmlNetworkConfig::parse(&text),
            Err(SourceError::ConfigInvalid),
            "{what}"
        );
    }
}

#[test]
fn fr_src_04_cxml_network_config_defaults_to_paid_not_reported() {
    let text = network_yaml("/documents/{customer_invoice_ref}.xml")
        .replace("paid_status_reported: false\n", "");
    let c = CxmlNetworkConfig::parse(&text).expect("parses without the key");
    assert!(!c.paid_status_reported);
    assert!(!adapter_with(runtime()).paid_status_reported());
}

#[test]
fn fr_src_06_cxml_request_path_encodes_the_reference() {
    let c = config();
    let path = |r: &str| c.request_path(&CustomerInvoiceRef::new(r).expect("ref"));
    assert_eq!(path("INV-1001"), "/documents/INV-1001.xml");
    assert_eq!(path("A B/C?d"), "/documents/A%20B%2FC%3Fd.xml");
    assert_eq!(path("a.b_c~d"), "/documents/a.b_c~d.xml");
}

#[test]
fn fr_src_06_cxml_load_dir_is_sorted_and_the_first_invalid_file_fails() {
    let dir = std::env::temp_dir().join(format!("l4cxml-load-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::write(
        dir.join("b.yaml"),
        network_yaml("/b/{customer_invoice_ref}").replace(SOURCE, "net-b"),
    )
    .expect("b");
    std::fs::write(
        dir.join("a.yaml"),
        network_yaml("/a/{customer_invoice_ref}").replace(SOURCE, "net-a"),
    )
    .expect("a");
    std::fs::write(dir.join("notes.txt"), "not yaml, ignored").expect("txt");
    let loaded = CxmlNetworkConfig::load_dir(&dir).expect("loads");
    let names: Vec<&str> = loaded.iter().map(|c| c.adapter.as_str()).collect();
    assert_eq!(names, ["net-a", "net-b"]);
    std::fs::write(dir.join("c.yaml"), "kind: cxml_network\n").expect("c");
    assert_eq!(
        CxmlNetworkConfig::load_dir(&dir),
        Err(SourceError::ConfigInvalid)
    );
    assert_eq!(
        CxmlNetworkConfig::load_dir(Path::new("/nonexistent/l4cxml")),
        Err(SourceError::ConfigInvalid)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fr_src_06_cxml_resolve_customer_reads_the_named_profile() {
    let c = config();
    let id = c
        .resolve_customer(&root().join("config/normalization"))
        .expect("profile of retailer-a@3");
    assert_eq!(
        id,
        CustomerId::new(CustomerKind::Ein, "123456789").expect("customer"),
        "customer_id E123456789 of the profile"
    );
    assert_eq!(
        c.resolve_customer(Path::new("/nonexistent/l4cxml")),
        Err(SourceError::ConfigInvalid)
    );
}

// ---- FR-SRC-06, FR-SRC-03, FR-ZK-03: the verifier derives the facts from the proven bytes ---------------------

#[test]
fn fr_src_06_cxml_verified_facts_are_the_parsers_facts_of_the_proven_body() {
    let out = verify_doc("INV-1001.xml").expect("verifies");
    let mut want = parsed_facts(&served("INV-1001.xml"));
    // D-s4-l4cxml-6: the customer's Approved status approves the gross amount.
    if let CanonicalFact::Invoice(i) = &mut want[0] {
        i.approved_amount = i.original_amount;
    }
    assert_eq!(out.facts, want);
    let i = invoice_fact(&out.facts);
    assert_eq!(
        i.customer_invoice_ref,
        CustomerInvoiceRef::new("INV-1001").expect("ref")
    );
    assert_eq!(i.po_no, PoNumber::new("PO-77").expect("po"));
    assert_eq!(i.original_amount, Some(usd(125_050)));
    assert_eq!(i.approved_amount, Some(usd(125_050)));
    let s = status_fact(&out.facts);
    assert_eq!(s.status, InvoiceStatus::Approved);
    assert_eq!(
        s.po_no,
        PoNumber::new("PO-77").expect("po"),
        "joined within the proven message"
    );
    assert!(
        matches!(out.facts[0], CanonicalFact::Invoice(_)),
        "invoice first"
    );
    assert_eq!(out.facts.len(), 2);
}

#[test]
fn fr_src_06_cxml_captured_at_is_the_session_time_and_proof_ref_hashes_the_proof() {
    let out = verify_doc("INV-1001.xml").expect("verifies");
    assert_eq!(out.method, EvidenceMethod::ZkTlsPresentation);
    assert!(
        (now_ms() - out.captured_at.millis()).abs() < 10 * 60 * 1000,
        "the session time, not the payload timestamp of 2026-03-05"
    );
    let digest: [u8; 32] = Sha256::digest(proof("INV-1001.xml")).into();
    assert_eq!(out.proof_ref.as_bytes(), &digest);
}

#[test]
fn fr_src_03_cxml_a_paid_status_with_amount_and_date_is_proven_as_stated() {
    let out = verify_doc("INV-1003.xml").expect("verifies");
    let s = status_fact(&out.facts);
    assert_eq!(s.status, InvoiceStatus::Paid);
    assert_eq!(s.paid_amount, Some(usd(125_050)));
    assert_eq!(s.paid_date, Some(Date::from_ymd(2026, 4, 2).expect("date")));
    assert_eq!(
        invoice_fact(&out.facts).approved_amount,
        Some(usd(125_050)),
        "a Paid invoice was approved (D-s4-l4cxml-6)"
    );
}

#[test]
fn fr_src_03_cxml_a_rejected_status_approves_nothing() {
    let out = verify_doc("INV-1004.xml").expect("verifies");
    assert_eq!(status_fact(&out.facts).status, InvoiceStatus::Rejected);
    assert_eq!(invoice_fact(&out.facts).approved_amount, None);
    assert_eq!(invoice_fact(&out.facts).original_amount, Some(usd(1000)));
}

#[test]
fn fr_src_04_cxml_a_view_without_any_status_proves_no_payment_state() {
    // The customer has said nothing about payment: no Status fact at all, so a reconciliation sees an Unknown
    // payment state (FR-REC-07), never a stated "not paid" (D-47).
    let out = verify_doc("INV-1002.xml").expect("verifies");
    assert_eq!(out.facts.len(), 1);
    let i = invoice_fact(&out.facts);
    assert_eq!(i.original_amount, Some(usd(9999)));
    assert_eq!(i.approved_amount, None, "no approval was proven");
}

#[test]
fn fr_src_06_cxml_a_message_without_its_invoice_or_with_ambiguous_content_is_fields_mismatch() {
    for name in [
        "STATUS-ONLY.xml",
        "STATUS-OTHER.xml",
        "TWO-STATUS.xml",
        "TWO-INVOICES.xml",
    ] {
        assert_eq!(
            verify_doc(name).map(|v| v.facts.len()),
            Err(VerifyError::FieldsMismatch),
            "{name}"
        );
    }
}

#[test]
fn fr_src_06_cxml_comments_and_cdata_in_a_proven_body_change_no_fact() {
    // Whole-body disclosure puts them in front of the parser, which ignores them: no "paid" appears.
    let out = verify_doc("NOTES.xml").expect("verifies");
    assert_eq!(status_fact(&out.facts).status, InvoiceStatus::Approved);
    assert_eq!(out.facts.len(), 2);
}

#[test]
fn fr_src_06_cxml_an_external_entity_in_a_proven_body_is_malformed() {
    assert_eq!(
        verify_doc("XXE.xml").map(|v| v.facts.len()),
        Err(VerifyError::MalformedProof)
    );
}

#[test]
fn fr_zk_03_cxml_the_expectation_is_checked() {
    let bytes = proof("INV-1001.xml");
    let check = |edit: &dyn Fn(&mut Expectation)| {
        let mut e = expectation();
        edit(&mut e);
        verifier()
            .verify(&blob(bytes.clone()), &e)
            .map(|v| v.facts.len())
    };
    assert_eq!(check(&|_| {}), Ok(2));
    assert_eq!(
        check(&|e| e.expected_fields = vec!["po_no".to_string()]),
        Err(VerifyError::FieldsMismatch),
        "a document has no field map"
    );
    assert_eq!(
        check(&|e| e.notary_key = None),
        Err(VerifyError::NotarySignatureInvalid)
    );
    assert_eq!(
        check(&|e| e.notary_key = Some(Ed25519PublicKey::from_bytes([3; 32]))),
        Err(VerifyError::NotarySignatureInvalid)
    );
    assert_eq!(
        check(&|e| e.expected_host = None),
        Err(VerifyError::ServerNameMismatch)
    );
    assert_eq!(
        check(&|e| e.expected_host = Some("other.test".to_string())),
        Err(VerifyError::ServerNameMismatch)
    );
    assert_eq!(
        check(&|e| e.now = Instant::from_millis(now_ms() + 2 * 86_400_000)),
        Err(VerifyError::SessionStale)
    );
}

#[test]
fn fr_zk_03_cxml_other_methods_other_roots_and_garbage_are_rejected() {
    let bytes = proof("INV-1001.xml");
    for method in [
        EvidenceMethod::Unverified,
        EvidenceMethod::SignedMessage,
        EvidenceMethod::EnclaveConnector,
    ] {
        let err = verifier()
            .verify(
                &ProofBlob {
                    method,
                    bytes: bytes.clone(),
                },
                &expectation(),
            )
            .map(|v| v.facts.len());
        assert_eq!(err, Err(VerifyError::MalformedProof), "{method:?}");
    }
    let other = Ca::generate().expect("ca").cert_pem();
    assert_eq!(
        CxmlPresentationVerifier::new(customer(), &other)
            .verify(&blob(bytes.clone()), &expectation())
            .map(|v| v.facts.len()),
        Err(VerifyError::ServerNameMismatch),
        "only the verifier's own roots count"
    );
    assert_eq!(
        verifier()
            .verify(&blob(b"garbage".to_vec()), &expectation())
            .map(|v| v.facts.len()),
        Err(VerifyError::MalformedProof)
    );
}

// ---- FR-SRC-06, FR-ZK-01, FR-ZK-02: the adapter -------------------------------------------------------------------

#[test]
fn fr_src_06_cxml_the_adapter_returns_proven_records_of_grade_a() {
    let records = adapter_with(runtime())
        .fetch(&scope(&["INV-1001"]))
        .expect("fetch");
    assert_eq!(records.len(), 2);
    let mut want = parsed_facts(&served("INV-1001.xml"));
    if let CanonicalFact::Invoice(i) = &mut want[0] {
        i.approved_amount = i.original_amount;
    }
    let got: Vec<CanonicalFact> = records.iter().map(|r| r.fact.clone()).collect();
    assert_eq!(got, want);
    for r in &records {
        assert_eq!(r.evidence.source_id.as_str(), SOURCE);
        assert_eq!(r.evidence.source_type, SourceType::CustomerNetwork);
        assert_eq!(r.evidence.method, EvidenceMethod::ZkTlsPresentation);
        assert!(!r.evidence.paid_status_reported, "D-47");
        assert_eq!(
            assign_grade(r.evidence.method, r.evidence.source_type),
            EvidenceGrade::A
        );
        let digest: [u8; 32] = Sha256::digest(r.raw.as_slice()).into();
        assert_eq!(r.evidence.proof_ref.as_bytes(), &digest);
        // The stored proof verifies on its own and proves the same facts.
        let again = verifier()
            .verify(&blob(r.raw.as_slice().to_vec()), &expectation())
            .expect("the record's proof verifies independently");
        assert_eq!(again.facts, want);
        assert_eq!(again.captured_at, r.evidence.captured_at);
    }
}

#[test]
fn fr_zk_02_cxml_no_credential_reaches_a_record() {
    let records = adapter_with(runtime())
        .fetch(&scope(&["INV-1001"]))
        .expect("fetch");
    for r in &records {
        let raw = r.raw.as_slice();
        for secret in [
            TOKEN,
            SECRET,
            "Bearer",
            "Authorization",
            "Cookie",
            "session=",
        ] {
            assert!(!contains(raw, secret.as_bytes()), "{secret:?} in the proof");
        }
        let text = format!("{:?}", r.evidence);
        assert!(!text.contains(TOKEN));
    }
}

#[test]
fn fr_src_06_cxml_each_reference_is_its_own_presentation_and_its_own_evidence() {
    let records = adapter_with(runtime())
        .fetch(&scope(&["INV-1001", "INV-1003"]))
        .expect("fetch");
    assert_eq!(records.len(), 4);
    let refs: Vec<String> = records
        .iter()
        .map(|r| match &r.fact {
            CanonicalFact::Invoice(i) => i.customer_invoice_ref.as_str().to_string(),
            CanonicalFact::Status(s) => s.customer_invoice_ref.as_str().to_string(),
            _ => unreachable!("only invoice and status facts"),
        })
        .collect();
    assert_eq!(refs, ["INV-1001", "INV-1001", "INV-1003", "INV-1003"]);
    assert_eq!(
        records[0].raw, records[1].raw,
        "both facts of a page share its proof"
    );
    assert_ne!(records[1].raw, records[2].raw);
    assert_ne!(records[0].evidence.proof_ref, records[2].evidence.proof_ref);
    assert!(adapter_with(runtime())
        .fetch(&scope(&[]))
        .expect("empty")
        .is_empty());
}

#[test]
fn fr_zk_01_cxml_the_adapter_fails_closed_without_a_session_a_document_or_tls_12() {
    let mut bad = runtime();
    bad.credentials = vec![("Authorization".to_string(), "Bearer wrong".to_string())];
    assert_eq!(
        adapter_with(bad)
            .fetch(&scope(&["INV-1001"]))
            .map(|r| r.len()),
        Err(SourceError::Unavailable)
    );
    assert_eq!(
        adapter_with(runtime())
            .fetch(&scope(&["INV-9999"]))
            .map(|r| r.len()),
        Err(SourceError::Unavailable),
        "the network holds no such invoice"
    );
    let mut tls13 = runtime();
    tls13.server_addr = net13();
    tls13.trusted_root_pem = CA13.get().expect("ca13").clone();
    assert_eq!(
        adapter_with(tls13)
            .fetch(&scope(&["INV-1001"]))
            .map(|r| r.len()),
        Err(SourceError::UnsupportedTls)
    );
}

#[test]
fn fr_src_06_cxml_a_message_with_a_credential_is_never_proved() {
    // The network serves CRED.xml under the reference CRED (path /documents/CRED.xml).
    assert_eq!(
        adapter_with(runtime())
            .fetch(&scope(&["CRED"]))
            .map(|r| r.len()),
        Err(SourceError::RejectedField {
            field: "credential".to_string()
        })
    );
}

#[test]
fn fr_src_06_cxml_a_presentation_that_fails_verification_is_malformed_source_data() {
    let mut wrong_key = runtime();
    wrong_key.notary_key = Ed25519PublicKey::from_bytes([0x33; 32]);
    assert_eq!(
        adapter_with(wrong_key)
            .fetch(&scope(&["INV-1001"]))
            .map(|r| r.len()),
        Err(SourceError::Malformed)
    );
    let mut ambiguous = scope(&["TWO-STATUS"]);
    ambiguous.source_id = SourceId::new(SOURCE).expect("source");
    assert_eq!(
        adapter_with(runtime()).fetch(&ambiguous).map(|r| r.len()),
        Err(SourceError::Malformed)
    );
}

// ---- FR-SRC-06 / FR-SRC-02: no presentation, no grade A ------------------------------------------------------------

#[test]
fn fr_src_06_cxml_the_same_message_without_a_presentation_is_grade_b() {
    let body = served("INV-1001.xml");
    let unproven = CxmlAdapter::new(
        CxmlConfig {
            source_id: SourceId::new(SOURCE).expect("source"),
            customer: customer(),
            captured_at: Instant::from_millis(now_ms()),
        },
        vec![body],
    )
    .fetch(&scope(&[]))
    .expect("parses");
    let proven = adapter_with(runtime())
        .fetch(&scope(&["INV-1001"]))
        .expect("fetch");
    for r in &unproven {
        assert_eq!(r.evidence.method, EvidenceMethod::Unverified);
        assert_eq!(
            assign_grade(r.evidence.method, r.evidence.source_type),
            EvidenceGrade::B
        );
    }
    for r in &proven {
        assert_eq!(
            assign_grade(r.evidence.method, r.evidence.source_type),
            EvidenceGrade::A
        );
    }
    let facts = |records: &[SourceRecord]| -> Vec<CanonicalFact> {
        records.iter().map(|r| r.fact.clone()).collect()
    };
    // The unproven parser leaves the approved amount open; only the proven route approves it (D-s4-l4cxml-6).
    assert_eq!(facts(&unproven).len(), facts(&proven).len());
    assert_eq!(invoice_fact(&facts(&unproven)).approved_amount, None);
}

// ---- the nested-document forgery at the verifier level (D-s4-l4cxml-14) -------------------------------------------

const FORGE_DOCS: [&str; 3] = ["FORGE-CDATA.xml", "FORGE-COMMENT.xml", "FORGE-HEAD.xml"];

/// What the forged tail of `name` would say, by the parser alone (no presentation involved): the attack is only
/// interesting if its bytes carry facts that differ from the genuine message.
#[test]
fn fr_src_06_cxml_nested_the_forged_tail_carries_forged_facts_the_genuine_message_does_not() {
    for name in FORGE_DOCS {
        let text = String::from_utf8(served(name)).expect("utf-8");
        let at = text
            .find(forge_docs::NESTED_START)
            .expect("nested document");
        let forged = parsed_facts(&text.as_bytes()[at..]);
        let i = invoice_fact(&forged);
        assert_eq!(
            i.po_no,
            PoNumber::new(forge_docs::FORGED_PO).expect("po"),
            "{name}"
        );
        assert_eq!(i.original_amount, Some(usd(999_900)), "{name}");
        assert_eq!(forge_docs::FORGED_GROSS, "9999.00");
        assert_eq!(
            status_fact(&forged).status,
            InvoiceStatus::Approved,
            "{name}"
        );
        let genuine = parsed_facts(text.as_bytes());
        assert_eq!(
            invoice_fact(&genuine).po_no,
            PoNumber::new(forge_docs::GENUINE_PO).expect("po"),
            "{name}"
        );
        assert_eq!(invoice_fact(&genuine).original_amount, Some(usd(125_050)));
        assert_eq!(forge_docs::GENUINE_GROSS, "1250.50");
        assert_eq!(
            status_fact(&genuine).status,
            InvoiceStatus::Rejected,
            "{name}"
        );
    }
}

#[test]
fn fr_src_06_cxml_nested_control_the_honest_presentation_says_only_the_genuine_facts() {
    for name in FORGE_DOCS {
        let out = verify_doc(name).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let i = invoice_fact(&out.facts);
        assert_eq!(
            i.po_no,
            PoNumber::new(forge_docs::GENUINE_PO).expect("po"),
            "{name}"
        );
        assert_eq!(i.original_amount, Some(usd(125_050)), "{name}");
        assert_eq!(
            i.approved_amount, None,
            "{name}: a rejected invoice approves nothing"
        );
        assert_eq!(
            status_fact(&out.facts).status,
            InvoiceStatus::Rejected,
            "{name}"
        );
    }
}

/// A modified prover: a real session, a real notary signature, and a revealed range from the nested `<cXML` to the
/// end of the transcript.
fn forged_presentation(name: &str) -> Vec<u8> {
    let e = env();
    let credentials = runtime().credentials;
    evil_prover::evil_against(
        &evil_prover::Target {
            notary_addr: e.notary_addr,
            server_addr: e.net,
            ca_pem: &e.ca_pem,
            host: HOST,
            path: &format!("/documents/{name}"),
            credentials: &credentials,
        },
        |_, received| {
            let marker = forge_docs::NESTED_START.as_bytes();
            let at = received
                .windows(marker.len())
                .position(|w| w == marker)
                .expect("the nested document is in the transcript");
            evil_prover::Reveal {
                sent: vec![],
                received: std::iter::once(at..received.len()).collect(),
            }
        },
    )
}

#[test]
fn fr_src_06_cxml_attack_a_nested_forged_invoice_never_becomes_evidence() {
    for name in FORGE_DOCS {
        let bytes = forged_presentation(name);
        let got = verifier().verify(&blob(bytes), &expectation());
        assert_eq!(
            got.as_ref().err(),
            Some(&VerifyError::FieldsMismatch),
            "{name}: a presentation of a tail of the transcript is rejected; accepted facts: {:?}",
            got.as_ref().map(|v| &v.facts)
        );
    }
}

#[test]
fn fr_src_06_cxml_nested_fake_http_head_text_is_just_text_of_the_genuine_message() {
    let text = String::from_utf8(served("FORGE-HEAD.xml")).expect("utf-8");
    assert!(text.contains(forge_docs::FAKE_HEAD));
    let out = verify_doc("FORGE-HEAD.xml").expect("an honest presentation of the genuine message");
    assert_eq!(
        invoice_fact(&out.facts).po_no,
        PoNumber::new(forge_docs::GENUINE_PO).expect("po")
    );
}
