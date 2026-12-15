//! Shared fixtures for the zkTLS lane tests (test author, L3b). One notary and one TLS 1.2-only portal per test
//! binary, started once and kept for the life of the process (their handles are leaked on purpose, so the
//! environment is plain data and shareable between test threads).
//!
//! MPC-TLS sessions are expensive, so the shared presentation `P1` is produced once per binary and every
//! verifier test reuses it.

use factorcheck_domain::shared::{
    Currency, CustomerId, CustomerInvoiceRef, CustomerKind, Date, Ed25519PublicKey, FreshnessLimit,
    Instant, InvoiceStatus, Money, PoNumber, SourceId, SourceType,
};
use factorcheck_mock_portal::certs::{Ca, DEFAULT_NAMES};
use factorcheck_mock_portal::{sample_invoices, Config, Invoice, Server, Tls, TlsMode};
use factorcheck_ports::source::{CanonicalFact, InvoiceFact, StatusFact};
use factorcheck_ports::verify::Expectation;
use factorcheck_zktls::{FactMapping, PresentationVerifier, ProveRequest, Prover, ProverConfig};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

pub const NOTARY_SEED: [u8; 32] = [7u8; 32];
pub const OTHER_SEED: [u8; 32] = [9u8; 32];
pub const TOKEN: &str = "test-token";
pub const TRACKER: &str = "abc123zz";
pub const HOST: &str = "portal-a.test";

pub struct Env {
    pub notary_addr: SocketAddr,
    pub notary_key: Ed25519PublicKey,
    pub portal12: SocketAddr,
    pub ca_pem: String,
    ca: Ca,
}

pub fn env() -> &'static Env {
    static ENV: OnceLock<Env> = OnceLock::new();
    ENV.get_or_init(|| {
        let notary = factorcheck_notary::Server::start(factorcheck_notary::Config {
            port: 0,
            signing_seed: NOTARY_SEED,
        })
        .expect("start notary");
        let notary_addr = notary.addr();
        let notary_key = Ed25519PublicKey::from_bytes(notary.public_key());
        let _ = Box::leak(Box::new(notary));
        let ca = Ca::generate().expect("ca");
        let ca_pem = ca.cert_pem();
        let portal12 = start_portal_with(&ca, sample_invoices(), TlsMode::Tls12Only);
        Env {
            notary_addr,
            notary_key,
            portal12,
            ca_pem,
            ca,
        }
    })
}

fn start_portal_with(ca: &Ca, invoices: Vec<Invoice>, mode: TlsMode) -> SocketAddr {
    let leaf = ca.issue_server(DEFAULT_NAMES).expect("server cert");
    let server = Server::start(Config {
        port: 0,
        token: TOKEN.to_string(),
        invoices,
        tls: Some(Tls {
            mode,
            cert_pem: leaf.cert_pem,
            key_pem: leaf.key_pem,
        }),
    })
    .expect("start portal");
    let addr = server.addr();
    let _ = Box::leak(Box::new(server));
    addr
}

/// A second, unrelated CA and a TLS 1.2 portal under it (D-s3-l3b-9): presentations made against this portal
/// must not verify under a verifier that trusts only `env().ca_pem`.
pub struct OtherEnv {
    pub portal12: SocketAddr,
    pub ca_pem: String,
}

pub fn other_env() -> &'static OtherEnv {
    static OTHER: OnceLock<OtherEnv> = OnceLock::new();
    OTHER.get_or_init(|| {
        let ca = Ca::generate().expect("other ca");
        let ca_pem = ca.cert_pem();
        let portal12 = start_portal_with(&ca, sample_invoices(), TlsMode::Tls12Only);
        OtherEnv { portal12, ca_pem }
    })
}

/// A presentation of INV-1001 from the portal under the other CA. The prover itself trusts both CAs (so the
/// session succeeds and the prover-side root material is as generous as it can be); the notary signs it with
/// the shared notary key.
pub fn p_other() -> &'static P1 {
    static P: OnceLock<P1> = OnceLock::new();
    P.get_or_init(|| {
        let e = env();
        let o = other_env();
        let started_ms = now_ms();
        let prover = Prover::new(ProverConfig {
            notary_addr: e.notary_addr,
            trusted_root_pem: format!("{}\n{}", e.ca_pem, o.ca_pem),
        });
        let bytes = prover
            .prove(&request(o.portal12, HOST, "INV-1001", core_fields(), TOKEN))
            .expect("prove INV-1001 against the other portal");
        P1 {
            bytes,
            started_ms,
            finished_ms: now_ms(),
        }
    })
}

/// A verifier configured with the test CA that signs the mock portal (the only trust anchor it has).
pub fn verifier(mapping: FactMapping) -> PresentationVerifier {
    PresentationVerifier::new(mapping, &env().ca_pem)
}

/// A further portal signed by the shared CA.
pub fn start_portal(invoices: Vec<Invoice>, mode: TlsMode) -> SocketAddr {
    start_portal_with(&env().ca, invoices, mode)
}

pub fn prover() -> Prover {
    let e = env();
    Prover::new(ProverConfig {
        notary_addr: e.notary_addr,
        trusted_root_pem: e.ca_pem.clone(),
    })
}

pub fn fields(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// The four required fields of the mock portal JSON page (docs/wire/portal.md).
pub fn core_fields() -> BTreeMap<String, String> {
    fields(&[
        ("customer_invoice_ref", "$.invoice_id"),
        ("po_no", "$.customer_reference"),
        ("approved_amount", "$.amount"),
        ("status", "$.status"),
    ])
}

pub fn credentials(token: &str) -> Vec<(String, String)> {
    vec![
        ("Authorization".to_string(), format!("Bearer {token}")),
        (
            "Cookie".to_string(),
            format!("session={token}; tracker={TRACKER}"),
        ),
    ]
}

pub fn request(
    server_addr: SocketAddr,
    server_name: &str,
    invoice: &str,
    fields: BTreeMap<String, String>,
    token: &str,
) -> ProveRequest {
    ProveRequest {
        server_name: server_name.to_string(),
        server_addr,
        method: "GET".to_string(),
        path: format!("/api/invoices/{invoice}"),
        credentials: credentials(token),
        fields,
    }
}

pub fn now_ms() -> i64 {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after epoch");
    i64::try_from(d.as_millis()).expect("fits")
}

pub struct P1 {
    pub bytes: Vec<u8>,
    pub started_ms: i64,
    pub finished_ms: i64,
}

/// The shared presentation: INV-1001 from the TLS 1.2 portal, core fields only, valid credentials sent.
pub fn p1() -> &'static P1 {
    static P: OnceLock<P1> = OnceLock::new();
    P.get_or_init(|| {
        let e = env();
        let started_ms = now_ms();
        let bytes = prover()
            .prove(&request(e.portal12, HOST, "INV-1001", core_fields(), TOKEN))
            .expect("prove INV-1001");
        P1 {
            bytes,
            started_ms,
            finished_ms: now_ms(),
        }
    })
}

pub fn customer() -> CustomerId {
    CustomerId::new(CustomerKind::Ein, "123456789").expect("customer")
}

pub fn status_map() -> BTreeMap<String, InvoiceStatus> {
    [
        ("pending", InvoiceStatus::Received),
        ("approved", InvoiceStatus::Approved),
        ("paid", InvoiceStatus::Paid),
        ("rejected", InvoiceStatus::Rejected),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect()
}

pub fn mapping_for(fields: BTreeMap<String, String>) -> FactMapping {
    FactMapping {
        customer: customer(),
        currency: Currency::Usd,
        fields,
        status_map: status_map(),
    }
}

pub fn core_mapping() -> FactMapping {
    mapping_for(core_fields())
}

pub fn expectation(now: Instant, field_names: &[&str]) -> Expectation {
    let e = env();
    Expectation {
        source_id: SourceId::new("portal-a").expect("source id"),
        source_type: SourceType::CustomerPortal,
        expected_host: Some(HOST.to_string()),
        expected_fields: field_names.iter().map(|s| s.to_string()).collect(),
        notary_key: Some(e.notary_key),
        signer_key: None,
        now,
        freshness: FreshnessLimit::from_secs(86_400).expect("freshness"),
    }
}

pub const CORE_NAMES: [&str; 4] = ["customer_invoice_ref", "po_no", "approved_amount", "status"];

pub fn usd(minor: i128) -> Money {
    Money::usd(minor).expect("money")
}

pub fn iref(s: &str) -> CustomerInvoiceRef {
    CustomerInvoiceRef::new(s).expect("ref")
}

pub fn po(s: &str) -> PoNumber {
    PoNumber::new(s).expect("po")
}

pub fn date(y: i32, m: u8, d: u8) -> Date {
    Date::from_ymd(y, m, d).expect("date")
}

/// Facts INV-1001 must give with the core mapping (docs/wire/portal.md sample: approved, 1250.50, PO-77).
pub fn inv_1001_facts() -> Vec<CanonicalFact> {
    vec![
        CanonicalFact::Invoice(InvoiceFact {
            customer: customer(),
            customer_invoice_ref: iref("INV-1001"),
            po_no: po("PO-77"),
            original_amount: None,
            approved_amount: Some(usd(125_050)),
            invoice_date: None,
            due_date: None,
        }),
        CanonicalFact::Status(StatusFact {
            customer: customer(),
            customer_invoice_ref: iref("INV-1001"),
            po_no: po("PO-77"),
            status: InvoiceStatus::Approved,
            paid_amount: None,
            paid_date: None,
            remit_to_hash: None,
        }),
    ]
}

pub fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

pub fn closed_port_addr() -> SocketAddr {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = l.local_addr().expect("addr");
    drop(l);
    addr
}
