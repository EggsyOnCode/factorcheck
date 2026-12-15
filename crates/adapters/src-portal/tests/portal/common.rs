//! Shared fixtures of the portal adapter tests (test author, L3b): one notary and one TLS 1.2-only mock portal per
//! test binary (leaked on purpose), the shipped adapter configs and a wall clock.

use factorcheck_domain::shared::{
    Currency, CustomerId, CustomerInvoiceRef, CustomerKind, Ed25519PublicKey, FreshnessLimit,
    Instant, Money, PoNumber, SourceId,
};
use factorcheck_mock_portal::certs::{Ca, DEFAULT_NAMES};
use factorcheck_mock_portal::{sample_invoices, Config, Invoice, Server, Tls, TlsMode};
use factorcheck_ports::clock::Clock;
use factorcheck_ports::source::FetchScope;
use factorcheck_src_portal::{PortalAdapter, PortalConfig, PortalRuntime};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

pub const TOKEN: &str = "test-token";
pub const TRACKER: &str = "abc123zz";
pub const NOTARY_SEED: [u8; 32] = [7u8; 32];
pub const OTHER_SEED: [u8; 32] = [9u8; 32];

pub fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

pub fn adapters_dir() -> PathBuf {
    repo_root().join("config/adapters")
}

pub fn profiles_dir() -> PathBuf {
    repo_root().join("config/normalization")
}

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
        let portal12 = serve(&ca, sample_invoices(), TlsMode::Tls12Only);
        Env {
            notary_addr,
            notary_key,
            portal12,
            ca_pem,
            ca,
        }
    })
}

fn serve(ca: &Ca, invoices: Vec<Invoice>, mode: TlsMode) -> SocketAddr {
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

/// Another portal signed by the shared CA.
pub fn start_portal(invoices: Vec<Invoice>, mode: TlsMode) -> SocketAddr {
    serve(&env().ca, invoices, mode)
}

pub fn now_ms() -> i64 {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after epoch");
    i64::try_from(d.as_millis()).expect("fits")
}

pub struct WallClock;

impl Clock for WallClock {
    fn now(&self) -> Instant {
        Instant::from_millis(now_ms())
    }
}

pub fn shipped(name: &str) -> PortalConfig {
    let path = adapters_dir().join(format!("{name}.yaml"));
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("shipped config {}: {e}", path.display()));
    PortalConfig::parse(&text).unwrap_or_else(|e| panic!("shipped config {name} must parse: {e:?}"))
}

pub fn customer() -> CustomerId {
    CustomerId::new(CustomerKind::Ein, "123456789").expect("customer")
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

pub fn runtime(server_addr: SocketAddr) -> PortalRuntime {
    let e = env();
    PortalRuntime {
        customer: customer(),
        currency: Currency::Usd,
        server_addr,
        credentials: credentials(TOKEN),
        freshness: FreshnessLimit::from_secs(86_400).expect("freshness"),
        notary_addr: e.notary_addr,
        notary_key: e.notary_key,
        trusted_root_pem: e.ca_pem.clone(),
    }
}

pub fn adapter_with(config: PortalConfig, runtime: PortalRuntime) -> PortalAdapter {
    PortalAdapter::new(config, runtime, Box::new(WallClock))
}

pub fn adapter(name: &str, server_addr: SocketAddr) -> PortalAdapter {
    adapter_with(shipped(name), runtime(server_addr))
}

pub fn scope(adapter_id: &str, refs: &[&str]) -> FetchScope {
    FetchScope {
        source_id: SourceId::new(adapter_id).expect("source id"),
        customer: None,
        references: refs.iter().map(|r| iref(r)).collect(),
        since: None,
    }
}

pub fn usd(minor: i128) -> Money {
    Money::usd(minor).expect("money")
}

pub fn iref(s: &str) -> CustomerInvoiceRef {
    CustomerInvoiceRef::new(s).expect("ref")
}

pub fn po(s: &str) -> PoNumber {
    PoNumber::new(s).expect("po")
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
