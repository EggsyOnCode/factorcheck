//! Mock customer portal (lane L3a, FR-SRC-06, FR-SRC-07, FR-ZK-01 to FR-ZK-05 support). Serves invoice status
//! pages in the format of `docs/wire/portal.md` (provisional D-s3-l3a-1) over HTTP or rustls TLS with a
//! per-portal TLS version setting. Skeleton written by the test author so the red tests compile; bodies are
//! `todo!()` until the implementer fills them in. Expected behaviour is in `tests/`.

pub mod certs;

use std::net::SocketAddr;

/// One invoice shown by the portal. Every value is carried as text and never interpreted (no business rules).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invoice {
    /// Customer-side invoice id.
    pub invoice_id: String,
    /// Portal status text, for example `pending`, `approved`, `paid`, `rejected`.
    pub status: String,
    /// Decimal string with a point, for example `1250.50`.
    pub amount: String,
    /// ISO currency code.
    pub currency: String,
    /// Customer reference (PO number).
    pub customer_reference: String,
    /// `YYYY-MM-DD`.
    pub due_date: String,
    /// Remittance destination as the portal shows it.
    pub remit_to: String,
}

/// The two sample invoices: `INV-1001` (approved, 1250.50 USD, PO-77) and `INV-1002` (paid).
pub fn sample_invoices() -> Vec<Invoice> {
    todo!("L3a: sample invoices")
}

/// JSON body for one invoice (docs/wire/portal.md): compact, fixed key order.
pub fn render_json(_invoice: &Invoice) -> String {
    todo!("L3a: render json")
}

/// HTML status page for one invoice (docs/wire/portal.md): fixed layout, values HTML-escaped.
pub fn render_html(_invoice: &Invoice) -> String {
    todo!("L3a: render html")
}

/// TLS versions a portal accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsMode {
    /// TLS 1.2 only (the tlsn-compatible portal, FR-ZK-01).
    Tls12Only,
    /// TLS 1.3 only (scenario 12, FR-ZK-04).
    Tls13Only,
    /// Both versions.
    Both,
}

/// TLS settings of a portal.
#[derive(Debug, Clone)]
pub struct Tls {
    /// Accepted protocol versions.
    pub mode: TlsMode,
    /// Server certificate chain, PEM.
    pub cert_pem: String,
    /// Private key, PEM.
    pub key_pem: String,
}

/// Portal configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// TCP port on 127.0.0.1; 0 picks a free port.
    pub port: u16,
    /// Session token accepted as `Authorization: Bearer <token>` or `Cookie: session=<token>`.
    pub token: String,
    /// Invoices served.
    pub invoices: Vec<Invoice>,
    /// `None` serves plain HTTP.
    pub tls: Option<Tls>,
}

impl Config {
    /// Plain HTTP on `port`, token `test-token`, the sample invoices.
    pub fn sample(_port: u16) -> Config {
        todo!("L3a: sample config")
    }
}

/// A running portal. Dropping it stops the server.
#[derive(Debug)]
pub struct Server {
    _private: (),
}

impl Server {
    /// Binds 127.0.0.1:`config.port` and serves in background threads; fails on unusable TLS material.
    pub fn start(_config: Config) -> std::io::Result<Server> {
        todo!("L3a: start")
    }

    /// The bound address.
    pub fn addr(&self) -> SocketAddr {
        todo!("L3a: addr")
    }

    /// Stops accepting and joins the server threads.
    pub fn shutdown(self) {
        todo!("L3a: shutdown")
    }
}
