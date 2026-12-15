//! Mock customer portal (lane L3a, FR-SRC-06, FR-SRC-07, FR-ZK-01 to FR-ZK-05 support). Serves invoice status
//! pages in the format of `docs/wire/portal.md` (provisional D-s3-l3a-1) over HTTP or rustls TLS with a
//! per-portal TLS version setting. The portal shows what it is configured with and applies no business rules.

pub mod certs;
pub mod http;

use http::{handle, ConnFn, Listener, Request, Response};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned, SupportedProtocolVersion};
use std::io::{Error, ErrorKind, Write};
use std::net::SocketAddr;
use std::sync::Arc;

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
    let invoice = |id: &str, status: &str, amount: &str, reference: &str| Invoice {
        invoice_id: id.to_string(),
        status: status.to_string(),
        amount: amount.to_string(),
        currency: "USD".to_string(),
        customer_reference: reference.to_string(),
        due_date: "2026-04-04".to_string(),
        remit_to: "ACME PAYMENTS LLC".to_string(),
    };
    vec![
        invoice("INV-1001", "approved", "1250.50", "PO-77"),
        invoice("INV-1002", "paid", "980.00", "PO-78"),
    ]
}

/// The invoice fields in page order: label, `data-field` name, value.
fn fields(i: &Invoice) -> [(&'static str, &'static str, &str); 7] {
    [
        ("Invoice", "invoice_id", &i.invoice_id),
        ("Status", "status", &i.status),
        ("Amount", "amount", &i.amount),
        ("Currency", "currency", &i.currency),
        (
            "Customer reference",
            "customer_reference",
            &i.customer_reference,
        ),
        ("Due date", "due_date", &i.due_date),
        ("Remit to", "remit_to", &i.remit_to),
    ]
}

fn html_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// JSON body for one invoice (docs/wire/portal.md): compact, fixed key order.
pub fn render_json(invoice: &Invoice) -> String {
    let members: Vec<String> = fields(invoice)
        .iter()
        .map(|(_, key, value)| format!("\"{key}\":{}", serde_json::Value::from(*value)))
        .collect();
    format!("{{{}}}", members.join(","))
}

/// HTML status page for one invoice (docs/wire/portal.md): fixed layout, values HTML-escaped.
pub fn render_html(invoice: &Invoice) -> String {
    let mut out = format!(
        "<!doctype html>\n<html>\n<head><title>Invoice {}</title></head>\n<body>\n<table id=\"invoice\">\n",
        html_escape(&invoice.invoice_id)
    );
    for (label, key, value) in fields(invoice) {
        out.push_str(&format!(
            "<tr><th>{label}</th><td data-field=\"{key}\">{}</td></tr>\n",
            html_escape(value)
        ));
    }
    out.push_str("</table>\n</body>\n</html>\n");
    out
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
    pub fn sample(port: u16) -> Config {
        Config {
            port,
            token: "test-token".to_string(),
            invoices: sample_invoices(),
            tls: None,
        }
    }
}

fn authorized(req: &Request, token: &str) -> bool {
    let bearer = req
        .header("authorization")
        .and_then(|v| v.strip_prefix("Bearer "))
        == Some(token);
    let cookie = req
        .header("cookie")
        .map(|v| {
            v.split("; ")
                .any(|pair| pair.strip_prefix("session=") == Some(token))
        })
        .unwrap_or(false);
    bearer || cookie
}

fn route(config: &Config, req: &Request) -> Response {
    let path = req.path.as_str();
    let page = |prefix: &str| path.strip_prefix(prefix).filter(|id| !id.is_empty());
    let (api_id, html_id) = (page("/api/invoices/"), page("/invoices/"));
    if path != "/health" && api_id.is_none() && html_id.is_none() {
        return Response::not_found();
    }
    if req.method != "GET" {
        return Response::method_not_allowed();
    }
    if path == "/health" {
        return Response::health();
    }
    if !authorized(req, &config.token) {
        return Response::new(401, "application/json", "{\"error\":\"unauthorized\"}");
    }
    let wanted = api_id.or(html_id).unwrap_or_default();
    match config.invoices.iter().find(|i| i.invoice_id == wanted) {
        None => Response::not_found(),
        Some(i) if api_id.is_some() => Response::new(200, "application/json", render_json(i)),
        Some(i) => Response::new(200, "text/html; charset=utf-8", render_html(i)),
    }
}

fn invalid(what: &str) -> Error {
    Error::new(ErrorKind::InvalidInput, what.to_string())
}

fn tls_config(tls: &Tls) -> std::io::Result<Arc<ServerConfig>> {
    let chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(tls.cert_pem.as_bytes())
            .collect::<Result<_, _>>()
            .map_err(|e| invalid(&format!("certificate PEM: {e}")))?;
    if chain.is_empty() {
        return Err(invalid("certificate chain is empty"));
    }
    let key = PrivateKeyDer::from_pem_slice(tls.key_pem.as_bytes())
        .map_err(|e| invalid(&format!("private key PEM: {e}")))?;
    let versions: &[&'static SupportedProtocolVersion] = match tls.mode {
        TlsMode::Tls12Only => &[&rustls::version::TLS12],
        TlsMode::Tls13Only => &[&rustls::version::TLS13],
        TlsMode::Both => &[&rustls::version::TLS12, &rustls::version::TLS13],
    };
    let config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(versions)
            .map_err(|e| invalid(&e.to_string()))?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(|e| invalid(&format!("certificate and key: {e}")))?;
    Ok(Arc::new(config))
}

/// A running portal. Dropping it stops the server.
#[derive(Debug)]
pub struct Server {
    listener: Listener,
}

impl Server {
    /// Binds 127.0.0.1:`config.port` and serves in background threads; fails on unusable TLS material.
    pub fn start(config: Config) -> std::io::Result<Server> {
        let tls = config.tls.as_ref().map(tls_config).transpose()?;
        let port = config.port;
        let config = Arc::new(config);
        let conn: ConnFn = Arc::new(move |stream| {
            let router = |req: &Request| route(&config, req);
            match &tls {
                None => {
                    let mut stream = stream;
                    handle(&mut stream, &router);
                }
                Some(tls) => {
                    let Ok(conn) = ServerConnection::new(Arc::clone(tls)) else {
                        return;
                    };
                    let mut stream = StreamOwned::new(conn, stream);
                    handle(&mut stream, &router);
                    stream.conn.send_close_notify();
                    let _ = stream.flush();
                }
            }
        });
        Ok(Server {
            listener: Listener::start(port, conn)?,
        })
    }

    /// The bound address.
    pub fn addr(&self) -> SocketAddr {
        self.listener.addr()
    }

    /// Stops accepting and joins the server threads.
    pub fn shutdown(self) {
        drop(self);
    }
}

fn parse_cli(args: &[String]) -> Result<Config, String> {
    let (mut port, mut token) = (None, "test-token".to_string());
    let (mut mode, mut cert, mut key) = (None, None, None);
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let value = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--port" => port = Some(http::parse_port(&[flag.clone(), value.clone()])?),
            "--token" => token = value.clone(),
            "--tls-mode" => {
                mode = Some(match value.as_str() {
                    "tls12" => TlsMode::Tls12Only,
                    "tls13" => TlsMode::Tls13Only,
                    "both" => TlsMode::Both,
                    other => return Err(format!("unknown tls mode {other:?}")),
                })
            }
            "--cert" => cert = Some(value.clone()),
            "--key" => key = Some(value.clone()),
            other => return Err(format!("unknown flag {other:?}")),
        }
    }
    let mut config = Config::sample(
        port.ok_or("usage: --port <n> [--token <t>] [--tls-mode m --cert f --key f]")?,
    );
    config.token = token;
    config.tls = match (mode, cert, key) {
        (None, None, None) => None,
        (Some(mode), Some(cert), Some(key)) => {
            let read =
                |path: &str| std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"));
            Some(Tls {
                mode,
                cert_pem: read(&cert)?,
                key_pem: read(&key)?,
            })
        }
        _ => return Err("--tls-mode, --cert and --key must come together".to_string()),
    };
    Ok(config)
}

/// Binary entry: prints `listening <addr>` and serves until killed. Non-zero on bad arguments.
pub fn run(args: &[String]) -> i32 {
    let config = match parse_cli(args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    match Server::start(config) {
        Ok(server) => http::announce_and_park(server.addr(), server),
        Err(e) => {
            eprintln!("cannot start: {e}");
            1
        }
    }
}
