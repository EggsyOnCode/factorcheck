//! Mock cXML service (lane L3a). Serves documents over HTTP on 127.0.0.1 (FR-SRC-03 support).

#[path = "../../mock-portal/src/http.rs"]
pub mod http;

use factorcheck_mock_portal::{Tls, TlsMode};
use http::{handle, ConnFn, Listener, Request, Response};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned, SupportedProtocolVersion};
use std::io::{Error, ErrorKind, Write};
use std::net::SocketAddr;
use std::sync::Arc;

/// One named document the service serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    /// File name used in the URL (`/documents/<name>`).
    pub name: String,
    /// Exact bytes served.
    pub body: Vec<u8>,
}

/// Service configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// TCP port on 127.0.0.1; 0 picks a free port.
    pub port: u16,
    /// Documents served, listed in name order.
    pub documents: Vec<Document>,
}

impl Config {
    /// Serves the `testdata/cxml` samples under their file names on `port`.
    pub fn sample(port: u16) -> Config {
        let doc = |name: &str, body: &[u8]| Document {
            name: name.to_string(),
            body: body.to_vec(),
        };
        Config {
            port,
            documents: vec![
                doc(
                    "invoice_detail_request.xml",
                    include_bytes!("../../../testdata/cxml/invoice_detail_request.xml"),
                ),
                doc(
                    "status_update_approved.xml",
                    include_bytes!("../../../testdata/cxml/status_update_approved.xml"),
                ),
                doc(
                    "status_update_paid.xml",
                    include_bytes!("../../../testdata/cxml/status_update_paid.xml"),
                ),
                doc(
                    "status_update_rejected.xml",
                    include_bytes!("../../../testdata/cxml/status_update_rejected.xml"),
                ),
            ],
        }
    }
}

/// `Authorization: Bearer <token>` or a `Cookie` pair `session=<token>`.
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

fn route(documents: &[Document], token: Option<&str>, req: &Request) -> Response {
    let path = req.path.as_str();
    let doc = path
        .strip_prefix("/documents/")
        .filter(|n| !n.is_empty() && !n.contains('/') && !n.contains(".."))
        .and_then(|n| documents.iter().find(|d| d.name == n));
    let under_documents = path == "/documents"
        || path
            .strip_prefix("/documents/")
            .is_some_and(|n| !n.is_empty() && !n.contains('/') && !n.contains(".."));
    let known = path == "/health" || path == "/documents" || doc.is_some();
    // With a session token, an unknown document answers 404 only to an authorized caller.
    if !known && !(token.is_some() && under_documents) {
        return Response::not_found();
    }
    if req.method != "GET" {
        return Response::method_not_allowed();
    }
    if path == "/health" {
        return Response::health();
    }
    if let Some(token) = token {
        if !authorized(req, token) {
            return Response::new(401, "application/json", "{\"error\":\"unauthorized\"}");
        }
        if !known {
            return Response::not_found();
        }
    }
    match doc {
        Some(d) => Response::new(200, "application/xml", d.body.clone()),
        None => {
            let mut names: Vec<&str> = documents.iter().map(|d| d.name.as_str()).collect();
            names.sort_unstable();
            let items: Vec<String> = names.iter().map(|n| json_string(n)).collect();
            Response::new(200, "application/json", format!("[{}]", items.join(",")))
        }
    }
}

fn json_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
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

/// A running mock. Dropping it stops the server.
#[derive(Debug)]
pub struct Server {
    listener: Listener,
}

impl Server {
    /// Binds 127.0.0.1:`config.port` and serves in background threads.
    pub fn start(config: Config) -> std::io::Result<Server> {
        let documents = Arc::new(config.documents);
        let conn: ConnFn = Arc::new(move |mut stream| {
            handle(&mut stream, &|req| route(&documents, None, req));
        });
        Ok(Server {
            listener: Listener::start(config.port, conn)?,
        })
    }

    /// Serves the same routes over TLS 1.2 (or the versions `tls.mode` names) with a session token: every
    /// `/documents` route answers 401 `{"error":"unauthorized"}` unless the request carries
    /// `Authorization: Bearer <token>` or a `Cookie` header with a `session=<token>` pair; `/health` stays open;
    /// the token is never echoed (L4cxml, D-s4-l4cxml-4). Test-author scaffold.
    pub fn start_tls(
        config: Config,
        tls: factorcheck_mock_portal::Tls,
        token: String,
    ) -> std::io::Result<Server> {
        let tls = tls_config(&tls)?;
        let documents = Arc::new(config.documents);
        let token = Arc::new(token);
        let conn: ConnFn = Arc::new(move |stream| {
            let router = |req: &Request| route(&documents, Some(token.as_str()), req);
            let Ok(conn) = ServerConnection::new(Arc::clone(&tls)) else {
                return;
            };
            let mut stream = StreamOwned::new(conn, stream);
            handle(&mut stream, &router);
            stream.conn.send_close_notify();
            let _ = stream.flush();
        });
        Ok(Server {
            listener: Listener::start(config.port, conn)?,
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

/// Binary entry: `--port <n>`; prints `listening <addr>` and serves the sample documents until killed.
pub fn run(args: &[String]) -> i32 {
    http::run_cli(args, |port| {
        let server = Server::start(Config::sample(port))?;
        Ok((server.addr(), server))
    })
}
