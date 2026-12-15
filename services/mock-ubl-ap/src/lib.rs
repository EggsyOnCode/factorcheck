//! Mock UBL AP service (lane L3a). Serves documents over HTTP on 127.0.0.1 (FR-SRC-04 support).

#[path = "../../mock-portal/src/http.rs"]
pub mod http;

use http::{handle, ConnFn, Listener, Request, Response};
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
    /// Serves the `testdata/ubl` samples under their file names on `port`.
    pub fn sample(port: u16) -> Config {
        let doc = |name: &str, body: &[u8]| Document {
            name: name.to_string(),
            body: body.to_vec(),
        };
        Config {
            port,
            documents: vec![
                doc(
                    "application_response_ap.xml",
                    include_bytes!("../../../testdata/ubl/application_response_ap.xml"),
                ),
                doc(
                    "application_response_pd.xml",
                    include_bytes!("../../../testdata/ubl/application_response_pd.xml"),
                ),
                doc(
                    "application_response_re.xml",
                    include_bytes!("../../../testdata/ubl/application_response_re.xml"),
                ),
                doc(
                    "credit_note.xml",
                    include_bytes!("../../../testdata/ubl/credit_note.xml"),
                ),
                doc(
                    "invoice.xml",
                    include_bytes!("../../../testdata/ubl/invoice.xml"),
                ),
            ],
        }
    }
}

fn route(documents: &[Document], req: &Request) -> Response {
    let path = req.path.as_str();
    let doc = path
        .strip_prefix("/documents/")
        .filter(|n| !n.is_empty() && !n.contains('/') && !n.contains(".."))
        .and_then(|n| documents.iter().find(|d| d.name == n));
    let known = path == "/health" || path == "/documents" || doc.is_some();
    if !known {
        return Response::not_found();
    }
    if req.method != "GET" {
        return Response::method_not_allowed();
    }
    if path == "/health" {
        return Response::health();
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
            handle(&mut stream, &|req| route(&documents, req));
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
