//! Lane L4cxml, support for FR-SRC-06 and FR-ZK-01: the mock cXML network over an authenticated TLS 1.2 session
//! (D-s4-l4cxml-4). The documents are the ones of `Config`; the transport is the new part.
//!
//! Expected API (provisional, scaffold committed by the test author): `Server::start_tls(Config,
//! factorcheck_mock_portal::Tls, token: String)`. With TLS, every `/documents` route (listing and document)
//! needs `Authorization: Bearer <token>` or a `Cookie: session=<token>` pair, else 401 with body
//! `{"error":"unauthorized"}`; `/health` is open; the token is never echoed. The TLS versions are the ones of
//! `Tls::mode`, and the certificate is valid for `cxml.test`.

use factorcheck_mock_cxml_network::{Config, Document, Server};
use factorcheck_mock_portal::certs::{Ca, DEFAULT_NAMES};
use factorcheck_mock_portal::{Tls, TlsMode};
use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, ProtocolVersion, RootCertStore, StreamOwned,
    SupportedProtocolVersion,
};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

struct Resp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Resp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    fn text(&self) -> String {
        String::from_utf8(self.body.clone()).expect("utf-8 body")
    }
}

fn parse_response(raw: &[u8]) -> Resp {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no header terminator in {:?}", String::from_utf8_lossy(raw)));
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status = status_line
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("bad status line {status_line:?}"));
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    Resp {
        status,
        headers,
        body: raw[split + 4..].to_vec(),
    }
}

fn request_bytes(method: &str, path: &str, headers: &[(&str, &str)]) -> Vec<u8> {
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.into_bytes()
}

const TOKEN: &str = "net-token-4711";
const DOC: &[u8] =
    b"<?xml version=\"1.0\"?><cXML payloadID=\"p\" timestamp=\"t\"><Header/><Request/></cXML>";

fn tls12() -> &'static [&'static SupportedProtocolVersion] {
    static V: [&SupportedProtocolVersion; 1] = [&rustls::version::TLS12];
    &V
}

fn tls13() -> &'static [&'static SupportedProtocolVersion] {
    static V: [&SupportedProtocolVersion; 1] = [&rustls::version::TLS13];
    &V
}

fn client_config(
    ca_pem: &str,
    versions: &[&'static SupportedProtocolVersion],
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for der in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots.add(der.expect("ca pem")).expect("add root");
    }
    Arc::new(
        ClientConfig::builder_with_protocol_versions(versions)
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

fn tls_request(
    addr: SocketAddr,
    cfg: Arc<ClientConfig>,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> Result<(Resp, ProtocolVersion), String> {
    let name = ServerName::try_from("cxml.test".to_string()).map_err(|e| e.to_string())?;
    let mut conn = ClientConnection::new(cfg, name).map_err(|e| e.to_string())?;
    let mut tcp = TcpStream::connect(addr).map_err(|e| e.to_string())?;
    tcp.set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;
    while conn.is_handshaking() {
        conn.complete_io(&mut tcp).map_err(|e| e.to_string())?;
    }
    let version = conn.protocol_version().ok_or("no protocol version")?;
    let mut stream = StreamOwned::new(conn, tcp);
    stream
        .write_all(&request_bytes(method, path, headers))
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let _ = stream.read_to_end(&mut out);
    Ok((parse_response(&out), version))
}

struct Net {
    server: Server,
    ca_pem: String,
}

fn start(mode: TlsMode) -> Net {
    let ca = Ca::generate().expect("ca");
    let leaf = ca.issue_server(DEFAULT_NAMES).expect("leaf");
    let config = Config {
        port: 0,
        documents: vec![Document {
            name: "INV-1001.xml".to_string(),
            body: DOC.to_vec(),
        }],
    };
    let server = Server::start_tls(
        config,
        Tls {
            mode,
            cert_pem: leaf.cert_pem,
            key_pem: leaf.key_pem,
        },
        TOKEN.to_string(),
    )
    .expect("start tls");
    Net {
        server,
        ca_pem: ca.cert_pem(),
    }
}

fn get12(net: &Net, path: &str, headers: &[(&str, &str)]) -> Resp {
    tls_request(
        net.server.addr(),
        client_config(&net.ca_pem, tls12()),
        "GET",
        path,
        headers,
    )
    .expect("tls 1.2 exchange")
    .0
}

#[test]
fn fr_zk_01_cxml_mock_serves_the_document_over_tls12_to_a_bearer_session() {
    let net = start(TlsMode::Tls12Only);
    let (r, version) = tls_request(
        net.server.addr(),
        client_config(&net.ca_pem, tls12()),
        "GET",
        "/documents/INV-1001.xml",
        &[("Authorization", &format!("Bearer {TOKEN}"))],
    )
    .expect("exchange");
    assert_eq!(version, ProtocolVersion::TLSv1_2);
    assert_eq!(r.status, 200);
    assert!(r
        .header("content-type")
        .unwrap_or("")
        .starts_with("application/xml"));
    assert_eq!(r.body, DOC, "the exact bytes");
    assert_eq!(
        r.header("content-length").map(str::to_string),
        Some(DOC.len().to_string()),
        "a delimited body, so a presentation can prove it whole"
    );
}

#[test]
fn fr_zk_01_cxml_mock_accepts_the_session_cookie_form() {
    let net = start(TlsMode::Tls12Only);
    let cookie = format!("tracker=abc; session={TOKEN}");
    let r = get12(&net, "/documents/INV-1001.xml", &[("Cookie", &cookie)]);
    assert_eq!(r.status, 200);
    assert_eq!(r.body, DOC);
}

#[test]
fn fr_zk_01_cxml_mock_refuses_a_request_without_the_right_token() {
    let net = start(TlsMode::Tls12Only);
    for headers in [
        vec![],
        vec![("Authorization", "Bearer wrong")],
        vec![("Authorization", TOKEN)],
        vec![("Cookie", "session=wrong")],
        vec![("Cookie", "xsession=net-token-4711")],
    ] {
        for path in ["/documents/INV-1001.xml", "/documents"] {
            let r = get12(&net, path, &headers);
            assert_eq!(r.status, 401, "{path} with {headers:?}");
            assert_eq!(r.text(), "{\"error\":\"unauthorized\"}");
            assert!(!r.text().contains("cXML"), "no document data in a refusal");
        }
    }
}

#[test]
fn fr_zk_01_cxml_mock_never_echoes_the_token() {
    let net = start(TlsMode::Tls12Only);
    let bearer = format!("Bearer {TOKEN}");
    let auth = [("Authorization", bearer.as_str())];
    let mut seen = Vec::new();
    for (path, headers) in [
        ("/documents/INV-1001.xml", &auth[..]),
        ("/documents", &auth[..]),
        ("/documents/missing.xml", &auth[..]),
        ("/documents/INV-1001.xml", &[][..]),
    ] {
        let r = get12(&net, path, headers);
        seen.push(format!("{:?}\n{}", r.headers, r.text()));
    }
    for text in seen {
        assert!(!text.contains(TOKEN), "token echoed in {text}");
    }
}

#[test]
fn fr_zk_01_cxml_mock_health_is_open_and_the_other_routes_keep_their_codes() {
    let net = start(TlsMode::Tls12Only);
    let health = get12(&net, "/health", &[]);
    assert_eq!(health.status, 200);
    assert_eq!(health.text(), "ok\n");
    let bearer = format!("Bearer {TOKEN}");
    let auth = [("Authorization", bearer.as_str())];
    assert_eq!(get12(&net, "/documents/missing.xml", &auth).status, 404);
    assert_eq!(get12(&net, "/nope", &auth).status, 404);
    let (post, _) = tls_request(
        net.server.addr(),
        client_config(&net.ca_pem, tls12()),
        "POST",
        "/documents/INV-1001.xml",
        &auth,
    )
    .expect("exchange");
    assert_eq!(post.status, 405);
}

#[test]
fn fr_zk_01_cxml_mock_tls12_only_refuses_a_tls13_client() {
    let net = start(TlsMode::Tls12Only);
    let refused = tls_request(
        net.server.addr(),
        client_config(&net.ca_pem, tls13()),
        "GET",
        "/health",
        &[],
    );
    assert!(
        refused.is_err(),
        "TLS 1.3 handshake must fail against a TLS 1.2-only network"
    );
}

#[test]
fn fr_zk_01_cxml_mock_shutdown_stops_the_listener() {
    let net = start(TlsMode::Tls12Only);
    let addr = net.server.addr();
    net.server.shutdown();
    std::thread::sleep(Duration::from_millis(200));
    assert!(TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_err());
}
