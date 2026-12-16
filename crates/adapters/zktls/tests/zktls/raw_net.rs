//! A raw TLS 1.2 server of the L4cxml tests (test author): it answers `GET /documents/<name>` with EXACT response
//! bytes the test chose (status line, headers, framing, trailing bytes), so the HTTP framing checks of the
//! document verifier (D-s4-l4cxml-14) and the prover's header refusal are tested against real sessions. The
//! authenticated mock network cannot serve a `Set-Cookie`, two `Content-Length` lines or a second response.

use super::cxml_support::{approved_view, Net};
use factorcheck_mock_cxml_network::http::Listener;
use factorcheck_mock_portal::certs::{Ca, DEFAULT_NAMES};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, OnceLock};

/// A response: `status` line, header lines (`Name: value`), and `body`; `Content-Length` is NOT added.
pub fn response(status: &str, headers: &[&str], body: &[u8]) -> Vec<u8> {
    let mut out = format!("{status}\r\n");
    for h in headers {
        out.push_str(h);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    let mut out = out.into_bytes();
    out.extend_from_slice(body);
    out
}

/// The body every raw response carries (the approved view of INV-1001).
pub fn body() -> Vec<u8> {
    approved_view().into_bytes()
}

/// A well-framed 200 with `extra` headers (Content-Length is the body length).
pub fn framed(extra: &[&str]) -> Vec<u8> {
    let b = body();
    let length = format!("Content-Length: {}", b.len());
    let mut headers = vec!["Content-Type: application/xml", length.as_str()];
    headers.extend_from_slice(extra);
    headers.push("Connection: close");
    response("HTTP/1.1 200 OK", &headers, &b)
}

/// `(name, exact response bytes)` of every raw response.
pub fn responses() -> Vec<(&'static str, Vec<u8>)> {
    let b = body();
    let n = b.len();
    let with = |headers: Vec<String>| {
        let refs: Vec<&str> = headers.iter().map(String::as_str).collect();
        response("HTTP/1.1 200 OK", &refs, &b)
    };
    let cl = |v: String| format!("Content-Length: {v}");
    let mut second = framed(&[]);
    second.extend_from_slice(&framed(&[]));
    let chunked = {
        let mut out = format!("{:x}\r\n", n).into_bytes();
        out.extend_from_slice(&b);
        out.extend_from_slice(b"\r\n0\r\n\r\n");
        response(
            "HTTP/1.1 200 OK",
            &[
                "Content-Type: application/xml",
                "Transfer-Encoding: chunked",
            ],
            &out,
        )
    };
    let chunked_cl = {
        let mut out = format!("{:x}\r\n", n).into_bytes();
        out.extend_from_slice(&b);
        out.extend_from_slice(b"\r\n0\r\n\r\n");
        response(
            "HTTP/1.1 200 OK",
            &[
                "Content-Type: application/xml",
                &cl((out.len()).to_string()),
                "Transfer-Encoding: chunked",
            ],
            &out,
        )
    };
    vec![
        ("OK", framed(&[])),
        (
            "ALLOWED",
            with(vec![
                "content-type: application/xml".to_string(),
                "content-length: ".to_string() + &n.to_string(),
                "Date: Thu, 05 Mar 2026 10:00:00 GMT".to_string(),
                "Server: mock-network".to_string(),
                "Cache-Control: no-store".to_string(),
                "Last-Modified: Thu, 05 Mar 2026 09:00:00 GMT".to_string(),
                "Connection: close".to_string(),
            ]),
        ),
        (
            "SETCOOKIE",
            framed(&["Set-Cookie: session=abc123; HttpOnly"]),
        ),
        ("XHEADER", framed(&["X-Request-Id: 42"])),
        ("XTOKEN", framed(&["X-Session-Token: tok-9f3a"])),
        ("DUP-CL", framed(&[&cl(n.to_string())])),
        ("DUP-CL-DIFF", framed(&[&cl((n + 1).to_string())])),
        (
            "CL-SHORT",
            with(vec![
                cl((n - 1).to_string()),
                "Connection: close".to_string(),
            ]),
        ),
        (
            "CL-LONG",
            with(vec![
                cl((n + 1).to_string()),
                "Connection: close".to_string(),
            ]),
        ),
        ("CL-NONE", with(vec!["Connection: close".to_string()])),
        (
            "CL-NONNUM",
            with(vec![cl(format!("{n}abc")), "Connection: close".to_string()]),
        ),
        (
            "CL-PLUS",
            with(vec![cl(format!("+{n}")), "Connection: close".to_string()]),
        ),
        (
            "CL-SPACE-COLON",
            with(vec![
                format!("Content-Length : {n}"),
                "Connection: close".to_string(),
            ]),
        ),
        ("CHUNKED", chunked),
        ("CHUNKED-CL", chunked_cl),
        ("GZIP", framed(&["Content-Encoding: gzip"])),
        ("SECOND", second),
        (
            "HTTP10",
            response("HTTP/1.0 200 OK", &[&cl(n.to_string())], &b),
        ),
        (
            "S201",
            response("HTTP/1.1 201 Created", &[&cl(n.to_string())], &b),
        ),
        (
            "S404",
            response("HTTP/1.1 404 Not Found", &[&cl(n.to_string())], &b),
        ),
    ]
}

fn serve(stream: TcpStream, config: Arc<ServerConfig>, map: Arc<BTreeMap<String, Vec<u8>>>) {
    let Ok(conn) = ServerConnection::new(config) else {
        return;
    };
    let mut tls = StreamOwned::new(conn, stream);
    let mut head = Vec::new();
    let mut chunk = [0u8; 1024];
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match tls.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => head.extend_from_slice(&chunk[..n]),
        }
    }
    let text = String::from_utf8_lossy(&head).to_string();
    let path = text
        .lines()
        .next()
        .and_then(|l| l.split(' ').nth(1))
        .unwrap_or("")
        .to_string();
    let reply = path
        .strip_prefix("/documents/")
        .and_then(|name| map.get(name))
        .cloned()
        .unwrap_or_else(|| {
            response(
                "HTTP/1.1 404 Not Found",
                &["Content-Length: 0", "Connection: close"],
                b"",
            )
        });
    let _ = tls.write_all(&reply);
    tls.conn.send_close_notify();
    let _ = tls.flush();
}

/// The raw network (TLS 1.2 only, under its own CA, valid for `cxml.test`), started once per test binary.
pub fn raw() -> &'static Net {
    static NET: OnceLock<Net> = OnceLock::new();
    NET.get_or_init(|| {
        let ca = Ca::generate().expect("ca");
        let leaf = ca.issue_server(DEFAULT_NAMES).expect("leaf");
        let chain: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(leaf.cert_pem.as_bytes())
                .collect::<Result<_, _>>()
                .expect("cert pem");
        let key = PrivateKeyDer::from_pem_slice(leaf.key_pem.as_bytes()).expect("key pem");
        let config = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS12])
                .expect("versions")
                .with_no_client_auth()
                .with_single_cert(chain, key)
                .expect("cert and key"),
        );
        let map: Arc<BTreeMap<String, Vec<u8>>> = Arc::new(
            responses()
                .into_iter()
                .map(|(n, r)| (n.to_string(), r))
                .collect(),
        );
        let listener = Listener::start(
            0,
            Arc::new(move |s| serve(s, Arc::clone(&config), Arc::clone(&map))),
        )
        .expect("start the raw network");
        let addr = listener.addr();
        let _ = Box::leak(Box::new(listener));
        Net {
            addr,
            ca_pem: ca.cert_pem(),
        }
    })
}
