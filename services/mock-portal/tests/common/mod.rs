//! Std-only HTTP/1.1 client and process helpers shared by the lane's contract tests (test author, L3a).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

pub struct Resp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Resp {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    pub fn text(&self) -> String {
        String::from_utf8(self.body.clone()).expect("utf-8 body")
    }
}

pub fn parse_response(raw: &[u8]) -> Resp {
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

/// Sends `bytes` as is and reads until the server closes.
pub fn raw(addr: SocketAddr, bytes: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(addr).expect("connect");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(bytes).expect("write");
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    out
}

pub fn request_bytes(method: &str, path: &str, headers: &[(&str, &str)]) -> Vec<u8> {
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.into_bytes()
}

pub fn request(addr: SocketAddr, method: &str, path: &str, headers: &[(&str, &str)]) -> Resp {
    parse_response(&raw(addr, &request_bytes(method, path, headers)))
}

pub fn get(addr: SocketAddr, path: &str) -> Resp {
    request(addr, "GET", path, &[])
}

pub fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    l.local_addr().unwrap().port()
}

/// A spawned service binary; killed on drop.
pub struct Proc {
    pub child: Child,
    pub addr: SocketAddr,
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Spawns `exe args...`; reads the first stdout line, which must be `listening 127.0.0.1:<port>`.
pub fn spawn(exe: &str, args: &[&str]) -> Proc {
    let mut child = Command::new(exe)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn service binary");
    let mut line = String::new();
    BufReader::new(child.stdout.take().expect("stdout"))
        .read_line(&mut line)
        .expect("read first line");
    let addr = match line.trim().strip_prefix("listening ") {
        Some(a) => a
            .parse()
            .unwrap_or_else(|_| panic!("bad address in {line:?}")),
        None => {
            let _ = child.kill();
            let _ = child.wait();
            panic!("first stdout line must be `listening <addr>`, got {line:?}");
        }
    };
    Proc { child, addr }
}

// ---- TLS client (rustls, ring provider) --------------------------------------------------------------------

use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, ProtocolVersion, RootCertStore, StreamOwned,
    SupportedProtocolVersion,
};
use std::sync::Arc;

pub fn tls12() -> &'static [&'static SupportedProtocolVersion] {
    static V: [&SupportedProtocolVersion; 1] = [&rustls::version::TLS12];
    &V
}

pub fn tls13() -> &'static [&'static SupportedProtocolVersion] {
    static V: [&SupportedProtocolVersion; 1] = [&rustls::version::TLS13];
    &V
}

pub fn both() -> &'static [&'static SupportedProtocolVersion] {
    static V: [&SupportedProtocolVersion; 2] = [&rustls::version::TLS12, &rustls::version::TLS13];
    &V
}

pub fn client_config(
    ca_pem: &str,
    versions: &[&'static SupportedProtocolVersion],
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    for der in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots.add(der.expect("ca pem")).expect("add root");
    }
    // The `ring` crate feature is the only provider feature enabled, so rustls picks it without an install.
    let cfg = ClientConfig::builder_with_protocol_versions(versions)
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(cfg)
}

/// Connects to `addr` (always 127.0.0.1) presenting `sni` as server name, completes the handshake, sends one
/// request and reads the response. `Err` carries the handshake or I/O error text.
pub fn tls_request(
    addr: SocketAddr,
    sni: &str,
    cfg: Arc<ClientConfig>,
    path: &str,
    headers: &[(&str, &str)],
) -> Result<(Resp, ProtocolVersion), String> {
    let name = ServerName::try_from(sni.to_string()).map_err(|e| e.to_string())?;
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
        .write_all(&request_bytes("GET", path, headers))
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let _ = stream.read_to_end(&mut out);
    Ok((parse_response(&out), version))
}
