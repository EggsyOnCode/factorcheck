//! FR-API-01 (server loop, lane L4node): the thin std `TcpListener` server in front of `Api::handle` is driven
//! over a real loopback socket. The scripted fake of the driving ports stands behind `Api`, as in the other
//! files of this suite; the full composition is tested in `crates/node`.

use crate::common::*;
use factorcheck_http::{Server, MAX_BODY_BYTES};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

fn loopback() -> SocketAddr {
    "127.0.0.1:0".parse().expect("addr")
}

fn exchange(addr: SocketAddr, raw: &[u8]) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("timeout");
    stream.write_all(raw).expect("write");
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).expect("read");
    let split = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("header end");
    let head = String::from_utf8(bytes[..split].to_vec()).expect("utf-8 head");
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("code")
        .parse()
        .expect("number");
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_string(), v.trim().to_string()))
        .collect();
    (status, headers, bytes[split + 4..].to_vec())
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn raw_request(req: &factorcheck_http::HttpRequest) -> Vec<u8> {
    let mut out = format!(
        "{} {} HTTP/1.1\r\nHost: 127.0.0.1\r\n",
        req.method, req.target
    )
    .into_bytes();
    for (n, v) in &req.headers {
        out.extend_from_slice(format!("{n}: {v}\r\n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            req.body.len()
        )
        .as_bytes(),
    );
    out.extend_from_slice(&req.body);
    out
}

#[test]
fn fr_api_01_server_serves_health_over_a_real_socket() {
    let world = World::new();
    let server = Server::start(Arc::new(world.api), loopback()).expect("start");
    let (status, headers, body) = exchange(
        server.addr(),
        b"GET /v1/health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200);
    assert_eq!(
        header(&headers, "content-length"),
        Some(body.len().to_string().as_str())
    );
    let json: Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(json, json!({"status": "ok"}));
    server.shutdown();
}

#[test]
fn fr_api_01_server_passes_method_target_headers_and_body_to_the_api() {
    let world = World::new();
    let body = json!({"terms": null, "key_epoch": 1});
    let request = world.signed(
        &world.supplier,
        "POST",
        "/v1/programs",
        Some(&body),
        Some("k-server-1"),
    );
    let raw = raw_request(&request);
    let server = Server::start(Arc::new(world.api), loopback()).expect("start");
    let (status, _headers, answer) = exchange(server.addr(), &raw);
    // The signature verifies (the bytes arrived intact), so the answer is the use case's or the body parser's,
    // never 401: `terms: null` is rejected as an invalid request by the route.
    assert_ne!(status, 401, "{}", String::from_utf8_lossy(&answer));
    assert_eq!(status, 400, "{}", String::from_utf8_lossy(&answer));
    let json: Value = serde_json::from_slice(&answer).expect("error body");
    assert_eq!(json["error"]["code"], "app.invalid_request");
    server.shutdown();
}

#[test]
fn fr_api_01_server_unsigned_request_to_a_protected_route_is_401() {
    let world = World::new();
    let server = Server::start(Arc::new(world.api), loopback()).expect("start");
    let (status, _h, body) = exchange(
        server.addr(),
        b"POST /v1/programs HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
    );
    assert_eq!(status, 401);
    let json: Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(json["error"]["code"], "app.unauthenticated");
    server.shutdown();
}

#[test]
fn fr_api_01_server_garbage_request_line_is_400_not_a_hang_or_panic() {
    let world = World::new();
    let server = Server::start(Arc::new(world.api), loopback()).expect("start");
    let (status, _h, _b) = exchange(server.addr(), b"NOT AN HTTP REQUEST\r\n\r\n");
    assert_eq!(status, 400);
    // The server is still alive afterwards.
    let (status, _h, _b) = exchange(
        server.addr(),
        b"GET /v1/health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200);
    server.shutdown();
}

#[test]
fn fr_api_01_server_oversized_body_is_413_without_reading_it() {
    let world = World::new();
    let server = Server::start(Arc::new(world.api), loopback()).expect("start");
    let head = format!(
        "POST /v1/programs HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        MAX_BODY_BYTES + 1
    );
    let (status, _h, _b) = exchange(server.addr(), head.as_bytes());
    assert_eq!(status, 413);
    server.shutdown();
}

#[test]
fn fr_api_01_server_a_stalled_connection_does_not_block_other_clients() {
    let world = World::new();
    let server = Server::start(Arc::new(world.api), loopback()).expect("start");
    let mut stalled = TcpStream::connect(server.addr()).expect("connect");
    stalled.write_all(b"GET /v1/hea").expect("partial");
    let (status, _h, _b) = exchange(
        server.addr(),
        b"GET /v1/health HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status, 200);
    drop(stalled);
    server.shutdown();
}

#[test]
fn fr_api_01_server_refuses_a_non_loopback_address() {
    let world = World::new();
    let any: SocketAddr = "0.0.0.0:0".parse().expect("addr");
    let err = Server::start(Arc::new(world.api), any)
        .err()
        .expect("must refuse 0.0.0.0");
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
}

#[test]
fn fr_api_01_server_shutdown_closes_the_port() {
    let world = World::new();
    let server = Server::start(Arc::new(world.api), loopback()).expect("start");
    let addr = server.addr();
    server.shutdown();
    assert!(TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_err());
}
