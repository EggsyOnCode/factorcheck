//! FR-ZK-01 (the configured notary) and FR-ZK-03 (its key): the local notary service (lane L3b; provisional
//! D-s3-l3b-2, D-s3-l3b-3).
//!
//! Expected API of `factorcheck_notary` (the test author committed a `todo!()` skeleton):
//!   `Config { port, signing_seed }`, `Server::start(Config) -> io::Result<Server>` (Err for a taken port),
//!   `.addr()` (127.0.0.1), `.public_key() -> [u8; 32]` (ed25519, derived from the seed per RFC 8032),
//!   `.shutdown()` (returns when the port refuses connections), `run(&[String]) -> i32`.
//! Binary `factorcheck-notary --port <n> --seed-hex <64 hex>` prints `listening <addr>` then
//! `public_key <hex>` and serves until killed; bad or missing arguments exit with code 2.
//! The full MPC-TLS handshake with this notary is exercised by the zktls and src-portal tests.

use factorcheck_notary::{Config, Server};
use std::io::{BufRead, BufReader};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const SEED: [u8; 32] = [7u8; 32];

fn expected_key(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn start(port: u16, seed: [u8; 32]) -> Server {
    Server::start(Config {
        port,
        signing_seed: seed,
    })
    .expect("start notary")
}

#[test]
fn fr_zk_01_notary_binds_loopback_on_a_free_port() {
    let server = start(0, SEED);
    let addr = server.addr();
    assert_eq!(addr.ip(), Ipv4Addr::LOCALHOST);
    assert_ne!(addr.port(), 0);
    TcpStream::connect(addr).expect("accepts tcp connections");
    server.shutdown();
}

#[test]
fn fr_zk_01_notary_public_key_is_the_ed25519_key_of_the_seed() {
    let server = start(0, SEED);
    assert_eq!(server.public_key(), expected_key(&SEED));
    server.shutdown();
    let other = [9u8; 32];
    let server = start(0, other);
    assert_eq!(server.public_key(), expected_key(&other));
    assert_ne!(expected_key(&other), expected_key(&SEED));
    server.shutdown();
}

#[test]
fn fr_zk_01_notary_shutdown_closes_the_port() {
    let server = start(0, SEED);
    let addr = server.addr();
    server.shutdown();
    assert!(
        TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_err(),
        "port still accepts after shutdown"
    );
}

#[test]
fn fr_zk_01_notary_on_a_taken_port_is_an_error() {
    let first = start(0, SEED);
    let taken = first.addr().port();
    let second = Server::start(Config {
        port: taken,
        signing_seed: SEED,
    });
    assert!(second.is_err(), "second notary on a taken port must fail");
    first.shutdown();
}

#[test]
fn fr_zk_01_notary_survives_a_client_that_connects_and_hangs_up() {
    let server = start(0, SEED);
    let addr = server.addr();
    drop(TcpStream::connect(addr).expect("connect"));
    std::thread::sleep(Duration::from_millis(100));
    TcpStream::connect(addr).expect("still accepting after a dropped client");
    server.shutdown();
}

struct Proc {
    child: Child,
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn(args: &[&str]) -> (Proc, Vec<String>) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_factorcheck-notary"))
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn notary binary");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);
    let mut lines = Vec::new();
    for _ in 0..2 {
        let mut line = String::new();
        reader.read_line(&mut line).expect("read line");
        lines.push(line.trim().to_string());
    }
    (Proc { child }, lines)
}

#[test]
fn fr_zk_01_notary_binary_prints_address_and_key_then_serves() {
    let (_proc, lines) = spawn(&["--port", "0", "--seed-hex", &hex(&SEED)]);
    let addr: SocketAddr = lines[0]
        .strip_prefix("listening ")
        .unwrap_or_else(|| panic!("first line must be `listening <addr>`, got {:?}", lines[0]))
        .parse()
        .expect("address");
    assert_eq!(
        lines[1],
        format!("public_key {}", hex(&expected_key(&SEED))),
        "second line"
    );
    TcpStream::connect(addr).expect("binary accepts connections");
}

#[test]
fn fr_zk_01_notary_binary_rejects_bad_arguments() {
    let exe = env!("CARGO_BIN_EXE_factorcheck-notary");
    for args in [
        vec![],
        vec!["--port", "0"],
        vec!["--port", "0", "--seed-hex", "zz"],
        vec!["--port", "0", "--seed-hex", "00"],
        vec!["--port", "nope", "--seed-hex", &"00".repeat(32)],
    ] {
        let status = Command::new(exe)
            .args(&args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("run notary binary");
        assert_eq!(
            status.code(),
            Some(2),
            "{args:?} must exit with usage code 2"
        );
    }
}
