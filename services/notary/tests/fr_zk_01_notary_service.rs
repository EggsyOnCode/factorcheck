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
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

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
    // Flake cause (D-s4-l4tidy-1): once the notary releases its port, a parallel test or process that binds
    // port 0 can be handed the very same number, so a single "connect must fail" probe sometimes reached that
    // unrelated listener. The assertions are unchanged in strength: (1) a connection the notary held before
    // shutdown is closed by it, and (2) the port ends up refusing connections. Step 2 polls, because a foreign
    // listener that grabbed the freed number is short-lived; a notary that kept its listener would answer for
    // the whole window and fail.
    let server = start(0, SEED);
    let addr = server.addr();
    let mut held = TcpStream::connect(addr).expect("connect before shutdown");
    server.shutdown();

    held.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    // The notary may have written protocol bytes to the held connection; drain them until the close.
    let mut buf = [0u8; 256];
    loop {
        match held.read(&mut buf) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) if !matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => break,
            Err(e) => panic!("connection held across shutdown still open: {e}"),
        }
    }

    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_ok() {
        assert!(
            Instant::now() < deadline,
            "port still accepts 10 s after shutdown"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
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

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

#[test]
fn fr_zk_01_notary_run_rejects_bad_arguments_with_usage_code_2() {
    let seed = hex(&SEED);
    for list in [
        vec![],
        vec!["--port", "0"],
        vec!["--seed-hex", seed.as_str()],
        vec!["--port"],
        vec!["--port", "0", "--seed-hex"],
        vec!["--port", "70000", "--seed-hex", seed.as_str()],
        vec!["--port", "0", "--seed-hex", "zz"],
        vec!["--port", "0", "--seed-hex", &"zz".repeat(32)],
        vec!["--port", "0", "--seed-hex", &"é".repeat(32)],
        vec!["--port", "0", "--seed-hex", &"00".repeat(33)],
        vec!["--port", "0", "--seed-hex", seed.as_str(), "--extra", "1"],
        vec!["--bogus", "0", "--seed-hex", seed.as_str()],
    ] {
        assert_eq!(
            factorcheck_notary::run(&args(&list)),
            2,
            "{list:?} must exit with usage code 2"
        );
    }
}

#[test]
fn fr_zk_01_notary_run_on_a_taken_port_exits_1() {
    // Valid arguments get as far as binding; a taken port is a runtime failure (1), not a usage error (2).
    let first = start(0, SEED);
    let port = first.addr().port().to_string();
    let code = factorcheck_notary::run(&args(&["--port", &port, "--seed-hex", &hex(&[3u8; 32])]));
    assert_eq!(code, 1);
    first.shutdown();
}

#[test]
fn fr_zk_01_notary_survives_a_client_that_speaks_garbage() {
    let server = start(0, SEED);
    let addr = server.addr();
    for junk in [&b"GET / HTTP/1.1\r\n\r\n"[..], &[0u8; 64], &[0xffu8; 4096]] {
        let mut stream = TcpStream::connect(addr).expect("connect");
        let _ = stream.write_all(junk);
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let mut sink = Vec::new();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let _ = stream.read_to_end(&mut sink);
    }
    TcpStream::connect(addr).expect("still accepting after garbage clients");
    server.shutdown();
}

#[test]
fn fr_zk_01_notary_drop_without_shutdown_releases_the_port() {
    let server = start(0, SEED);
    let addr = server.addr();
    drop(server);
    let deadline = Instant::now() + Duration::from_secs(10);
    while TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_ok() {
        assert!(Instant::now() < deadline, "port still accepts after drop");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn fr_zk_01_notary_rejects_a_proxy_mode_session_and_keeps_serving() {
    // The notary only runs MPC-TLS (D-s3-l3b-3, D-s3-l3b-11): a prover asking for proxy mode is refused and
    // the refusal does not take the service down.
    use tlsn::config::prover::ProverConfig;
    use tlsn::config::tls_commit::proxy::ProxyTlsConfig;
    use tlsn::connection::DnsName;
    use tlsn::Session;
    use tokio_util::compat::TokioAsyncReadCompatExt as _;

    let server = start(0, SEED);
    let addr = server.addr();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let committed = runtime.block_on(async {
        let stream = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let (driver, mut handle) = Session::new(stream.compat()).split();
        let driver = tokio::spawn(driver);
        let name = DnsName::try_from("portal-a.test").expect("dns name");
        let config = ProxyTlsConfig::builder()
            .server_name(name)
            .build()
            .expect("proxy config");
        let prover = handle
            .new_prover(ProverConfig::builder().build().expect("prover config"))
            .expect("prover");
        let outcome = tokio::time::timeout(Duration::from_secs(20), prover.commit(config))
            .await
            .expect("the notary answers a proxy request");
        handle.close();
        driver.abort();
        outcome.is_err()
    });
    assert!(committed, "proxy mode must be refused");
    TcpStream::connect(addr).expect("still accepting after a refused proxy session");
    runtime.shutdown_timeout(Duration::from_secs(2));
    server.shutdown();
}
