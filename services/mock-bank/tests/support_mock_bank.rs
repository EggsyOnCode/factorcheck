//! Support lane L3a for FR-SRC-08 (mock bank producing the `docs/wire/bank.md` export, D-s1-l1d-1) and the exit
//! gate "mock-bank serves the docs/wire/bank.md format".
//!
//! Expected API of `factorcheck_mock_bank` (provisional, D-s3-l3a-2):
//!   `Config { port, statement_csv }`, `Config::sample(port)` (serves testdata/bank/statement_v1.csv),
//!   `Server::start(Config) -> io::Result<Server>`, `.addr()`, `.shutdown()`, `render_statement(&[Movement])`.
//! HTTP/1.1, `Connection: close`, 127.0.0.1 only. `GET /statement` -> 200 `text/csv` with the statement bytes;
//! `GET /health` -> 200 `ok`; unknown path -> 404; other methods on a known path -> 405 with `Allow: GET`;
//! a malformed request line -> 400. The binary takes `--port <n>` (0 = free port), prints `listening <addr>` as
//! its first stdout line and serves the sample statement.

mod common;

use common::{free_port, get, raw, request, spawn};
use factorcheck_domain::shared::{Instant, SourceId};
use factorcheck_mock_bank::{render_statement, Config, Direction, Movement, Server};
use factorcheck_ports::source::{BankFlow, CanonicalFact, FlowDirection};
use factorcheck_src_bank::parse_bank_csv;
use proptest::prelude::*;
use proptest::test_runner::{Config as PtConfig, RngAlgorithm, TestRng, TestRunner};
use std::path::PathBuf;

const ACME: &str = "0a8e6815850150bcd45bde5a125a14e304255386ce58b9cefc56ed905e5a75d4";

fn fixture() -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/bank/statement_v1.csv");
    std::fs::read(p).expect("fixture")
}

fn parse(bytes: &[u8]) -> Vec<factorcheck_ports::source::SourceRecord> {
    parse_bank_csv(
        &SourceId::new("bank-main").expect("source id"),
        Instant::from_millis(1_780_000_000_000),
        bytes,
    )
    .expect("served statement must parse with the bank adapter")
}

fn sample_server() -> Server {
    Server::start(Config::sample(0)).expect("start")
}

#[test]
fn support_mock_bank_statement_is_the_testdata_sample_byte_for_byte() {
    let s = sample_server();
    let r = get(s.addr(), "/statement");
    assert_eq!(r.status, 200);
    assert_eq!(r.body, fixture());
    assert!(r
        .header("content-type")
        .unwrap_or("")
        .starts_with("text/csv"));
    assert_eq!(
        r.header("content-length").map(str::to_string),
        Some(fixture().len().to_string())
    );
}

#[test]
fn support_mock_bank_served_export_is_accepted_by_the_bank_adapter() {
    let s = sample_server();
    let recs = parse(&get(s.addr(), "/statement").body);
    assert_eq!(recs.len(), 3);
    let flows: Vec<&BankFlow> = recs
        .iter()
        .map(|r| match &r.fact {
            CanonicalFact::BankFlow(f) => f,
            other => panic!("expected BankFlow, got {other:?}"),
        })
        .collect();
    assert_eq!(flows[0].direction, FlowDirection::Inflow);
    assert_eq!(flows[1].direction, FlowDirection::Outflow);
}

#[test]
fn support_mock_bank_custom_statement_is_served_verbatim() {
    let csv = render_statement(&[Movement {
        date: "2026-05-01".into(),
        amount_minor: 42,
        direction: Direction::In,
        counterparty_hash: ACME.into(),
        reference: "scenario row".into(),
    }]);
    let s = Server::start(Config {
        port: 0,
        statement_csv: csv.clone(),
    })
    .expect("start");
    assert_eq!(get(s.addr(), "/statement").body, csv.into_bytes());
}

#[test]
fn support_mock_bank_render_statement_layout_is_wire_format_v1() {
    let csv = render_statement(&[
        Movement {
            date: "2026-03-04".into(),
            amount_minor: 20000,
            direction: Direction::In,
            counterparty_hash: ACME.into(),
            reference: "INV-1001 settlement".into(),
        },
        Movement {
            date: "2026-03-05".into(),
            amount_minor: 0,
            direction: Direction::Out,
            counterparty_hash: ACME.into(),
            reference: "".into(),
        },
    ]);
    assert_eq!(
        csv,
        format!(
            "# factorcheck-bank schema_version=1\n\
             date,amount_minor,direction,counterparty_hash,reference\n\
             2026-03-04,20000,in,{ACME},INV-1001 settlement\n\
             2026-03-05,0,out,{ACME},\n"
        )
    );
    assert_eq!(
        render_statement(&[]),
        "# factorcheck-bank schema_version=1\ndate,amount_minor,direction,counterparty_hash,reference\n"
    );
    assert!(parse(render_statement(&[]).as_bytes()).is_empty());
}

#[test]
fn support_mock_bank_rendered_movements_round_trip_through_the_adapter() {
    let mut runner = TestRunner::new_with_rng(
        PtConfig {
            cases: 64,
            failure_persistence: None,
            ..PtConfig::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[11u8; 32]),
    );
    let movement = (
        1u32..=9999,
        1u32..=12,
        1u32..=28,
        any::<u64>(),
        any::<bool>(),
        "[0-9a-f]{64}",
        "[A-Za-z0-9 ._/-]{0,24}",
    )
        .prop_map(|(y, m, d, amount, inflow, hash, reference)| Movement {
            date: format!("{y:04}-{m:02}-{d:02}"),
            amount_minor: amount,
            direction: if inflow {
                Direction::In
            } else {
                Direction::Out
            },
            counterparty_hash: hash,
            reference,
        });
    runner
        .run(&proptest::collection::vec(movement, 0..8), |moves| {
            let csv = render_statement(&moves);
            let recs = parse(csv.as_bytes());
            prop_assert_eq!(recs.len(), moves.len());
            for (rec, mv) in recs.iter().zip(&moves) {
                let CanonicalFact::BankFlow(f) = &rec.fact else {
                    return Err(TestCaseError::fail("not a BankFlow"));
                };
                let want = if mv.direction == Direction::In {
                    FlowDirection::Inflow
                } else {
                    FlowDirection::Outflow
                };
                prop_assert_eq!(f.direction, want);
            }
            Ok(())
        })
        .expect("property");
}

#[test]
fn support_mock_bank_health_unknown_path_wrong_method_and_bad_request() {
    let s = sample_server();
    let h = get(s.addr(), "/health");
    assert_eq!((h.status, h.text().trim().to_string()), (200, "ok".into()));
    assert_eq!(get(s.addr(), "/nope").status, 404);
    let p = request(s.addr(), "POST", "/statement", &[]);
    assert_eq!(p.status, 405);
    assert_eq!(p.header("allow"), Some("GET"));
    let bad = raw(s.addr(), b"garbage\r\n\r\n");
    assert!(String::from_utf8_lossy(&bad).starts_with("HTTP/1.1 400"));
}

#[test]
fn support_mock_bank_binds_loopback_with_configurable_port() {
    let port = free_port();
    let s = Server::start(Config::sample(port)).expect("start on chosen port");
    assert_eq!(s.addr().port(), port);
    assert!(s.addr().ip().is_loopback());
    assert!(
        Server::start(Config::sample(port)).is_err(),
        "port in use must fail loudly"
    );
    let e = sample_server();
    assert_ne!(e.addr().port(), 0);
}

#[test]
fn support_mock_bank_shutdown_stops_accepting() {
    let s = sample_server();
    let addr = s.addr();
    assert_eq!(get(addr, "/health").status, 200);
    s.shutdown();
    assert!(std::net::TcpStream::connect(addr).is_err());
}

#[test]
fn support_mock_bank_serves_concurrent_clients() {
    let s = sample_server();
    let addr = s.addr();
    let handles: Vec<_> = (0..8)
        .map(|_| std::thread::spawn(move || get(addr, "/statement").body))
        .collect();
    for h in handles {
        assert_eq!(h.join().expect("client thread"), fixture());
    }
}

#[test]
fn support_mock_bank_binary_prints_listening_line_and_serves_the_sample() {
    let p = spawn(
        env!("CARGO_BIN_EXE_factorcheck-mock-bank"),
        &["--port", "0"],
    );
    assert!(p.addr.ip().is_loopback());
    assert_eq!(get(p.addr, "/statement").body, fixture());
    let port = free_port().to_string();
    let q = spawn(
        env!("CARGO_BIN_EXE_factorcheck-mock-bank"),
        &["--port", &port],
    );
    assert_eq!(q.addr.port().to_string(), port);
}
