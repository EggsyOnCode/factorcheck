//! Support lane L3a for : the mock serves the `testdata/cxml` samples over HTTP (exit gate "mock cXML and
//! UBL serve the testdata samples"; D-s3-l3a-2).
//!
//! Expected API of `factorcheck_mock_cxml_network` (provisional): `Config { port, documents: Vec<Document> }`,
//! `Document { name, body }`, `Config::sample(port)` (every file of testdata/cxml under its file name),
//! `Server::start/addr/shutdown`. HTTP/1.1, `Connection: close`, 127.0.0.1 only. `GET /documents` -> 200
//! `application/json`, compact JSON array of names in ascending byte order; `GET /documents/<name>` -> 200
//! `application/xml` with the exact bytes; unknown name or path -> 404; other methods on a known path -> 405
//! with `Allow: GET`; malformed request line -> 400; `GET /health` -> 200 `ok`. The binary takes `--port <n>`
//! (0 = free port), prints `listening <addr>` as its first stdout line and serves the sample documents.

mod common;

use common::{free_port, get, raw, request, spawn};
use factorcheck_domain::shared::{CustomerId, CustomerKind, Instant, SourceId};
use factorcheck_mock_cxml_network::{Config, Document, Server};
use factorcheck_ports::source::{FetchScope, SourceAdapter};
use factorcheck_src_cxml::{CxmlAdapter, CxmlConfig};
use proptest::prelude::*;
use proptest::test_runner::{Config as PtConfig, RngAlgorithm, TestRng, TestRunner};
use std::path::PathBuf;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/cxml")
}

fn sample_files() -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir())
        .expect("testdata dir")
        .map(|e| e.expect("entry").path())
        .filter(|p| p.extension().is_some_and(|x| x == "xml"))
        .map(|p| {
            (
                p.file_name().unwrap().to_string_lossy().to_string(),
                std::fs::read(&p).expect("read"),
            )
        })
        .collect();
    v.sort();
    v
}

fn sample_server() -> Server {
    Server::start(Config::sample(0)).expect("start")
}

#[test]
fn support_mock_cxml_network_lists_every_sample_document_sorted() {
    let s = sample_server();
    let r = get(s.addr(), "/documents");
    assert_eq!(r.status, 200);
    assert!(r
        .header("content-type")
        .unwrap_or("")
        .starts_with("application/json"));
    let names: Vec<String> = sample_files().into_iter().map(|(n, _)| n).collect();
    assert!(names.len() >= 4, "testdata has the samples");
    let want = format!(
        "[{}]",
        names
            .iter()
            .map(|n| format!("\"{n}\""))
            .collect::<Vec<_>>()
            .join(",")
    );
    assert_eq!(r.text(), want);
}

#[test]
fn support_mock_cxml_network_serves_each_sample_byte_for_byte() {
    let s = sample_server();
    for (name, bytes) in sample_files() {
        let r = get(s.addr(), &format!("/documents/{name}"));
        assert_eq!(r.status, 200, "{name}");
        assert_eq!(r.body, bytes, "{name}");
        assert!(r
            .header("content-type")
            .unwrap_or("")
            .starts_with("application/xml"));
        assert_eq!(
            r.header("content-length").map(str::to_string),
            Some(bytes.len().to_string())
        );
    }
}

#[test]
fn support_mock_cxml_network_served_documents_are_accepted_by_the_adapter() {
    let s = sample_server();
    let cfg = || CxmlConfig {
        source_id: SourceId::new("net").expect("source id"),
        customer: CustomerId::new(CustomerKind::Duns, "123456789").expect("customer"),
        captured_at: Instant::from_millis(1_773_000_000_000),
    };
    let scope = FetchScope {
        source_id: SourceId::new("net").expect("source id"),
        customer: None,
        references: vec![],
        since: None,
    };
    let invoice = get(s.addr(), "/documents/invoice_detail_request.xml").body;
    for name in [
        "invoice_detail_request.xml",
        "status_update_approved.xml",
        "status_update_paid.xml",
        "status_update_rejected.xml",
    ] {
        let doc = get(s.addr(), &format!("/documents/{name}")).body;
        let docs = if name == "invoice_detail_request.xml" {
            vec![doc]
        } else {
            vec![invoice.clone(), doc]
        };
        let recs = CxmlAdapter::new(cfg(), docs)
            .fetch(&scope)
            .unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert!(!recs.is_empty(), "{name}");
    }
}

#[test]
fn support_mock_cxml_network_custom_documents_are_served_verbatim_property() {
    let mut runner = TestRunner::new_with_rng(
        PtConfig {
            cases: 32,
            failure_persistence: None,
            ..PtConfig::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[13u8; 32]),
    );
    let doc = (
        "[a-z0-9_]{1,12}\\.xml",
        proptest::collection::vec(any::<u8>(), 0..512),
    );
    runner
        .run(&proptest::collection::btree_map(doc.0, doc.1, 1..5), |m| {
            let documents: Vec<Document> = m
                .iter()
                .map(|(n, b)| Document {
                    name: n.clone(),
                    body: b.clone(),
                })
                .collect();
            let s = Server::start(Config { port: 0, documents }).expect("start");
            for (n, b) in &m {
                let r = get(s.addr(), &format!("/documents/{n}"));
                prop_assert_eq!(r.status, 200);
                prop_assert_eq!(&r.body, b);
            }
            Ok(())
        })
        .expect("property");
}

#[test]
fn support_mock_cxml_network_health_unknown_wrong_method_and_bad_request() {
    let s = sample_server();
    let h = get(s.addr(), "/health");
    assert_eq!((h.status, h.text().trim().to_string()), (200, "ok".into()));
    assert_eq!(get(s.addr(), "/documents/missing.xml").status, 404);
    assert_eq!(get(s.addr(), "/documents/../Cargo.toml").status, 404);
    assert_eq!(get(s.addr(), "/nope").status, 404);
    let p = request(s.addr(), "POST", "/documents", &[]);
    assert_eq!(p.status, 405);
    assert_eq!(p.header("allow"), Some("GET"));
    let bad = raw(s.addr(), b"garbage\r\n\r\n");
    assert!(String::from_utf8_lossy(&bad).starts_with("HTTP/1.1 400"));
}

#[test]
fn support_mock_cxml_network_binds_loopback_port_is_configurable_and_shutdown_works() {
    let port = free_port();
    let s = Server::start(Config::sample(port)).expect("start on chosen port");
    assert_eq!(s.addr().port(), port);
    assert!(s.addr().ip().is_loopback());
    assert!(
        Server::start(Config::sample(port)).is_err(),
        "port in use must fail loudly"
    );
    let addr = s.addr();
    assert_eq!(get(addr, "/health").status, 200);
    s.shutdown();
    assert!(std::net::TcpStream::connect(addr).is_err());
}

#[test]
fn support_mock_cxml_network_serves_concurrent_clients() {
    let s = sample_server();
    let addr = s.addr();
    let first = sample_files().remove(0);
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let name = first.0.clone();
            std::thread::spawn(move || get(addr, &format!("/documents/{name}")).body)
        })
        .collect();
    for h in handles {
        assert_eq!(h.join().expect("client thread"), first.1);
    }
}

#[test]
fn support_mock_cxml_network_binary_prints_listening_line_and_serves_the_sample() {
    let exe = env!("CARGO_BIN_EXE_factorcheck-mock-cxml-network");
    let p = spawn(exe, &["--port", "0"]);
    assert!(p.addr.ip().is_loopback());
    let (name, bytes) = sample_files().remove(0);
    assert_eq!(get(p.addr, &format!("/documents/{name}")).body, bytes);
    let port = free_port().to_string();
    let q = spawn(exe, &["--port", &port]);
    assert_eq!(q.addr.port().to_string(), port);
}
