//! Portal page format, auth, routes and process behaviour over plain HTTP (FR-SRC-07 support, FR-ZK-02 support).

use crate::common::{free_port, get, raw, request, spawn};
use factorcheck_mock_portal::{render_html, render_json, sample_invoices, Config, Invoice, Server};
use proptest::prelude::*;
use proptest::test_runner::{Config as PtConfig, RngAlgorithm, TestRng, TestRunner};

fn inv() -> Invoice {
    Invoice {
        invoice_id: "INV-1001".into(),
        status: "approved".into(),
        amount: "1250.50".into(),
        currency: "USD".into(),
        customer_reference: "PO-77".into(),
        due_date: "2026-04-04".into(),
        remit_to: "ACME PAYMENTS LLC".into(),
    }
}

const AUTH: [(&str, &str); 1] = [("Authorization", "Bearer test-token")];

fn server(invoices: Vec<Invoice>) -> Server {
    Server::start(Config {
        port: 0,
        token: "test-token".into(),
        invoices,
        tls: None,
    })
    .expect("start")
}

#[test]
fn support_portal_sample_invoices_has_inv_1001_approved_and_a_paid_one() {
    let s = sample_invoices();
    assert!(s.contains(&inv()));
    assert!(s
        .iter()
        .any(|i| i.invoice_id == "INV-1002" && i.status == "paid"));
}

#[test]
fn support_portal_json_page_has_fixed_key_order_and_compact_form() {
    assert_eq!(
        render_json(&inv()),
        r#"{"invoice_id":"INV-1001","status":"approved","amount":"1250.50","currency":"USD","customer_reference":"PO-77","due_date":"2026-04-04","remit_to":"ACME PAYMENTS LLC"}"#
    );
}

#[test]
fn support_portal_json_page_round_trips_arbitrary_text_property() {
    let mut runner = TestRunner::new_with_rng(
        PtConfig {
            cases: 64,
            failure_persistence: None,
            ..PtConfig::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[21u8; 32]),
    );
    let text = "\\PC{0,24}";
    runner
        .run(&(text, text, text, text, text, text, text), |t| {
            let i = Invoice {
                invoice_id: t.0,
                status: t.1,
                amount: t.2,
                currency: t.3,
                customer_reference: t.4,
                due_date: t.5,
                remit_to: t.6,
            };
            let v: serde_json::Value = serde_json::from_str(&render_json(&i))
                .map_err(|e| TestCaseError::fail(e.to_string()))?;
            prop_assert_eq!(v["invoice_id"].as_str(), Some(i.invoice_id.as_str()));
            prop_assert_eq!(v["amount"].as_str(), Some(i.amount.as_str()));
            prop_assert_eq!(v["remit_to"].as_str(), Some(i.remit_to.as_str()));
            prop_assert_eq!(v.as_object().map(|o| o.len()), Some(7));
            Ok(())
        })
        .expect("property");
}

#[test]
fn support_portal_html_page_has_the_documented_layout() {
    assert_eq!(
        render_html(&inv()),
        "<!doctype html>\n<html>\n<head><title>Invoice INV-1001</title></head>\n<body>\n<table id=\"invoice\">\n\
<tr><th>Invoice</th><td data-field=\"invoice_id\">INV-1001</td></tr>\n\
<tr><th>Status</th><td data-field=\"status\">approved</td></tr>\n\
<tr><th>Amount</th><td data-field=\"amount\">1250.50</td></tr>\n\
<tr><th>Currency</th><td data-field=\"currency\">USD</td></tr>\n\
<tr><th>Customer reference</th><td data-field=\"customer_reference\">PO-77</td></tr>\n\
<tr><th>Due date</th><td data-field=\"due_date\">2026-04-04</td></tr>\n\
<tr><th>Remit to</th><td data-field=\"remit_to\">ACME PAYMENTS LLC</td></tr>\n\
</table>\n</body>\n</html>\n"
    );
}

#[test]
fn support_portal_html_page_escapes_markup_in_values() {
    let mut i = inv();
    i.remit_to = "A&B <script>\"x\"'y'".into();
    let html = render_html(&i);
    assert!(html.contains(
        "<td data-field=\"remit_to\">A&amp;B &lt;script&gt;&quot;x&quot;&#39;y&#39;</td>"
    ));
    assert!(!html.contains("<script>"));
}

#[test]
fn support_portal_api_route_serves_the_json_page_with_bearer_token() {
    let s = server(vec![inv()]);
    let r = request(s.addr(), "GET", "/api/invoices/INV-1001", &AUTH);
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), render_json(&inv()));
    assert!(r
        .header("content-type")
        .unwrap_or("")
        .starts_with("application/json"));
    assert_eq!(
        r.header("content-length").map(str::to_string),
        Some(r.body.len().to_string())
    );
}

#[test]
fn support_portal_session_cookie_is_accepted_like_the_bearer_token() {
    let s = server(vec![inv()]);
    for cookie in [
        "session=test-token",
        "theme=dark; session=test-token; lang=en",
    ] {
        let r = request(
            s.addr(),
            "GET",
            "/api/invoices/INV-1001",
            &[("Cookie", cookie)],
        );
        assert_eq!(r.status, 200, "{cookie}");
    }
}

#[test]
fn support_portal_html_route_serves_the_status_page() {
    let s = server(vec![inv()]);
    let r = request(s.addr(), "GET", "/invoices/INV-1001", &AUTH);
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), render_html(&inv()));
    assert!(r
        .header("content-type")
        .unwrap_or("")
        .starts_with("text/html"));
}

#[test]
fn support_portal_missing_or_wrong_credentials_get_401_and_no_invoice_data() {
    let s = server(vec![inv()]);
    for headers in [
        vec![],
        vec![("Authorization", "Bearer wrong")],
        vec![("Authorization", "test-token")],
        vec![("Cookie", "session=wrong")],
        vec![("Cookie", "other=test-token")],
    ] {
        for path in ["/api/invoices/INV-1001", "/invoices/INV-1001"] {
            let r = request(s.addr(), "GET", path, &headers);
            assert_eq!(r.status, 401, "{path} {headers:?}");
            assert_eq!(r.text(), r#"{"error":"unauthorized"}"#);
        }
    }
}

#[test]
fn support_portal_unknown_invoice_is_404_with_error_json() {
    let s = server(vec![inv()]);
    for path in [
        "/api/invoices/INV-9999",
        "/invoices/INV-9999",
        "/api/invoices/",
        "/elsewhere",
    ] {
        let r = request(s.addr(), "GET", path, &AUTH);
        assert_eq!(r.status, 404, "{path}");
        assert_eq!(r.text(), r#"{"error":"not_found"}"#);
    }
}

#[test]
fn support_portal_never_echoes_the_session_token() {
    let s = server(vec![inv()]);
    for path in ["/api/invoices/INV-1001", "/invoices/INV-1001", "/health"] {
        let r = request(s.addr(), "GET", path, &AUTH);
        assert!(!r.text().contains("test-token"), "{path} body");
        assert!(
            r.headers.iter().all(|(_, v)| !v.contains("test-token")),
            "{path} headers"
        );
    }
}

#[test]
fn support_portal_health_needs_no_credentials_and_wrong_method_and_bad_request_are_rejected() {
    let s = server(vec![inv()]);
    let h = get(s.addr(), "/health");
    assert_eq!((h.status, h.text().trim().to_string()), (200, "ok".into()));
    let p = request(s.addr(), "POST", "/api/invoices/INV-1001", &AUTH);
    assert_eq!(p.status, 405);
    assert_eq!(p.header("allow"), Some("GET"));
    let bad = raw(s.addr(), b"garbage\r\n\r\n");
    assert!(String::from_utf8_lossy(&bad).starts_with("HTTP/1.1 400"));
}

#[test]
fn support_portal_second_portal_is_just_another_config() {
    let mut other = inv();
    other.invoice_id = "B-7".into();
    other.status = "paid".into();
    let a = server(vec![inv()]);
    let b = server(vec![other.clone()]);
    assert_ne!(a.addr().port(), b.addr().port());
    assert_eq!(
        request(a.addr(), "GET", "/api/invoices/B-7", &AUTH).status,
        404
    );
    assert_eq!(
        request(b.addr(), "GET", "/api/invoices/INV-1001", &AUTH).status,
        404
    );
    assert_eq!(
        request(b.addr(), "GET", "/api/invoices/B-7", &AUTH).text(),
        render_json(&other)
    );
}

#[test]
fn support_portal_sample_config_serves_sample_invoices_with_token_test_token() {
    let c = Config::sample(0);
    assert_eq!(c.token, "test-token");
    assert!(c.tls.is_none());
    assert_eq!(c.invoices, sample_invoices());
    let s = Server::start(c).expect("start");
    assert_eq!(
        request(s.addr(), "GET", "/api/invoices/INV-1001", &AUTH).text(),
        render_json(&inv())
    );
}

#[test]
fn support_portal_binds_loopback_port_is_configurable_and_shutdown_works() {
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
fn support_portal_serves_concurrent_clients() {
    let s = server(vec![inv()]);
    let addr = s.addr();
    let handles: Vec<_> = (0..8)
        .map(|_| {
            std::thread::spawn(move || request(addr, "GET", "/api/invoices/INV-1001", &AUTH).body)
        })
        .collect();
    for h in handles {
        assert_eq!(
            h.join().expect("client thread"),
            render_json(&inv()).into_bytes()
        );
    }
}

#[test]
fn support_portal_binary_serves_sample_invoices_over_plain_http() {
    let exe = env!("CARGO_BIN_EXE_factorcheck-mock-portal");
    let p = spawn(exe, &["--port", "0", "--token", "bin-token"]);
    assert!(p.addr.ip().is_loopback());
    let r = request(
        p.addr,
        "GET",
        "/api/invoices/INV-1001",
        &[("Authorization", "Bearer bin-token")],
    );
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), render_json(&inv()));
    assert_eq!(
        request(p.addr, "GET", "/api/invoices/INV-1001", &AUTH).status,
        401
    );
    let port = free_port().to_string();
    let q = spawn(exe, &["--port", &port]);
    assert_eq!(q.addr.port().to_string(), port);
}
