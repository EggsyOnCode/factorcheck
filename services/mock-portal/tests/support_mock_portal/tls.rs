//! TLS 1.2-only, TLS 1.3-only and dual portals over rustls (FR-ZK-01, FR-ZK-04 support; D-15). Hostnames reach
//! 127.0.0.1 through the client-side SNI name, no /etc/hosts edits.

use crate::common::{both, client_config, free_port, raw, spawn, tls12, tls13, tls_request};
use factorcheck_mock_portal::certs::{self, Ca};
use factorcheck_mock_portal::{render_json, sample_invoices, Config, Server, Tls, TlsMode};
use rustls::ProtocolVersion;

const AUTH: [(&str, &str); 1] = [("Authorization", "Bearer test-token")];

fn tls_server(ca: &Ca, mode: TlsMode) -> Server {
    let leaf = ca.issue_server(certs::DEFAULT_NAMES).expect("leaf");
    let mut cfg = Config::sample(0);
    cfg.tls = Some(Tls {
        mode,
        cert_pem: leaf.cert_pem,
        key_pem: leaf.key_pem,
    });
    Server::start(cfg).expect("start tls portal")
}

#[test]
fn support_tls_portal_tls12_only_accepts_tls12_and_refuses_tls13_clients() {
    let ca = Ca::generate().expect("ca");
    let s = tls_server(&ca, TlsMode::Tls12Only);
    let (r, v) = tls_request(
        s.addr(),
        "portal-a.test",
        client_config(&ca.cert_pem(), tls12()),
        "/api/invoices/INV-1001",
        &AUTH,
    )
    .expect("tls12 client");
    assert_eq!(v, ProtocolVersion::TLSv1_2);
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), render_json(&sample_invoices()[0]));
    assert!(tls_request(
        s.addr(),
        "portal-a.test",
        client_config(&ca.cert_pem(), tls13()),
        "/health",
        &[]
    )
    .is_err());
}

#[test]
fn support_tls_portal_tls13_only_accepts_tls13_and_refuses_tls12_clients() {
    let ca = Ca::generate().expect("ca");
    let s = tls_server(&ca, TlsMode::Tls13Only);
    let (r, v) = tls_request(
        s.addr(),
        "portal-b.test",
        client_config(&ca.cert_pem(), tls13()),
        "/api/invoices/INV-1001",
        &AUTH,
    )
    .expect("tls13 client");
    assert_eq!(v, ProtocolVersion::TLSv1_3);
    assert_eq!(r.status, 200);
    assert!(tls_request(
        s.addr(),
        "portal-b.test",
        client_config(&ca.cert_pem(), tls12()),
        "/health",
        &[]
    )
    .is_err());
}

#[test]
fn support_tls_portal_both_mode_negotiates_the_best_common_version() {
    let ca = Ca::generate().expect("ca");
    let s = tls_server(&ca, TlsMode::Both);
    let (_, v) = tls_request(
        s.addr(),
        "localhost",
        client_config(&ca.cert_pem(), both()),
        "/health",
        &[],
    )
    .expect("both");
    assert_eq!(v, ProtocolVersion::TLSv1_3);
    let (_, v) = tls_request(
        s.addr(),
        "localhost",
        client_config(&ca.cert_pem(), tls12()),
        "/health",
        &[],
    )
    .expect("12");
    assert_eq!(v, ProtocolVersion::TLSv1_2);
}

#[test]
fn support_tls_portal_tls12_and_tls13_portals_run_side_by_side() {
    let ca = Ca::generate().expect("ca");
    let a = tls_server(&ca, TlsMode::Tls12Only);
    let b = tls_server(&ca, TlsMode::Tls13Only);
    assert_ne!(a.addr().port(), b.addr().port());
    for (srv, versions, want) in [
        (&a, tls12(), ProtocolVersion::TLSv1_2),
        (&b, tls13(), ProtocolVersion::TLSv1_3),
    ] {
        let (r, v) = tls_request(
            srv.addr(),
            "localhost",
            client_config(&ca.cert_pem(), versions),
            "/health",
            &[],
        )
        .expect("ok");
        assert_eq!((r.status, v), (200, want));
    }
}

#[test]
fn support_tls_portal_certificate_is_valid_for_every_default_name_and_no_other() {
    let ca = Ca::generate().expect("ca");
    let s = tls_server(&ca, TlsMode::Both);
    for name in certs::DEFAULT_NAMES {
        let r = tls_request(
            s.addr(),
            name,
            client_config(&ca.cert_pem(), both()),
            "/health",
            &[],
        );
        assert!(r.is_ok(), "{name}: {:?}", r.err());
    }
    assert!(tls_request(
        s.addr(),
        "evil.test",
        client_config(&ca.cert_pem(), both()),
        "/health",
        &[]
    )
    .is_err());
}

#[test]
fn support_tls_portal_certificate_from_another_ca_is_rejected() {
    let ca = Ca::generate().expect("ca");
    let other = Ca::generate().expect("other ca");
    let s = tls_server(&ca, TlsMode::Both);
    assert!(tls_request(
        s.addr(),
        "localhost",
        client_config(&other.cert_pem(), both()),
        "/health",
        &[]
    )
    .is_err());
}

#[test]
fn support_tls_portal_enforces_the_session_token_over_tls() {
    let ca = Ca::generate().expect("ca");
    let s = tls_server(&ca, TlsMode::Tls12Only);
    let (r, _) = tls_request(
        s.addr(),
        "localhost",
        client_config(&ca.cert_pem(), tls12()),
        "/api/invoices/INV-1001",
        &[],
    )
    .expect("tls");
    assert_eq!(r.status, 401);
}

#[test]
fn support_tls_portal_does_not_answer_plain_http_on_a_tls_port() {
    let ca = Ca::generate().expect("ca");
    let s = tls_server(&ca, TlsMode::Both);
    let out = raw(s.addr(), b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(!String::from_utf8_lossy(&out).contains("200 OK"));
}

#[test]
fn support_tls_portal_unusable_tls_material_fails_start_loudly() {
    let ca = Ca::generate().expect("ca");
    let good = ca.issue_server(&["localhost"]).expect("leaf");
    let other = ca.issue_server(&["localhost"]).expect("leaf 2");
    let bad = [
        (
            "garbage key",
            good.cert_pem.clone(),
            "not a key".to_string(),
        ),
        (
            "garbage cert",
            "not a cert".to_string(),
            good.key_pem.clone(),
        ),
        (
            "mismatched pair",
            good.cert_pem.clone(),
            other.key_pem.clone(),
        ),
    ];
    for (what, cert_pem, key_pem) in bad {
        let mut cfg = Config::sample(0);
        cfg.tls = Some(Tls {
            mode: TlsMode::Both,
            cert_pem,
            key_pem,
        });
        assert!(Server::start(cfg).is_err(), "{what} must fail");
    }
}

#[test]
fn support_tls_portal_binary_runs_tls12_and_tls13_modes_from_generated_files() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("bin-tls-{}", std::process::id()));
    certs::write_all(&dir, certs::DEFAULT_NAMES).expect("write certs");
    let ca_pem = std::fs::read_to_string(dir.join("ca.pem")).expect("ca.pem");
    let cert = dir.join("server.pem").to_string_lossy().to_string();
    let key = dir.join("server.key").to_string_lossy().to_string();
    let exe = env!("CARGO_BIN_EXE_factorcheck-mock-portal");
    for (mode, versions, want) in [
        ("tls12", tls12(), ProtocolVersion::TLSv1_2),
        ("tls13", tls13(), ProtocolVersion::TLSv1_3),
    ] {
        let p = spawn(
            exe,
            &[
                "--port",
                "0",
                "--tls-mode",
                mode,
                "--cert",
                &cert,
                "--key",
                &key,
            ],
        );
        let (r, v) = tls_request(
            p.addr,
            "portal-a.test",
            client_config(&ca_pem, versions),
            "/api/invoices/INV-1001",
            &AUTH,
        )
        .expect(mode);
        assert_eq!((r.status, v), (200, want), "{mode}");
    }
    let port = free_port().to_string();
    let q = spawn(
        exe,
        &[
            "--port",
            &port,
            "--tls-mode",
            "both",
            "--cert",
            &cert,
            "--key",
            &key,
        ],
    );
    assert_eq!(q.addr.port().to_string(), port);
    let _ = std::fs::remove_dir_all(&dir);
}
