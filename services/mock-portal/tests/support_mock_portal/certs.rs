//! `make certs`: local test CA and server certificates (D-15), the `certs` module and the `gen-certs` binary.

use factorcheck_mock_portal::certs::{self, Ca};
use std::path::PathBuf;
use std::process::Command;

fn tmp(name: &str) -> PathBuf {
    let p =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    p
}

#[test]
fn support_certs_ca_is_random_and_pem_encoded() {
    let a = Ca::generate().expect("ca");
    let b = Ca::generate().expect("ca");
    assert!(a.cert_pem().starts_with("-----BEGIN CERTIFICATE-----"));
    assert_ne!(a.cert_pem(), b.cert_pem());
}

#[test]
fn support_certs_issue_server_returns_cert_and_pkcs8_key_pem() {
    let ca = Ca::generate().expect("ca");
    let leaf = ca
        .issue_server(&["localhost", "portal-a.test"])
        .expect("leaf");
    assert!(leaf.cert_pem.starts_with("-----BEGIN CERTIFICATE-----"));
    assert!(leaf.key_pem.contains("-----BEGIN PRIVATE KEY-----"));
    assert_ne!(leaf.cert_pem, ca.cert_pem());
    let second = ca.issue_server(&["localhost"]).expect("leaf");
    assert_ne!(leaf.key_pem, second.key_pem);
}

#[test]
fn support_certs_issue_server_without_names_fails() {
    let ca = Ca::generate().expect("ca");
    assert!(ca.issue_server(&[]).is_err());
}

#[test]
fn support_certs_default_names_cover_localhost_and_two_portals() {
    for n in ["localhost", "portal-a.test", "portal-b.test"] {
        assert!(certs::DEFAULT_NAMES.contains(&n), "{n}");
    }
}

#[test]
fn support_certs_write_all_creates_nested_dir_and_the_three_files_and_is_repeatable() {
    let dir = tmp("write-all").join("nested/certs");
    certs::write_all(&dir, certs::DEFAULT_NAMES).expect("first");
    let ca = std::fs::read_to_string(dir.join("ca.pem")).expect("ca.pem");
    let cert = std::fs::read_to_string(dir.join("server.pem")).expect("server.pem");
    let key = std::fs::read_to_string(dir.join("server.key")).expect("server.key");
    assert!(ca.starts_with("-----BEGIN CERTIFICATE-----"));
    assert!(cert.starts_with("-----BEGIN CERTIFICATE-----"));
    assert!(key.contains("PRIVATE KEY"));
    certs::write_all(&dir, certs::DEFAULT_NAMES).expect("second run overwrites");
    assert!(std::fs::read_to_string(dir.join("ca.pem"))
        .expect("ca.pem")
        .starts_with("-----BEGIN"));
    assert!(certs::write_all(&dir, &[]).is_err());
}

fn gen_certs_exe() -> &'static str {
    env!("CARGO_BIN_EXE_gen-certs")
}

#[test]
fn support_certs_gen_certs_binary_writes_files_and_needs_out() {
    let dir = tmp("gen-bin");
    let ok = Command::new(gen_certs_exe())
        .args(["--out", &dir.to_string_lossy()])
        .status()
        .expect("run");
    assert!(ok.success());
    for f in ["ca.pem", "server.pem", "server.key"] {
        assert!(std::fs::metadata(dir.join(f)).expect(f).len() > 0, "{f}");
    }
    let no_out = Command::new(gen_certs_exe()).status().expect("run");
    assert!(!no_out.success(), "missing --out must fail loudly");
}
