//! FR-ZK-04: a server that negotiates only TLS 1.3 fails with ErrUnsupportedTls (`source.unsupported_tls`);
//! the use case then reports that the e-invoicing or connector route is required.

use super::common::*;
use factorcheck_mock_portal::{sample_invoices, TlsMode};
use factorcheck_ports::error::SourceError;

#[test]
fn fr_zk_04_tls13_only_portal_is_unsupported_tls() {
    let addr = start_portal(sample_invoices(), TlsMode::Tls13Only);
    let err = prover()
        .prove(&request(addr, HOST, "INV-1001", core_fields(), TOKEN))
        .expect_err("tls 1.3 only");
    assert_eq!(err, SourceError::UnsupportedTls);
    assert_eq!(err.code(), "source.unsupported_tls");
}

#[test]
fn fr_zk_04_unsupported_tls_is_not_reported_for_a_tls12_portal() {
    // The shared TLS 1.2-only portal proves fine (the same invoice, same notary): no false TLS errors.
    assert!(!p1().bytes.is_empty());
}
