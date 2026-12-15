//! Local test CA and server certificates (D-15, lane L3a). Skeleton written by the test author; bodies are
//! `todo!()` until the implementer fills them in. Expected behaviour is in `tests/support_certs.rs`.

use std::path::Path;

/// Hostnames every generated server certificate is valid for (SNI names; no /etc/hosts edits needed).
pub const DEFAULT_NAMES: &[&str] = &["localhost", "portal-a.test", "portal-b.test", "cxml.test"];

/// Certificate generation failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertError(pub String);

/// A throwaway certificate authority.
#[derive(Debug)]
pub struct Ca {
    _private: (),
}

/// A server certificate and its private key, both PEM.
#[derive(Debug, Clone)]
pub struct ServerCert {
    /// Leaf certificate, PEM.
    pub cert_pem: String,
    /// PKCS#8 private key, PEM.
    pub key_pem: String,
}

impl Ca {
    /// Fresh random CA.
    pub fn generate() -> Result<Ca, CertError> {
        todo!("L3a: generate CA")
    }

    /// The CA certificate, PEM.
    pub fn cert_pem(&self) -> String {
        todo!("L3a: ca pem")
    }

    /// A leaf certificate signed by this CA, valid for each of `names` (DNS SANs).
    pub fn issue_server(&self, _names: &[&str]) -> Result<ServerCert, CertError> {
        todo!("L3a: issue server cert")
    }
}

/// Creates `dir` if needed and writes `ca.pem`, `server.pem`, `server.key` (server cert valid for `names`).
pub fn write_all(_dir: &Path, _names: &[&str]) -> Result<(), CertError> {
    todo!("L3a: write files")
}
