//! Local test CA and server certificates (D-15, lane L3a). Output goes to a git-ignored directory; clients reach
//! 127.0.0.1 with one of the certificate names as SNI, so nothing edits /etc/hosts.

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use std::path::Path;

/// Hostnames every generated server certificate is valid for (SNI names; no /etc/hosts edits needed).
pub const DEFAULT_NAMES: &[&str] = &["localhost", "portal-a.test", "portal-b.test", "cxml.test"];

/// Certificate generation failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertError(pub String);

impl From<rcgen::Error> for CertError {
    fn from(e: rcgen::Error) -> CertError {
        CertError(e.to_string())
    }
}

/// A throwaway certificate authority.
pub struct Ca {
    cert: Certificate,
    key: KeyPair,
}

impl std::fmt::Debug for Ca {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Ca { .. }")
    }
}

/// A server certificate and its private key, both PEM.
#[derive(Debug, Clone)]
pub struct ServerCert {
    /// Leaf certificate, PEM.
    pub cert_pem: String,
    /// PKCS#8 private key, PEM.
    pub key_pem: String,
}

fn dn(common_name: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    dn
}

impl Ca {
    /// Fresh random CA.
    pub fn generate() -> Result<Ca, CertError> {
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params.distinguished_name = dn("FactorCheck test CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let key = KeyPair::generate()?;
        let cert = params.self_signed(&key)?;
        Ok(Ca { cert, key })
    }

    /// The CA certificate, PEM.
    pub fn cert_pem(&self) -> String {
        self.cert.pem()
    }

    /// A leaf certificate signed by this CA, valid for each of `names` (DNS SANs).
    pub fn issue_server(&self, names: &[&str]) -> Result<ServerCert, CertError> {
        if names.is_empty() {
            return Err(CertError("at least one name is required".to_string()));
        }
        let mut params =
            CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<String>>())?;
        params.distinguished_name = dn(names[0]);
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let key = KeyPair::generate()?;
        let cert = params.signed_by(&key, &self.cert, &self.key)?;
        Ok(ServerCert {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
        })
    }
}

/// Creates `dir` if needed and writes `ca.pem`, `server.pem`, `server.key` (server cert valid for `names`).
pub fn write_all(dir: &Path, names: &[&str]) -> Result<(), CertError> {
    let ca = Ca::generate()?;
    let leaf = ca.issue_server(names)?;
    std::fs::create_dir_all(dir).map_err(|e| CertError(e.to_string()))?;
    for (file, content) in [
        ("ca.pem", ca.cert_pem()),
        ("server.pem", leaf.cert_pem),
        ("server.key", leaf.key_pem),
    ] {
        std::fs::write(dir.join(file), content).map_err(|e| CertError(format!("{file}: {e}")))?;
    }
    Ok(())
}

/// Binary entry of `gen-certs`: `--out <dir>` writes the files for [`DEFAULT_NAMES`].
pub fn run_gen_certs(args: &[String]) -> i32 {
    let dir = match args {
        [flag, dir] if flag == "--out" => dir,
        _ => {
            eprintln!("usage: gen-certs --out <dir>");
            return 2;
        }
    };
    match write_all(Path::new(dir), DEFAULT_NAMES) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("gen-certs: {}", e.0);
            1
        }
    }
}
