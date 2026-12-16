//! cXML network evidence over zkTLS (lane L4cxml; FR-SRC-06, FR-SRC-03, FR-SRC-04, FR-SRC-02, FR-ZK-01,
//! FR-ZK-03; D-s4-l4cxml-1 to D-s4-l4cxml-8). Test-author scaffold: every body is `todo!()`.
//!
//! A supplier proves its authenticated TLS 1.2 session to the cXML network; the response body (a cXML payload) is
//! disclosed whole. The verifier derives the facts from the PROVEN bytes with the same parser as `CxmlAdapter`.

use factorcheck_domain::shared::{
    CustomerId, CustomerInvoiceRef, Ed25519PublicKey, FreshnessLimit, SourceId,
};
use factorcheck_ports::clock::Clock;
use factorcheck_ports::error::{SourceError, VerifyError};
use factorcheck_ports::source::{FetchScope, SourceAdapter, SourceRecord};
use factorcheck_ports::verify::{EvidenceVerifier, Expectation, ProofBlob, VerifiedFacts};
use std::net::SocketAddr;
use std::path::Path;

/// One cXML network, parsed from a `kind: cxml_network` adapter file (docs/wire/adapter-yaml.md).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CxmlNetworkConfig {
    /// `adapter`: the source identifier.
    pub adapter: SourceId,
    /// `host`: expected server name in the presentation.
    pub host: String,
    /// `request.method`, `GET`.
    pub method: String,
    /// `request.path` template with the optional `{customer_invoice_ref}` variable.
    pub path: String,
    /// `paid_status_reported`; cXML declares `false` (D-47) and that is the default.
    pub paid_status_reported: bool,
    /// `normalization_profile`, `<slug>@<version>`.
    pub normalization_profile: String,
}

impl CxmlNetworkConfig {
    /// Parses and validates one YAML document; every failure is `SourceError::ConfigInvalid`.
    pub fn parse(yaml: &str) -> Result<CxmlNetworkConfig, SourceError> {
        let _ = yaml;
        todo!("L4cxml: kind cxml_network loader")
    }

    /// Loads every `*.yaml` of `dir` in ascending file-name order; the first invalid file fails the load.
    pub fn load_dir(dir: &Path) -> Result<Vec<CxmlNetworkConfig>, SourceError> {
        let _ = dir;
        todo!("L4cxml: kind cxml_network loader")
    }

    /// Request path for one invoice, the reference percent-encoded like the portal adapter does.
    pub fn request_path(&self, reference: &CustomerInvoiceRef) -> String {
        let _ = reference;
        todo!("L4cxml: kind cxml_network loader")
    }

    /// The customer named by the referenced normalization profile in `profiles_dir`.
    pub fn resolve_customer(&self, profiles_dir: &Path) -> Result<CustomerId, SourceError> {
        let _ = profiles_dir;
        todo!("L4cxml: kind cxml_network loader")
    }
}

/// `EvidenceVerifier` for cXML network presentations: facts come from the proven body only (FR-ZK-03).
pub struct CxmlPresentationVerifier {
    customer: CustomerId,
    roots_pem: String,
}

impl CxmlPresentationVerifier {
    /// `customer` is the customer of every produced fact (from the normalization profile); `trusted_roots_pem`
    /// the only roots the network certificate may chain to.
    pub fn new(customer: CustomerId, trusted_roots_pem: &str) -> CxmlPresentationVerifier {
        CxmlPresentationVerifier {
            customer,
            roots_pem: trusted_roots_pem.to_string(),
        }
    }
}

impl EvidenceVerifier for CxmlPresentationVerifier {
    fn verify(
        &self,
        proof: &ProofBlob,
        expect: &Expectation,
    ) -> Result<VerifiedFacts, VerifyError> {
        let _ = (&self.customer, &self.roots_pem, proof, expect);
        todo!("L4cxml: cXML presentation verifier")
    }
}

/// Process configuration of one cXML network adapter (not part of the YAML, D-49.13).
#[derive(Debug, Clone)]
pub struct CxmlNetworkRuntime {
    /// Customer of the records.
    pub customer: CustomerId,
    /// Where the network listens (the YAML `host` is the expected server name).
    pub server_addr: SocketAddr,
    /// Credential headers sent to the network, never disclosed (FR-ZK-02).
    pub credentials: Vec<(String, String)>,
    /// Freshness limit for the session time (FR-ZK-03).
    pub freshness: FreshnessLimit,
    /// Notary endpoint.
    pub notary_addr: SocketAddr,
    /// Configured notary public key.
    pub notary_key: Ed25519PublicKey,
    /// PEM of the roots the network certificate must chain to.
    pub trusted_root_pem: String,
}

/// The adapter: proves each requested invoice's network view over zkTLS, verifies it and returns its facts.
pub struct CxmlNetworkAdapter {
    config: CxmlNetworkConfig,
    runtime: CxmlNetworkRuntime,
    clock: Box<dyn Clock>,
}

impl CxmlNetworkAdapter {
    /// `clock` supplies the verification time (the adapter reads no other clock).
    pub fn new(
        config: CxmlNetworkConfig,
        runtime: CxmlNetworkRuntime,
        clock: Box<dyn Clock>,
    ) -> CxmlNetworkAdapter {
        CxmlNetworkAdapter {
            config,
            runtime,
            clock,
        }
    }
}

impl SourceAdapter for CxmlNetworkAdapter {
    fn fetch(&self, scope: &FetchScope) -> Result<Vec<SourceRecord>, SourceError> {
        let _ = (&self.config, &self.runtime, &self.clock, scope);
        todo!("L4cxml: cXML network adapter")
    }

    fn paid_status_reported(&self) -> bool {
        false
    }
}
