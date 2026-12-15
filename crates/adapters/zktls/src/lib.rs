//! zkTLS adapter: TLSNotary prover and presentation verifier (lane L3b; FR-ZK-01 to FR-ZK-05, FR-SRC-06,
//! FR-SRC-07; D-15, D-44).
//!
//! Test-author skeleton (provisional D-s3-l3b-2): signatures only, bodies `todo!()`; the implementer replaces
//! them and keeps the signatures (a needed change goes through the test author, `red-fix:`). Nothing here names
//! a tlsn type, so the red tests compile before tlsn is a dependency.

use factorcheck_domain::shared::{Currency, CustomerId, Ed25519PublicKey, Instant, InvoiceStatus};
use factorcheck_ports::error::{SourceError, VerifyError};
use factorcheck_ports::source::CanonicalFact;
use factorcheck_ports::verify::{EvidenceVerifier, Expectation, ProofBlob, VerifiedFacts};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::ops::Range;

/// The pinned TLSNotary release (D-s3-l3b-1, D-15, NFR-04).
pub const TLSN_RELEASE: &str = "v0.1.0-beta.1";

/// JSONPath subset of docs/wire/adapter-yaml.md: `$` then `.name` steps and `[n]` array indexes.
pub mod jsonpath {
    use super::*;

    /// A parsed path.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct JsonPath {
        _private: (),
    }

    impl JsonPath {
        /// Parses a path; any other syntax (filters, wildcards, recursion, quotes, negative indexes) is
        /// `SourceError::ConfigInvalid`.
        pub fn parse(_text: &str) -> Result<JsonPath, SourceError> {
            todo!("L3b: jsonpath parse")
        }

        /// Byte range inside `body` of the value the path selects: for a JSON string the bytes between the
        /// quotes (quotes excluded, escapes left as written), for a number or boolean the literal. Zero or
        /// several matches (a duplicate key) is `AmbiguousField { field }`; a selected object, array or
        /// null is `RejectedField { field }`; a body that is not valid JSON is `Malformed`.
        pub fn locate(&self, _body: &[u8], _field: &str) -> Result<Range<usize>, SourceError> {
            todo!("L3b: jsonpath locate")
        }
    }
}

/// How disclosed field text becomes canonical facts (FR-SRC-07, D-05).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactMapping {
    /// Customer of every produced fact (from the normalization profile).
    pub customer: CustomerId,
    /// Currency of every amount (the portal shows decimal strings only).
    pub currency: Currency,
    /// Schema field name to JSONPath (`customer_invoice_ref`, `po_no`, `approved_amount`, `status`, and
    /// optional `paid_amount`, `paid_date`, `remit_to`).
    pub fields: BTreeMap<String, String>,
    /// Portal status text to invoice status.
    pub status_map: BTreeMap<String, InvoiceStatus>,
}

impl FactMapping {
    /// Facts of one page: `[Invoice, Status]` in that order. `disclosed` maps schema field name to the
    /// disclosed text. See the tests for the error cases (D-s3-l3b-4).
    pub fn facts(
        &self,
        _disclosed: &BTreeMap<String, String>,
    ) -> Result<Vec<CanonicalFact>, SourceError> {
        todo!("L3b: fact mapping")
    }
}

/// Prover process configuration (the notary endpoint is not part of the adapter YAML, D-49.13).
#[derive(Debug, Clone)]
pub struct ProverConfig {
    /// Notary to run the MPC-TLS session with.
    pub notary_addr: SocketAddr,
    /// PEM of the root certificate(s) the portal's certificate must chain to.
    pub trusted_root_pem: String,
}

/// One notarized request to a portal.
#[derive(Debug, Clone)]
pub struct ProveRequest {
    /// Expected server name (SNI and certificate name).
    pub server_name: String,
    /// Where to connect (a mock portal listens on 127.0.0.1).
    pub server_addr: SocketAddr,
    /// HTTP method, `GET`.
    pub method: String,
    /// Request path, already templated.
    pub path: String,
    /// Credential headers (name, value), for example `Authorization` and `Cookie`; sent but never disclosed.
    pub credentials: Vec<(String, String)>,
    /// Schema field name to JSONPath: the only fields the presentation discloses.
    pub fields: BTreeMap<String, String>,
}

/// The supplier-side prover.
pub struct Prover {
    _config: ProverConfig,
}

impl Prover {
    /// Builds a prover.
    pub fn new(config: ProverConfig) -> Prover {
        Prover { _config: config }
    }

    /// Notarizes one TLS 1.2 session and returns the serialized presentation. Errors: a server that does not
    /// speak TLS 1.2 is `UnsupportedTls`; a refused connection, unreachable notary, untrusted certificate or
    /// a non-200 response is `Unavailable`; a field path matching nothing is `AmbiguousField`.
    pub fn prove(&self, _request: &ProveRequest) -> Result<Vec<u8>, SourceError> {
        todo!("L3b: prove")
    }
}

/// What a presentation states about its session, checked against a notary key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentationInfo {
    /// Server name of the session.
    pub server_name: String,
    /// Session time (becomes `captured_at`).
    pub session_time: Instant,
    /// TLS version text, `1.2`.
    pub tls_version: String,
}

/// Checks the notary signature and returns the session facts. `VerifyError::MalformedProof` for bytes that are
/// not a presentation, `NotarySignatureInvalid` when the signature does not verify under `notary_key`.
pub fn inspect(
    _presentation: &[u8],
    _notary_key: &Ed25519PublicKey,
) -> Result<PresentationInfo, VerifyError> {
    todo!("L3b: inspect")
}

/// `EvidenceVerifier` for TLSNotary presentations (FR-ZK-03).
pub struct PresentationVerifier {
    _mapping: FactMapping,
}

impl PresentationVerifier {
    /// Builds a verifier that maps disclosed fields with `mapping` and trusts only the PEM root certificates
    /// in `trusted_roots_pem` for the portal's certificate chain (FR-ZK-03, D-s3-l3b-9). The roots are a
    /// required input with no permissive default: an empty or unparsable set rejects every presentation, and
    /// nothing in a presentation can select or add a root.
    pub fn new(mapping: FactMapping, trusted_roots_pem: &str) -> PresentationVerifier {
        let _ = trusted_roots_pem;
        PresentationVerifier { _mapping: mapping }
    }
}

impl EvidenceVerifier for PresentationVerifier {
    fn verify(
        &self,
        _proof: &ProofBlob,
        _expect: &Expectation,
    ) -> Result<VerifiedFacts, VerifyError> {
        todo!("L3b: verify")
    }
}
