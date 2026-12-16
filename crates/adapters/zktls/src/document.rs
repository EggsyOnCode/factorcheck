//! Whole-document disclosure over zkTLS for message networks (lane L4cxml; FR-ZK-01 to FR-ZK-03, FR-SRC-06;
//! D-s4-l4cxml-1 to D-s4-l4cxml-3). Test-author scaffold: every body is `todo!()` and the implementer fills it.
//!
//! The JSON portal route discloses field spans. A cXML network answers with a structured message whose meaning
//! depends on the whole text, so this route discloses the response body whole, never a part of it, and refuses a
//! body that holds a credential element.

use factorcheck_domain::shared::{Ed25519PublicKey, FreshnessLimit, Instant};
use factorcheck_ports::error::{SourceError, VerifyError};
use std::net::SocketAddr;

/// Element names (local names, any prefix) that carry a cXML credential secret. A body that contains one is never
/// proved (the prover refuses) and never accepted (the verifier rejects a presentation that discloses one).
pub const CREDENTIAL_ELEMENTS: [&str; 3] = ["SharedSecret", "DigitalSignature", "CredentialMac"];

/// One notarized request whose response body is disclosed whole.
#[derive(Debug, Clone)]
pub struct DocumentRequest {
    /// Expected server name (SNI and certificate name).
    pub server_name: String,
    /// Where to connect.
    pub server_addr: SocketAddr,
    /// HTTP method, `GET`.
    pub method: String,
    /// Request path, already templated.
    pub path: String,
    /// Credential headers (name, value); sent through the notarized session and never disclosed.
    pub credentials: Vec<(String, String)>,
}

impl crate::Prover {
    /// Notarizes one TLS 1.2 session and discloses the response body whole (and nothing of the request).
    /// Errors: as `Prover::prove`; a body holding a credential element (`CREDENTIAL_ELEMENTS`) is
    /// `SourceError::RejectedField { field: "credential" }` and no presentation is produced.
    pub fn prove_document(&self, request: &DocumentRequest) -> Result<Vec<u8>, SourceError> {
        let _ = request;
        todo!("L4cxml: whole-body disclosure prover")
    }
}

/// What a verified document presentation states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDocument {
    /// Server name of the session.
    pub server_name: String,
    /// Session time (becomes `captured_at`).
    pub session_time: Instant,
    /// The proven response body, byte for byte.
    pub body: Vec<u8>,
}

/// Verifier of document presentations (FR-ZK-03): notary signature, server name, certificate chain to the
/// verifier's own roots, freshness, and the disclosure layout of D-s4-l4cxml-1.
pub struct DocumentVerifier {
    roots_pem: String,
}

impl DocumentVerifier {
    /// Builds a verifier that trusts only `trusted_roots_pem` for the server certificate chain.
    pub fn new(trusted_roots_pem: &str) -> DocumentVerifier {
        DocumentVerifier {
            roots_pem: trusted_roots_pem.to_string(),
        }
    }

    /// Verifies `presentation`. Errors: `MalformedProof` (not a presentation), `NotarySignatureInvalid`,
    /// `ServerNameMismatch` (host or chain), `SessionStale`, and `FieldsMismatch` for every disclosure that is
    /// not exactly the whole response body (a hidden range inside it, a missing or extra part, a revealed
    /// request byte, a credential element in the body, field spans in the envelope).
    pub fn verify(
        &self,
        presentation: &[u8],
        notary_key: &Ed25519PublicKey,
        expected_host: &str,
        now: Instant,
        freshness: FreshnessLimit,
    ) -> Result<VerifiedDocument, VerifyError> {
        let _ = (
            &self.roots_pem,
            presentation,
            notary_key,
            expected_host,
            now,
            freshness,
        );
        todo!("L4cxml: whole-body disclosure verifier")
    }
}
