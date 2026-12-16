//! Whole-document disclosure over zkTLS for message networks (lane L4cxml; FR-ZK-01 to FR-ZK-03, FR-SRC-06;
//! D-s4-l4cxml-1 to D-s4-l4cxml-3). //!
//! The JSON portal route discloses field spans. A cXML network answers with a structured message whose meaning
//! depends on the whole text, so this route discloses the response body whole, never a part of it, and refuses a
//! body that holds a credential element.

use crate::envelope::{decode_inner, Envelope};
use crate::presentation::{checked_roots, inspect, provider_with};
use crate::prover::{response_body, Disclosure, Target};
use factorcheck_domain::shared::{Ed25519PublicKey, FreshnessLimit, Instant};
use factorcheck_ports::error::{SourceError, VerifyError};
use quick_xml::events::Event;
use quick_xml::reader::Reader;
use std::net::SocketAddr;
use tlsn::attestation::presentation::Presentation;
use tlsn::connection::ServerName;
use tlsn::webpki::RootCertStore;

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

/// Whether `body` names a credential element anywhere (element, comment, CDATA, attribute), ASCII
/// case-insensitively (D-s4-l4cxml-2).
fn names_credential(body: &[u8]) -> bool {
    CREDENTIAL_ELEMENTS.iter().any(|name| {
        let name = name.as_bytes();
        body.windows(name.len())
            .any(|w| w.eq_ignore_ascii_case(name))
    })
}

impl crate::Prover {
    /// Notarizes one TLS 1.2 session and discloses the response body whole (and nothing of the request).
    /// Errors: as `Prover::prove`; a body holding a credential element (`CREDENTIAL_ELEMENTS`) is
    /// `SourceError::RejectedField { field: "credential" }` and no presentation is produced.
    pub fn prove_document(&self, request: &DocumentRequest) -> Result<Vec<u8>, SourceError> {
        let target = Target {
            server_name: &request.server_name,
            server_addr: request.server_addr,
            method: &request.method,
            path: &request.path,
            credentials: &request.credentials,
        };
        self.run(&target, |received| {
            let body_at = response_body(received)?;
            let body = &received[body_at..];
            if body.is_empty() {
                return Err(SourceError::Malformed);
            }
            if names_credential(body) {
                return Err(SourceError::RejectedField {
                    field: "credential".to_string(),
                });
            }
            let ranges = std::iter::once(body_at..received.len()).collect();
            Ok(Disclosure {
                spans: Vec::new(),
                ranges,
            })
        })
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
    roots: RootCertStore,
}

/// Largest nesting of a document body.
const MAX_DEPTH: usize = 64;

/// One well-formed document whose root is `cXML`, starting at the first byte and ending at the last: no
/// internal DTD subset, no entity beyond the predefined ones, nothing but whitespace after the root.
fn well_formed_cxml(body: &[u8]) -> bool {
    if body.first() != Some(&b'<') {
        return false;
    }
    let mut reader = Reader::from_reader(body);
    let (mut depth, mut roots) = (0usize, 0usize);
    loop {
        match reader.read_event() {
            Ok(Event::Start(start)) => {
                if depth == 0 {
                    if roots > 0 || start.local_name().as_ref() != "cXML" {
                        return false;
                    }
                    roots += 1;
                }
                depth += 1;
                if depth > MAX_DEPTH {
                    return false;
                }
            }
            Ok(Event::Empty(start)) => {
                if depth == 0 {
                    if roots > 0 || start.local_name().as_ref() != "cXML" {
                        return false;
                    }
                    roots += 1;
                }
            }
            Ok(Event::End(_)) => {
                if depth == 0 {
                    return false;
                }
                depth -= 1;
            }
            Ok(Event::Text(text)) => {
                if depth == 0 && !text.as_ref().bytes().all(|b| b.is_ascii_whitespace()) {
                    return false;
                }
            }
            Ok(Event::CData(_)) => {
                if depth == 0 {
                    return false;
                }
            }
            Ok(Event::GeneralRef(_)) => {
                if depth == 0 {
                    return false;
                }
            }
            Ok(Event::DocType(_)) => {
                // An internal subset is refused by the cXML parser (`Malformed`), not by the layout check.
                if roots > 0 || depth > 0 {
                    return false;
                }
            }
            Ok(Event::Decl(_) | Event::PI(_) | Event::Comment(_)) => {}
            Ok(Event::Eof) => return depth == 0 && roots == 1,
            Err(_) => return false,
        }
    }
}

impl DocumentVerifier {
    /// Builds a verifier that trusts only `trusted_roots_pem` for the server certificate chain.
    pub fn new(trusted_roots_pem: &str) -> DocumentVerifier {
        DocumentVerifier {
            roots: checked_roots(trusted_roots_pem),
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
        let info = inspect(presentation, notary_key)?;
        let envelope = Envelope::decode(presentation).ok_or(VerifyError::MalformedProof)?;
        let proven: Presentation =
            decode_inner(&envelope.presentation).ok_or(VerifyError::MalformedProof)?;
        // The chain is validated against this verifier's own roots, never against anything in the presentation.
        let output = proven.verify(&provider_with(&self.roots)).map_err(|e| {
            let text = e.to_string();
            if text.contains("attestation") {
                VerifyError::NotarySignatureInvalid
            } else if text.contains("identity") {
                VerifyError::ServerNameMismatch
            } else {
                VerifyError::MalformedProof
            }
        })?;
        let ServerName::Dns(name) = output.server_name.ok_or(VerifyError::ServerNameMismatch)?;
        if name.as_str() != expected_host || info.server_name != expected_host {
            return Err(VerifyError::ServerNameMismatch);
        }
        let age = i128::from(now.millis()) - i128::from(info.session_time.millis());
        if age > i128::from(freshness.secs()) * 1000 {
            return Err(VerifyError::SessionStale);
        }
        let transcript = output.transcript.ok_or(VerifyError::MalformedProof)?;
        if !envelope.fields.is_empty() || !transcript.sent_authed().is_empty() {
            return Err(VerifyError::FieldsMismatch);
        }
        // Exactly one authenticated received range, ending at the end of the transcript.
        let total = transcript.len_received();
        let ranges: Vec<std::ops::Range<usize>> = transcript.received_authed().iter().collect();
        let [range] = ranges.as_slice() else {
            return Err(VerifyError::FieldsMismatch);
        };
        if range.end != total || range.start == 0 || range.start >= range.end {
            return Err(VerifyError::FieldsMismatch);
        }
        let received = transcript
            .received_unsafe(total)
            .map_err(|_| VerifyError::MalformedProof)?;
        let body = received[range.clone()].to_vec();
        if names_credential(&body) || !well_formed_cxml(&body) {
            return Err(VerifyError::FieldsMismatch);
        }
        Ok(VerifiedDocument {
            server_name: name.as_str().to_string(),
            session_time: info.session_time,
            body,
        })
    }
}
