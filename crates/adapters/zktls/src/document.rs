//! Whole-document disclosure over zkTLS for message networks (lane L4cxml; FR-ZK-01 to FR-ZK-03, FR-SRC-06;
//! D-s4-l4cxml-1 to D-s4-l4cxml-3). //!
//! The JSON portal route discloses field spans. A cXML network answers with a structured message whose meaning
//! depends on the whole text, so this route discloses the whole received response as one range from byte 0
//! (D-s4-l4cxml-14, which amends D-s4-l4cxml-1: a revealed range starting inside the body could begin at a
//! nested `<cXML` that the supplier planted in an echoed comment, so the verifier checks the HTTP framing from
//! byte 0 itself). It refuses a header outside a short allowlist and a body that holds a credential element.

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

/// Response header names a cXML network response may carry: none of them can hold a secret (D-s4-l4cxml-14).
pub const HEADER_ALLOWLIST: [&str; 7] = [
    "content-type",
    "content-length",
    "connection",
    "date",
    "server",
    "cache-control",
    "last-modified",
];

/// Whether a header line of `head` (status line excluded) has a name outside the allowlist.
fn has_foreign_header(head: &[u8]) -> bool {
    let text = String::from_utf8_lossy(head);
    text.split("\r\n").skip(1).any(|line| {
        let name = line.split(':').next().unwrap_or("").to_ascii_lowercase();
        !line.is_empty() && !HEADER_ALLOWLIST.contains(&name.as_str())
    })
}

/// Checks the HTTP framing of the whole received transcript and returns the offset of the body: status line
/// exactly `HTTP/1.1 200`, head ended by the FIRST empty line, allowlisted header names only, exactly one
/// `Content-Length` (digits only) equal to the bytes after the head, no content or transfer coding
/// (D-s4-l4cxml-14).
fn framed_body_start(received: &[u8]) -> Option<usize> {
    let head_end = received.windows(4).position(|w| w == b"\r\n\r\n")?;
    let body_at = head_end + 4;
    let head = std::str::from_utf8(&received[..head_end]).ok()?;
    if !status_ok(head) {
        return None;
    }
    let lines = head.split("\r\n").skip(1);
    let mut length: Option<usize> = None;
    for line in lines {
        let (name, value) = line.split_once(':')?;
        let name = name.to_ascii_lowercase();
        if !HEADER_ALLOWLIST.contains(&name.as_str()) || name.ends_with(|c: char| c.is_whitespace())
        {
            return None;
        }
        if name == "content-length" {
            let value = value.trim_matches(|c| c == ' ' || c == '\t');
            if length.is_some() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            length = Some(value.parse().ok()?);
        }
    }
    (length? == received.len() - body_at).then_some(body_at)
}

/// The status line is `HTTP/1.1 200` followed by nothing or a space and a reason phrase.
fn status_ok(head: &str) -> bool {
    let first = head.split("\r\n").next().unwrap_or("");
    first
        .strip_prefix("HTTP/1.1 200")
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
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
            if has_foreign_header(&received[..body_at]) {
                return Err(SourceError::RejectedField {
                    field: "header".to_string(),
                });
            }
            let body = &received[body_at..];
            if body.is_empty() {
                return Err(SourceError::Malformed);
            }
            if names_credential(body) {
                return Err(SourceError::RejectedField {
                    field: "credential".to_string(),
                });
            }
            let ranges = std::iter::once(0..received.len()).collect();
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
/// verifier's own roots, freshness, and the disclosure layout of D-s4-l4cxml-14.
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
        if range.start != 0 || range.end != total || total == 0 {
            return Err(VerifyError::FieldsMismatch);
        }
        let received = transcript
            .received_unsafe(total)
            .map_err(|_| VerifyError::MalformedProof)?;
        let body_at = framed_body_start(&received).ok_or(VerifyError::FieldsMismatch)?;
        let body = received[body_at..].to_vec();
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
