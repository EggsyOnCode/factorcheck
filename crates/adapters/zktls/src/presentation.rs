//! Presentation inspection and the `EvidenceVerifier` for TLSNotary presentations (FR-ZK-03, FR-ZK-05;
//! D-s3-l3b-4, D-s3-l3b-9, D-s3-l3b-10).

use crate::ed25519::{Ed25519Verifier, ED25519_KEY};
use crate::envelope::{decode_inner, encode_inner, Envelope, FieldSpan};
use crate::jsonpath::{JsonPath, Step};
use crate::mapping::FactMapping;
use crate::prover::root_store;
use factorcheck_domain::shared::{Ed25519PublicKey, EvidenceMethod, Instant, ProofRef};
use factorcheck_ports::error::{SourceError, VerifyError};
use factorcheck_ports::verify::{EvidenceVerifier, Expectation, ProofBlob, VerifiedFacts};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use tlsn::attestation::connection::ServerCertOpening;
use tlsn::attestation::presentation::Presentation;
use tlsn::attestation::{AttestationProof, CryptoProvider};
use tlsn::connection::{ServerName, TlsVersion};
use tlsn::rangeset::ops::Set;
use tlsn::rangeset::prelude::RangeSet;
use tlsn::transcript::TranscriptProof;
use tlsn::verifier::ServerCertVerifier;
use tlsn::webpki::RootCertStore;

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

/// Layout twin of the TLSNotary `ServerIdentityProof` (bincode ignores type names), whose server name is
/// private there.
#[derive(Deserialize)]
struct IdentityTwin {
    name: ServerName,
    _opening: ServerCertOpening,
}

/// Layout twin of the TLSNotary `Presentation`.
#[derive(Deserialize)]
struct PresentationTwin {
    attestation: AttestationProof,
    identity: Option<IdentityTwin>,
    _transcript: Option<TranscriptProof>,
}

/// The attestation part of a presentation alone.
#[derive(Serialize)]
struct AttestationOnly<'a> {
    attestation: &'a AttestationProof,
    identity: Option<()>,
    transcript: Option<()>,
}

pub(crate) fn base_provider() -> CryptoProvider {
    let mut provider = CryptoProvider::default();
    provider.signature.set_verifier(Box::new(Ed25519Verifier));
    provider
}

/// Checks the notary signature and returns the session facts. `VerifyError::MalformedProof` for bytes that are
/// not a presentation, `NotarySignatureInvalid` when the signature does not verify under `notary_key`.
///
/// The server name is the one the presentation states; this function does not validate the certificate chain
/// (it has no roots). Trust in the server identity comes from [`PresentationVerifier`] only.
pub fn inspect(
    presentation: &[u8],
    notary_key: &Ed25519PublicKey,
) -> Result<PresentationInfo, VerifyError> {
    let envelope = Envelope::decode(presentation).ok_or(VerifyError::MalformedProof)?;
    let twin: PresentationTwin =
        decode_inner(&envelope.presentation).ok_or(VerifyError::MalformedProof)?;
    let key = twin.attestation.verifying_key();
    if key.alg != ED25519_KEY || key.data.as_slice() != notary_key.as_bytes().as_slice() {
        return Err(VerifyError::NotarySignatureInvalid);
    }
    let ServerName::Dns(name) = twin.identity.ok_or(VerifyError::MalformedProof)?.name;
    let attestation_only = encode_inner(&AttestationOnly {
        attestation: &twin.attestation,
        identity: None,
        transcript: None,
    })
    .ok_or(VerifyError::MalformedProof)?;
    let stripped: Presentation =
        decode_inner(&attestation_only).ok_or(VerifyError::MalformedProof)?;
    let output = stripped
        .verify(&base_provider())
        .map_err(|_| VerifyError::NotarySignatureInvalid)?;
    let info = output.connection_info;
    let millis = i64::try_from(info.time)
        .ok()
        .and_then(|s| s.checked_mul(1000))
        .ok_or(VerifyError::MalformedProof)?;
    Ok(PresentationInfo {
        server_name: name.as_str().to_string(),
        session_time: Instant::from_millis(millis),
        tls_version: match info.version {
            TlsVersion::V1_2 => "1.2".to_string(),
            TlsVersion::V1_3 => "1.3".to_string(),
        },
    })
}

/// `EvidenceVerifier` for TLSNotary presentations (FR-ZK-03).
pub struct PresentationVerifier {
    mapping: FactMapping,
    roots: RootCertStore,
}

impl PresentationVerifier {
    /// Builds a verifier that maps disclosed fields with `mapping` and trusts only the PEM root certificates
    /// in `trusted_roots_pem` for the portal's certificate chain (FR-ZK-03, D-s3-l3b-9). The roots are a
    /// required input with no permissive default: an empty or unparsable set rejects every presentation, and
    /// nothing in a presentation can select or add a root.
    pub fn new(mapping: FactMapping, trusted_roots_pem: &str) -> PresentationVerifier {
        PresentationVerifier {
            mapping,
            roots: checked_roots(trusted_roots_pem),
        }
    }

    fn provider(&self) -> CryptoProvider {
        provider_with(&self.roots)
    }

    /// Value text of every disclosed field, checked against the authenticated transcript and the field map.
    fn disclosed(
        &self,
        spans: &[FieldSpan],
        received: &[u8],
        authed: &RangeSet<usize>,
    ) -> Result<BTreeMap<String, String>, VerifyError> {
        let mut disclosed = BTreeMap::new();
        for span in spans {
            let path = self
                .mapping
                .fields
                .get(&span.name)
                .ok_or(VerifyError::FieldsMismatch)?;
            let path = JsonPath::parse(path).map_err(|_| VerifyError::FieldsMismatch)?;
            let reveal = span.reveal_start as usize..span.reveal_end as usize;
            if reveal.start >= reveal.end
                || reveal.end > received.len()
                || !RangeSet::from(reveal.clone()).is_subset(authed)
            {
                return Err(VerifyError::MalformedProof);
            }
            let text = value_text(&reveal_bytes(received, span), span, path.last_step())
                .ok_or(VerifyError::MalformedProof)?;
            if disclosed.insert(span.name.clone(), text).is_some() {
                return Err(VerifyError::MalformedProof);
            }
        }
        Ok(disclosed)
    }
}

/// The roots of `pem`; an unusable set becomes the empty set, which accepts no chain.
pub(crate) fn checked_roots(pem: &str) -> RootCertStore {
    let mut roots = root_store(pem);
    if ServerCertVerifier::new(&roots).is_err() {
        roots.roots.clear();
    }
    roots
}

/// A provider whose certificate verifier trusts only `roots`.
pub(crate) fn provider_with(roots: &RootCertStore) -> CryptoProvider {
    let mut provider = base_provider();
    // An empty store is a valid verifier that accepts no chain. Unparsable roots were dropped in `checked_roots`.
    provider.cert = ServerCertVerifier::new(roots).unwrap_or_else(|_| empty_verifier());
    provider
}

fn empty_verifier() -> ServerCertVerifier {
    // `RootCertStore` with no roots always builds.
    ServerCertVerifier::new(&RootCertStore { roots: Vec::new() })
        .unwrap_or_else(|_| ServerCertVerifier::mozilla())
}

fn reveal_bytes(received: &[u8], span: &FieldSpan) -> Vec<u8> {
    received[span.reveal_start as usize..span.reveal_end as usize].to_vec()
}

/// Checks that the revealed bytes are `"key" : "value"` (or a bare literal, or a bare array element) and
/// returns the value text. The key must be the last member name of the field's JSONPath.
fn value_text(revealed: &[u8], span: &FieldSpan, last: Option<&Step>) -> Option<String> {
    let base = span.reveal_start;
    let value_start = span.value_start.checked_sub(base)? as usize;
    let value_end = span.value_end.checked_sub(base)? as usize;
    if value_start > value_end || value_end > revealed.len() {
        return None;
    }
    let (mut prefix, suffix) = (&revealed[..value_start], &revealed[value_end..]);
    let value = &revealed[value_start..value_end];
    match suffix {
        b"\"" => {
            prefix = prefix.strip_suffix(b"\"")?;
            let backslashes = value.iter().rev().take_while(|b| **b == b'\\').count();
            if value.contains(&b'"') || backslashes % 2 == 1 || value.iter().any(|b| *b < 0x20) {
                return None;
            }
        }
        b"" => {
            if value.is_empty()
                || !value
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'))
            {
                return None;
            }
        }
        _ => return None,
    }
    match last? {
        Step::Index(_) => {
            if !prefix.is_empty() {
                return None;
            }
        }
        Step::Name(name) => {
            let rest = prefix.strip_prefix(b"\"")?.strip_prefix(name.as_bytes())?;
            let rest = rest.strip_prefix(b"\"")?;
            let rest = trim_space(rest);
            let rest = rest.strip_prefix(b":")?;
            if !trim_space(rest).is_empty() {
                return None;
            }
        }
    }
    String::from_utf8(value.to_vec()).ok()
}

fn trim_space(mut bytes: &[u8]) -> &[u8] {
    while let [b' ' | b'\t' | b'\n' | b'\r', rest @ ..] = bytes {
        bytes = rest;
    }
    bytes
}

impl EvidenceVerifier for PresentationVerifier {
    fn verify(
        &self,
        proof: &ProofBlob,
        expect: &Expectation,
    ) -> Result<VerifiedFacts, VerifyError> {
        if proof.method != EvidenceMethod::ZkTlsPresentation {
            return Err(VerifyError::MalformedProof);
        }
        let notary_key = expect
            .notary_key
            .as_ref()
            .ok_or(VerifyError::NotarySignatureInvalid)?;
        let host = expect
            .expected_host
            .as_deref()
            .ok_or(VerifyError::ServerNameMismatch)?;
        let info = inspect(&proof.bytes, notary_key)?;
        let envelope = Envelope::decode(&proof.bytes).ok_or(VerifyError::MalformedProof)?;
        let presentation: Presentation =
            decode_inner(&envelope.presentation).ok_or(VerifyError::MalformedProof)?;
        // The server certificate chain is validated against this verifier's own roots, never against anything
        // the presentation carries (D-s3-l3b-9).
        let output = presentation.verify(&self.provider()).map_err(|e| {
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
        if name.as_str() != host || info.server_name != host {
            return Err(VerifyError::ServerNameMismatch);
        }
        let age = i128::from(expect.now.millis()) - i128::from(info.session_time.millis());
        if age > i128::from(expect.freshness.secs()) * 1000 {
            return Err(VerifyError::SessionStale);
        }
        let transcript = output.transcript.ok_or(VerifyError::MalformedProof)?;
        let received = transcript
            .received_unsafe(transcript.len_received())
            .map_err(|_| VerifyError::MalformedProof)?;
        let disclosed =
            self.disclosed(&envelope.fields, &received, transcript.received_authed())?;
        let expected: BTreeSet<&str> = expect.expected_fields.iter().map(String::as_str).collect();
        let actual: BTreeSet<&str> = disclosed.keys().map(String::as_str).collect();
        if expected != actual {
            return Err(VerifyError::FieldsMismatch);
        }
        let facts = self.mapping.facts(&disclosed).map_err(|e| match e {
            SourceError::Malformed => VerifyError::MalformedProof,
            _ => VerifyError::FieldsMismatch,
        })?;
        Ok(VerifiedFacts {
            facts,
            captured_at: info.session_time,
            method: EvidenceMethod::ZkTlsPresentation,
            proof_ref: ProofRef::from_bytes(Sha256::digest(&proof.bytes).into()),
        })
    }
}
