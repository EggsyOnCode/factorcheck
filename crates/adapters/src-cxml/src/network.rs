//! cXML network evidence over zkTLS (lane L4cxml; FR-SRC-06, FR-SRC-03, FR-SRC-04, FR-SRC-02, FR-ZK-01,
//! FR-ZK-03; D-s4-l4cxml-1 to D-s4-l4cxml-8).
//!
//! A supplier proves its authenticated TLS 1.2 session to the cXML network; the whole response (HTTP head and cXML body) is
//! disclosed from byte 0 (D-s4-l4cxml-14). The verifier derives the facts from the PROVEN bytes with the same parser as `CxmlAdapter`.

use crate::{CxmlAdapter, CxmlConfig};
use factorcheck_domain::shared::{
    CustomerId, CustomerInvoiceRef, Ed25519PublicKey, EvidenceMethod, FreshnessLimit, HexBytes,
    InvoiceStatus, ProofRef, SourceId, SourceType,
};
use factorcheck_ports::clock::Clock;
use factorcheck_ports::error::{SourceError, VerifyError};
use factorcheck_ports::source::{
    CanonicalFact, EvidenceDraft, FetchScope, SourceAdapter, SourceRecord,
};
use factorcheck_ports::verify::{EvidenceVerifier, Expectation, ProofBlob, VerifiedFacts};
use factorcheck_zktls::{DocumentRequest, DocumentVerifier, Prover, ProverConfig};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::path::Path;

const TEMPLATE: &str = "{customer_invoice_ref}";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    adapter: String,
    kind: String,
    host: String,
    tls: String,
    request: RequestSection,
    disclosure: String,
    #[serde(default)]
    paid_status_reported: bool,
    normalization_profile: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestSection {
    method: String,
    path: String,
}

fn bare_server_name(host: &str) -> bool {
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// `<slug>@<positive integer>` with slug `[a-z0-9-]+`.
fn profile_reference(text: &str) -> bool {
    let Some((slug, version)) = text.split_once('@') else {
        return false;
    };
    !slug.is_empty()
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && version.parse::<u32>().is_ok_and(|v| v > 0)
        && version.bytes().all(|b| b.is_ascii_digit())
}

fn path_template_ok(path: &str) -> bool {
    path.starts_with('/')
        && !path
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        && !path.replace(TEMPLATE, "").contains(['{', '}'])
}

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
        let file: File = serde_saphyr::from_str(yaml).map_err(|_| SourceError::ConfigInvalid)?;
        if file.kind != "cxml_network"
            || file.tls != "1.2"
            || file.disclosure != "response"
            || file.request.method != "GET"
            || file.paid_status_reported
            || !path_template_ok(&file.request.path)
            || !bare_server_name(&file.host)
            || !profile_reference(&file.normalization_profile)
        {
            return Err(SourceError::ConfigInvalid);
        }
        Ok(CxmlNetworkConfig {
            adapter: SourceId::new(&file.adapter).map_err(|_| SourceError::ConfigInvalid)?,
            host: file.host,
            method: file.request.method,
            path: file.request.path,
            paid_status_reported: false,
            normalization_profile: file.normalization_profile,
        })
    }

    /// Loads every `*.yaml` of `dir` in ascending file-name order; the first invalid file fails the load.
    pub fn load_dir(dir: &Path) -> Result<Vec<CxmlNetworkConfig>, SourceError> {
        let entries = std::fs::read_dir(dir).map_err(|_| SourceError::ConfigInvalid)?;
        let mut paths = Vec::new();
        for entry in entries {
            let path = entry.map_err(|_| SourceError::ConfigInvalid)?.path();
            if path.extension().and_then(|e| e.to_str()) == Some("yaml") {
                paths.push(path);
            }
        }
        paths.sort();
        paths
            .iter()
            .map(|path| {
                let text = std::fs::read_to_string(path).map_err(|_| SourceError::ConfigInvalid)?;
                CxmlNetworkConfig::parse(&text)
            })
            .collect()
    }

    /// Request path for one invoice, the reference percent-encoded like the portal adapter does.
    pub fn request_path(&self, reference: &CustomerInvoiceRef) -> String {
        let mut encoded = String::new();
        for b in reference.as_str().bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                encoded.push(char::from(b));
            } else {
                encoded.push_str(&format!("%{b:02X}"));
            }
        }
        self.path.replace(TEMPLATE, &encoded)
    }

    /// The customer named by the referenced normalization profile in `profiles_dir`.
    pub fn resolve_customer(&self, profiles_dir: &Path) -> Result<CustomerId, SourceError> {
        let path = profiles_dir.join(format!("{}.yaml", self.normalization_profile));
        factorcheck_normalization_yaml::load_profile(&path)
            .map(|profile| *profile.customer())
            .map_err(|_| SourceError::ConfigInvalid)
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

/// D-s4-l4cxml-7 and D-s4-l4cxml-6: exactly one invoice first, at most one status for it; the customer's
/// approved or paid status approves the gross amount.
fn shape_facts(facts: &mut [CanonicalFact]) -> Result<(), VerifyError> {
    let approved = match facts {
        [CanonicalFact::Invoice(_)] => false,
        [CanonicalFact::Invoice(inv), CanonicalFact::Status(st)]
            if st.customer_invoice_ref == inv.customer_invoice_ref =>
        {
            matches!(st.status, InvoiceStatus::Approved | InvoiceStatus::Paid)
        }
        _ => return Err(VerifyError::FieldsMismatch),
    };
    if let (true, Some(CanonicalFact::Invoice(inv))) = (approved, facts.first_mut()) {
        inv.approved_amount = inv.original_amount;
    }
    Ok(())
}

impl EvidenceVerifier for CxmlPresentationVerifier {
    fn verify(
        &self,
        proof: &ProofBlob,
        expect: &Expectation,
    ) -> Result<VerifiedFacts, VerifyError> {
        if proof.method != EvidenceMethod::ZkTlsPresentation {
            return Err(VerifyError::MalformedProof);
        }
        if !expect.expected_fields.is_empty() {
            return Err(VerifyError::FieldsMismatch);
        }
        let notary_key = expect
            .notary_key
            .as_ref()
            .ok_or(VerifyError::NotarySignatureInvalid)?;
        let host = expect
            .expected_host
            .as_deref()
            .ok_or(VerifyError::ServerNameMismatch)?;
        // Notary signature, host, chain, freshness and the whole-response layout (D-s4-l4cxml-14).
        let document = DocumentVerifier::new(&self.roots_pem).verify(
            &proof.bytes,
            notary_key,
            host,
            expect.now,
            expect.freshness,
        )?;
        // The facts come from the PROVEN bytes, with the parser of the unproven route (FR-ZK-03).
        let parsed = CxmlAdapter::new(
            CxmlConfig {
                source_id: expect.source_id.clone(),
                customer: self.customer,
                captured_at: document.session_time,
            },
            vec![document.body],
        )
        .fetch(&FetchScope {
            source_id: expect.source_id.clone(),
            customer: None,
            references: Default::default(),
            since: None,
        })
        .map_err(|e| match e {
            SourceError::Malformed => VerifyError::MalformedProof,
            _ => VerifyError::FieldsMismatch,
        })?;
        let mut facts: Vec<CanonicalFact> = parsed.into_iter().map(|r| r.fact).collect();
        shape_facts(&mut facts)?;
        Ok(VerifiedFacts {
            facts,
            captured_at: document.session_time,
            method: EvidenceMethod::ZkTlsPresentation,
            proof_ref: ProofRef::from_bytes(Sha256::digest(&proof.bytes).into()),
        })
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

impl CxmlNetworkAdapter {
    fn fetch_one(&self, reference: &CustomerInvoiceRef) -> Result<Vec<SourceRecord>, SourceError> {
        let bytes = Prover::new(ProverConfig {
            notary_addr: self.runtime.notary_addr,
            trusted_root_pem: self.runtime.trusted_root_pem.clone(),
        })
        .prove_document(&DocumentRequest {
            server_name: self.config.host.clone(),
            server_addr: self.runtime.server_addr,
            method: self.config.method.clone(),
            path: self.config.request_path(reference),
            credentials: self.runtime.credentials.clone(),
        })?;
        let verified =
            CxmlPresentationVerifier::new(self.runtime.customer, &self.runtime.trusted_root_pem)
                .verify(
                    &ProofBlob {
                        method: EvidenceMethod::ZkTlsPresentation,
                        bytes: bytes.clone(),
                    },
                    &Expectation {
                        source_id: self.config.adapter.clone(),
                        source_type: SourceType::CustomerNetwork,
                        expected_host: Some(self.config.host.clone()),
                        expected_fields: Vec::new(),
                        notary_key: Some(self.runtime.notary_key),
                        signer_key: None,
                        now: self.clock.now(),
                        freshness: self.runtime.freshness,
                    },
                )
                // A presentation that fails verification is source data that cannot be trusted (D-s3-l3b-11).
                .map_err(|_| SourceError::Malformed)?;
        let evidence = EvidenceDraft {
            source_id: self.config.adapter.clone(),
            source_type: SourceType::CustomerNetwork,
            method: verified.method,
            captured_at: verified.captured_at,
            proof_ref: verified.proof_ref,
            paid_status_reported: self.config.paid_status_reported,
        };
        let raw = HexBytes::new(bytes);
        Ok(verified
            .facts
            .into_iter()
            .map(|fact| SourceRecord {
                fact,
                evidence: evidence.clone(),
                raw: raw.clone(),
            })
            .collect())
    }
}

impl SourceAdapter for CxmlNetworkAdapter {
    fn fetch(&self, scope: &FetchScope) -> Result<Vec<SourceRecord>, SourceError> {
        let mut records = Vec::new();
        for reference in &scope.references {
            records.extend(self.fetch_one(reference)?);
        }
        Ok(records)
    }

    fn paid_status_reported(&self) -> bool {
        false
    }
}
