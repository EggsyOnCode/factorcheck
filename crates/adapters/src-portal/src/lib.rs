//! Config-driven portal source adapter (lane L3b; FR-SRC-06, FR-SRC-07; D-05, D-47).
//!
//! A portal is a YAML file of `config/adapters` (`docs/wire/adapter-yaml.md`, frozen): the adapter names no
//! portal. Each requested invoice is proved over a notarized TLS 1.2 session (zkTLS, FR-ZK-01), the presentation
//! is verified under the configured notary key and the configured roots (FR-ZK-03, D-s3-l3b-9), and the
//! disclosed fields become canonical facts (FR-SRC-07). Provisional decisions D-s3-l3b-5, D-s3-l3b-6 and
//! D-s3-l3b-11.

use factorcheck_domain::shared::{
    Currency, CustomerId, CustomerInvoiceRef, Ed25519PublicKey, EvidenceMethod, FreshnessLimit,
    HexBytes, InvoiceStatus, SourceId, SourceType,
};
use factorcheck_ports::clock::Clock;
use factorcheck_ports::error::{SourceError, VerifyError};
use factorcheck_ports::source::{EvidenceDraft, FetchScope, SourceAdapter, SourceRecord};
use factorcheck_ports::verify::{EvidenceVerifier, Expectation, ProofBlob};
use factorcheck_zktls::{
    jsonpath::JsonPath, FactMapping, PresentationVerifier, ProveRequest, Prover, ProverConfig,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;

const TEMPLATE: &str = "{customer_invoice_ref}";

/// One portal, parsed from `config/adapters/*.yaml` (FR-SRC-07). Adding a portal is adding a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortalConfig {
    /// `adapter`: the source identifier.
    pub adapter: SourceId,
    /// `host`: expected server name in the presentation.
    pub host: String,
    /// `request.method`, `GET`.
    pub method: String,
    /// `request.path` template with the optional `{customer_invoice_ref}` variable.
    pub path: String,
    /// `fields`: schema field name to JSONPath.
    pub fields: BTreeMap<String, String>,
    /// `status_map`: portal status text to invoice status.
    pub status_map: BTreeMap<String, InvoiceStatus>,
    /// `paid_status_reported`, default true (D-47).
    pub paid_status_reported: bool,
    /// `normalization_profile`, `<slug>@<version>`.
    pub normalization_profile: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    adapter: String,
    kind: String,
    host: String,
    tls: String,
    request: RequestSection,
    fields: FieldsSection,
    status_map: BTreeMap<String, String>,
    #[serde(default = "yes")]
    paid_status_reported: bool,
    redact: Vec<String>,
    normalization_profile: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestSection {
    method: String,
    path: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FieldsSection {
    customer_invoice_ref: String,
    po_no: String,
    approved_amount: String,
    status: String,
    paid_amount: Option<String>,
    paid_date: Option<String>,
    remit_to: Option<String>,
}

fn yes() -> bool {
    true
}

fn status_of(name: &str) -> Option<InvoiceStatus> {
    Some(match name {
        "Unknown" => InvoiceStatus::Unknown,
        "Received" => InvoiceStatus::Received,
        "Approved" => InvoiceStatus::Approved,
        "Scheduled" => InvoiceStatus::Scheduled,
        "PartiallyPaid" => InvoiceStatus::PartiallyPaid,
        "Paid" => InvoiceStatus::Paid,
        "Rejected" => InvoiceStatus::Rejected,
        "Credited" => InvoiceStatus::Credited,
        _ => return None,
    })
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

impl PortalConfig {
    /// Parses and validates one YAML document; every failure is `SourceError::ConfigInvalid` (FR-SRC-07).
    pub fn parse(yaml: &str) -> Result<PortalConfig, SourceError> {
        let file: File = serde_saphyr::from_str(yaml).map_err(|_| SourceError::ConfigInvalid)?;
        let invalid = SourceError::ConfigInvalid;
        if file.kind != "portal_zktls"
            || file.tls != "1.2"
            || file.redact != ["*"]
            || file.request.method != "GET"
            || !path_template_ok(&file.request.path)
            || !bare_server_name(&file.host)
            || !profile_reference(&file.normalization_profile)
        {
            return Err(invalid);
        }
        let adapter = SourceId::new(&file.adapter).map_err(|_| SourceError::ConfigInvalid)?;
        let mut fields = BTreeMap::new();
        let section = file.fields;
        for (name, path) in [
            ("customer_invoice_ref", Some(section.customer_invoice_ref)),
            ("po_no", Some(section.po_no)),
            ("approved_amount", Some(section.approved_amount)),
            ("status", Some(section.status)),
            ("paid_amount", section.paid_amount),
            ("paid_date", section.paid_date),
            ("remit_to", section.remit_to),
        ] {
            if let Some(path) = path {
                JsonPath::parse(&path)?;
                fields.insert(name.to_string(), path);
            }
        }
        let status_map = file
            .status_map
            .iter()
            .map(|(text, name)| {
                status_of(name)
                    .map(|s| (text.clone(), s))
                    .ok_or(SourceError::ConfigInvalid)
            })
            .collect::<Result<BTreeMap<_, _>, _>>()?;
        Ok(PortalConfig {
            adapter,
            host: file.host,
            method: file.request.method,
            path: file.request.path,
            fields,
            status_map,
            paid_status_reported: file.paid_status_reported,
            normalization_profile: file.normalization_profile,
        })
    }

    /// Loads every `*.yaml` of `dir` in ascending file-name order; the first invalid file fails the load.
    pub fn load_dir(dir: &Path) -> Result<Vec<PortalConfig>, SourceError> {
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
                PortalConfig::parse(&text)
            })
            .collect()
    }

    /// Request path for one invoice: `{customer_invoice_ref}` replaced by the reference with every byte
    /// outside `A-Z a-z 0-9 - . _ ~` percent-encoded (uppercase hex).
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

    /// Customer of the records: the `customer_id` of `<profiles_dir>/<normalization_profile>.yaml`
    /// (`config/normalization`). A missing or invalid profile is `ConfigInvalid`.
    pub fn resolve_customer(&self, profiles_dir: &Path) -> Result<CustomerId, SourceError> {
        let path = profiles_dir.join(format!("{}.yaml", self.normalization_profile));
        factorcheck_normalization_yaml::load_profile(&path)
            .map(|profile| *profile.customer())
            .map_err(|_| SourceError::ConfigInvalid)
    }

    /// The fact mapping the zkTLS verifier uses for this portal.
    pub fn fact_mapping(&self, customer: CustomerId, currency: Currency) -> FactMapping {
        FactMapping {
            customer,
            currency,
            fields: self.fields.clone(),
            status_map: self.status_map.clone(),
        }
    }
}

/// Process configuration of one portal adapter (not part of the YAML, D-49.13).
#[derive(Debug, Clone)]
pub struct PortalRuntime {
    /// Customer of the records.
    pub customer: CustomerId,
    /// Currency of amounts.
    pub currency: Currency,
    /// Where the portal listens (the YAML `host` is the expected server name).
    pub server_addr: SocketAddr,
    /// Credential headers sent to the portal, never disclosed (FR-ZK-02).
    pub credentials: Vec<(String, String)>,
    /// Freshness limit for the session time (FR-ZK-03).
    pub freshness: FreshnessLimit,
    /// Notary endpoint.
    pub notary_addr: SocketAddr,
    /// Configured notary public key.
    pub notary_key: Ed25519PublicKey,
    /// PEM of the roots the portal certificate must chain to.
    pub trusted_root_pem: String,
}

/// The portal adapter: proves each requested invoice page over zkTLS, verifies it and maps it to facts.
pub struct PortalAdapter {
    config: PortalConfig,
    runtime: PortalRuntime,
    clock: Box<dyn Clock>,
}

impl PortalAdapter {
    /// Builds the adapter; `clock` supplies the verification time (the adapter reads no other clock).
    pub fn new(
        config: PortalConfig,
        runtime: PortalRuntime,
        clock: Box<dyn Clock>,
    ) -> PortalAdapter {
        PortalAdapter {
            config,
            runtime,
            clock,
        }
    }

    fn fetch_one(&self, reference: &CustomerInvoiceRef) -> Result<Vec<SourceRecord>, SourceError> {
        let prover = Prover::new(ProverConfig {
            notary_addr: self.runtime.notary_addr,
            trusted_root_pem: self.runtime.trusted_root_pem.clone(),
        });
        let bytes = prover.prove(&ProveRequest {
            server_name: self.config.host.clone(),
            server_addr: self.runtime.server_addr,
            method: self.config.method.clone(),
            path: self.config.request_path(reference),
            credentials: self.runtime.credentials.clone(),
            fields: self.config.fields.clone(),
        })?;
        let mapping = self
            .config
            .fact_mapping(self.runtime.customer, self.runtime.currency);
        let verifier = PresentationVerifier::new(mapping, &self.runtime.trusted_root_pem);
        let verified = verifier
            .verify(
                &ProofBlob {
                    method: EvidenceMethod::ZkTlsPresentation,
                    bytes: bytes.clone(),
                },
                &Expectation {
                    source_id: self.config.adapter.clone(),
                    source_type: SourceType::CustomerPortal,
                    expected_host: Some(self.config.host.clone()),
                    expected_fields: self.config.fields.keys().cloned().collect(),
                    notary_key: Some(self.runtime.notary_key),
                    signer_key: None,
                    now: self.clock.now(),
                    freshness: self.runtime.freshness,
                },
            )
            .map_err(verification_failed)?;
        let evidence = EvidenceDraft {
            source_id: self.config.adapter.clone(),
            source_type: SourceType::CustomerPortal,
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

/// A presentation that fails verification is source data that cannot be trusted (D-s3-l3b-11).
fn verification_failed(_: VerifyError) -> SourceError {
    SourceError::Malformed
}

impl SourceAdapter for PortalAdapter {
    fn fetch(&self, scope: &FetchScope) -> Result<Vec<SourceRecord>, SourceError> {
        let mut records = Vec::new();
        for reference in &scope.references {
            records.extend(self.fetch_one(reference)?);
        }
        Ok(records)
    }

    fn paid_status_reported(&self) -> bool {
        self.config.paid_status_reported
    }
}
