//! Config-driven portal source adapter (lane L3b; FR-SRC-06, FR-SRC-07; D-05, D-47).
//!
//! Test-author skeleton (provisional D-s3-l3b-2): signatures only, bodies `todo!()`; the implementer replaces
//! them and keeps the signatures. YAML schema: `docs/wire/adapter-yaml.md` (frozen).

use factorcheck_domain::shared::{
    Currency, CustomerId, CustomerInvoiceRef, Ed25519PublicKey, FreshnessLimit, InvoiceStatus,
    SourceId,
};
use factorcheck_ports::clock::Clock;
use factorcheck_ports::error::SourceError;
use factorcheck_ports::source::{FetchScope, SourceAdapter, SourceRecord};
use factorcheck_zktls::FactMapping;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;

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

impl PortalConfig {
    /// Parses and validates one YAML document; every failure is `SourceError::ConfigInvalid` (FR-SRC-07).
    pub fn parse(_yaml: &str) -> Result<PortalConfig, SourceError> {
        todo!("L3b: portal config parse")
    }

    /// Loads every `*.yaml` of `dir` in ascending file-name order; the first invalid file fails the load.
    pub fn load_dir(_dir: &Path) -> Result<Vec<PortalConfig>, SourceError> {
        todo!("L3b: portal config load_dir")
    }

    /// Request path for one invoice: `{customer_invoice_ref}` replaced by the reference with every byte
    /// outside `A-Z a-z 0-9 - . _ ~` percent-encoded (uppercase hex).
    pub fn request_path(&self, _reference: &CustomerInvoiceRef) -> String {
        todo!("L3b: portal request path")
    }

    /// Customer of the records: the `customer_id` of `<profiles_dir>/<normalization_profile>.yaml`
    /// (`config/normalization`). A missing or invalid profile is `ConfigInvalid`.
    pub fn resolve_customer(&self, _profiles_dir: &Path) -> Result<CustomerId, SourceError> {
        todo!("L3b: resolve customer")
    }

    /// The fact mapping the zkTLS verifier uses for this portal.
    pub fn fact_mapping(&self, _customer: CustomerId, _currency: Currency) -> FactMapping {
        todo!("L3b: fact mapping")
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
    _config: PortalConfig,
}

impl PortalAdapter {
    /// Builds the adapter; `clock` supplies the verification time (the adapter reads no other clock).
    pub fn new(
        config: PortalConfig,
        _runtime: PortalRuntime,
        _clock: Box<dyn Clock>,
    ) -> PortalAdapter {
        PortalAdapter { _config: config }
    }
}

impl SourceAdapter for PortalAdapter {
    fn fetch(&self, _scope: &FetchScope) -> Result<Vec<SourceRecord>, SourceError> {
        todo!("L3b: portal fetch")
    }

    fn paid_status_reported(&self) -> bool {
        todo!("L3b: portal paid_status_reported")
    }
}
