//! Recorded zkTLS presentations of the mock portal and the live environment that makes and checks them
//! (FR-SCN-01, FR-ZK-01, D-s4-l4wire-3 and -4).
//!
//! A scenario clock runs in March 2026, a presentation carries the session time of its notarized TLS session, and
//! the real `PresentationVerifier` measures freshness against the injected clock. A presentation made today would
//! be from the future for the replay, so every presentation the replay uses is recorded once with the real
//! prover, notary and mock portal running under `faketime` set to the scenario instant (the script
//! `scripts/record-presentations.sh`). The replay needs no `faketime`: it reads the recorded records and the
//! node verifies them against the injected clock.

use factorcheck_domain::shared::{CustomerInvoiceRef, Ed25519PublicKey, FreshnessLimit};
use factorcheck_ports::{Clock, FetchScope, SourceAdapter, SourceError, SourceRecord};
use factorcheck_src_portal::{PortalAdapter, PortalConfig, PortalRuntime};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

/// The adapter files the node routes by: the shipped open-invoice adapter and the harness's paid view.
pub(crate) const ADAPTER_OPEN: &str = include_str!("../../../config/adapters/portal-a.yaml");
pub(crate) const ADAPTER_PAID: &str = include_str!("../adapters/portal-a-paid.yaml");
/// The shipped normalization profile every portal adapter names.
pub(crate) const PROFILE: &str = include_str!("../../../config/normalization/retailer-a@3.yaml");

/// Notary signing seed of the recorded presentations (a test key, public in this repository).
pub const NOTARY_SEED: [u8; 32] = [7u8; 32];
const TOKEN: &str = "harness-token";
/// Environment variable the node reads the portal credentials from.
pub(crate) const CREDENTIALS_ENV: &str = "FACTORCHECK_HARNESS_PORTAL_CREDENTIALS";
const REMIT_TO: &str = "ACME PAYMENTS LLC";
const OPEN_DUE: &str = "2026-04-04";
/// The adapter name of an open invoice page and of a paid one.
pub(crate) const OPEN_ADAPTER: &str = "portal-a";
pub(crate) const PAID_ADAPTER: &str = "portal-a-paid";

/// What the mock portal shows for one invoice at one instant, and so what one presentation proves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// Customer invoice reference as the portal shows it.
    pub reference: String,
    /// Customer reference (PO number).
    pub po: String,
    /// Portal status text (`approved`, `paid`, ...).
    pub status: String,
    /// Amount in minor units: the approved amount, or the paid amount on a paid page.
    pub amount_minor: i128,
    /// Payment date `YYYY-MM-DD` on a paid page.
    pub paid_date: Option<String>,
    /// Session instant in whole seconds since the epoch.
    pub at_secs: i64,
}

impl Page {
    /// The adapter (source id) whose field map reads this page.
    pub fn adapter(&self) -> &'static str {
        if self.paid_date.is_some() {
            PAID_ADAPTER
        } else {
            OPEN_ADAPTER
        }
    }

    /// Stable file name of this page's recorded records.
    pub fn file_name(&self) -> String {
        let text = format!(
            "{}|{}|{}|{}|{}|{}|{}",
            self.adapter(),
            self.reference,
            self.po,
            self.status,
            self.amount_minor,
            self.paid_date.as_deref().unwrap_or("-"),
            self.at_secs
        );
        let digest = Sha256::digest(text.as_bytes());
        let hex: String = digest[..8].iter().map(|b| format!("{b:02x}")).collect();
        format!("page-{hex}.json")
    }

    /// The mock portal invoice that shows this page.
    pub fn invoice(&self) -> factorcheck_mock_portal::Invoice {
        factorcheck_mock_portal::Invoice {
            invoice_id: self.reference.clone(),
            status: self.status.clone(),
            amount: decimal(self.amount_minor),
            currency: "USD".to_string(),
            customer_reference: self.po.clone(),
            due_date: self
                .paid_date
                .clone()
                .unwrap_or_else(|| OPEN_DUE.to_string()),
            remit_to: REMIT_TO.to_string(),
        }
    }
}

/// `12345` as `"123.45"`.
fn decimal(minor: i128) -> String {
    format!("{}.{:02}", minor / 100, minor % 100)
}

/// The directory of recorded presentations: `FACTORCHECK_PRESENTATIONS` if set, else the repository's
/// `testdata/presentations`.
pub fn presentations_dir() -> PathBuf {
    std::env::var_os("FACTORCHECK_PRESENTATIONS")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/presentations")
        })
}

/// A recorded file of the presentations directory, or `Unavailable` when it is missing.
pub(crate) fn read_fixture(dir: &Path, name: &str) -> Result<String, SourceError> {
    std::fs::read_to_string(dir.join(name)).map_err(|_| SourceError::Unavailable)
}

/// The recorded records of one page (the output of the real portal adapter at the page's instant).
pub(crate) fn recorded_records(dir: &Path, page: &Page) -> Result<Vec<SourceRecord>, SourceError> {
    let text = read_fixture(dir, &page.file_name())?;
    serde_json::from_str(&text).map_err(|_| SourceError::Malformed)
}

/// The notary public key the recordings were made with.
pub(crate) fn notary_key(dir: &Path) -> Result<Ed25519PublicKey, SourceError> {
    let text = read_fixture(dir, "notary.pub")?;
    let text = text.trim();
    if text.len() != 64 {
        return Err(SourceError::ConfigInvalid);
    }
    let mut out = [0u8; 32];
    for (byte, pair) in out.iter_mut().zip(text.as_bytes().chunks_exact(2)) {
        let hex = std::str::from_utf8(pair).map_err(|_| SourceError::ConfigInvalid)?;
        *byte = u8::from_str_radix(hex, 16).map_err(|_| SourceError::ConfigInvalid)?;
    }
    Ok(Ed25519PublicKey::from_bytes(out))
}

/// The credentials JSON the node reads from [`CREDENTIALS_ENV`].
pub(crate) fn credentials_json() -> String {
    serde_json::json!([
        ["Authorization", format!("Bearer {TOKEN}")],
        ["Cookie", format!("session={TOKEN}")]
    ])
    .to_string()
}

/// A running notary and mock portal that serve the recorded certificate (a live environment for the real prover).
pub(crate) struct Live {
    pub(crate) notary: factorcheck_notary::Server,
    pub(crate) portal: Option<factorcheck_mock_portal::Server>,
    dir: PathBuf,
    roots_pem: String,
}

/// TLS versions the live portal serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PortalTls {
    Tls12,
    Tls13,
}

impl Live {
    /// Starts the notary with [`NOTARY_SEED`]; the portal starts with [`Live::serve`].
    pub(crate) fn start(dir: &Path) -> Result<Live, SourceError> {
        let notary = factorcheck_notary::Server::start(factorcheck_notary::Config {
            port: 0,
            signing_seed: NOTARY_SEED,
        })
        .map_err(|_| SourceError::Unavailable)?;
        Ok(Live {
            notary,
            portal: None,
            dir: dir.to_path_buf(),
            roots_pem: read_fixture(dir, "ca.pem")?,
        })
    }

    /// Replaces the live portal by one that shows `invoices` over `tls`.
    pub(crate) fn serve(
        &mut self,
        invoices: Vec<factorcheck_mock_portal::Invoice>,
        tls: PortalTls,
    ) -> Result<SocketAddr, SourceError> {
        if let Some(old) = self.portal.take() {
            old.shutdown();
        }
        let mode = match tls {
            PortalTls::Tls12 => factorcheck_mock_portal::TlsMode::Tls12Only,
            PortalTls::Tls13 => factorcheck_mock_portal::TlsMode::Tls13Only,
        };
        let portal = factorcheck_mock_portal::Server::start(factorcheck_mock_portal::Config {
            port: 0,
            token: TOKEN.to_string(),
            invoices,
            tls: Some(factorcheck_mock_portal::Tls {
                mode,
                cert_pem: read_fixture(&self.dir, "portal-cert.pem")?,
                key_pem: read_fixture(&self.dir, "portal-key.pem")?,
            }),
        })
        .map_err(|_| SourceError::Unavailable)?;
        let addr = portal.addr();
        self.portal = Some(portal);
        Ok(addr)
    }

    /// The real portal adapter (prover, notary, verifier) against the live portal, with `clock` as its only clock.
    pub(crate) fn fetch(
        &self,
        page: &Page,
        clock: Box<dyn Clock>,
        normalization_dir: &Path,
    ) -> Result<Vec<SourceRecord>, SourceError> {
        let portal = self.portal.as_ref().ok_or(SourceError::Unavailable)?;
        let config = PortalConfig::parse(match page.adapter() {
            PAID_ADAPTER => ADAPTER_PAID,
            _ => ADAPTER_OPEN,
        })?;
        let customer = config.resolve_customer(normalization_dir)?;
        let runtime = PortalRuntime {
            customer,
            currency: factorcheck_domain::shared::Currency::Usd,
            server_addr: portal.addr(),
            credentials: vec![
                ("Authorization".to_string(), format!("Bearer {TOKEN}")),
                ("Cookie".to_string(), format!("session={TOKEN}")),
            ],
            freshness: FreshnessLimit::from_secs(86_400).map_err(|_| SourceError::ConfigInvalid)?,
            notary_addr: self.notary.addr(),
            notary_key: Ed25519PublicKey::from_bytes(self.notary.public_key()),
            trusted_root_pem: self.roots_pem.clone(),
        };
        let reference =
            CustomerInvoiceRef::new(&page.reference).map_err(|_| SourceError::ConfigInvalid)?;
        let scope = FetchScope {
            source_id: config.adapter.clone(),
            customer: None,
            references: vec![reference],
            since: None,
        };
        PortalAdapter::new(config, runtime, clock).fetch(&scope)
    }

    /// Stops the live services.
    pub(crate) fn shutdown(mut self) {
        if let Some(portal) = self.portal.take() {
            portal.shutdown();
        }
        self.notary.shutdown();
    }
}
