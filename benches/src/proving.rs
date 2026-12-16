//! A live zkTLS environment for the benchmarks: the real notary, the mock customer portal over TLS 1.2 and the
//! real portal adapter that proves invoice pages (the work NFR-11 excludes from offer to activation). Presentations
//! are made here, before any timing starts, against the system clock the benchmark world also uses.

use crate::support::{setup, WallClock};
use crate::BenchError;
use factorcheck_domain::shared::{
    Currency, CustomerId, CustomerInvoiceRef, Ed25519PublicKey, FreshnessLimit,
};
use factorcheck_mock_portal::{Config, Invoice, Tls, TlsMode};
use factorcheck_ports::{FetchScope, SourceAdapter, SourceRecord};
use factorcheck_src_portal::{PortalAdapter, PortalConfig, PortalRuntime};
use factorcheck_zktls::PresentationVerifier;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) const TOKEN: &str = "bench-token";
pub(crate) const ADAPTER_OPEN: &str = include_str!("../../config/adapters/portal-a.yaml");
pub(crate) const PROFILE: &str = include_str!("../../config/normalization/retailer-a@3.yaml");
pub(crate) const CA_PEM: &str = include_str!("../../testdata/presentations/ca.pem");
const PORTAL_CERT: &str = include_str!("../../testdata/presentations/portal-cert.pem");
const PORTAL_KEY: &str = include_str!("../../testdata/presentations/portal-key.pem");
/// Notary signing seed of the repository's test fixtures (a public test key).
const NOTARY_SEED: [u8; 32] = [7u8; 32];

/// A scratch directory (adapter and normalization files) removed when dropped.
pub(crate) struct Scratch {
    root: PathBuf,
}

impl Scratch {
    pub(crate) fn new(label: &str) -> Result<Scratch, BenchError> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "factorcheck-bench-{label}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        let io = |e: std::io::Error| setup("scratch directory", e.kind());
        std::fs::create_dir_all(root.join("adapters")).map_err(io)?;
        std::fs::create_dir_all(root.join("normalization")).map_err(io)?;
        std::fs::write(root.join("adapters/portal-a.yaml"), ADAPTER_OPEN).map_err(io)?;
        std::fs::write(root.join("normalization/retailer-a@3.yaml"), PROFILE).map_err(io)?;
        std::fs::write(root.join("ca.pem"), CA_PEM).map_err(io)?;
        Ok(Scratch { root })
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    pub(crate) fn normalization(&self) -> PathBuf {
        self.root.join("normalization")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// The reference a customer's portal shows for invoice number `n`.
pub(crate) fn invoice_ref(n: usize) -> String {
    format!("INV-{}", 100_000 + n)
}

/// The customer reference (PO number) of invoice number `n`.
pub(crate) fn po_number(n: usize) -> String {
    format!("PO-{}", 100_000 + n)
}

/// Approved amount in minor units of invoice number `n` (not all alike).
pub(crate) fn amount_minor(n: usize) -> i128 {
    10_000 + i128::try_from((n * 7_919) % 990_000).unwrap_or(0)
}

fn decimal(minor: i128) -> String {
    format!("{}.{:02}", minor / 100, minor % 100)
}

/// The running notary and portal, and what the portal adapter needs to prove against them.
pub(crate) struct ProofWorld {
    pub(crate) scratch: Scratch,
    notary: Option<factorcheck_notary::Server>,
    portal: Option<factorcheck_mock_portal::Server>,
    config: PortalConfig,
    customer: CustomerId,
}

impl ProofWorld {
    /// Starts the notary and a portal that shows `invoices` approved invoices (numbers `0..invoices`).
    pub(crate) fn start(invoices: usize) -> Result<ProofWorld, BenchError> {
        let scratch = Scratch::new("proofs")?;
        std::env::set_var(
            crate::offer_suite::CREDENTIALS_ENV,
            serde_json::json!([
                ["Authorization", format!("Bearer {TOKEN}")],
                ["Cookie", format!("session={TOKEN}")]
            ])
            .to_string(),
        );
        let notary = factorcheck_notary::Server::start(factorcheck_notary::Config {
            port: 0,
            signing_seed: NOTARY_SEED,
        })
        .map_err(|e| setup("notary", e.kind()))?;
        let shown: Vec<Invoice> = (0..invoices)
            .map(|n| Invoice {
                invoice_id: invoice_ref(n),
                status: "approved".to_string(),
                amount: decimal(amount_minor(n)),
                currency: "USD".to_string(),
                customer_reference: po_number(n),
                due_date: "2099-01-01".to_string(),
                remit_to: "ACME PAYMENTS LLC".to_string(),
            })
            .collect();
        let portal = factorcheck_mock_portal::Server::start(Config {
            port: 0,
            token: TOKEN.to_string(),
            invoices: shown,
            tls: Some(Tls {
                mode: TlsMode::Tls12Only,
                cert_pem: PORTAL_CERT.to_string(),
                key_pem: PORTAL_KEY.to_string(),
            }),
        })
        .map_err(|e| setup("portal", e.kind()))?;
        let config = PortalConfig::parse(ADAPTER_OPEN).map_err(|e| setup("portal adapter", e))?;
        let customer = config
            .resolve_customer(&scratch.normalization())
            .map_err(|e| setup("normalization profile", e))?;
        Ok(ProofWorld {
            scratch,
            notary: Some(notary),
            portal: Some(portal),
            config,
            customer,
        })
    }

    pub(crate) fn notary_key(&self) -> Ed25519PublicKey {
        Ed25519PublicKey::from_bytes(
            self.notary
                .as_ref()
                .map_or([0u8; 32], factorcheck_notary::Server::public_key),
        )
    }

    pub(crate) fn portal_addr(&self) -> Result<std::net::SocketAddr, BenchError> {
        self.portal
            .as_ref()
            .map(factorcheck_mock_portal::Server::addr)
            .ok_or_else(|| setup("portal", "stopped"))
    }

    pub(crate) fn notary_addr(&self) -> Result<std::net::SocketAddr, BenchError> {
        self.notary
            .as_ref()
            .map(factorcheck_notary::Server::addr)
            .ok_or_else(|| setup("notary", "stopped"))
    }

    pub(crate) fn config(&self) -> &PortalConfig {
        &self.config
    }

    pub(crate) fn customer(&self) -> CustomerId {
        self.customer
    }

    /// Proves invoice number `n` with the real prover, notary and verifier; the records the supplier would send.
    pub(crate) fn prove(&self, n: usize) -> Result<Vec<SourceRecord>, BenchError> {
        let runtime = PortalRuntime {
            customer: self.customer,
            currency: Currency::Usd,
            server_addr: self.portal_addr()?,
            credentials: vec![
                ("Authorization".to_string(), format!("Bearer {TOKEN}")),
                ("Cookie".to_string(), format!("session={TOKEN}")),
            ],
            freshness: FreshnessLimit::from_secs(86_400).map_err(|e| setup("freshness", e))?,
            notary_addr: self.notary_addr()?,
            notary_key: self.notary_key(),
            trusted_root_pem: CA_PEM.to_string(),
        };
        let reference =
            CustomerInvoiceRef::new(&invoice_ref(n)).map_err(|e| setup("invoice reference", e))?;
        let scope = FetchScope {
            source_id: self.config.adapter.clone(),
            customer: None,
            references: vec![reference],
            since: None,
        };
        PortalAdapter::new(self.config.clone(), runtime, Box::new(WallClock))
            .fetch(&scope)
            .map_err(|e| setup("zkTLS proving", e))
    }

    /// The verifier a node and an enclave build for this portal: the real presentation verifier.
    pub(crate) fn verifier(&self) -> PresentationVerifier {
        PresentationVerifier::new(
            self.config.fact_mapping(self.customer, Currency::Usd),
            CA_PEM,
        )
    }
}

impl Drop for ProofWorld {
    fn drop(&mut self) {
        if let Some(portal) = self.portal.take() {
            portal.shutdown();
        }
        if let Some(notary) = self.notary.take() {
            notary.shutdown();
        }
    }
}
