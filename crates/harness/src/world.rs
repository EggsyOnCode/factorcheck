//! The files and truth of a replay world: the scratch directory the node reads its adapters and normalization
//! profiles from, the node configuration, the operators' key shares, and the customer-side truth of each invoice
//! that decides what the mock portal shows (FR-SCN-01, D-s4-l4wire-1, D-s4-l4wire-5).

use crate::fixtures::{
    Page, ADAPTER_NETWORK, ADAPTER_OPEN, ADAPTER_PAID, CREDENTIALS_ENV, NETWORK_ADAPTER,
    OPEN_ADAPTER, PAID_ADAPTER, PROFILE,
};
use crate::scenario::{Action, CustomerEvent, InvoiceDef, Route, Scenario, Source};
use crate::support::SeededRng;
use curve25519_dalek::scalar::Scalar;
use factorcheck_domain::shared::{Date, Instant, InvoiceStatus};
use factorcheck_ports::SourceError;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// A scratch directory removed when dropped. Holds the adapter and normalization files of one node.
pub(crate) struct Scratch {
    root: PathBuf,
}

impl Scratch {
    pub(crate) fn new() -> std::io::Result<Scratch> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "factorcheck-harness-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(root.join("adapters"))?;
        std::fs::create_dir_all(root.join("normalization"))?;
        std::fs::create_dir_all(root.join("adapters/cxml"))?;
        std::fs::write(
            root.join("adapters/cxml/cxml-network.yaml"),
            ADAPTER_NETWORK,
        )?;
        std::fs::write(root.join("adapters/portal-a.yaml"), ADAPTER_OPEN)?;
        std::fs::write(root.join("adapters/portal-a-paid.yaml"), ADAPTER_PAID)?;
        std::fs::write(root.join("normalization/retailer-a@3.yaml"), PROFILE)?;
        Ok(Scratch { root })
    }

    pub(crate) fn root(&self) -> &Path {
        &self.root
    }

    pub(crate) fn adapters(&self) -> PathBuf {
        self.root.join("adapters")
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

fn quote(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

/// The normalization profile file of a scenario customer that is not the shipped one: the scenario's inline
/// transforms, or none.
pub(crate) fn profile_yaml(
    customer_id: &str,
    version: u32,
    transforms: &[(String, Vec<String>)],
) -> String {
    let mut out = format!("customer_id: {}\nversion: {version}\n", quote(customer_id));
    if transforms.is_empty() {
        out.push_str("transforms: []\n");
        return out;
    }
    out.push_str("transforms:\n");
    for (op, args) in transforms {
        out.push_str(&format!("  - op: {op}\n"));
        if !args.is_empty() {
            let list: Vec<String> = args.iter().map(|a| quote(a)).collect();
            out.push_str(&format!("    args: [{}]\n", list.join(", ")));
        }
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Three degree-1 Shamir shares (x = 1, 2, 3) of a seeded secret scalar: the operators' key shares. The replay
/// gives the node explicit shares, so the test-only dealer is never involved (D-08).
pub(crate) fn key_shares(rng: &mut SeededRng) -> [[u8; 32]; 3] {
    let secret = Scalar::from_bytes_mod_order(rng.bytes32());
    let slope = Scalar::from_bytes_mod_order(rng.bytes32());
    [1u64, 2, 3].map(|x| (secret + slope * Scalar::from(x)).to_bytes())
}

/// Facts the node configuration is built from.
pub(crate) struct NodeSettings<'a> {
    pub(crate) scenario: &'a Scenario,
    pub(crate) scratch: &'a Scratch,
    pub(crate) roots_file: &'a Path,
    pub(crate) notary_key_hex: String,
    pub(crate) notary_addr: std::net::SocketAddr,
    pub(crate) portal_addr: std::net::SocketAddr,
    pub(crate) shares: [[u8; 32]; 3],
}

/// The node configuration YAML of a scenario (`docs/config-keys.md`, D-s4-l4node-2): program terms that the
/// reconciliation parameters come from are mirrored into `core`.
pub(crate) fn node_yaml(s: &NodeSettings<'_>) -> String {
    let t = &s.scenario.terms;
    let freshness = t.evidence_freshness_secs.unwrap_or(24 * 3600);
    let window = t.remittance_window_business_days.unwrap_or(5);
    let concentration = t.concentration_limit_bp.unwrap_or(2_500);
    let mut y = String::from("listen: 127.0.0.1:0\n");
    y.push_str(&format!(
        "core:\n  features: {{ dev_dealer: false, accept_simulated_enclave: true }}\n  evidence_freshness_secs: {freshness}\n  remittance_window_business_days: {window}\n  roll_forward_tolerance: {}\n  min_grade: {}\n  concentration_limit: {{ per_customer_bp: {concentration} }}\n",
        t.roll_forward_tolerance, t.min_grade
    ));
    y.push_str(&format!(
        "adapters_dir: {}\nnormalization_dir: {}\n",
        s.scratch.adapters().display(),
        s.scratch.normalization().display()
    ));
    y.push_str(&format!(
        "zktls:\n  trusted_roots_pem_file: {}\n  notary_key: {}\n  notary_addr: {}\n",
        s.roots_file.display(),
        s.notary_key_hex,
        s.notary_addr
    ));
    y.push_str("sources:\n");
    for adapter in [OPEN_ADAPTER, PAID_ADAPTER, NETWORK_ADAPTER] {
        y.push_str(&format!(
            "  - adapter: {adapter}\n    server_addr: {}\n    currency: USD\n    credentials_env: {CREDENTIALS_ENV}\n",
            s.portal_addr
        ));
    }
    y.push_str(&format!(
        "operators:\n  epoch: {}\n  shares:\n",
        s.scenario.key_epoch
    ));
    for (i, share) in s.shares.iter().enumerate() {
        y.push_str(&format!(
            "    - {{ index: {}, share: {} }}\n",
            i + 1,
            hex(share)
        ));
    }
    y.push_str("scheduler: { tick_millis: 0 }\n");
    y
}

/// Customer-side truth of one invoice: what the customer's portal would show right now.
#[derive(Debug, Clone)]
pub(crate) struct Truth {
    pub(crate) status: InvoiceStatus,
    pub(crate) approved: i128,
    pub(crate) paid: Option<i128>,
    pub(crate) paid_date: Option<Date>,
    pub(crate) credit: Option<(i128, Date)>,
    pub(crate) tls13: bool,
}

impl Truth {
    pub(crate) fn from_def(def: &InvoiceDef) -> Truth {
        Truth {
            status: InvoiceStatus::parse(&def.status).unwrap_or(InvoiceStatus::Unknown),
            approved: def.approved,
            paid: def.paid,
            paid_date: def.paid_date,
            credit: None,
            tls13: def.tls13,
        }
    }

    /// A customer event changes the truth from now on.
    pub(crate) fn apply(
        &mut self,
        event: CustomerEvent,
        amount: Option<i128>,
        date: Option<Date>,
        today: Option<Date>,
    ) {
        let when = date.or(today);
        match event {
            CustomerEvent::Approve => self.status = InvoiceStatus::Approved,
            CustomerEvent::Schedule => self.status = InvoiceStatus::Scheduled,
            CustomerEvent::Reject => self.status = InvoiceStatus::Rejected,
            CustomerEvent::Pay => {
                self.status = InvoiceStatus::Paid;
                self.paid = Some(amount.unwrap_or(self.approved));
                self.paid_date = when;
            }
            CustomerEvent::PartialPay => {
                self.status = InvoiceStatus::PartiallyPaid;
                self.paid = Some(amount.unwrap_or(0));
                self.paid_date = when;
            }
            CustomerEvent::Credit => {
                self.credit = when.map(|d| (amount.unwrap_or(0), d));
            }
        }
    }

    /// Whether the truth shows a credit note (modelled as a reduced approved amount, D-s4-l4wire-5).
    pub(crate) fn credited(&self) -> bool {
        self.credit.is_some()
    }

    /// What the portal shows at `at_secs` (`today` stands in for an unknown payment date). The mock portal has no
    /// credit and no payment fields (D-s4-l4wire-5): a credit shows as a smaller `amount`, a payment as the paid
    /// amount in `amount` and the payment date in `due_date`.
    pub(crate) fn page(
        &self,
        def: &InvoiceDef,
        at_secs: i64,
        today: Date,
    ) -> Result<Page, SourceError> {
        let paid_page = matches!(
            self.status,
            InvoiceStatus::Paid | InvoiceStatus::PartiallyPaid
        );
        let status = match self.status {
            InvoiceStatus::Approved => "approved",
            InvoiceStatus::Received => "pending",
            InvoiceStatus::Rejected => "rejected",
            InvoiceStatus::Paid => "paid",
            InvoiceStatus::PartiallyPaid => "partially_paid",
            _ => return Err(SourceError::UnmappedStatus),
        };
        let amount_minor = if paid_page {
            self.paid.unwrap_or(self.approved)
        } else {
            let credit = self.credit.map_or(0, |(amount, _)| amount);
            (self.approved - credit).max(0)
        };
        Ok(Page {
            reference: def.customer_ref.clone(),
            po: def.po_no.clone(),
            status: status.to_string(),
            amount_minor,
            paid_date: paid_page.then(|| self.paid_date.unwrap_or(today).to_iso()),
            at_secs,
            network: false,
        })
    }

    /// What the cXML network shows at `at_secs` (D-s4-l4cxml-10): the approved gross amount and the customer's
    /// approval or rejection. The network never reports Paid (D-47), so a paid or partially paid invoice still
    /// shows `approved`, and no payment fields exist.
    pub(crate) fn network_page(&self, def: &InvoiceDef, at_secs: i64) -> Result<Page, SourceError> {
        let status = match self.status {
            InvoiceStatus::Approved
            | InvoiceStatus::Scheduled
            | InvoiceStatus::Paid
            | InvoiceStatus::PartiallyPaid => "approved",
            InvoiceStatus::Rejected => "rejected",
            InvoiceStatus::Received => "pending",
            _ => return Err(SourceError::UnmappedStatus),
        };
        let credit = self.credit.map_or(0, |(amount, _)| amount);
        Ok(Page {
            reference: def.customer_ref.clone(),
            po: def.po_no.clone(),
            status: status.to_string(),
            amount_minor: (self.approved - credit).max(0),
            paid_date: None,
            at_secs,
            network: true,
        })
    }
}

/// Whether a proof made at `proved_secs` is older than `limit_secs` at `now_secs`.
pub(crate) fn needs_refresh(proved_secs: i64, now_secs: i64, limit_secs: u64) -> bool {
    now_secs - proved_secs > i64::try_from(limit_secs).unwrap_or(i64::MAX)
}

/// Whether an `ingest` of `invoice` from `source` is proved with a presentation: a portal ingest, and a cXML
/// ingest of an invoice whose route is the cXML network (D-s4-l4cxml-10). Any other cXML ingest stays
/// unproven (`Unverified`, grade B).
pub(crate) fn proven_source(scenario: &Scenario, invoice: &str, source: Source) -> bool {
    match source {
        Source::Portal => true,
        Source::Cxml => scenario
            .invoices
            .iter()
            .any(|d| d.handle == invoice && d.route == Route::Cxml && d.in_truth),
        _ => false,
    }
}

/// Every page the replay of `scenario` needs a recorded presentation for: one per portal `ingest` of an invoice
/// the customer knows, on a TLS 1.2 portal, at the entry's instant.
pub fn pages_of(scenario: &Scenario) -> Result<Vec<Page>, SourceError> {
    let limit = scenario.terms.evidence_freshness_secs.unwrap_or(24 * 3600);
    let mut truth: std::collections::BTreeMap<&str, Truth> = scenario
        .invoices
        .iter()
        .map(|d| (d.handle.as_str(), Truth::from_def(d)))
        .collect();
    let mut last: std::collections::BTreeMap<&str, i64> = std::collections::BTreeMap::new();
    let mut pages = Vec::new();
    let prove = |truth: &Truth, def: &InvoiceDef, at_secs: i64, pages: &mut Vec<Page>| {
        let today = Instant::from_millis(at_secs * 1000).date().ok()?;
        // An unmapped status has no presentation: the replay reports `source.unmapped_status`.
        let page = if def.route == Route::Cxml {
            truth.network_page(def, at_secs).ok()?
        } else {
            truth.page(def, at_secs, today).ok()?
        };
        pages.push(page);
        Some(())
    };
    for entry in &scenario.timeline {
        let at_secs = entry.at.millis() / 1000;
        match &entry.action {
            Action::CustomerEvent {
                invoice,
                event,
                amount,
                date,
            } => {
                if let Some(t) = truth.get_mut(invoice.as_str()) {
                    t.apply(*event, *amount, *date, entry.at.date().ok());
                }
            }
            Action::SetPortalTls { invoice, tls13 } => {
                if let Some(t) = truth.get_mut(invoice.as_str()) {
                    t.tls13 = *tls13;
                }
            }
            Action::Ingest { invoice, source } if proven_source(scenario, invoice, *source) => {
                let def = scenario.invoices.iter().find(|d| &d.handle == invoice);
                if let (Some(def), Some(t)) = (def, truth.get(invoice.as_str())) {
                    let reachable = def.route == Route::Cxml || !t.tls13;
                    if def.in_truth && reachable && prove(t, def, at_secs, &mut pages).is_some() {
                        last.insert(invoice.as_str(), at_secs);
                    }
                }
            }
            Action::ScheduleRun { end, .. } => {
                let closes = (i64::from(end.days()) + 1) * 86_400;
                if closes > at_secs {
                    for (handle, proved) in &last {
                        if !needs_refresh(*proved, closes, limit) {
                            continue;
                        }
                        let def = scenario.invoices.iter().find(|d| &d.handle == handle);
                        if let (Some(def), Some(t)) = (def, truth.get(handle)) {
                            let _ = prove(t, def, closes, &mut pages);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(pages)
}
