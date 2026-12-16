//! cXML source adapter (SRS 4.2; FR-SRC-03, FR-SRC-04; D-26, D-47).
//!
//! Maps `InvoiceDetailRequest` to an invoice fact and each `InvoiceStatus` of a `StatusUpdateRequest` to a
//! status fact. No business rules and no grading (FR-SRC-02, FR-SRC-10): the evidence draft is
//! `CustomerNetwork` / `Unverified`, the grade is computed by the domain. cXML does not reliably report Paid,
//! so `paid_status_reported` is false (FR-SRC-04, D-47).

mod fields;
mod network;
mod xml;

pub use network::{
    CxmlNetworkAdapter, CxmlNetworkConfig, CxmlNetworkRuntime, CxmlPresentationVerifier,
};

use factorcheck_domain::shared::{
    CustomerId, CustomerInvoiceRef, Date, EvidenceMethod, HexBytes, Instant, InvoiceStatus, Money,
    PoNumber, ProofRef, SourceId, SourceType,
};
use factorcheck_ports::error::SourceError;
use factorcheck_ports::source::{
    CanonicalFact, EvidenceDraft, FetchScope, InvoiceFact, SourceAdapter, SourceRecord, StatusFact,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use xml::Node;

/// Adapter configuration. `captured_at` is supplied by the caller; the adapter reads no clock (NFR-03).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CxmlConfig {
    /// Configured source identifier, copied into every `EvidenceDraft`.
    pub source_id: SourceId,
    /// Customer all documents of this source belong to.
    pub customer: CustomerId,
    /// Capture time stamped on every `EvidenceDraft`.
    pub captured_at: Instant,
}

/// cXML adapter over a set of cXML documents (raw bytes, each one a full `<cXML>` payload).
#[derive(Debug, Clone)]
pub struct CxmlAdapter {
    config: CxmlConfig,
    documents: Vec<Vec<u8>>,
}

impl CxmlAdapter {
    /// Builds the adapter; parsing happens in `fetch`.
    pub fn new(config: CxmlConfig, documents: Vec<Vec<u8>>) -> CxmlAdapter {
        CxmlAdapter { config, documents }
    }
}

/// A status before its PO number is joined from the invoice documents of the batch.
struct PendingStatus {
    invoice_ref: CustomerInvoiceRef,
    status: InvoiceStatus,
    paid_amount: Option<Money>,
    paid_date: Option<Date>,
}

enum Item {
    Invoice(InvoiceFact),
    Status(PendingStatus),
}

fn rejected(field: &str) -> SourceError {
    SourceError::RejectedField {
        field: field.to_string(),
    }
}

fn parse_invoice(req: &Node, customer: &CustomerId) -> Result<InvoiceFact, SourceError> {
    let header = fields::unique(req.kids("InvoiceDetailRequestHeader"))?;
    let id = header.attr("invoiceID").ok_or(SourceError::Malformed)?;
    let invoice_date = header.attr("invoiceDate").ok_or(SourceError::Malformed)?;

    let orders = req
        .kids("InvoiceDetailOrder")
        .flat_map(|o| o.kids("InvoiceDetailOrderInfo"))
        .flat_map(|o| o.kids("OrderReference"));
    let order = fields::one(orders, "po_no")?;
    let order_id = order.attr("orderID").ok_or(SourceError::Malformed)?;

    let summary = fields::unique(req.kids("InvoiceDetailSummary"))?;
    let gross = fields::one(summary.kids("GrossAmount"), "original_amount")?;
    let money = fields::one(gross.kids("Money"), "original_amount")?;

    Ok(InvoiceFact {
        customer: *customer,
        customer_invoice_ref: CustomerInvoiceRef::new(id)
            .map_err(|_| rejected("customer_invoice_ref"))?,
        po_no: PoNumber::new(order_id).map_err(|_| rejected("po_no"))?,
        original_amount: Some(fields::money(money, "original_amount")?),
        approved_amount: None,
        invoice_date: Some(fields::date(invoice_date, "invoice_date")?),
        due_date: None,
    })
}

fn map_status(kind: &str) -> Result<InvoiceStatus, SourceError> {
    match kind {
        "approved" => Ok(InvoiceStatus::Approved),
        "paid" => Ok(InvoiceStatus::Paid),
        "rejected" => Ok(InvoiceStatus::Rejected),
        _ => Err(SourceError::UnmappedStatus),
    }
}

fn parse_status(inv_status: &Node) -> Result<PendingStatus, SourceError> {
    let kind = inv_status.attr("type").ok_or(SourceError::Malformed)?;
    let id_info = fields::one(inv_status.kids("InvoiceIDInfo"), "customer_invoice_ref")?;
    let id = id_info.attr("invoiceID").ok_or(SourceError::Malformed)?;
    let status = map_status(kind)?;

    let mut paid_amount = None;
    let mut paid_date = None;
    if status == InvoiceStatus::Paid {
        if let Some(partial) = fields::at_most_one(inv_status.kids("PartialAmount"), "paid_amount")?
        {
            let money = fields::one(partial.kids("Money"), "paid_amount")?;
            paid_amount = Some(fields::money(money, "paid_amount")?);
        }
        if let Some(info) = fields::at_most_one(inv_status.kids("PaymentInformation"), "paid_date")?
        {
            let text = info.attr("paymentDate").ok_or(SourceError::Malformed)?;
            paid_date = Some(fields::date(text, "paid_date")?);
        }
    }
    Ok(PendingStatus {
        invoice_ref: CustomerInvoiceRef::new(id).map_err(|_| rejected("customer_invoice_ref"))?,
        status,
        paid_amount,
        paid_date,
    })
}

fn parse_document(bytes: &[u8], customer: &CustomerId) -> Result<Vec<Item>, SourceError> {
    let root = xml::parse(bytes)?;
    if root.name != "cXML" {
        return Err(SourceError::Malformed);
    }
    let request = fields::unique(root.kids("Request"))?;
    if request.children.is_empty() {
        return Err(SourceError::Malformed);
    }
    let mut items = Vec::new();
    for child in &request.children {
        match child.name.as_str() {
            "InvoiceDetailRequest" => items.push(Item::Invoice(parse_invoice(child, customer)?)),
            "StatusUpdateRequest" => {
                let mut statuses = child.kids("InvoiceStatus").peekable();
                if statuses.peek().is_none() {
                    return Err(SourceError::Malformed);
                }
                for st in statuses {
                    items.push(Item::Status(parse_status(st)?));
                }
            }
            _ => return Err(SourceError::Malformed),
        }
    }
    Ok(items)
}

impl CxmlAdapter {
    /// Joins the PO number by exact invoice id: none is `RejectedField{po_no}`, conflicting is
    /// `AmbiguousField{po_no}`.
    fn status_fact(
        &self,
        st: &PendingStatus,
        pos: &BTreeMap<&str, BTreeSet<&str>>,
    ) -> Result<StatusFact, SourceError> {
        let mut candidates = pos
            .get(st.invoice_ref.as_str())
            .into_iter()
            .flat_map(|set| set.iter());
        let po = candidates.next().ok_or_else(|| rejected("po_no"))?;
        if candidates.next().is_some() {
            return Err(SourceError::AmbiguousField {
                field: "po_no".to_string(),
            });
        }
        Ok(StatusFact {
            customer: self.config.customer,
            customer_invoice_ref: st.invoice_ref.clone(),
            po_no: PoNumber::new(po).map_err(|_| rejected("po_no"))?,
            status: st.status,
            paid_amount: st.paid_amount,
            paid_date: st.paid_date,
            remit_to_hash: None,
        })
    }
}

impl SourceAdapter for CxmlAdapter {
    fn fetch(&self, scope: &FetchScope) -> Result<Vec<SourceRecord>, SourceError> {
        if scope
            .customer
            .as_ref()
            .is_some_and(|c| *c != self.config.customer)
        {
            return Ok(Vec::new());
        }
        let parsed: Vec<(&[u8], Vec<Item>)> = self
            .documents
            .iter()
            .map(|d| Ok((d.as_slice(), parse_document(d, &self.config.customer)?)))
            .collect::<Result<_, SourceError>>()?;

        // PO numbers per raw invoice id, from the invoice documents of the whole batch.
        let mut pos: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        for item in parsed.iter().flat_map(|(_, items)| items) {
            if let Item::Invoice(inv) = item {
                pos.entry(inv.customer_invoice_ref.as_str())
                    .or_default()
                    .insert(inv.po_no.as_str());
            }
        }

        let mut records = Vec::new();
        for (raw, items) in &parsed {
            let digest: [u8; 32] = Sha256::digest(raw).into();
            for item in items {
                let fact = match item {
                    Item::Invoice(inv) => CanonicalFact::Invoice(inv.clone()),
                    Item::Status(st) => CanonicalFact::Status(self.status_fact(st, &pos)?),
                };
                if !in_scope(scope, &fact) {
                    continue;
                }
                records.push(SourceRecord {
                    fact,
                    evidence: EvidenceDraft {
                        source_id: self.config.source_id.clone(),
                        source_type: SourceType::CustomerNetwork,
                        method: EvidenceMethod::Unverified,
                        captured_at: self.config.captured_at,
                        proof_ref: ProofRef::from_bytes(digest),
                        paid_status_reported: false,
                    },
                    raw: HexBytes::new(raw.to_vec()),
                });
            }
        }
        Ok(records)
    }

    fn paid_status_reported(&self) -> bool {
        false
    }
}

/// `references` filters by raw invoice ref; empty means everything. `since` is ignored (documents carry no
/// change time the adapter trusts).
fn in_scope(scope: &FetchScope, fact: &CanonicalFact) -> bool {
    let invoice_ref = match fact {
        CanonicalFact::Invoice(i) => &i.customer_invoice_ref,
        CanonicalFact::Status(s) => &s.customer_invoice_ref,
        _ => return true,
    };
    scope.references.is_empty() || scope.references.contains(invoice_ref)
}
