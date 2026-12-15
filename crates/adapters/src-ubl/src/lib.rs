//! UBL 2.1 and Peppol source adapter (SRS 4.2; FR-SRC-05; D-26, D-47).
//!
//! Maps UBL `Invoice` to an invoice fact, `CreditNote` to a credit fact and each `DocumentResponse` of a Peppol
//! `ApplicationResponse` to a status fact (status table D-26). Namespace-aware: prefixes are free, elements in
//! another namespace are not matched. No business rules and no grading (FR-SRC-02, FR-SRC-10): the evidence
//! draft is `CustomerNetwork` / `Unverified`. The Peppol route reports payment (`PD`), so
//! `paid_status_reported` is true (D-47).

mod fields;
mod xml;

use factorcheck_domain::shared::{
    CustomerId, CustomerInvoiceRef, EvidenceMethod, HexBytes, Instant, InvoiceStatus, Money,
    PoNumber, ProofRef, SourceId, SourceType,
};
use factorcheck_ports::error::SourceError;
use factorcheck_ports::source::{
    CanonicalFact, CreditFact, EvidenceDraft, FetchScope, InvoiceFact, SourceAdapter, SourceRecord,
    StatusFact,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use xml::Node;

const NS_INVOICE: &str = "urn:oasis:names:specification:ubl:schema:xsd:Invoice-2";
const NS_CREDIT: &str = "urn:oasis:names:specification:ubl:schema:xsd:CreditNote-2";
const NS_RESPONSE: &str = "urn:oasis:names:specification:ubl:schema:xsd:ApplicationResponse-2";
const CAC: &str = "urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2";
const CBC: &str = "urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2";

/// Adapter configuration. `captured_at` is supplied by the caller; the adapter reads no clock (NFR-03).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UblConfig {
    /// Configured source identifier, copied into every `EvidenceDraft`.
    pub source_id: SourceId,
    /// Customer all documents of this source belong to.
    pub customer: CustomerId,
    /// Capture time stamped on every `EvidenceDraft`.
    pub captured_at: Instant,
}

/// UBL adapter over a set of UBL documents (raw bytes: Invoice, CreditNote or ApplicationResponse).
#[derive(Debug, Clone)]
pub struct UblAdapter {
    config: UblConfig,
    documents: Vec<Vec<u8>>,
}

impl UblAdapter {
    /// Builds the adapter; parsing happens in `fetch`.
    pub fn new(config: UblConfig, documents: Vec<Vec<u8>>) -> UblAdapter {
        UblAdapter { config, documents }
    }
}

/// A status before its PO number is joined from the invoice documents of the batch.
struct PendingStatus {
    invoice_ref: CustomerInvoiceRef,
    status: InvoiceStatus,
}

enum Item {
    Invoice(InvoiceFact),
    Credit(CreditFact),
    Status(PendingStatus),
}

fn rejected(field: &str) -> SourceError {
    SourceError::RejectedField {
        field: field.to_string(),
    }
}

/// PO number of `OrderReference/ID`; exactly one across the document.
fn order_po(root: &Node) -> Result<PoNumber, SourceError> {
    let ids = root
        .kids(CAC, "OrderReference")
        .flat_map(|o| o.kids(CBC, "ID"));
    let id = fields::one(ids, "po_no")?;
    PoNumber::new(&id.text).map_err(|_| rejected("po_no"))
}

/// Text of the header `cbc:<name>` that must occur exactly once.
fn header_text<'a>(root: &'a Node, name: &'a str, field: &str) -> Result<&'a str, SourceError> {
    Ok(&fields::one(root.kids(CBC, name), field)?.text)
}

/// `LegalMonetaryTotal/PayableAmount`, exactly one.
fn payable(root: &Node, field: &str) -> Result<Money, SourceError> {
    let total = fields::one(root.kids(CAC, "LegalMonetaryTotal"), field)?;
    fields::money(fields::one(total.kids(CBC, "PayableAmount"), field)?, field)
}

fn parse_invoice(root: &Node, customer: &CustomerId) -> Result<InvoiceFact, SourceError> {
    let id = header_text(root, "ID", "customer_invoice_ref")?;
    let po_no = order_po(root)?;
    let original_amount = payable(root, "original_amount")?;
    let issue = header_text(root, "IssueDate", "invoice_date")?;
    let due = fields::at_most_one(root.kids(CBC, "DueDate"), "due_date")?;
    Ok(InvoiceFact {
        customer: customer.clone(),
        customer_invoice_ref: CustomerInvoiceRef::new(id)
            .map_err(|_| rejected("customer_invoice_ref"))?,
        po_no,
        original_amount: Some(original_amount),
        approved_amount: None,
        invoice_date: Some(fields::date(issue, "invoice_date")?),
        due_date: match due {
            Some(d) => Some(fields::date(&d.text, "due_date")?),
            None => None,
        },
    })
}

fn parse_credit(root: &Node, customer: &CustomerId) -> Result<CreditFact, SourceError> {
    let refs = root
        .kids(CAC, "BillingReference")
        .flat_map(|b| b.kids(CAC, "InvoiceDocumentReference"))
        .flat_map(|r| r.kids(CBC, "ID"));
    let invoice_id = fields::one(refs, "customer_invoice_ref")?;
    let po_no = order_po(root)?;
    let amount = payable(root, "amount")?;
    let issue = header_text(root, "IssueDate", "credit_date")?;
    Ok(CreditFact {
        customer: customer.clone(),
        customer_invoice_ref: CustomerInvoiceRef::new(&invoice_id.text)
            .map_err(|_| rejected("customer_invoice_ref"))?,
        po_no,
        amount,
        credit_date: fields::date(issue, "credit_date")?,
    })
}

/// Peppol Invoice Response status table (D-26); exact-case codes.
fn map_code(code: &str) -> Result<InvoiceStatus, SourceError> {
    match code {
        "AB" | "IP" | "UQ" | "CA" => Ok(InvoiceStatus::Received),
        "RE" => Ok(InvoiceStatus::Rejected),
        "AP" => Ok(InvoiceStatus::Approved),
        "PD" => Ok(InvoiceStatus::Paid),
        _ => Err(SourceError::UnknownPeppolCode),
    }
}

fn parse_response(root: &Node) -> Result<Vec<PendingStatus>, SourceError> {
    let mut responses = root.kids(CAC, "DocumentResponse").peekable();
    if responses.peek().is_none() {
        return Err(SourceError::Malformed);
    }
    let mut out = Vec::new();
    for resp in responses {
        let codes = resp
            .kids(CAC, "Response")
            .flat_map(|r| r.kids(CBC, "ResponseCode"));
        let code = fields::one(codes, "response_code")?;
        let reference = fields::one(resp.kids(CAC, "DocumentReference"), "customer_invoice_ref")?;
        let id = fields::one(reference.kids(CBC, "ID"), "customer_invoice_ref")?;
        out.push(PendingStatus {
            invoice_ref: CustomerInvoiceRef::new(&id.text)
                .map_err(|_| rejected("customer_invoice_ref"))?,
            status: map_code(&code.text)?,
        });
    }
    Ok(out)
}

fn parse_document(bytes: &[u8], customer: &CustomerId) -> Result<Vec<Item>, SourceError> {
    let root = xml::parse(bytes)?;
    match (root.ns.as_str(), root.name.as_str()) {
        (NS_INVOICE, "Invoice") => Ok(vec![Item::Invoice(parse_invoice(&root, customer)?)]),
        (NS_CREDIT, "CreditNote") => Ok(vec![Item::Credit(parse_credit(&root, customer)?)]),
        (NS_RESPONSE, "ApplicationResponse") => Ok(parse_response(&root)?
            .into_iter()
            .map(Item::Status)
            .collect()),
        _ => Err(SourceError::Malformed),
    }
}

impl SourceAdapter for UblAdapter {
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
                    Item::Credit(credit) => CanonicalFact::Credit(credit.clone()),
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
                        paid_status_reported: true,
                    },
                    raw: HexBytes::new(raw.to_vec()),
                });
            }
        }
        Ok(records)
    }

    fn paid_status_reported(&self) -> bool {
        true
    }
}

impl UblAdapter {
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
            customer: self.config.customer.clone(),
            customer_invoice_ref: st.invoice_ref.clone(),
            po_no: PoNumber::new(po).map_err(|_| rejected("po_no"))?,
            status: st.status,
            paid_amount: None,
            paid_date: None,
            remit_to_hash: None,
        })
    }
}

/// `references` filters by raw invoice ref; empty means everything. `since` is ignored (documents carry no
/// change time the adapter trusts).
fn in_scope(scope: &FetchScope, fact: &CanonicalFact) -> bool {
    let invoice_ref = match fact {
        CanonicalFact::Invoice(i) => &i.customer_invoice_ref,
        CanonicalFact::Status(s) => &s.customer_invoice_ref,
        CanonicalFact::Credit(c) => &c.customer_invoice_ref,
        _ => return true,
    };
    scope.references.is_empty() || scope.references.contains(invoice_ref)
}
