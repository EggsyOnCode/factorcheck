//! Fixtures for the reconciliation tests. Convention: invoice `n` has invoice key `ikey(n)` and tag `tag(n)`;
//! customer `c` has `customer(c)`; factor `f` is participant `who(f)` and the supplier is `who(SUPPLIER)`.

use factorcheck_domain::reconciliation::{
    evaluate, AlertContent, CustomerSection, EvidenceItem, EvidenceVerification, FactorInput,
    InvoiceEntry, PseudonymSecret, PurchaseEntry, ReceiptEntry, ReconciliationError, RunOutput,
    RunParams, RunPeriod, SupplierInput, VerifiedEvidence, VerifiedStatus,
};
use factorcheck_domain::shared::{
    BasisPoints, CustomerId, CustomerKind, CustomerPseudonym, Date, EvidenceGrade, EvidenceMethod,
    FactorPseudonym, HexBytes, Instant, InvoiceKey, InvoiceStatus, KeyEpoch, Money, ParticipantId,
    ProgramId, PurchaseId, RatioBucket, RunId, SourceId, SourceType, Tag,
};
use std::cell::RefCell;
use std::collections::BTreeMap;

pub const SUPPLIER: u8 = 100;
pub const SECRET: [u8; 32] = [7; 32];

pub fn usd(minor: i128) -> Money {
    Money::usd(minor).expect("non-negative")
}

pub fn pid(n: u8) -> PurchaseId {
    PurchaseId::from_bytes([n; 16])
}

pub fn who(n: u8) -> ParticipantId {
    ParticipantId::from_bytes([n; 16])
}

pub fn run_id() -> RunId {
    RunId::from_bytes([1; 16])
}

pub fn program() -> ProgramId {
    ProgramId::from_bytes([2; 32])
}

pub fn date(year: i32, month: u8, day: u8) -> Date {
    Date::from_ymd(year, month, day).expect("valid date")
}

pub fn period() -> RunPeriod {
    RunPeriod {
        start: date(2026, 3, 1),
        end: date(2026, 3, 31),
    }
}

pub fn tag(n: u8) -> Tag {
    Tag::new([n; 32], KeyEpoch::new(1))
}

pub fn ikey(n: u8) -> InvoiceKey {
    InvoiceKey::from_bytes([n; 32])
}

pub fn customer(n: u8) -> CustomerId {
    CustomerId::new(CustomerKind::Ein, &format!("{n:09}")).expect("customer id")
}

pub fn pseudo(n: u8) -> CustomerPseudonym {
    CustomerPseudonym::derive(&SECRET, &customer(n))
}

pub fn params() -> RunParams {
    RunParams {
        min_grade: EvidenceGrade::A,
        remittance_window_business_days: 5,
        holidays: Vec::new(),
        roll_forward_tolerance: usd(0),
        bucket_bounds_bp: vec![500, 2000, 5000],
        concentration_limit: BasisPoints::new(10_000).expect("bp"),
    }
}

/// Bucket of the default bounds for a ratio in basis points (independent of `RatioBucket::classify`).
pub fn bucket_index(ratio_bp: u128) -> u8 {
    match ratio_bp {
        0..=500 => 0,
        501..=2000 => 1,
        2001..=5000 => 2,
        _ => 3,
    }
}

/// Asserts `bucket` is the default-bounds bucket `index`.
pub fn assert_bucket(bucket: &RatioBucket, index: u8) {
    assert_eq!(bucket.index(), index, "{bucket:?}");
    let upper = match index {
        0 => Some(500),
        1 => Some(2000),
        2 => Some(5000),
        _ => None,
    };
    assert_eq!(bucket.upper_inclusive_bp(), upper, "{bucket:?}");
}

/// Evidence item whose proof bytes the fake verifier maps to a grade: `A`, `B`, `C`, anything else fails.
pub fn evidence(proof: &[u8], paid_status_reported: bool) -> EvidenceItem {
    EvidenceItem {
        source_id: SourceId::new("portal").expect("source id"),
        source_type: SourceType::CustomerPortal,
        method: EvidenceMethod::ZkTlsPresentation,
        captured_at: Instant::from_millis(1_800_000_000_000),
        paid_status_reported,
        proof: HexBytes::new(proof.to_vec()),
    }
}

/// Fake in-enclave verifier (D-s4-l4enclavefacts-1): a proof registered in `proven` verifies to the registered
/// facts, every other proof fails. Records calls. `honest` builds one whose facts mirror the supplier's own
/// entries, so a test that is not about misstated facts keeps its old meaning.
#[derive(Default)]
pub struct FakeVerifier {
    pub calls: RefCell<Vec<Vec<u8>>>,
    pub proven: BTreeMap<Vec<u8>, VerifiedEvidence>,
}

impl FakeVerifier {
    /// A verifier that proves exactly `items` (proof bytes to facts).
    pub fn proving(items: Vec<(&[u8], VerifiedEvidence)>) -> FakeVerifier {
        FakeVerifier {
            calls: RefCell::new(Vec::new()),
            proven: items.into_iter().map(|(p, v)| (p.to_vec(), v)).collect(),
        }
    }
}

impl EvidenceVerification for FakeVerifier {
    fn verified_evidence(
        &self,
        item: &EvidenceItem,
    ) -> Result<VerifiedEvidence, ReconciliationError> {
        self.calls.borrow_mut().push(item.proof.as_slice().to_vec());
        self.proven
            .get(item.proof.as_slice())
            .copied()
            .ok_or(ReconciliationError::InvalidInput)
    }
}

/// An honest supplier input: every item with proof `A`, `B` or `C` gets its own proof bytes and the verifier
/// proves that grade together with the facts of the entry it backs (customer of the section, the entry's key,
/// approved amount, status, paid amount, paid date, the item's own capture time and payment reporting). Other
/// proofs stay as they are and fail verification.
pub fn honest(s: &SupplierInput) -> (FakeVerifier, SupplierInput) {
    let mut verifier = FakeVerifier::default();
    let mut s = s.clone();
    let mut n = 0u32;
    for section in &mut s.customers {
        for inv in &mut section.invoices {
            for item in &mut inv.evidence {
                let grade = match item.proof.as_slice() {
                    b"A" => EvidenceGrade::A,
                    b"B" => EvidenceGrade::B,
                    b"C" => EvidenceGrade::C,
                    _ => continue,
                };
                let proof = format!("{}|{n}", item.proof.as_slice()[0] as char).into_bytes();
                n += 1;
                verifier.proven.insert(
                    proof.clone(),
                    VerifiedEvidence {
                        grade,
                        captured_at: item.captured_at,
                        customer: section.customer,
                        invoice_key: inv.invoice_key,
                        paid_status_reported: item.paid_status_reported,
                        approved: inv.approved,
                        status: Some(VerifiedStatus {
                            status: inv.status,
                            paid: Some(inv.paid),
                            paid_date: inv.paid_date,
                        }),
                    },
                );
                item.proof = HexBytes::new(proof);
            }
        }
    }
    (verifier, s)
}

/// Invoice `n`, status Approved, grade A evidence that reports payment.
pub fn invoice(n: u8, approved: i128) -> InvoiceEntry {
    InvoiceEntry {
        invoice_key: ikey(n),
        status: InvoiceStatus::Approved,
        approved: Some(usd(approved)),
        paid: usd(0),
        paid_date: None,
        credited: usd(0),
        evidence: vec![evidence(b"A", true)],
    }
}

/// Invoice `n` customer-paid on `paid_date`.
pub fn paid_invoice(n: u8, approved: i128, paid: i128, paid_date: Date) -> InvoiceEntry {
    InvoiceEntry {
        status: if paid >= approved {
            InvoiceStatus::Paid
        } else {
            InvoiceStatus::PartiallyPaid
        },
        paid: usd(paid),
        paid_date: Some(paid_date),
        ..invoice(n, approved)
    }
}

pub fn with_status(mut inv: InvoiceEntry, status: InvoiceStatus) -> InvoiceEntry {
    inv.status = status;
    inv
}

pub fn with_credit(mut inv: InvoiceEntry, credited: i128) -> InvoiceEntry {
    inv.credited = usd(credited);
    inv
}

pub fn with_evidence(mut inv: InvoiceEntry, items: Vec<EvidenceItem>) -> InvoiceEntry {
    inv.evidence = items;
    inv
}

/// Opening 0 and the closing that makes I10 hold exactly for `invoices` (all counted).
pub fn balanced(c: u8, invoices: Vec<InvoiceEntry>) -> CustomerSection {
    let mut closing: i128 = 0;
    for inv in &invoices {
        closing += inv.approved.map_or(0, |m| m.minor()) - inv.paid.minor() - inv.credited.minor();
    }
    section(c, 0, closing, invoices)
}

pub fn section(
    c: u8,
    opening: i128,
    closing: i128,
    invoices: Vec<InvoiceEntry>,
) -> CustomerSection {
    CustomerSection {
        customer: customer(c),
        opening_receivable: usd(opening),
        closing_receivable: usd(closing),
        invoices,
    }
}

pub fn supplier(customers: Vec<CustomerSection>) -> SupplierInput {
    SupplierInput {
        run_id: run_id(),
        program_id: program(),
        participant: who(SUPPLIER),
        period: period(),
        pseudonym_secret: PseudonymSecret::from_bytes(SECRET),
        customers,
    }
}

pub fn receipt(date: Date, amount: i128) -> ReceiptEntry {
    ReceiptEntry {
        date,
        amount: usd(amount),
    }
}

/// Purchase `p` on invoice `n` (the tag of invoice `n`), face and outstanding as given.
pub fn purchase(p: u8, n: u8, face: i128, outstanding: i128) -> PurchaseEntry {
    PurchaseEntry {
        purchase_id: pid(p),
        tag: tag(n),
        face: usd(face),
        outstanding: usd(outstanding),
        receipts: Vec::new(),
    }
}

pub fn with_receipts(mut p: PurchaseEntry, receipts: Vec<ReceiptEntry>) -> PurchaseEntry {
    p.receipts = receipts;
    p
}

pub fn factor(f: u8, purchases: Vec<PurchaseEntry>) -> FactorInput {
    FactorInput {
        run_id: run_id(),
        program_id: program(),
        participant: who(f),
        factor: FactorPseudonym::from_bytes([f; 16]),
        purchases,
    }
}

/// Tag map for invoices `1..=count`.
pub fn tags(count: u8) -> BTreeMap<InvoiceKey, Tag> {
    (1..=count).map(|n| (ikey(n), tag(n))).collect()
}

pub fn run(
    p: &RunParams,
    count: u8,
    s: &SupplierInput,
    factors: &[FactorInput],
) -> Result<Vec<RunOutput>, ReconciliationError> {
    let (verifier, s) = honest(s);
    evaluate(&verifier, p, &tags(count), &s, factors, false)
}

/// `run` with the default parameters; panics on error.
pub fn run_ok(count: u8, s: &SupplierInput, factors: &[FactorInput]) -> Vec<RunOutput> {
    run(&params(), count, s, factors).expect("evaluate")
}

pub fn output_for(outputs: &[RunOutput], participant: u8) -> &RunOutput {
    outputs
        .iter()
        .find(|o| o.recipient == who(participant))
        .unwrap_or_else(|| panic!("no output for participant {participant}"))
}

pub fn alerts_of(outputs: &[RunOutput], participant: u8) -> &[AlertContent] {
    &output_for(outputs, participant).alerts
}

/// The only alert of `participant`'s output; panics when there is not exactly one.
pub fn single_alert(outputs: &[RunOutput], participant: u8) -> &AlertContent {
    let alerts = alerts_of(outputs, participant);
    assert_eq!(alerts.len(), 1, "participant {participant}: {alerts:?}");
    &alerts[0]
}

pub fn assert_no_alerts(outputs: &[RunOutput]) {
    for out in outputs {
        assert!(
            out.alerts.is_empty(),
            "{:?}: {:?}",
            out.recipient,
            out.alerts
        );
    }
}
