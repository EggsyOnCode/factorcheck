//! Scenario builders for the strategy tests: small inline scenarios with hand-computed expectations, and the
//! self-test scenario files of the harness.

use crate::report::{Detection, StrategyReport};
use crate::scenario::Scenario;
use sha2::{Digest, Sha256};

/// 2026-03-02T10:00:00Z in epoch milliseconds.
pub const MAR_2_10H_MS: i64 = 1_772_445_600_000;
pub const MINUTE_MS: i64 = 60_000;
pub const DAY_MS: i64 = 86_400_000;

/// The audit seed pinned by D-s6-l6a-3.
pub const AUDIT_SEED: &[u8] = b"factorcheck/baseline-a/audit/v1";

pub fn load_file(name: &str) -> Scenario {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/scenarios")
        .join(format!("{name}.yaml"));
    Scenario::load(&path).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// The golden scenario files s01 to s13 of the repository, sorted by name.
pub fn golden_files() -> Vec<std::path::PathBuf> {
    let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/scenarios");
    let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.extension().is_some_and(|x| x == "yaml")
                && p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    n.starts_with('s') && n[1..3].bytes().all(|b| b.is_ascii_digit())
                })
        })
        .collect();
    files.sort();
    files
}

pub fn load_golden(path: &std::path::Path) -> Scenario {
    Scenario::load(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

pub const SELF_TEST_FILES: [&str; 12] = [
    "st01-happy-path",
    "st02-double-sale",
    "st03-inflated-invoice",
    "st04-lifecycle",
    "st05-bad-money",
    "st06-clean-register-error",
    "w01-f4-divert",
    "w02-f3-dilute",
    "w03-f4-early-repayment",
    "w04-clean-run",
    "w05-equivocating-operator",
    "w06-enumeration-probe",
];

/// One invoice of a generated scenario.
#[derive(Clone)]
pub struct Inv {
    pub handle: String,
    pub reference: String,
    pub po: String,
    pub amount: i128,
}

/// `inv-<n>`, reference `INV-000<n>`, PO `PO-<n>`, 100000 minor units.
pub fn inv(n: u32) -> Inv {
    Inv {
        handle: format!("inv-{n}"),
        reference: format!("INV-{n:04}"),
        po: format!("PO-{n}"),
        amount: 100_000,
    }
}

pub fn inv_with(n: u32, reference: &str, po: &str) -> Inv {
    Inv {
        handle: format!("inv-{n}"),
        reference: reference.to_string(),
        po: po.to_string(),
        amount: 100_000,
    }
}

pub fn submit(at: &str, factor: &str, offer: &str, invoice: &str, face: i128, adv: i128) -> String {
    format!(
        "  - {{ at: \"{at}\", actor: {factor}, action: submit_offer, id: {offer}, args: {{ invoice: {invoice}, factor: {factor}, face_minor: \"{face}\", advance_minor: \"{adv}\" }} }}"
    )
}

pub fn register(at: &str, factor: &str, id: &str, offer: &str) -> String {
    format!(
        "  - {{ at: \"{at}\", actor: {factor}, action: register, id: {id}, args: {{ offer: {offer} }} }}"
    )
}

pub fn tick(at: &str) -> String {
    format!("  - {{ at: \"{at}\", actor: system, action: tick, args: {{}} }}")
}

pub fn customer_event(at: &str, invoice: &str, event: &str, amount: i128, date: &str) -> String {
    format!(
        "  - {{ at: \"{at}\", actor: retailer-a, action: customer_event, args: {{ invoice: {invoice}, event: {event}, amount_minor: \"{amount}\", date: \"{date}\" }} }}"
    )
}

pub fn receipt(at: &str, factor: &str, offer: &str, amount: i128, date: &str) -> String {
    format!(
        "  - {{ at: \"{at}\", actor: {factor}, action: record_receipt, args: {{ offer: {offer}, amount_minor: \"{amount}\", date: \"{date}\" }} }}"
    )
}

pub fn close(at: &str, factor: &str, offer: &str, reason: &str) -> String {
    format!(
        "  - {{ at: \"{at}\", actor: {factor}, action: close_purchase, args: {{ offer: {offer}, reason: {reason} }} }}"
    )
}

pub fn probe(at: &str, factor: &str, guesses: u64) -> String {
    format!(
        "  - {{ at: \"{at}\", actor: {factor}, action: probe, args: {{ factor: {factor}, guesses: {guesses} }} }}"
    )
}

/// Builds a scenario with factors `factor-a` and `factor-b`, one customer and the usual program terms.
pub fn build(id: &str, invoices: &[Inv], behaviors: &[String], timeline: &[String]) -> Scenario {
    let mut y = String::new();
    y.push_str(&format!(
        "schema_version: 1\nid: {id}\ntitle: strategy test\ndescription: strategy test\ncustomers:\n  - {{ handle: retailer-a, customer_id: E123456789, profile: \"retailer-a@3\" }}\nprogram:\n  key_epoch: 1\n  terms:\n    eligible_statuses: [approved, scheduled]\n    min_grade: A\n    advance_rate_bp: 8000\n    concentration_limit_bp: 10000\n    remittance_window_business_days: 5\n    evidence_freshness_secs: 86400\n    roll_forward_tolerance_minor: \"0\"\nfactors:\n  - {{ handle: factor-a, label: \"Factor A\" }}\n  - {{ handle: factor-b, label: \"Factor B\" }}\ninvoices:\n"
    ));
    if invoices.is_empty() {
        y.push_str("  []\n");
    }
    for (i, v) in invoices.iter().enumerate() {
        y.push_str(&format!(
            "  - handle: {}\n    customer: retailer-a\n    customer_ref: \"{}\"\n    po_no: \"{}\"\n    supplier_number: \"S-{}\"\n    original_minor: \"{}\"\n    approved_minor: \"{}\"\n    status: approved\n    route: portal\n    tls: \"1.2\"\n",
            v.handle, v.reference, v.po, i + 1, v.amount, v.amount
        ));
    }
    if behaviors.is_empty() {
        y.push_str("supplier_behavior: []\n");
    } else {
        y.push_str("supplier_behavior:\n");
        for b in behaviors {
            y.push_str(&format!("  - {b}\n"));
        }
    }
    y.push_str("timeline:\n");
    for t in timeline {
        y.push_str(t);
        y.push('\n');
    }
    Scenario::from_yaml(&y).unwrap_or_else(|e| panic!("scenario {id}: {e}\n{y}"))
}

/// Offer, register and optional later entries for a one-invoice scenario: offer 80000 against 100000 at 10:05,
/// registered at 10:10 on 2026-03-02.
pub fn one_invoice(id: &str, behaviors: &[String], later: &[String]) -> Scenario {
    one_invoice_with(id, behaviors, 100_000, 80_000, later)
}

/// Like `one_invoice` with the offered face and advance given.
pub fn one_invoice_with(
    id: &str,
    behaviors: &[String],
    face: i128,
    advance: i128,
    later: &[String],
) -> Scenario {
    let mut timeline = vec![
        submit(
            "2026-03-02T10:05:00Z",
            "factor-a",
            "offer-a",
            "inv-1",
            face,
            advance,
        ),
        register("2026-03-02T10:10:00Z", "factor-a", "reg-a", "offer-a"),
    ];
    timeline.extend(later.iter().cloned());
    build(id, &[inv(1)], behaviors, &timeline)
}

/// `n` invoices `inv-1..inv-n`, each offered to factor-a for 80000 and registered, one minute apart.
pub fn many_invoices(n: u32) -> Scenario {
    let invoices: Vec<Inv> = (1..=n).map(inv).collect();
    let mut timeline = Vec::new();
    for i in 1..=n {
        let at = format!("2026-03-02T11:{:02}:{:02}Z", i / 60, i % 60);
        timeline.push(submit(
            &at,
            "factor-a",
            &format!("offer-{i}"),
            &format!("inv-{i}"),
            100_000,
            80_000,
        ));
    }
    for i in 1..=n {
        let at = format!("2026-03-02T12:{:02}:{:02}Z", i / 60, i % 60);
        timeline.push(register(
            &at,
            "factor-a",
            &format!("reg-{i}"),
            &format!("offer-{i}"),
        ));
    }
    build(&format!("many-{n}"), &invoices, &[], &timeline)
}

/// The invoices the audit sample must contain: the first `k` handles ordered by SHA-256(seed || 0x00 || handle).
pub fn expected_sample(handles: &[String], k: usize) -> Vec<String> {
    let mut keyed: Vec<([u8; 32], String)> = handles
        .iter()
        .map(|h| {
            let mut hasher = Sha256::new();
            hasher.update(AUDIT_SEED);
            hasher.update([0u8]);
            hasher.update(h.as_bytes());
            (hasher.finalize().into(), h.clone())
        })
        .collect();
    keyed.sort();
    let mut out: Vec<String> = keyed.into_iter().take(k).map(|(_, h)| h).collect();
    out.sort();
    out
}

pub fn detection(fraud: &'static str, subject: &str, point: &'static str) -> Detection {
    Detection {
        fraud,
        subject: subject.to_string(),
        point,
    }
}

/// `[F1, F2, F3, F4]` as `(injected, detected)`.
pub fn counts(report: &StrategyReport) -> [(u64, u64); 4] {
    let mut out = [(0, 0); 4];
    for (slot, c) in out.iter_mut().zip(report.frauds.iter()) {
        *slot = (c.injected, c.detected);
    }
    out
}
