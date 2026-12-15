//! Lane l4facts over HTTP with a real zkTLS proof (FR-ZK-03, FR-ZK-05, FR-SRC-01, FR-SRC-02, FR-INV-01,
//! FR-FIN-03, I1, I2): the facts of an invoice come from the verified proof, never from the request.
//!
//! The attacker is a supplier with a genuine presentation of the mock portal (real notary, real TLS 1.2
//! session, real `PresentationVerifier` in the node) who changes only the submitted `SourceRecord`s: the claimed
//! fact, the claimed capture time, the claimed method and source type, or the bytes behind a claimed zkTLS
//! presentation. Each attack is observed through the routes of `docs/api.md` only: ingest, verify, the evidence
//! view and the offer. The tests hold for either arrangement of the fix (verification at ingest, or facts
//! applied at verify): they look at the outcome of the whole sequence, never at an intermediate step the design
//! leaves open, except that a differing submitted fact is refused with `verify.fields_mismatch` (existing code,
//! HTTP 422) at ingest or at verify. Every attack has a positive control (the same sequence with the truthful
//! record is accepted), so a node that refuses everything cannot pass.

use crate::common::*;
use factorcheck_domain::receivables::derive_invoice_key;
use factorcheck_domain::shared::{
    Currency, CustomerId, CustomerInvoiceRef, CustomerKind, EvidenceMethod, FreshnessLimit,
    HexBytes, Instant, InvoiceKey, InvoiceStatus, PoNumber, ProofRef, SourceType,
};
use factorcheck_ports::{CanonicalFact, Clock, SourceAdapter, SourceRecord};
use factorcheck_src_portal::{PortalAdapter, PortalRuntime};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

const TWO_DAYS_MS: i64 = 2 * 86_400_000;
/// USD 9,271.25, the amount of fraud F1 in SRS section 8.
const CLAIMED_MINOR: i128 = 927_125;

struct Wall;
impl Clock for Wall {
    fn now(&self) -> Instant {
        Instant::from_millis(wall_ms())
    }
}

/// Real zkTLS evidence of another invoice of the mock portal (one MPC session per reference and test binary),
/// made like `evidence_records()` with the shipped adapter, notary and CA.
fn records_for(reference: &str) -> Vec<SourceRecord> {
    static CACHE: OnceLock<Mutex<BTreeMap<String, Vec<SourceRecord>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(BTreeMap::new()));
    let mut guard = cache.lock().expect("cache");
    if let Some(found) = guard.get(reference) {
        return found.clone();
    }
    let e = env();
    let config = portal_config();
    let customer = config
        .resolve_customer(&repo_root().join("config/normalization"))
        .expect("customer");
    let runtime = PortalRuntime {
        customer,
        currency: Currency::Usd,
        server_addr: e.portal_addr,
        credentials: vec![
            (
                "Authorization".to_string(),
                format!("Bearer {PORTAL_TOKEN}"),
            ),
            (
                "Cookie".to_string(),
                format!("session={PORTAL_TOKEN}; tracker={PORTAL_TRACKER}"),
            ),
        ],
        freshness: FreshnessLimit::from_secs(86_400).expect("freshness"),
        notary_addr: e.notary_addr,
        notary_key: e.notary_key,
        trusted_root_pem: e.ca_pem.clone(),
    };
    let adapter = PortalAdapter::new(config, runtime, Box::new(Wall));
    let mut scope = scope();
    scope.references = vec![CustomerInvoiceRef::new(reference).expect("ref")];
    let fetched = adapter.fetch(&scope).expect("fetch");
    guard.insert(reference.to_string(), fetched.clone());
    fetched
}

fn key_of(reference: &str, po: &str) -> InvoiceKey {
    let profiles =
        factorcheck_normalization_yaml::load_dir(&repo_root().join("config/normalization"))
            .expect("profiles");
    let profile = profiles
        .iter()
        .find(|p| *p.customer() == evidence_customer())
        .expect("profile");
    derive_invoice_key(
        profile.customer(),
        &profile
            .normalize_po(&PoNumber::new(po).expect("po"))
            .expect("po"),
        &profile
            .normalize_ref(&CustomerInvoiceRef::new(reference).expect("ref"))
            .expect("ref"),
    )
}

fn world() -> Fixture {
    let mut fx = Fixture::try_start(&Opts::new()).expect("node starts");
    fx.bootstrap();
    fx
}

/// What one attacker request sequence did: the ingest, then a verify of every id it returned.
struct Attempt {
    ingest: Resp,
    ids: Vec<String>,
    verifies: Vec<Resp>,
}

impl Attempt {
    /// `(status, code)` of the first refused step, if any. A verify that answers a stored `rejected` state counts
    /// as refused, with the code `state.rejected`.
    fn rejection(&self) -> Option<(u16, String)> {
        if self.ingest.status != 201 {
            return Some((self.ingest.status, self.ingest.code()));
        }
        for v in &self.verifies {
            if v.status != 200 {
                return Some((v.status, v.code()));
            }
            if v.json()["state"] != "verified" {
                return Some((v.status, "state.rejected".to_string()));
            }
        }
        None
    }

    /// Ids to offer with: the returned ones, or an unknown id when the ingest was refused.
    fn offer_ids(&self) -> Vec<String> {
        if self.ids.is_empty() {
            vec![hex(&[0x77; 16])]
        } else {
            self.ids.clone()
        }
    }
}

fn ingest(fx: &Fixture, records: &[SourceRecord]) -> Resp {
    fx.post(
        &fx.supplier,
        &format!("/v1/programs/{}/evidence", fx.program),
        &json!({ "records": records }),
        &fx.key("attack-ingest"),
    )
}

fn verify(fx: &Fixture, id: &str) -> Resp {
    fx.post(
        &fx.supplier,
        &format!("/v1/evidence/{id}/verify"),
        &json!({}),
        &fx.key("attack-verify"),
    )
}

fn attempt(fx: &Fixture, records: &[SourceRecord]) -> Attempt {
    let ingest = ingest(fx, records);
    let mut ids: Vec<String> = Vec::new();
    if ingest.status == 201 {
        for v in ingest.json()["evidence_ids"].as_array().expect("ids") {
            let id = v.as_str().expect("hex").to_string();
            if !ids.contains(&id) {
                ids.push(id);
            }
        }
    }
    let verifies = ids.iter().map(|id| verify(fx, id)).collect();
    Attempt {
        ingest,
        ids,
        verifies,
    }
}

fn offer(fx: &Fixture, key: &InvoiceKey, face: i128, ids: &[String]) -> Resp {
    fx.post(
        &fx.supplier,
        &format!("/v1/programs/{}/offers", fx.program),
        &json!({
            "factor": fx.f1.id,
            "invoice_key": key,
            "face": usd(face),
            "requested_advance": usd(face * 8 / 10),
            "evidence_ids": ids,
        }),
        &fx.key("attack-offer"),
    )
}

fn assert_never_accepted(r: &Resp, what: &str) {
    assert_ne!(
        r.status,
        201,
        "{what}: the offer was accepted: {}",
        r.text()
    );
}

fn invoice_fact(r: &mut SourceRecord) -> Option<&mut factorcheck_ports::InvoiceFact> {
    match &mut r.fact {
        CanonicalFact::Invoice(f) => Some(f),
        _ => None,
    }
}

fn status_fact(r: &mut SourceRecord) -> Option<&mut factorcheck_ports::StatusFact> {
    match &mut r.fact {
        CanonicalFact::Status(f) => Some(f),
        _ => None,
    }
}

fn genuine() -> Vec<SourceRecord> {
    evidence_records().clone()
}

fn garbage_claiming_zktls(like: &SourceRecord, raw: &[u8]) -> SourceRecord {
    let mut r = like.clone();
    let digest: [u8; 32] = Sha256::digest(raw).into();
    r.raw = HexBytes::new(raw.to_vec());
    r.evidence.proof_ref = ProofRef::from_bytes(digest);
    r.evidence.method = EvidenceMethod::ZkTlsPresentation;
    r.evidence.source_type = SourceType::CustomerPortal;
    r
}

// ---------------------------------------------------------------------------------------------------------
// (d) the honest flow, and the controls of every attack

#[test]
fn fr_zk_03_node_honest_flow_over_a_real_proof_reaches_an_active_purchase() {
    // Ingest, offer (the offer verifies the evidence itself), register through the operators: active.
    let fx = world();
    let purchase = fx.offered(&fx.f1);
    assert_eq!(fx.purchase_state(&fx.f1, &purchase), "verified");
    let registered = fx.register_through_operators(&fx.f1, &purchase);
    assert_eq!(registered.status, 201, "{}", registered.text());
    assert_eq!(fx.purchase_state(&fx.f1, &purchase), "active");
}

#[test]
fn fr_zk_03_node_honest_flow_with_an_explicit_verify_first_reaches_an_active_purchase() {
    let fx = world();
    let a = attempt(&fx, &genuine());
    assert_eq!(a.rejection(), None, "{} {:?}", a.ingest.text(), a.verifies);
    let r = offer(&fx, &invoice_key(), APPROVED_MINOR, &a.ids);
    assert_eq!(r.status, 201, "{}", r.text());
    let purchase = r.json()["purchase_id"].as_str().expect("id").to_string();
    let registered = fx.register_through_operators(&fx.f1, &purchase);
    assert_eq!(registered.status, 201, "{}", registered.text());
    assert_eq!(fx.purchase_state(&fx.f1, &purchase), "active");
}

#[test]
fn fr_src_01_node_verified_evidence_carries_the_session_time_and_grade_a_of_the_proof() {
    let fx = world();
    let a = attempt(&fx, &genuine());
    assert_eq!(a.rejection(), None);
    for id in &a.ids {
        let view = fx.get(&fx.supplier, &format!("/v1/evidence/{id}"));
        assert_eq!(view.status, 200, "{}", view.text());
        let j = view.json();
        assert_eq!(j["state"], "verified");
        assert_eq!(j["grade"], "A");
        assert_eq!(
            j["captured_at"],
            json!(genuine()[0].evidence.captured_at),
            "the capture time is the session time of the presentation"
        );
    }
}

#[test]
fn fr_fin_03_node_an_offer_one_cent_above_the_proven_approved_amount_is_an_amount_mismatch() {
    let fx = world();
    let a = attempt(&fx, &genuine());
    assert_eq!(a.rejection(), None);
    let r = offer(&fx, &invoice_key(), APPROVED_MINOR + 1, &a.ids);
    assert_eq!(r.status, 422, "{}", r.text());
    assert_eq!(r.code(), "financing.amount_mismatch");
}

// ---------------------------------------------------------------------------------------------------------
// (a) a genuine proof of one approved amount with a claimed higher one

#[test]
fn fr_fin_03_node_attack_a_claimed_approved_amount_above_the_proof_is_never_financed() {
    // SRS section 8 F1 over HTTP: the real presentation proves USD 1,250.50; the request claims USD 9,271.25.
    let fx = world();
    let mut records = genuine();
    for r in &mut records {
        if let Some(f) = invoice_fact(r) {
            f.approved_amount = Some(usd(CLAIMED_MINOR));
            f.original_amount = Some(usd(CLAIMED_MINOR));
        }
    }
    let a = attempt(&fx, &records);
    assert_eq!(
        a.rejection(),
        Some((422, "verify.fields_mismatch".to_string())),
        "a claimed fact that differs from the proven one is refused, not corrected"
    );
    let r = offer(&fx, &invoice_key(), CLAIMED_MINOR, &a.offer_ids());
    assert_never_accepted(&r, "9,271.25 over a proof of 1,250.50");
}

#[test]
fn fr_zk_03_node_attack_each_falsified_fact_field_is_refused_as_fields_mismatch() {
    type Lie = (&'static str, fn(&mut SourceRecord));
    let lies: [Lie; 8] = [
        ("approved amount", |r| {
            if let Some(f) = invoice_fact(r) {
                f.approved_amount = Some(usd(CLAIMED_MINOR));
            }
        }),
        ("original amount", |r| {
            if let Some(f) = invoice_fact(r) {
                f.original_amount = Some(usd(CLAIMED_MINOR));
            }
        }),
        ("due date", |r| {
            if let Some(f) = invoice_fact(r) {
                f.due_date =
                    Some(factorcheck_domain::shared::Date::from_ymd(2031, 1, 1).expect("date"));
            }
        }),
        ("invoice date", |r| {
            if let Some(f) = invoice_fact(r) {
                f.invoice_date =
                    Some(factorcheck_domain::shared::Date::from_ymd(2031, 1, 1).expect("date"));
            }
        }),
        ("status", |r| {
            if let Some(f) = status_fact(r) {
                f.status = InvoiceStatus::Scheduled;
            }
        }),
        ("paid amount", |r| {
            if let Some(f) = status_fact(r) {
                f.paid_amount = Some(usd(1));
            }
        }),
        ("reference", |r| {
            let reference = CustomerInvoiceRef::new("INV-9999").expect("ref");
            if let Some(f) = invoice_fact(r) {
                f.customer_invoice_ref = reference.clone();
            }
            if let Some(f) = status_fact(r) {
                f.customer_invoice_ref = reference;
            }
        }),
        ("purchase order", |r| {
            let po = PoNumber::new("PO-9999").expect("po");
            if let Some(f) = invoice_fact(r) {
                f.po_no = po.clone();
            }
            if let Some(f) = status_fact(r) {
                f.po_no = po;
            }
        }),
    ];
    for (name, lie) in lies {
        let fx = world();
        let mut records = genuine();
        let before = records.clone();
        for r in &mut records {
            lie(r);
        }
        assert_ne!(
            records, before,
            "the lie `{name}` must change the record set"
        );
        let a = attempt(&fx, &records);
        assert_eq!(
            a.rejection(),
            Some((422, "verify.fields_mismatch".to_string())),
            "{name}: {} {:?}",
            a.ingest.text(),
            a.verifies.iter().map(Resp::text).collect::<Vec<_>>()
        );
        for key in [
            invoice_key(),
            key_of("INV-9999", INVOICE_PO),
            key_of(INVOICE_REF, "PO-9999"),
        ] {
            let r = offer(&fx, &key, APPROVED_MINOR, &a.offer_ids());
            assert_never_accepted(&r, name);
        }
    }
}

// ---------------------------------------------------------------------------------------------------------
// (b) a claimed status, reference or customer, and a claimed capture time

#[test]
fn fr_fin_03_node_attack_a_proof_of_a_paid_invoice_claimed_as_approved_is_never_financed() {
    // INV-1002 is Paid at the portal (USD 980.00). The supplier files its real presentation claiming Approved.
    let fx = world();
    let paid = records_for("INV-1002");
    let mut claimed = paid.clone();
    for r in &mut claimed {
        if let Some(f) = status_fact(r) {
            f.status = InvoiceStatus::Approved;
            f.paid_amount = None;
            f.paid_date = None;
        }
    }
    assert_ne!(claimed, paid, "the claim must differ from the proof");
    let key = key_of("INV-1002", "PO-78");
    let a = attempt(&fx, &claimed);
    assert_eq!(
        a.rejection(),
        Some((422, "verify.fields_mismatch".to_string())),
        "{} {:?}",
        a.ingest.text(),
        a.verifies
    );
    let r = offer(&fx, &key, 98_000, &a.offer_ids());
    assert_never_accepted(&r, "a paid invoice claimed as approved");
}

#[test]
fn fr_zk_03_node_attack_a_claimed_reference_opens_no_invoice_under_the_claimed_key() {
    // The proof is of INV-1001; the request claims INV-5000 so that the invoice appears under another key.
    let fx = world();
    let mut records = genuine();
    for r in &mut records {
        let reference = CustomerInvoiceRef::new("INV-5000").expect("ref");
        if let Some(f) = invoice_fact(r) {
            f.customer_invoice_ref = reference.clone();
        }
        if let Some(f) = status_fact(r) {
            f.customer_invoice_ref = reference;
        }
    }
    let a = attempt(&fx, &records);
    assert_eq!(
        a.rejection(),
        Some((422, "verify.fields_mismatch".to_string()))
    );
    let r = offer(
        &fx,
        &key_of("INV-5000", INVOICE_PO),
        APPROVED_MINOR,
        &a.offer_ids(),
    );
    assert_never_accepted(&r, "an invoice under a key the proof does not carry");
}

#[test]
fn fr_zk_03_node_attack_a_claimed_customer_opens_no_invoice_under_the_claimed_customer() {
    // Holds on today's code only because no profile is shipped for the claimed customer; with the fix the
    // mismatch itself refuses it. Either way no offer for a key derived with the claimed customer can pass.
    let fx = world();
    let other = CustomerId::new(CustomerKind::Ein, "987654321").expect("customer");
    let mut records = genuine();
    for r in &mut records {
        if let Some(f) = invoice_fact(r) {
            f.customer = other;
        }
        if let Some(f) = status_fact(r) {
            f.customer = other;
        }
    }
    let a = attempt(&fx, &records);
    assert!(a.rejection().is_some(), "{}", a.ingest.text());
    let claimed_key = derive_invoice_key(
        &other,
        &factorcheck_normalization_yaml::load_dir(&repo_root().join("config/normalization"))
            .expect("profiles")[0]
            .normalize_po(&PoNumber::new(INVOICE_PO).expect("po"))
            .expect("po"),
        &factorcheck_normalization_yaml::load_dir(&repo_root().join("config/normalization"))
            .expect("profiles")[0]
            .normalize_ref(&CustomerInvoiceRef::new(INVOICE_REF).expect("ref"))
            .expect("ref"),
    );
    for key in [claimed_key, invoice_key()] {
        let r = offer(&fx, &key, APPROVED_MINOR, &a.offer_ids());
        assert_never_accepted(&r, "an invoice of the claimed customer");
    }
}

#[test]
fn fr_src_01_node_attack_a_claimed_capture_time_newer_than_the_session_never_becomes_the_stored_one(
) {
    // The presentation's session is the one in the genuine drafts. The request claims a capture time three days
    // later. If the evidence is accepted at all its stored capture time is the session's, so two days later it
    // is stale; it must not stay verified on the strength of the claim.
    let fx = world();
    let session = genuine()[0].evidence.captured_at;
    let mut records = genuine();
    for r in &mut records {
        r.evidence.captured_at = Instant::from_millis(fx.clock.millis() + 3 * 86_400_000);
    }
    let a = attempt(&fx, &records);
    for id in &a.ids {
        let view = fx.get(&fx.supplier, &format!("/v1/evidence/{id}"));
        assert_eq!(view.status, 200, "{}", view.text());
        if view.json()["state"] == "verified" {
            assert_eq!(
                view.json()["captured_at"],
                json!(session),
                "verified evidence carries the session time read from the proof"
            );
        }
    }
    fx.clock.advance(TWO_DAYS_MS);
    for id in &a.ids {
        let view = fx.get(&fx.supplier, &format!("/v1/evidence/{id}"));
        assert_ne!(
            view.json()["state"],
            "verified",
            "two days after the session the evidence must not still count as fresh: {}",
            view.text()
        );
    }
    let r = offer(&fx, &invoice_key(), APPROVED_MINOR, &a.offer_ids());
    assert_never_accepted(&r, "offer on evidence whose real session is two days old");
}

#[test]
fn fr_zk_03_node_attack_replay_of_an_old_proof_with_a_claimed_fresh_capture_time_is_never_financed()
{
    // The presentation is two days old at the node (older than the 24 hour limit); the request claims it was
    // captured now. The proof's own session time decides.
    let fx = world();
    let mut records = genuine();
    fx.clock.advance(TWO_DAYS_MS);
    for r in &mut records {
        r.evidence.captured_at = Instant::from_millis(fx.clock.millis());
    }
    let a = attempt(&fx, &records);
    assert!(a.rejection().is_some(), "{}", a.ingest.text());
    let r = offer(&fx, &invoice_key(), APPROVED_MINOR, &a.offer_ids());
    assert_never_accepted(&r, "replay of a stale presentation");
}

// ---------------------------------------------------------------------------------------------------------
// (c) a garbage or foreign proof claiming a zkTLS presentation

#[test]
fn fr_zk_03_node_attack_garbage_claiming_zktls_never_changes_a_verified_invoice_even_unverified() {
    // The honest proof is verified and its invoice opened. Then garbage that claims a ZkTlsPresentation over a
    // customer portal arrives with a higher approved amount and a newer capture time. It is only ingested:
    // verification is never requested. The invoice must be unchanged: no offer above the proven amount.
    let fx = world();
    let honest = attempt(&fx, &genuine());
    assert_eq!(honest.rejection(), None);
    let mut lie = garbage_claiming_zktls(&genuine()[0], b"this is not a presentation");
    lie.fact = {
        let mut fact = genuine()[0].fact.clone();
        if let CanonicalFact::Invoice(f) = &mut fact {
            f.approved_amount = Some(usd(CLAIMED_MINOR));
            f.original_amount = Some(usd(CLAIMED_MINOR));
        }
        fact
    };
    lie.evidence.captured_at = Instant::from_millis(fx.clock.millis());
    let _ingest_only = ingest(&fx, &[lie]);
    let r = offer(&fx, &invoice_key(), CLAIMED_MINOR, &honest.ids);
    assert_never_accepted(&r, "an amount taken from unverified garbage");
}

#[test]
fn fr_zk_03_node_attack_garbage_claiming_zktls_ingested_first_never_lifts_the_proven_amount() {
    // Garbage claiming grade A, a high approved amount and an Approved status arrives first (no verify). The
    // honest proof follows. The invoice must carry the proven amount, never the garbage's.
    let fx = world();
    let raw: &[u8] = b"garbage before the real thing";
    let mut lies: Vec<SourceRecord> = genuine()
        .iter()
        .map(|r| garbage_claiming_zktls(r, raw))
        .collect();
    for lie in &mut lies {
        if let Some(f) = invoice_fact(lie) {
            f.approved_amount = Some(usd(CLAIMED_MINOR));
            f.original_amount = Some(usd(CLAIMED_MINOR));
        }
        lie.evidence.captured_at = Instant::from_millis(fx.clock.millis() + 1000);
    }
    let _ingest_only = ingest(&fx, &lies);
    let honest = attempt(&fx, &genuine());
    assert_eq!(honest.rejection(), None);
    let high = offer(&fx, &invoice_key(), CLAIMED_MINOR, &honest.ids);
    assert_never_accepted(&high, "an amount taken from unverified garbage");
    let proven = offer(&fx, &invoice_key(), APPROVED_MINOR, &honest.ids);
    assert_eq!(
        proven.status,
        201,
        "the proven amount is financeable: {}",
        proven.text()
    );
}

#[test]
fn fr_zk_03_node_attack_garbage_claiming_zktls_alone_opens_no_invoice_and_gives_no_grade() {
    // Only garbage, claiming a ZkTlsPresentation of the true facts: the program minimum grade is A (I2), so
    // nothing backed only by it can be offered, verified or not.
    let fx = world();
    let lie = garbage_claiming_zktls(&genuine()[0], b"only garbage");
    let first = ingest(&fx, &[lie]);
    let ids: Vec<String> = if first.status == 201 {
        first.json()["evidence_ids"]
            .as_array()
            .expect("ids")
            .iter()
            .map(|v| v.as_str().expect("hex").to_string())
            .collect()
    } else {
        vec![hex(&[0x77; 16])]
    };
    let before_verify = offer(&fx, &invoice_key(), APPROVED_MINOR, &ids);
    assert_never_accepted(&before_verify, "garbage evidence before verification");
    for id in &ids {
        let v = verify(&fx, id);
        assert_ne!(v.status, 200, "garbage must not verify: {}", v.text());
        assert!(v.code().starts_with("verify."), "{}", v.code());
    }
    let after_verify = offer(&fx, &invoice_key(), APPROVED_MINOR, &ids);
    assert_never_accepted(&after_verify, "garbage evidence after verification");
}

#[test]
fn fr_zk_03_node_attack_a_proof_from_another_notary_or_ca_never_finances_anything() {
    // A presentation that does not chain to this node's notary key or roots is foreign evidence.
    let other = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
    for name in ["notary", "roots"] {
        let mut opts = Opts::new();
        if name == "notary" {
            opts.notary_key = Some(hex(other.verifying_key().as_bytes()));
        } else {
            opts.roots = Some(env().other_ca_pem.clone());
        }
        let mut fx = Fixture::try_start(&opts).expect("node starts");
        fx.bootstrap();
        let a = attempt(&fx, &genuine());
        assert!(a.rejection().is_some(), "{name}: {}", a.ingest.text());
        let r = offer(&fx, &invoice_key(), APPROVED_MINOR, &a.offer_ids());
        assert_never_accepted(&r, name);
    }
}

#[test]
fn fr_zk_03_node_attack_a_genuine_proof_of_another_invoice_cannot_stand_for_this_one() {
    // The presentation of INV-1002 (Paid, USD 980.00) filed with the facts of INV-1001 (Approved, USD 1,250.50):
    // the proof shows another invoice, so the claim is refused and the offer for INV-1001 fails.
    let fx = world();
    let mut swapped = genuine();
    let other = records_for("INV-1002");
    for r in &mut swapped {
        r.raw = other[0].raw.clone();
        r.evidence = other[0].evidence.clone();
    }
    let a = attempt(&fx, &swapped);
    assert_eq!(
        a.rejection(),
        Some((422, "verify.fields_mismatch".to_string()))
    );
    let r = offer(&fx, &invoice_key(), APPROVED_MINOR, &a.offer_ids());
    assert_never_accepted(&r, "another invoice's presentation as this one's evidence");
}

#[test]
fn fr_zk_03_node_attack_a_mixed_batch_never_lets_a_lie_ride_on_a_genuine_record() {
    // One batch: the truthful records of INV-1001 and the real presentation of the paid INV-1002 with a claimed
    // Approved status. Whatever happens to the first, the paid invoice is never financed.
    let fx = world();
    let mut batch = genuine();
    let mut paid = records_for("INV-1002");
    for r in &mut paid {
        if let Some(f) = status_fact(r) {
            f.status = InvoiceStatus::Approved;
            f.paid_amount = None;
            f.paid_date = None;
        }
    }
    batch.extend(paid);
    let a = attempt(&fx, &batch);
    assert_eq!(
        a.rejection(),
        Some((422, "verify.fields_mismatch".to_string()))
    );
    let r = offer(&fx, &key_of("INV-1002", "PO-78"), 98_000, &a.offer_ids());
    assert_never_accepted(&r, "a paid invoice smuggled in a batch");
}

#[test]
fn fr_zk_05_node_attack_resubmitting_a_stored_proof_with_other_claims_changes_nothing() {
    // The honest proof is stored and verified. The same bytes come again with a higher approved amount and a
    // newer capture time (same proof hash, so the same evidence record). Nothing about the invoice changes.
    let fx = world();
    let honest = attempt(&fx, &genuine());
    assert_eq!(honest.rejection(), None);
    let mut lie = genuine();
    for r in &mut lie {
        if let Some(f) = invoice_fact(r) {
            f.approved_amount = Some(usd(CLAIMED_MINOR));
            f.original_amount = Some(usd(CLAIMED_MINOR));
        }
        r.evidence.captured_at = Instant::from_millis(fx.clock.millis());
    }
    let _again = attempt(&fx, &lie);
    let r = offer(&fx, &invoice_key(), CLAIMED_MINOR, &honest.ids);
    assert_never_accepted(&r, "a lying resubmission of a stored proof");
    let proven = offer(&fx, &invoice_key(), APPROVED_MINOR, &honest.ids);
    assert_eq!(proven.status, 201, "{}", proven.text());
}

/// The shape the tests above rely on (guards against a change of the fixture): two records, one shared proof.
#[test]
fn fr_zk_05_node_the_genuine_evidence_is_an_invoice_fact_and_a_status_fact_on_one_proof() {
    let records = genuine();
    assert!(records
        .iter()
        .any(|r| matches!(r.fact, CanonicalFact::Invoice(_))));
    assert!(records
        .iter()
        .any(|r| matches!(r.fact, CanonicalFact::Status(_))));
    let proofs: std::collections::BTreeSet<Vec<u8>> =
        records.iter().map(|r| r.raw.as_slice().to_vec()).collect();
    assert_eq!(
        proofs.len(),
        1,
        "one presentation discloses both facts (FR-ZK-05)"
    );
}
