//! FR-REC-03 through the in-enclave verification route (lane l4nodetests; D-s4-l4node-13, D-44): the supplier's
//! sealed input carries evidence proofs, not grades, and the enclave verifies each proof itself with the same
//! router and roots as the application. A proof that fails verification is ignored (FR-REC-03): the invoice it
//! backs is not usable, so nothing joined to it can raise an alert. The observable difference is the I8
//! over-advance alert the factor receives in its sealed run output: it is there with genuine evidence and
//! absent for every rejected proof. The in-enclave route reports every failure as one ignored item (the
//! `verify.*` code is the application route's; see `fr_zk_03_node_verify`), so the rejection classes here are
//! the same as there and every one has the positive control of the first test.

use crate::common::*;
use factorcheck_domain::reconciliation::{
    CustomerSection, EvidenceItem, FactorInput, InvoiceEntry, PseudonymSecret, PurchaseEntry,
    ReceiptEntry, RunPeriod, SupplierInput,
};
use factorcheck_domain::shared::{
    Date, EvidenceMethod, FactorPseudonym, HexBytes, InvoiceStatus, KeyEpoch, ProgramId,
    PurchaseId, RunId, SourceId, Tag,
};
use factorcheck_enclave::{HpkeOpener, HpkeSealer, Opener, Sealer};
use factorcheck_ports::SourceRecord;
use rand_core::OsRng;
use serde_json::{json, Value};
use std::path::PathBuf;

const TWO_DAYS_MS: i64 = 2 * 86_400_000;

pub fn item_of(record: &SourceRecord) -> EvidenceItem {
    EvidenceItem {
        source_id: record.evidence.source_id.clone(),
        source_type: record.evidence.source_type,
        method: record.evidence.method,
        captured_at: record.evidence.captured_at,
        paid_status_reported: record.evidence.paid_status_reported,
        proof: record.raw.clone(),
    }
}

/// The genuine evidence of INV-1001 as the supplier would seal it.
pub fn genuine_items() -> Vec<EvidenceItem> {
    evidence_records().iter().map(item_of).collect()
}

fn seal(
    hpke: &[u8; 32],
    run: &RunId,
    from: &Actor,
    kind: u8,
    plaintext: &Value,
) -> (Vec<u8>, Vec<u8>) {
    let mut aad = run.as_bytes().to_vec();
    aad.extend_from_slice(from.id.as_bytes());
    aad.push(kind);
    let sealed = HpkeSealer::new(OsRng)
        .seal(
            hpke,
            b"factorcheck/sealed-input/v1",
            &aad,
            &serde_json::to_vec(plaintext).expect("json"),
        )
        .expect("seal");
    (sealed.enc.to_vec(), sealed.ciphertext)
}

/// What the supplier states about INV-1001 in its sealed entry (D-s4-l4enclavefacts-2). The honest claim equals
/// what the genuine portal proof proves: approved 125 050 minor units, status Approved, nothing paid.
pub struct Claim {
    pub approved: i128,
    pub status: InvoiceStatus,
    pub paid: i128,
    pub paid_date: Option<Date>,
}

pub fn honest_claim() -> Claim {
    Claim {
        approved: APPROVED_MINOR,
        status: InvoiceStatus::Approved,
        paid: 0,
        paid_date: None,
    }
}

/// Outstanding amount of factor 1's purchase: more than the proven approved amount, so the I8 over-advance is
/// raised whenever the invoice is usable and its proven values count.
pub const OUTSTANDING: i128 = 200_000;

/// Runs one reconciliation on `fx` with the supplier's evidence `items` for INV-1001 and the honest claim and one
/// factor purchase of 200 000 outstanding on the same tag, then decrypts the factor's output. `before_tick` runs after every input is in and before the run is computed. Returns the run state and
/// the alert types the factor received.
pub fn run_with(
    fx: &Fixture,
    items: Vec<EvidenceItem>,
    before_tick: impl Fn(&Fixture),
) -> (String, Vec<String>) {
    run_claim(fx, items, &honest_claim(), None, before_tick)
}

/// `run_with` with the supplier's own claim for the entry and an optional receipt (date, minor units) at factor 1.
pub fn run_claim(
    fx: &Fixture,
    items: Vec<EvidenceItem>,
    claim: &Claim,
    receipt: Option<(Date, i128)>,
    before_tick: impl Fn(&Fixture),
) -> (String, Vec<String>) {
    run_claim_with(fx, items, claim, receipt, 0, before_tick)
}

/// `run_claim` with `extra` more invoice entries of the same customer (distinct invoice keys, no evidence), so
/// that the run asks the operators for `1 + extra` tags (D-43, D-s4-l4e-5).
pub fn run_claim_with(
    fx: &Fixture,
    items: Vec<EvidenceItem>,
    claim: &Claim,
    receipt: Option<(Date, i128)>,
    extra: u8,
    before_tick: impl Fn(&Fixture),
) -> (String, Vec<String>) {
    let program = ProgramId::from_hex(&fx.program).expect("program");
    let period = RunPeriod {
        start: Date::from_ymd(2025, 10, 1).expect("date"),
        end: Date::from_ymd(2025, 10, 31).expect("date"),
    };
    let scheduled = fx.post(
        &fx.supplier,
        &format!("/v1/programs/{}/runs", fx.program),
        &json!({ "period": period }),
        &fx.key("schedule"),
    );
    assert_eq!(scheduled.status, 201, "{}", scheduled.text());
    let run_hex = scheduled.json()["run_id"]
        .as_str()
        .expect("run")
        .to_string();
    let run = RunId::from_hex(&run_hex).expect("run id");

    let doc = public_get(fx.addr, "/v1/enclave/attestation").json();
    let attested: Value = serde_json::from_slice(
        HexBytes::from_hex(doc["document"].as_str().expect("document"))
            .expect("hex")
            .as_slice(),
    )
    .expect("simulated document");
    let hpke: [u8; 32] = HexBytes::from_hex(attested["hpke_public_key"].as_str().expect("hpke"))
        .expect("hex")
        .as_slice()
        .try_into()
        .expect("32");

    let tag = Tag::new(whole_key_tag(invoice_key().as_bytes()), KeyEpoch::new(1));
    let supplier = SupplierInput {
        run_id: run,
        program_id: program,
        participant: fx.supplier.id,
        period,
        pseudonym_secret: PseudonymSecret::from_bytes([9u8; 32]),
        customers: vec![CustomerSection {
            customer: evidence_customer(),
            opening_receivable: usd(0),
            closing_receivable: usd(APPROVED_MINOR),
            invoices: std::iter::once(InvoiceEntry {
                invoice_key: invoice_key(),
                status: claim.status,
                approved: Some(usd(claim.approved)),
                paid: usd(claim.paid),
                paid_date: claim.paid_date,
                credited: usd(0),
                evidence: items,
            })
            .chain((1..=extra).map(|n| InvoiceEntry {
                invoice_key: factorcheck_domain::shared::InvoiceKey::from_bytes([0xA0 + n; 32]),
                status: InvoiceStatus::Approved,
                approved: Some(usd(1_000)),
                paid: usd(0),
                paid_date: None,
                credited: usd(0),
                evidence: Vec::new(),
            }))
            .collect(),
        }],
    };
    let factor = |who: &Actor, purchases: Vec<PurchaseEntry>| FactorInput {
        run_id: run,
        program_id: program,
        participant: who.id,
        factor: TestSigner::new(who.id, who.pseudonym_seed).pseudonym(&program),
        purchases,
    };
    let f1_input = factor(
        &fx.f1,
        vec![PurchaseEntry {
            purchase_id: PurchaseId::from_bytes([0x61; 16]),
            tag,
            face: usd(APPROVED_MINOR),
            outstanding: usd(OUTSTANDING),
            receipts: receipt
                .map(|(date, amount)| {
                    vec![ReceiptEntry {
                        date,
                        amount: usd(amount),
                    }]
                })
                .unwrap_or_default(),
        }],
    );
    let f2_input = factor(&fx.f2, Vec::new());
    let _: FactorPseudonym = f1_input.factor;

    let reply_secrets: Vec<([u8; 32], [u8; 32])> = (0..3)
        .map(|_| factorcheck_enclave::generate_keypair(&mut OsRng))
        .collect();
    let submissions = [
        (
            &fx.supplier,
            0x02,
            serde_json::to_value(&supplier).expect("json"),
            &reply_secrets[0],
        ),
        (
            &fx.f1,
            0x01,
            serde_json::to_value(&f1_input).expect("json"),
            &reply_secrets[1],
        ),
        (
            &fx.f2,
            0x01,
            serde_json::to_value(&f2_input).expect("json"),
            &reply_secrets[2],
        ),
    ];
    for (who, kind, plaintext, (_, reply_public)) in &submissions {
        let (enc, ciphertext) = seal(&hpke, &run, who, *kind, plaintext);
        let envelope = json!({
            "run_id": run, "from": who.id,
            "kind": if *kind == 0x02 { "supplier_facts" } else { "factor_book" },
            "reply_key": hex(reply_public), "enc": hex(&enc), "ciphertext": hex(&ciphertext),
        });
        let r = fx.post(
            who,
            &format!("/v1/runs/{run_hex}/inputs"),
            &envelope,
            &fx.key("input"),
        );
        assert_eq!(r.status, 204, "input of {}: {}", who.id_hex(), r.text());
    }
    before_tick(fx);
    fx.node().tick().expect("tick");

    let view = fx.get(&fx.f1, &format!("/v1/runs/{run_hex}")).json();
    let state = view["state"].as_str().expect("state").to_string();
    if state != "published" {
        return (state, Vec::new());
    }
    let sealed = &view["output"]["sealed"];
    let mut aad = run.as_bytes().to_vec();
    aad.extend_from_slice(fx.f1.id.as_bytes());
    let plaintext = HpkeOpener::new(reply_secrets[1].0)
        .open(
            b"factorcheck/sealed-output/v1",
            &aad,
            HexBytes::from_hex(sealed["enc"].as_str().expect("enc"))
                .expect("hex")
                .as_slice(),
            HexBytes::from_hex(sealed["ciphertext"].as_str().expect("ct"))
                .expect("hex")
                .as_slice(),
        )
        .expect("the factor opens its own output");
    let output: Value = serde_json::from_slice(&plaintext).expect("run output");
    let types = output["alerts"]
        .as_array()
        .expect("alerts")
        .iter()
        .map(|a| a["kind"].as_str().expect("kind").to_string())
        .collect();
    (state, types)
}

pub fn world_with(opts: &Opts) -> Fixture {
    let mut fx = Fixture::try_start(opts).expect("node starts");
    fx.bootstrap();
    fx
}

pub fn assert_over_advance(outcome: &(String, Vec<String>)) {
    assert_eq!(outcome.0, "published");
    assert!(
        outcome.1.iter().any(|t| t == "over_advance_detected"),
        "genuine evidence makes the invoice usable, so the over-advance reaches the factor: {:?}",
        outcome.1
    );
}

pub fn assert_ignored(outcome: &(String, Vec<String>)) {
    assert_eq!(
        outcome.0, "published",
        "a rejected proof is ignored, the run still completes (FR-REC-03)"
    );
    assert!(
        outcome.1.iter().all(|t| t != "over_advance_detected"),
        "evidence the enclave rejects must not make an invoice usable: {:?}",
        outcome.1
    );
}

fn adapters_variant(label: &str, edit: impl Fn(&str) -> String) -> PathBuf {
    let dir = scratch_dir(label);
    let text = std::fs::read_to_string(repo_root().join("config/adapters/portal-a.yaml"))
        .expect("shipped adapter");
    let edited = edit(&text);
    assert_ne!(edited, text);
    std::fs::write(dir.join("portal-a.yaml"), edited).expect("write adapter");
    dir
}

#[test]
fn fr_rec_03_node_enclave_route_genuine_evidence_makes_the_invoice_usable() {
    let fx = world_with(&Opts::new());
    assert_over_advance(&run_with(&fx, genuine_items(), |_| {}));
}

#[test]
fn fr_rec_03_node_enclave_route_evidence_of_an_unconfigured_source_is_ignored() {
    let mut opts = Opts::new();
    opts.with_source = false;
    let fx = world_with(&opts);
    assert_ignored(&run_with(&fx, genuine_items(), |_| {}));
    // And with the source configured, the same proof filed under another source id has no route.
    let fx = world_with(&Opts::new());
    let items = genuine_items()
        .into_iter()
        .map(|mut i| {
            i.source_id = SourceId::new("portal-z").expect("id");
            i
        })
        .collect();
    assert_ignored(&run_with(&fx, items, |_| {}));
}

#[test]
fn fr_rec_03_node_enclave_route_an_untrusted_ca_is_ignored() {
    let mut opts = Opts::new();
    opts.roots = Some(env().other_ca_pem.clone());
    let fx = world_with(&opts);
    assert_ignored(&run_with(&fx, genuine_items(), |_| {}));
}

#[test]
fn fr_rec_03_node_enclave_route_a_wrong_notary_key_is_ignored() {
    let mut opts = Opts::new();
    opts.notary_key = Some(hex(&[0x33; 32]));
    let fx = world_with(&opts);
    assert_ignored(&run_with(&fx, genuine_items(), |_| {}));
}

#[test]
fn fr_rec_03_node_enclave_route_a_wrong_host_is_ignored() {
    let mut opts = Opts::new();
    opts.adapters_dir = Some(adapters_variant("rec03-host", |t| {
        t.replace("host: portal-a.test", "host: portal-evil.test")
    }));
    let fx = world_with(&opts);
    assert_ignored(&run_with(&fx, genuine_items(), |_| {}));
}

#[test]
fn fr_rec_03_node_enclave_route_a_stale_presentation_is_ignored() {
    let fx = world_with(&Opts::new());
    assert_ignored(&run_with(&fx, genuine_items(), |fx| {
        fx.clock.advance(TWO_DAYS_MS)
    }));
}

#[test]
fn fr_rec_03_node_enclave_route_missing_or_extra_disclosed_fields_are_ignored() {
    let mut opts = Opts::new();
    opts.adapters_dir = Some(adapters_variant("rec03-missing", |t| {
        t.replace(
            "  remit_to: $.remit_to\n",
            "  remit_to: $.remit_to\n  paid_amount: $.amount\n",
        )
    }));
    let fx = world_with(&opts);
    assert_ignored(&run_with(&fx, genuine_items(), |_| {}));
    let mut opts = Opts::new();
    opts.adapters_dir = Some(adapters_variant("rec03-extra", |t| {
        t.replace("  remit_to: $.remit_to\n", "")
    }));
    let fx = world_with(&opts);
    assert_ignored(&run_with(&fx, genuine_items(), |_| {}));
}

#[test]
fn fr_rec_03_node_enclave_route_a_signed_message_proof_is_ignored() {
    for method in [
        EvidenceMethod::SignedMessage,
        EvidenceMethod::EnclaveConnector,
        EvidenceMethod::Unverified,
    ] {
        let fx = world_with(&Opts::new());
        let items = genuine_items()
            .into_iter()
            .map(|mut i| {
                i.method = method;
                i
            })
            .collect();
        assert_ignored(&run_with(&fx, items, |_| {}));
    }
}

#[test]
fn fr_rec_03_node_enclave_route_a_garbage_proof_is_ignored() {
    let fx = world_with(&Opts::new());
    let items = genuine_items()
        .into_iter()
        .map(|mut i| {
            i.proof = HexBytes::new(b"not a presentation".to_vec());
            i
        })
        .collect();
    assert_ignored(&run_with(&fx, items, |_| {}));
}

#[test]
fn fr_rec_03_node_enclave_route_the_run_survives_one_operator_down_and_fails_closed_with_two_down()
{
    // The enclave reaches the operators through the node's proxy (D-10). With one of three down, two verified
    // shares remain and the run is computed; with two down it cannot derive a single tag and must fail, never
    // publish a partial result.
    let fx = world_with(&Opts::new());
    assert!(fx.node().stop_operator(1));
    assert_over_advance(&run_with(&fx, genuine_items(), |_| {}));

    let fx = world_with(&Opts::new());
    assert!(fx.node().stop_operator(1));
    assert!(fx.node().stop_operator(2));
    let (state, alerts) = run_with(&fx, genuine_items(), |_| {});
    assert_eq!(state, "failed");
    assert!(alerts.is_empty());
}

// ---- genuine proofs, misstated entries (D-s4-l4enclavefacts-1, -2) --------------------------------------------
//
// The proof is the portal's genuine presentation of INV-1001: approved 125 050, status Approved, a source that
// reports payment. The enclave must evaluate those proven facts, whatever the sealed entry says.

fn d(day: u8) -> Date {
    Date::from_ymd(2025, 10, day).expect("date")
}

fn assert_kind(outcome: &(String, Vec<String>), kind: &str) {
    assert_eq!(outcome.0, "published");
    assert!(
        outcome.1.iter().any(|t| t == kind),
        "expected {kind}, the factor received {:?}",
        outcome.1
    );
}

#[test]
fn fr_rec_03_i8_node_enclave_an_inflated_approved_claim_cannot_suppress_over_advance() {
    let fx = world_with(&Opts::new());
    assert_over_advance(&run_with(&fx, genuine_items(), |_| {}));
    let fx = world_with(&Opts::new());
    let claim = Claim {
        approved: 10_000_000,
        ..honest_claim()
    };
    let outcome = run_claim(&fx, genuine_items(), &claim, None, |_| {});
    assert_kind(&outcome, "over_advance_detected");
}

#[test]
fn fr_rec_03_i9_node_enclave_a_claimed_payment_the_proof_does_not_show_raises_no_remittance_alert()
{
    // proven: nothing paid. The claim says 125 050 paid on 2025-10-02 (Paid): that only lowers the open amount,
    // so over-advance still shows; the point is that the claimed status is not used either (no break, no flag).
    let fx = world_with(&Opts::new());
    let claim = Claim {
        status: InvoiceStatus::Paid,
        paid: APPROVED_MINOR,
        paid_date: Some(d(2)),
        ..honest_claim()
    };
    let outcome = run_claim(&fx, genuine_items(), &claim, None, |_| {});
    assert_kind(&outcome, "over_advance_detected");
    assert!(
        outcome
            .1
            .iter()
            .all(|t| t != "remittance_break_detected" && t != "remittance_unknown"),
        "a claimed payment the proof does not show raises no remittance alert: {:?}",
        outcome.1
    );
}

#[test]
fn fr_rec_03_fr_rec_08_node_enclave_a_claimed_payment_cannot_suppress_the_early_repayment_flag() {
    // The factor already received 5 on a purchase whose invoice the portal shows approved but unpaid.
    let fx = world_with(&Opts::new());
    let control = run_claim(
        &fx,
        genuine_items(),
        &honest_claim(),
        Some((d(15), 5)),
        |_| {},
    );
    assert_kind(&control, "early_repayment_flag");
    let fx = world_with(&Opts::new());
    let claim = Claim {
        status: InvoiceStatus::Paid,
        paid: APPROVED_MINOR,
        paid_date: Some(d(2)),
        ..honest_claim()
    };
    let outcome = run_claim(&fx, genuine_items(), &claim, Some((d(15), 5)), |_| {});
    assert_kind(&outcome, "early_repayment_flag");
}

#[test]
fn fr_rec_03_fr_rec_08_node_enclave_a_claimed_not_reported_flag_cannot_suppress_the_early_repayment_flag(
) {
    // The portal adapter says paid_status_reported: true (D-47); the supplier's item claims false.
    let fx = world_with(&Opts::new());
    let items = genuine_items()
        .into_iter()
        .map(|mut i| {
            i.paid_status_reported = false;
            i
        })
        .collect();
    let outcome = run_claim(&fx, items, &honest_claim(), Some((d(15), 5)), |_| {});
    assert_kind(&outcome, "early_repayment_flag");
}
