//! D-55 through the composed node (FR-REC-04, FR-REC-06, FR-ALR-02, I7): the real application, three operator
//! services over loopback HTTP, the simulated enclave with real HPKE, the zkTLS verifier and the portal adapter.
//! A purchase whose invoice the supplier omitted, whose proof the enclave rejects, or whose tag is of another
//! epoch is reported to its owning factor only (its own purchase ID, no customer, no bucket); the supplier gets
//! one notice without identity, ID or count; the other factor learns nothing. Every participant opens its own
//! sealed output with its own reply key.

use crate::common::*;
use crate::fr_rec_03_node_enclave::{genuine_items, world_with, OUTSTANDING};
use factorcheck_domain::reconciliation::{
    CustomerSection, EvidenceItem, FactorInput, InvoiceEntry, PseudonymSecret, PurchaseEntry,
    RunPeriod, SupplierInput,
};
use factorcheck_domain::shared::{
    Date, HexBytes, InvoiceStatus, KeyEpoch, ProgramId, PurchaseId, RunId, Tag,
};
use factorcheck_enclave::{HpkeOpener, HpkeSealer, Opener, Sealer};
use rand_core::OsRng;
use serde_json::{json, Value};

const F1_PURCHASE: u8 = 0x61;
const F2_PURCHASE: u8 = 0x62;

/// What each participant opened from its own sealed output (alerts array of its `RunOutput`).
struct Opened {
    state: String,
    f1: Vec<Value>,
    f2: Vec<Value>,
    supplier: Vec<Value>,
}

/// Which tag a factor's purchase carries.
#[derive(Clone, Copy)]
enum TagOf {
    /// The tag of the invoice the supplier lists (INV-1001).
    Listed,
    /// The tag of an invoice key the supplier does not list.
    Unlisted,
    /// The value of the listed invoice's tag under key epoch 2.
    OtherEpoch,
}

fn tag_for(which: TagOf) -> Tag {
    match which {
        TagOf::Listed => Tag::new(whole_key_tag(invoice_key().as_bytes()), KeyEpoch::new(1)),
        TagOf::Unlisted => Tag::new(whole_key_tag(&[0x42; 32]), KeyEpoch::new(1)),
        TagOf::OtherEpoch => Tag::new(whole_key_tag(invoice_key().as_bytes()), KeyEpoch::new(2)),
    }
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

fn purchase(id: u8, tag: Tag) -> PurchaseEntry {
    PurchaseEntry {
        purchase_id: PurchaseId::from_bytes([id; 16]),
        tag,
        face: usd(APPROVED_MINOR),
        outstanding: usd(OUTSTANDING),
        receipts: Vec::new(),
    }
}

/// One run: the supplier lists INV-1001 with `items`; factor 1 holds a purchase with `f1_tag`, factor 2 one with
/// `f2_tag`. Returns the alerts every participant opened.
fn run_all(fx: &Fixture, items: Vec<EvidenceItem>, f1_tag: TagOf, f2_tag: Option<TagOf>) -> Opened {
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
            invoices: vec![InvoiceEntry {
                invoice_key: invoice_key(),
                status: InvoiceStatus::Approved,
                approved: Some(usd(APPROVED_MINOR)),
                paid: usd(0),
                paid_date: None,
                credited: usd(0),
                evidence: items,
            }],
        }],
    };
    let factor = |who: &Actor, purchases: Vec<PurchaseEntry>| FactorInput {
        run_id: run,
        program_id: program,
        participant: who.id,
        factor: TestSigner::new(who.id, who.pseudonym_seed).pseudonym(&program),
        purchases,
    };
    let f1_input = factor(&fx.f1, vec![purchase(F1_PURCHASE, tag_for(f1_tag))]);
    let f2_input = factor(
        &fx.f2,
        f2_tag
            .map(|t| vec![purchase(F2_PURCHASE, tag_for(t))])
            .unwrap_or_default(),
    );
    let secrets: Vec<([u8; 32], [u8; 32])> = (0..3)
        .map(|_| factorcheck_enclave::generate_keypair(&mut OsRng))
        .collect();
    let submissions = [
        (
            &fx.supplier,
            0x02u8,
            serde_json::to_value(&supplier).expect("json"),
            &secrets[0],
        ),
        (
            &fx.f1,
            0x01,
            serde_json::to_value(&f1_input).expect("json"),
            &secrets[1],
        ),
        (
            &fx.f2,
            0x01,
            serde_json::to_value(&f2_input).expect("json"),
            &secrets[2],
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
    fx.node().tick().expect("tick");

    let open = |who: &Actor, secret: &[u8; 32]| -> Option<Vec<Value>> {
        let view = fx.get(who, &format!("/v1/runs/{run_hex}")).json();
        if view["state"] != "published" {
            return None;
        }
        let sealed = &view["output"]["sealed"];
        let mut aad = run.as_bytes().to_vec();
        aad.extend_from_slice(who.id.as_bytes());
        let plaintext = HpkeOpener::new(*secret)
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
            .expect("a participant opens its own output");
        let output: Value = serde_json::from_slice(&plaintext).expect("run output");
        Some(output["alerts"].as_array().expect("alerts").clone())
    };
    let state = fx.get(&fx.f1, &format!("/v1/runs/{run_hex}")).json()["state"]
        .as_str()
        .expect("state")
        .to_string();
    Opened {
        state,
        f1: open(&fx.f1, &secrets[1].0).unwrap_or_default(),
        f2: open(&fx.f2, &secrets[2].0).unwrap_or_default(),
        supplier: open(&fx.supplier, &secrets[0].0).unwrap_or_default(),
    }
}

fn unmatched_of(purchase: u8) -> Value {
    json!({ "kind": "unmatched_purchase", "purchase_ids": [hex(&[purchase; 16])] })
}

fn supplier_notice() -> Value {
    json!({ "kind": "unmatched_purchase", "variant": "supplier" })
}

fn count_unmatched(alerts: &[Value]) -> usize {
    alerts
        .iter()
        .filter(|a| a["kind"] == "unmatched_purchase")
        .count()
}

fn unmatched_alerts(alerts: &[Value]) -> Vec<Value> {
    alerts
        .iter()
        .filter(|a| a["kind"] == "unmatched_purchase")
        .cloned()
        .collect()
}

#[test]
fn fr_rec_04_node_control_matched_purchases_raise_no_unmatched_alert() {
    let fx = world_with(&Opts::new());
    let o = run_all(&fx, genuine_items(), TagOf::Listed, None);
    assert_eq!(o.state, "published");
    assert!(
        o.f1.iter().any(|a| a["kind"] == "over_advance_detected"),
        "{:?}",
        o.f1
    );
    assert_eq!(
        count_unmatched(&o.f1) + count_unmatched(&o.f2) + count_unmatched(&o.supplier),
        0
    );
}

#[test]
fn fr_rec_04_node_a_purchase_of_an_unlisted_invoice_reaches_its_factor_alone() {
    let fx = world_with(&Opts::new());
    let o = run_all(&fx, genuine_items(), TagOf::Listed, Some(TagOf::Unlisted));
    assert_eq!(o.state, "published");
    assert_eq!(
        o.f2,
        vec![unmatched_of(F2_PURCHASE)],
        "exact: own purchase ID, no customer, no bucket"
    );
    assert_eq!(count_unmatched(&o.f1), 0, "{:?}", o.f1);
    assert_eq!(
        o.supplier
            .iter()
            .filter(|a| **a == supplier_notice())
            .count(),
        1,
        "{:?}",
        o.supplier
    );
    let text = serde_json::to_string(&o.supplier).expect("json");
    assert!(!text.contains(&hex(&[F2_PURCHASE; 16])), "{text}");
    assert!(!text.contains(&fx.f2.id_hex()), "{text}");
}

#[test]
fn fr_rec_04_node_a_purchase_whose_proof_the_enclave_rejects_is_unmatched() {
    let mut opts = Opts::new();
    opts.roots = Some(env().other_ca_pem.clone()); // every proof fails the chain check in the enclave
    let fx = world_with(&opts);
    let o = run_all(&fx, genuine_items(), TagOf::Listed, None);
    assert_eq!(o.state, "published");
    assert_eq!(o.f1, vec![unmatched_of(F1_PURCHASE)]);
    assert_eq!(o.f2, Vec::<Value>::new(), "the other factor learns nothing");
    // the supplier's claimed closing receivable is unmatched by any usable invoice, so I10 (unchanged by D-55)
    // adds its own roll-forward notice; the unmatched notice is exactly one
    assert_eq!(unmatched_alerts(&o.supplier), vec![supplier_notice()]);
}

#[test]
fn fr_rec_04_node_a_supplier_that_files_no_evidence_leaves_the_purchase_unmatched() {
    let fx = world_with(&Opts::new());
    let o = run_all(&fx, Vec::new(), TagOf::Listed, None);
    assert_eq!(o.f1, vec![unmatched_of(F1_PURCHASE)]);
    // the supplier's claimed closing receivable is unmatched by any usable invoice, so I10 (unchanged by D-55)
    // adds its own roll-forward notice; the unmatched notice is exactly one
    assert_eq!(unmatched_alerts(&o.supplier), vec![supplier_notice()]);
}

#[test]
fn fr_rec_04_node_a_tag_of_another_epoch_is_unmatched() {
    let fx = world_with(&Opts::new());
    let o = run_all(&fx, genuine_items(), TagOf::OtherEpoch, None);
    assert_eq!(o.f1, vec![unmatched_of(F1_PURCHASE)]);
    assert_eq!(o.supplier, vec![supplier_notice()]);
}
