//! D-55 (FR-REC-04, FR-REC-05, FR-REC-06, FR-ALR-02, I7) through the enclave engine: purchases whose invoice the
//! supplier left out, whose proof does not verify, whose tag is wrong or of another epoch are reported to the
//! owning factor only (its own purchase IDs, no customer, no bucket); the supplier gets one notice without
//! identity, ID or count; the program concentration total includes unmatched outstanding. The outputs are read
//! as sealed: plaintext JSON through the identity sealer, and through the REAL HPKE sealer in the last tests.
//! Also D-s4-l4unmatched-1 (orchestrator ruling on D-s4-l4enclavefacts-4, D-43): with a supplier input present
//! the enclave signs the number of distinct invoice keys of that input as `declared_invoices`; the host's number
//! is an upper bound only.

use crate::common::*;
use factorcheck_domain::shared::{KeyEpoch, Tag, SEALED_OUTPUT_INFO};
use factorcheck_enclave::{
    derive_keypair, ComputedRun, EnclaveError, Engine, HpkeOpener, HpkeSealer, InputKind, Opener,
    Parts,
};

const CUSTOMER1: &str = "1d6021c7e70345cb26ce89df02d348b3";
const PERIOD_RUN_PROGRAM: &str = "\"period\":{\"end\":\"2026-03-31\",\"start\":\"2026-03-01\"},\"program_id\":\"2222222222222222222222222222222222222222222222222222222222222222\"";

fn head(recipient: u8, alerts: &str) -> String {
    let r = format!("{recipient:02x}").repeat(16);
    format!(
        "{{\"alerts\":[{alerts}],{PERIOD_RUN_PROGRAM},\"recipient\":\"{r}\",\"run_id\":\"11111111111111111111111111111111\",\"simulated\":true}}"
    )
}

/// Purchase ids of the enclave fixtures: `purchase(rig, p, ..)` has id `[0x40 + p; 16]`.
fn pid_hex(p: u8) -> String {
    format!("{:02x}", 0x40 + p).repeat(16)
}

fn unmatched_json(ps: &[u8]) -> String {
    let ids: Vec<String> = ps.iter().map(|p| format!("\"{}\"", pid_hex(*p))).collect();
    format!(
        "{{\"kind\":\"unmatched_purchase\",\"purchase_ids\":[{}]}}",
        ids.join(",")
    )
}

const SUPPLIER_NOTICE: &str = "{\"kind\":\"unmatched_purchase\",\"variant\":\"supplier\"}";

fn over_advance_json_of_factor1() -> String {
    format!(
        "{{\"bucket\":{{\"index\":2,\"upper_inclusive_bp\":5000}},\"customer\":\"{CUSTOMER1}\",\"kind\":\"over_advance_detected\",\"purchase_ids\":[\"{}\"]}}",
        pid_hex(1)
    )
}

fn plaintext_of(c: &ComputedRun, n: u8) -> String {
    let out = c
        .outputs
        .iter()
        .find(|o| o.recipient == who(n))
        .expect("output");
    // identity sealer: the ciphertext is the plaintext
    String::from_utf8(out.ciphertext.clone()).expect("utf-8")
}

/// The standard scenario with the supplier's section of customer 2 removed: invoice 2 is omitted.
fn omitted_invoice(rig: &ProxyRig) -> Scenario {
    let mut s = scenario(rig);
    s.supplier.customers.truncate(1);
    s
}

fn compute_scenario(s: &Scenario, rig: ProxyRig) -> (World, ComputedRun) {
    let mut w = world_with(true, 1, rig);
    submit_scenario(&mut w, s);
    declare(&mut w, invoice_count(s));
    let c = w.engine.compute(run_id()).expect("compute");
    (w, c)
}

fn assert_factor2_only_unmatched(c: &ComputedRun) {
    assert_eq!(plaintext_of(c, 1), head(1, &over_advance_json_of_factor1()));
    assert_eq!(plaintext_of(c, 2), head(2, &unmatched_json(&[2])));
    let supplier = plaintext_of(c, SUPPLIER);
    assert!(supplier.contains(SUPPLIER_NOTICE), "{supplier}");
    assert_eq!(
        supplier.matches("unmatched_purchase").count(),
        1,
        "{supplier}"
    );
}

#[test]
fn fr_rec_04_a_purchase_of_an_omitted_invoice_reaches_its_factor_alone() {
    let rig = ProxyRig::new(1000);
    let s = omitted_invoice(&rig);
    let (_, c) = compute_scenario(&s, rig);
    assert_factor2_only_unmatched(&c);
}

#[test]
fn fr_rec_04_a_purchase_whose_proof_does_not_verify_is_unmatched() {
    for bad in [
        b"forged".to_vec(),
        proof(b'C', 2, 2, 500), // below the minimum grade
        proof(b'A', 2, 9, 500), // verifies, but proves another invoice key
    ] {
        let rig = ProxyRig::new(1000);
        let mut s = scenario(&rig);
        s.supplier.customers[1].invoices[0].evidence = vec![evidence(&bad, true)];
        s.supplier.customers[1].closing_receivable = usd(0);
        let (_, c) = compute_scenario(&s, rig);
        assert_factor2_only_unmatched(&c);
    }
}

#[test]
fn fr_rec_04_a_purchase_with_a_wrong_tag_or_of_another_epoch_is_unmatched() {
    let rig = ProxyRig::new(1000);
    let other_epoch = Tag::new(*rig.tag(2).value(), KeyEpoch::new(2));
    let wrong_value = Tag::new([0xab; 32], KeyEpoch::new(1));
    for tag in [other_epoch, wrong_value] {
        let rig = ProxyRig::new(1000);
        let mut s = scenario(&rig);
        s.factor2.purchases[0].tag = tag;
        let (_, c) = compute_scenario(&s, rig);
        assert_factor2_only_unmatched(&c);
    }
}

#[test]
fn i7_only_the_owning_factor_learns_of_its_unmatched_purchases() {
    // factor 1's purchase is the unmatched one this time; factor 2 is clean and sees nothing
    let rig = ProxyRig::new(1000);
    let mut s = scenario(&rig);
    s.factor1.purchases[0].tag = Tag::new([0xcd; 32], KeyEpoch::new(1));
    let (_, c) = compute_scenario(&s, rig);
    assert_eq!(plaintext_of(&c, 1), head(1, &unmatched_json(&[1])));
    assert_eq!(plaintext_of(&c, 2), head(2, ""));
    let supplier = plaintext_of(&c, SUPPLIER);
    assert!(supplier.contains(SUPPLIER_NOTICE), "{supplier}");
    for hidden in [pid_hex(1), pid_hex(2), "01".repeat(16), "02".repeat(16)] {
        assert!(!supplier.contains(&hidden), "{hidden} in {supplier}");
    }
}

#[test]
fn fr_alr_02_the_supplier_notice_is_one_alert_whatever_the_number_of_unmatched_purchases() {
    let rig = ProxyRig::new(1000);
    let mut one = scenario(&rig);
    one.factor2.purchases[0].tag = Tag::new([0xcd; 32], KeyEpoch::new(1));
    let (_, c_one) = compute_scenario(&one, ProxyRig::new(1000));
    let mut many = scenario(&rig);
    many.factor2.purchases[0].tag = Tag::new([0xcd; 32], KeyEpoch::new(1));
    for (p, v) in [(3u8, 0xceu8), (4, 0xcf)] {
        let mut extra = purchase(&rig, p, 2, 10, 10);
        extra.tag = Tag::new([v; 32], KeyEpoch::new(1));
        many.factor2.purchases.push(extra);
    }
    let (_, c_many) = compute_scenario(&many, ProxyRig::new(1000));
    assert!(plaintext_of(&c_one, SUPPLIER).contains(SUPPLIER_NOTICE));
    assert_eq!(
        plaintext_of(&c_one, SUPPLIER),
        plaintext_of(&c_many, SUPPLIER),
        "no identity, no ID, no count"
    );
}

#[test]
fn fr_rec_05_the_program_total_includes_unmatched_outstanding() {
    // limit 50 %: customer 1 holds 600; factor 2's 400 is unmatched (invoice omitted): total 1000, allowed 500,
    // over by 100 = 2000 bp, bucket 1 (without the unmatched amount: 600 vs 300, bucket 3)
    let rig = ProxyRig::new(1000);
    let mut s = omitted_invoice(&rig);
    s.factor1 = factor_input(1, vec![purchase(&rig, 1, 1, 600, 600)]);
    s.factor2 = factor_input(2, vec![purchase(&rig, 2, 2, 400, 400)]);
    let mut cfg = config(true);
    cfg.params.concentration_limit =
        factorcheck_domain::shared::BasisPoints::new(5000).expect("bp");
    let mut w = world_with(true, 1, rig);
    w.engine = Engine::new(
        cfg,
        enclave_key(),
        ENCLAVE_HPKE,
        Parts {
            sealer: w.sealer.clone(),
            opener: w.opener.clone(),
            verifier: w.verifier.clone(),
            proxy: w.rig.clone(),
            rng: DetRng(1),
        },
    );
    submit_scenario(&mut w, &s);
    declare(&mut w, invoice_count(&s));
    let c = w.engine.compute(run_id()).expect("compute");
    let f1 = plaintext_of(&c, 1);
    assert!(
        f1.contains("\"kind\":\"concentration_limit_breach\""),
        "{f1}"
    );
    assert!(
        f1.contains("\"bucket\":{\"index\":1,\"upper_inclusive_bp\":2000}"),
        "{f1}"
    );
    assert_eq!(plaintext_of(&c, 2), head(2, &unmatched_json(&[2])));
}

#[test]
fn fr_rec_06_runs_without_unmatched_purchases_keep_their_exact_bytes() {
    // digests of the standard scenario recorded before D-55
    let (mut w, _) = ready(true, 1);
    let c = w.engine.compute(run_id()).expect("compute");
    let want = [
        (
            1u8,
            "5ad083576b1828edde2b1cf0c64b60d3c96a247b9207f9707f841d22f8d7a319",
        ),
        (
            2,
            "f631c2ba9dd9b15d6b1896ba433d7bdde45e64b370596e9ea9caac07949d055b",
        ),
        (
            SUPPLIER,
            "87138980fd8aeeb51b7632bc0305a79d8377df4ad8fd269c6306dd2474291313",
        ),
    ];
    for (n, digest) in want {
        let out = c
            .outputs
            .iter()
            .find(|o| o.recipient == who(n))
            .expect("output");
        assert_eq!(out.digest.to_hex(), digest, "participant {n}");
    }
}

#[test]
fn fr_rec_10_unmatched_runs_are_byte_deterministic_and_equal_the_domain_result() {
    let build = || {
        let rig = ProxyRig::new(1000);
        let s = omitted_invoice(&rig);
        let (w, c) = compute_scenario(&s, rig);
        (w, s, c)
    };
    let (w1, s1, c1) = build();
    let (_, _, c2) = build();
    let d1: Vec<_> = c1.outputs.iter().map(|o| *o.digest.as_bytes()).collect();
    let d2: Vec<_> = c2.outputs.iter().map(|o| *o.digest.as_bytes()).collect();
    assert_eq!(d1, d2);
    let want: Vec<_> = expected_outputs(&w1, &s1, true)
        .iter()
        .map(|o| *o.digest().as_bytes())
        .collect();
    assert_eq!(d1, want);
}

// ---- real HPKE: each recipient opens only its own sealed output ------------------------------------------------

type RealEngine = Engine<HpkeSealer<DetRng>, HpkeOpener, TestVerifier, ProxyRig, DetRng>;

fn keypair(n: u8) -> ([u8; 32], [u8; 32]) {
    derive_keypair(&[n; 32])
}

fn real_unmatched_run() -> (RealEngine, ComputedRun) {
    use factorcheck_domain::shared::SEALED_INPUT_INFO;
    use factorcheck_enclave::Sealer;
    let rig = ProxyRig::new(1000);
    let s = omitted_invoice(&rig);
    let (sk, pk) = keypair(0xee);
    let mut engine = Engine::new(
        config(true),
        enclave_key(),
        pk,
        Parts {
            sealer: HpkeSealer::new(DetRng(5)),
            opener: HpkeOpener::new(sk),
            verifier: TestVerifier::default(),
            proxy: rig,
            rng: DetRng(6),
        },
    );
    let seal = |seed: u64, aad: &[u8], pt: &[u8]| {
        let sealed = HpkeSealer::new(DetRng(seed))
            .seal(&pk, SEALED_INPUT_INFO.as_bytes(), aad, pt)
            .expect("seal");
        (sealed.enc, sealed.ciphertext)
    };
    let (enc, ct) = seal(
        1,
        &input_aad(&run_id(), &who(SUPPLIER), InputKind::SupplierFacts),
        &canonical_bytes(&s.supplier),
    );
    engine
        .submit(
            run_id(),
            who(SUPPLIER),
            keypair(SUPPLIER).1,
            InputKind::SupplierFacts,
            &enc,
            &ct,
        )
        .expect("supplier");
    for (i, f) in [&s.factor1, &s.factor2].into_iter().enumerate() {
        let n = f.participant.as_bytes()[0];
        let (enc, ct) = seal(
            10 + i as u64,
            &input_aad(&f.run_id, &f.participant, InputKind::FactorBook),
            &canonical_bytes(f),
        );
        engine
            .submit(
                f.run_id,
                f.participant,
                keypair(n).1,
                InputKind::FactorBook,
                &enc,
                &ct,
            )
            .expect("factor");
    }
    engine
        .run_intent(run_id(), invoice_count(&s), expiry(), nonce(1))
        .expect("intent");
    let c = engine.compute(run_id()).expect("compute");
    (engine, c)
}

fn open_as(
    c: &ComputedRun,
    owner: u8,
    recipient: u8,
) -> Result<String, factorcheck_enclave::CryptoError> {
    let out = c
        .outputs
        .iter()
        .find(|o| o.recipient == who(recipient))
        .expect("output");
    let aad = output_aad(&run_id(), &out.recipient);
    HpkeOpener::new(keypair(owner).0)
        .open(
            SEALED_OUTPUT_INFO.as_bytes(),
            &aad,
            &out.enc,
            &out.ciphertext,
        )
        .map(|b| String::from_utf8(b).expect("utf-8"))
}

#[test]
fn fr_rec_06_hpke_each_recipient_opens_its_own_unmatched_alert_and_nobody_elses() {
    let (_, c) = real_unmatched_run();
    assert_eq!(
        open_as(&c, 1, 1).expect("factor 1"),
        head(1, &over_advance_json_of_factor1())
    );
    assert_eq!(
        open_as(&c, 2, 2).expect("factor 2"),
        head(2, &unmatched_json(&[2]))
    );
    assert!(open_as(&c, SUPPLIER, SUPPLIER)
        .expect("supplier")
        .contains(SUPPLIER_NOTICE));
    // the unmatched factor's sealed output cannot be opened by the other factor or the supplier
    assert!(open_as(&c, 1, 2).is_err());
    assert!(open_as(&c, SUPPLIER, 2).is_err());
}

// ---- D-s4-l4unmatched-1: the enclave signs the true invoice count ------------------------------------------------

fn world_with_supplier(extra_entries: bool) -> (World, Scenario) {
    let rig = ProxyRig::new(1000);
    let mut s = scenario(&rig);
    if extra_entries {
        // invoice key 1 listed twice (two entries of customer 1): two distinct keys in all
        let again = invoice(1, 1000);
        s.supplier.customers[0].invoices.push(again);
    }
    let mut w = world_with(true, 1, rig);
    submit_scenario(&mut w, &s);
    (w, s)
}

#[test]
fn fr_rec_04_with_a_supplier_input_the_signed_declared_invoices_is_the_distinct_key_count() {
    let (mut w, _) = world_with_supplier(false);
    // the host passes a generous number (a rate limit); the enclave signs what it counted in the input
    let token = declare(&mut w, 50);
    assert_eq!(token.declared_invoices, 2);
    assert!(
        intent_signature_valid(&token),
        "signature covers the signed count"
    );
    assert_eq!(token.run_id, run_id());
    assert_eq!(token.enclave_key, w.engine.signing_public_key());
}

#[test]
fn fr_rec_04_the_count_is_of_distinct_invoice_keys_not_entries() {
    let (mut w, _) = world_with_supplier(true);
    let token = declare(&mut w, 9);
    assert_eq!(
        token.declared_invoices, 2,
        "three entries, two distinct keys"
    );
}

#[test]
fn fr_rec_04_every_operator_call_carries_the_signed_true_count() {
    let (mut w, _) = world_with_supplier(false);
    let token = declare(&mut w, 50);
    w.engine.compute(run_id()).expect("compute");
    let calls = w.rig.calls.borrow();
    assert!(!calls.is_empty());
    for call in calls.iter() {
        assert_eq!(call.intent.declared_invoices, 2);
        assert_eq!(call.intent, token);
        assert!(call.signature_valid);
    }
}

#[test]
fn fr_rec_04_a_host_number_below_the_count_is_still_refused_before_any_operator_call() {
    let (mut w, _) = world_with_supplier(false);
    declare(&mut w, 1);
    assert_eq!(w.engine.compute(run_id()), Err(EnclaveError::QuotaTooSmall));
    assert!(w.rig.calls.borrow().is_empty());
}

#[test]
fn fr_rec_04_a_host_number_equal_to_the_count_is_accepted_and_signed_as_it_is() {
    let (mut w, _) = world_with_supplier(false);
    let token = declare(&mut w, 2);
    assert_eq!(token.declared_invoices, 2);
    w.engine.compute(run_id()).expect("compute");
}

#[test]
fn fr_rec_04_without_a_supplier_input_the_hosts_number_is_signed_as_before() {
    let mut w = world();
    let token = declare(&mut w, 7);
    assert_eq!(token.declared_invoices, 7);
    assert!(intent_signature_valid(&token));
}
