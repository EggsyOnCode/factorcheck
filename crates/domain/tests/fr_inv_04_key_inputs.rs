//! FR-INV-03 / FR-INV-04: `derive_invoice_key` is a pure function of exactly (customer, norm(po), norm(ref)); the
//! supplier's own invoice number is not an input. The layout has no length prefixes, so injectivity rests on the
//! control-character rule (D-36, D-48).
//!
//! FR-INV-04 is also enforced by the signature: `derive_invoice_key(&CustomerId, &NormalizedRef, &NormalizedRef)`
//! has no parameter for a supplier invoice number, and `NormalizedRef` is only built by a profile from a
//! `PoNumber` or `CustomerInvoiceRef`.

use factorcheck_domain::receivables::{
    derive_invoice_key, NormalizationProfile, NormalizedRef, ProfileVersion,
};
use factorcheck_domain::shared::{
    CustomerId, CustomerInvoiceRef, CustomerKind, InvoiceKey, PoNumber,
};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

fn identity(customer: CustomerId) -> NormalizationProfile {
    NormalizationProfile::new(customer, ProfileVersion::new(1), Vec::new()).expect("profile")
}

fn key(customer: &CustomerId, po: &str, reference: &str) -> InvoiceKey {
    let profile = identity(*customer);
    let p: NormalizedRef = profile
        .normalize_po(&PoNumber::new(po).expect("po"))
        .expect("norm po");
    let r: NormalizedRef = profile
        .normalize_ref(&CustomerInvoiceRef::new(reference).expect("ref"))
        .expect("norm ref");
    derive_invoice_key(customer, &p, &r)
}

fn ein(digits: &str) -> CustomerId {
    CustomerId::new(CustomerKind::Ein, digits).expect("ein")
}

fn runner() -> TestRunner {
    TestRunner::new_with_rng(
        Config {
            cases: 256,
            failure_persistence: None,
            ..Config::default()
        },
        TestRng::from_seed(RngAlgorithm::ChaCha, &[11u8; 32]),
    )
}

#[test]
fn fr_inv_03_key_is_pure_same_inputs_same_32_bytes() {
    let c = ein("123456789");
    let a = key(&c, "PO-1001", "INV-2024-0001");
    let b = key(&c, "PO-1001", "INV-2024-0001");
    assert_eq!(a, b);
    assert_eq!(a.as_bytes().len(), 32);
    assert_eq!(a.to_hex().len(), 64);
}

#[test]
fn fr_inv_03_key_depends_on_every_input() {
    let c = ein("123456789");
    let base = key(&c, "PO-1", "INV-1");
    assert_ne!(base, key(&c, "PO-2", "INV-1"), "po");
    assert_ne!(base, key(&c, "PO-1", "INV-2"), "ref");
    assert_ne!(
        base,
        key(&ein("123456780"), "PO-1", "INV-1"),
        "customer digits"
    );
    let duns = CustomerId::new(CustomerKind::Duns, "123456789").expect("duns");
    assert_ne!(
        base,
        key(&duns, "PO-1", "INV-1"),
        "customer kind (same digits)"
    );
}

#[test]
fn fr_inv_03_po_and_reference_are_not_interchangeable() {
    let c = ein("123456789");
    assert_ne!(key(&c, "AAA", "BBB"), key(&c, "BBB", "AAA"));
}

#[test]
fn fr_inv_03_separator_prevents_field_boundary_ambiguity() {
    let c = ein("123456789");
    assert_ne!(key(&c, "A", "BC"), key(&c, "AB", "C"));
    assert_ne!(key(&c, "ABC", "D"), key(&c, "AB", "CD"));
}

#[test]
fn fr_inv_04_key_uses_the_customers_reference_not_a_supplier_number() {
    // The only reference inputs are the customer's PO number and the customer's invoice reference. Two invoices
    // that share them get one key no matter what the supplier calls the invoice (there is no parameter for it).
    let c = ein("123456789");
    let first = key(&c, "PO-9", "CUST-REF-9");
    let second = key(&c, "PO-9", "CUST-REF-9");
    assert_eq!(first, second);
}

#[test]
fn fr_inv_03_key_is_independent_of_the_profile_version_when_normalized_text_matches() {
    let c = ein("123456789");
    let v1 = NormalizationProfile::new(c, ProfileVersion::new(1), Vec::new()).expect("p1");
    let v2 = NormalizationProfile::new(c, ProfileVersion::new(2), Vec::new()).expect("p2");
    let po = PoNumber::new("PO-1").expect("po");
    let r = CustomerInvoiceRef::new("INV-1").expect("ref");
    let k1 = derive_invoice_key(
        &c,
        &v1.normalize_po(&po).expect("n"),
        &v1.normalize_ref(&r).expect("n"),
    );
    let k2 = derive_invoice_key(
        &c,
        &v2.normalize_po(&po).expect("n"),
        &v2.normalize_ref(&r).expect("n"),
    );
    assert_eq!(k1, k2);
}

#[test]
fn fr_inv_03_prop_distinct_field_pairs_give_distinct_keys() {
    let strat = (
        proptest::string::string_regex("[ -~]{1,20}").expect("regex"),
        proptest::string::string_regex("[ -~]{1,20}").expect("regex"),
        proptest::string::string_regex("[ -~]{1,20}").expect("regex"),
        proptest::string::string_regex("[ -~]{1,20}").expect("regex"),
    );
    let c = ein("000000001");
    runner()
        .run(&strat, |(po1, r1, po2, r2)| {
            let k1 = key(&c, &po1, &r1);
            let k2 = key(&c, &po2, &r2);
            if (&po1, &r1) == (&po2, &r2) {
                prop_assert_eq!(k1, k2);
            } else {
                prop_assert_ne!(k1, k2);
            }
            Ok(())
        })
        .expect("property holds");
}

#[test]
fn fr_inv_03_prop_customer_digits_always_separate_keys() {
    let strat = ("[0-9]{9}", "[0-9]{9}");
    runner()
        .run(&strat, |(d1, d2)| {
            let k1 = key(&ein(&d1), "PO", "REF");
            let k2 = key(&ein(&d2), "PO", "REF");
            prop_assert_eq!(k1 == k2, d1 == d2);
            Ok(())
        })
        .expect("property holds");
}
