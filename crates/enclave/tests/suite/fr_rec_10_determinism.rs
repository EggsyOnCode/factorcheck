//! FR-REC-10, NFR-02 (D-28): the same inputs give byte-identical digests and plaintexts whatever the blinding
//! randomness, the operator subset or the submission order; repeating `compute` returns the same result and
//! does not spend the operators' per-run quota again.

use crate::common::*;

fn run_digests(mut w: World) -> (Vec<[u8; 32]>, Vec<Vec<u8>>) {
    let computed = w.engine.compute(run_id()).expect("compute");
    let digests = computed
        .outputs
        .iter()
        .map(|o| *o.digest.as_bytes())
        .collect();
    let texts = computed
        .outputs
        .iter()
        .map(|o| o.ciphertext.clone())
        .collect();
    (digests, texts)
}

#[test]
fn fr_rec_10_blinding_randomness_does_not_change_digests_or_plaintexts() {
    let (a, _) = ready(true, 1);
    let (b, _) = ready(true, 987_654);
    assert_eq!(run_digests(a), run_digests(b));
}

#[test]
fn fr_rec_10_submission_order_does_not_change_digests() {
    let (a, _) = ready(true, 1);
    let rig = ProxyRig::new(1000);
    let s = scenario(&rig);
    let mut b = world_with(true, 1, rig);
    submit_factor(&mut b, &s.factor2).expect("factor 2");
    submit_factor(&mut b, &s.factor1).expect("factor 1");
    submit_supplier(&mut b, &s.supplier).expect("supplier");
    declare(&mut b, invoice_count(&s));
    assert_eq!(run_digests(a), run_digests(b));
}

#[test]
fn fr_rec_10_the_operator_subset_does_not_change_digests() {
    let (a, _) = ready(true, 1);
    let (b, _) = ready(true, 1);
    b.rig.down.borrow_mut().push(2);
    assert_eq!(run_digests(a), run_digests(b));
}

#[test]
fn fr_rec_10_compute_twice_returns_the_same_result_without_new_operator_calls() {
    let (mut w, _) = ready(true, 1);
    let first = w.engine.compute(run_id()).expect("first");
    let calls = w.rig.calls.borrow().len();
    let second = w.engine.compute(run_id()).expect("second");
    assert_eq!(first, second);
    assert_eq!(
        w.rig.calls.borrow().len(),
        calls,
        "no further quota is spent"
    );
}

#[test]
fn fr_rec_10_signatures_are_deterministic_for_one_key() {
    let (mut a, _) = ready(true, 1);
    let (mut b, _) = ready(true, 2);
    let x = a.engine.compute(run_id()).expect("a");
    let y = b.engine.compute(run_id()).expect("b");
    for (p, q) in x.outputs.iter().zip(&y.outputs) {
        assert_eq!(p.signature, q.signature);
    }
}
