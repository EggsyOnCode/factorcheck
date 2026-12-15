//! FR-REG-02 in the composition: the factor client blinds, asks the three real operators over loopback HTTP,
//! verifies each DLEQ proof against that operator's published share key and combines. Registration works with
//! one operator down and fails clearly with two down, writing nothing.

use crate::common::*;
use factorcheck_domain::shared::{KeyEpoch, Tag};
use factorcheck_node::NodeError;

fn tag_with(fx: &Fixture, purchase: &str, f: &Actor) -> Result<Tag, NodeError> {
    let (r, token) = fx.open_intent(f, purchase);
    assert_eq!(r.status, 201, "intent: {}", r.text());
    fx.node()
        .derive_tag(&token.expect("token"), &invoice_key(), KeyEpoch::new(1))
}

#[test]
fn fr_reg_02_node_the_combined_threshold_tag_equals_the_whole_key_prf_output() {
    let fx = Fixture::world();
    let purchase = fx.offered(&fx.f1);
    let tag = tag_with(&fx, &purchase, &fx.f1).expect("tag");
    assert_eq!(
        tag.value(),
        &whole_key_tag(invoice_key().as_bytes()),
        "FR-REG-03 through the composition"
    );
    assert_eq!(tag.epoch(), KeyEpoch::new(1));
}

#[test]
fn fr_reg_02_node_any_two_of_three_operators_give_the_same_tag() {
    let fx = Fixture::world();
    let expected = whole_key_tag(invoice_key().as_bytes());
    // Operator 1 down: operators 2 and 3 answer.
    let p = fx.offered(&fx.f1);
    assert!(fx.node().stop_operator(1));
    let tag = tag_with(&fx, &p, &fx.f1).expect("two of three");
    assert_eq!(tag.value(), &expected);
    assert_eq!(fx.node().status().operators_up, 2);
}

#[test]
fn fr_reg_02_node_operator_three_down_also_gives_the_same_tag() {
    let fx = Fixture::world();
    let p = fx.offered(&fx.f1);
    assert!(fx.node().stop_operator(3));
    let tag = tag_with(&fx, &p, &fx.f1).expect("operators 1 and 2 suffice");
    assert_eq!(tag.value(), &whole_key_tag(invoice_key().as_bytes()));
}

#[test]
fn fr_reg_02_node_registration_still_works_with_one_operator_down() {
    let fx = Fixture::world();
    let p = fx.offered(&fx.f1);
    assert!(fx.node().stop_operator(2));
    let r = fx.register_through_operators(&fx.f1, &p);
    assert_eq!(r.status, 201, "{}", r.text());
    assert_eq!(fx.purchase_state(&fx.f1, &p), "active");
    assert_eq!(fx.log_head().0, 1);
}

#[test]
fn fr_reg_02_node_registration_fails_clearly_with_two_operators_down_and_writes_nothing() {
    let fx = Fixture::world();
    let p = fx.offered(&fx.f1);
    assert!(fx.node().stop_operator(1));
    assert!(fx.node().stop_operator(3));
    let err = tag_with(&fx, &p, &fx.f1).expect_err("one operator is not a threshold");
    assert_eq!(
        err,
        NodeError::InsufficientOperators {
            available: 1,
            required: 2
        }
    );
    assert_eq!(err.code(), "node.insufficient_operators");
    let message = err.to_string();
    assert!(message.contains("1") && message.contains("2"), "{message}");
    assert!(
        !message.contains(&hex(invoice_key().as_bytes())),
        "{message}"
    );
    assert_eq!(fx.log_head().0, 0, "no tag, no registration, no leaf");
    assert_eq!(fx.purchase_state(&fx.f1, &p), "verified");
    assert_eq!(fx.node().status().operators_up, 1);
}

#[test]
fn fr_reg_02_node_all_operators_down_is_the_same_clear_error() {
    let fx = Fixture::world();
    let p = fx.offered(&fx.f1);
    for i in 1u8..=3 {
        assert!(fx.node().stop_operator(i));
    }
    assert!(!fx.node().stop_operator(1), "already stopped");
    let err = tag_with(&fx, &p, &fx.f1).expect_err("no operators");
    assert_eq!(
        err,
        NodeError::InsufficientOperators {
            available: 0,
            required: 2
        }
    );
}

#[test]
fn fr_reg_02_node_the_tag_does_not_depend_on_the_blinding_randomness() {
    let tag_of = |seed: u8| {
        let mut opts = Opts::new();
        opts.seed = seed;
        let mut fx = Fixture::try_start(&opts).expect("start");
        fx.bootstrap();
        let p = fx.offered(&fx.f1);
        *tag_with(&fx, &p, &fx.f1).expect("tag").value()
    };
    assert_eq!(
        tag_of(11),
        tag_of(12),
        "different RNG seeds blind differently and still agree on the tag"
    );
}

#[test]
fn fr_reg_02_node_duplicate_registration_is_409_with_the_tree_size_unchanged() {
    let fx = Fixture::world();
    let p1 = fx.offered(&fx.f1);
    let p2 = fx.offered(&fx.f2);
    let first = fx.register_through_operators(&fx.f1, &p1);
    assert_eq!(first.status, 201, "{}", first.text());
    let (size_before, root_before) = fx.log_head();
    assert_eq!(size_before, 1);
    let second = fx.register_through_operators(&fx.f2, &p2);
    assert_eq!(second.status, 409, "{}", second.text());
    assert_eq!(second.code(), "registry.duplicate_registration");
    let (size_after, root_after) = fx.log_head();
    assert_eq!(size_after, size_before, "tree size unchanged");
    assert_eq!(root_after, root_before, "root unchanged");
    // The rejected purchase cannot open another intent.
    let (r, token) = fx.open_intent(&fx.f2, &p2);
    assert_eq!(
        r.status,
        409,
        "the purchase is already rejected: {}",
        r.text()
    );
    assert!(token.is_none());
}
