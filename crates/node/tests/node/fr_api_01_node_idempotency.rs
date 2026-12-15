//! FR-API-01 / FR-API-03 at node level (lane l4nodetests; D-s4-l4node-4, D-s4-l4node-16): concurrent requests
//! that carry one idempotency key run the use case once and the others replay the stored response.
//!
//! The existing `fr_api_01_node_concurrent_requests_with_one_idempotency_key_have_one_effect` still passes with
//! the per-key slot of `crates/adapters/http` removed, because the application's own command-key idempotency
//! absorbs the duplicates (every request then answers 201 with the same receipt). What only the slot gives is
//! the replay itself: exactly one request runs the use case and every other one is answered from the stored
//! response, which is visible as the `Idempotent-Replay` header and the replay counter. These tests assert that,
//! so they fail when the slot (the lock held from lookup to store) is removed.

use crate::common::*;
use factorcheck_domain::shared::KeyEpoch;
use serde_json::json;
use std::sync::{Arc, Barrier};

const N: usize = 16;

fn replay_count(answers: &[Resp]) -> usize {
    answers
        .iter()
        .filter(|a| a.header("Idempotent-Replay") == Some("true"))
        .count()
}

#[test]
fn fr_api_01_node_concurrent_registrations_with_one_key_replay_all_but_one_answer() {
    let fx = Arc::new(Fixture::world());
    let purchase = fx.offered(&fx.f1);
    let (r, token) = fx.open_intent(&fx.f1, &purchase);
    assert_eq!(r.status, 201, "{}", r.text());
    let tag = fx
        .node()
        .derive_tag(&token.expect("token"), &invoice_key(), KeyEpoch::new(1))
        .expect("tag");
    let barrier = Arc::new(Barrier::new(N));
    let handles: Vec<_> = (0..N)
        .map(|_| {
            let (fx, barrier, purchase) = (fx.clone(), barrier.clone(), purchase.clone());
            std::thread::spawn(move || {
                barrier.wait();
                fx.register_tag(&fx.f1, &purchase, &tag, "slot-register-1")
            })
        })
        .collect();
    let answers: Vec<Resp> = handles
        .into_iter()
        .map(|h| h.join().expect("thread"))
        .collect();
    for a in &answers {
        assert_eq!(a.status, 201, "{}", a.text());
        assert_eq!(a.body, answers[0].body, "the one stored response");
    }
    assert_eq!(
        replay_count(&answers),
        N - 1,
        "one request runs the use case; the other {} are replays of its stored response",
        N - 1
    );
    assert_eq!(fx.log_head().0, 1, "one leaf");
    let metrics = public_get(fx.addr, "/metrics").text();
    assert!(
        metrics.contains(&format!("factorcheck_idempotent_replays_total {}", N - 1)),
        "{metrics}"
    );
}

#[test]
fn fr_api_01_node_concurrent_program_creation_with_one_key_creates_one_program() {
    // A second route and a second use case: creating a program is not naturally idempotent without the key, so
    // without the per-key slot this makes several programs.
    let mut fx = Fixture::start();
    fx.bootstrap();
    let fx = Arc::new(fx);
    let body = json!({"terms": terms(), "key_epoch": KeyEpoch::new(1)});
    let barrier = Arc::new(Barrier::new(N));
    let handles: Vec<_> = (0..N)
        .map(|_| {
            let (fx, barrier, body) = (fx.clone(), barrier.clone(), body.clone());
            std::thread::spawn(move || {
                barrier.wait();
                fx.post(&fx.supplier, "/v1/programs", &body, "slot-program-1")
            })
        })
        .collect();
    let answers: Vec<Resp> = handles
        .into_iter()
        .map(|h| h.join().expect("thread"))
        .collect();
    for a in &answers {
        assert_eq!(a.status, 201, "{}", a.text());
        assert_eq!(a.json(), answers[0].json());
    }
    assert_eq!(replay_count(&answers), N - 1);
}
