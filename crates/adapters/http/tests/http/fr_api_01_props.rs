//! FR-API-01 and NFR-09 properties (NFR-02: fixed seed, no persistence of failures).

use crate::common::*;
use factorcheck_http::request_signing_message;
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

fn runner() -> TestRunner {
    let config = Config {
        cases: 64,
        failure_persistence: None,
        ..Config::default()
    };
    TestRunner::new_with_rng(config, TestRng::from_seed(RngAlgorithm::ChaCha, &[7u8; 32]))
}

#[test]
fn fr_api_01_prop_signing_message_has_the_documented_layout() {
    let strat = (
        "[A-Z]{3,7}",
        "/v1/[a-z0-9/?=&]{0,40}",
        proptest::collection::vec(any::<u8>(), 0..64),
        "[0-9]{1,13}",
        "[0-9a-f]{32}",
        proptest::option::of("[!-~]{1,128}"),
    );
    runner()
        .run(&strat, |(method, target, body, ts, nonce, key)| {
            let m = request_signing_message(&method, &target, &body, &ts, &nonce, key.as_deref());
            prop_assert_eq!(
                &m,
                &message(&method, &target, &body, &ts, &nonce, key.as_deref())
            );
            let text = String::from_utf8(m).expect("ascii");
            let lines: Vec<&str> = text.split('\n').collect();
            prop_assert_eq!(lines.len(), 7);
            prop_assert_eq!(lines[0], "factorcheck/request/v1");
            prop_assert_eq!(lines[3], sha256_hex(&body));
            prop_assert_eq!(lines[6], key.as_deref().unwrap_or(""));
            Ok(())
        })
        .expect("property");
}

#[test]
fn fr_api_01_prop_any_body_gets_a_well_formed_response() {
    // Whatever bytes arrive on a signed mutating route, the adapter answers with a documented status and,
    // for failures, the error body; it never panics.
    let w = World::new();
    let targets = [
        "/v1/programs".to_string(),
        format!("/v1/programs/{}/offers", program_hex()),
        format!("/v1/purchases/{}/close", purchase_hex()),
        format!("/v1/runs/{}/inputs", run_hex()),
    ];
    runner()
        .run(
            &(0usize..4, proptest::collection::vec(any::<u8>(), 0..200)),
            |(t, body)| {
                let ts = NOW.to_string();
                let req = sign_with(
                    &w.factor.key,
                    &w.factor.id_hex(),
                    "POST",
                    &targets[t],
                    body,
                    (&ts, &w.fresh_nonce()),
                    Some("k-prop"),
                );
                let r = w.api.handle(req);
                prop_assert!(
                    matches!(r.status, 201 | 204 | 400 | 409 | 422),
                    "status {}",
                    r.status
                );
                if r.status >= 400 {
                    let b: serde_json::Value = serde_json::from_slice(&r.body).expect("error json");
                    prop_assert!(b["error"]["code"].is_string());
                }
                Ok(())
            },
        )
        .expect("property");
}

#[test]
fn fr_api_01_prop_arbitrary_targets_never_panic() {
    let w = World::new();
    runner()
        .run(&"/[a-z0-9/?=&%.-]{0,60}", |target| {
            let r = w.public_get(&target);
            prop_assert!(r.status < 600 && r.status >= 200);
            Ok(())
        })
        .expect("property");
}
