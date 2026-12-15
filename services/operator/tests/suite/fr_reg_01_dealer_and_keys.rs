//! FR-REG-01 (D-08): three operators each hold one Shamir share (2-of-3, ristretto255) and publish their share
//! public keys per key epoch; the dealer is test-only, under `services/operator/dev/`, behind `dev-dealer`.

use crate::common::*;
use curve25519_dalek::ristretto::CompressedRistretto;
use factorcheck_operator::dealer::{deal_2_of_3, DEALER_WARNING};
use factorcheck_operator::KeyShare;
use factorcheck_ports::{OperatorIndex, OprfOperator, PortError, SharePublicKey};
use factorcheck_voprf_threshold::{combine_and_finalize, lagrange_coefficients_at_zero};
use std::path::PathBuf;
use zeroize::ZeroizeOnDrop;

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn whole_public_key(whole: &[u8; 32]) -> [u8; 32] {
    voprf::VoprfServer::<voprf::Ristretto255>::new_with_key(whole)
        .expect("key")
        .get_public_key()
        .compress()
        .to_bytes()
}

fn share_keys(r: &Rig) -> Vec<SharePublicKey> {
    r.operators
        .iter()
        .map(|o| o.share_key(epoch()).expect("key"))
        .collect()
}

#[test]
fn fr_reg_01_dealer_returns_three_shares_with_operator_indices_one_to_three() {
    let shares = deal_2_of_3(&whole_key(1), &mut DetRng::new(1)).expect("deal");
    let indices: Vec<u8> = shares.iter().map(|s| s.index().0).collect();
    assert_eq!(indices, [1, 2, 3]);
}

#[test]
fn fr_reg_01_share_public_keys_are_distinct_and_differ_from_the_whole_key() {
    let whole = whole_key(2);
    let shares = deal_2_of_3(&whole, &mut DetRng::new(2)).expect("deal");
    let pks: Vec<[u8; 32]> = shares.iter().map(KeyShare::public_key).collect();
    assert_ne!(pks[0], pks[1]);
    assert_ne!(pks[0], pks[2]);
    assert_ne!(pks[1], pks[2]);
    let whole_pk = whole_public_key(&whole);
    assert!(
        pks.iter().all(|pk| *pk != whole_pk),
        "no operator holds the whole key"
    );
}

#[test]
fn fr_reg_01_any_two_share_public_keys_interpolate_to_the_whole_public_key() {
    let whole = whole_key(3);
    let shares = deal_2_of_3(&whole, &mut DetRng::new(3)).expect("deal");
    let expect = whole_public_key(&whole);
    for (a, b) in [(0usize, 1usize), (0, 2), (1, 2)] {
        let indices = [shares[a].index().0, shares[b].index().0];
        let lambda = lagrange_coefficients_at_zero(&indices).expect("lagrange");
        let pa = CompressedRistretto(shares[a].public_key())
            .decompress()
            .expect("point");
        let pb = CompressedRistretto(shares[b].public_key())
            .decompress()
            .expect("point");
        let combined = (lambda[0] * pa + lambda[1] * pb).compress().to_bytes();
        assert_eq!(combined, expect, "pair {a},{b}");
    }
}

#[test]
fn fr_reg_01_dealing_is_deterministic_for_a_seeded_rng_and_varies_with_the_rng() {
    let whole = whole_key(4);
    let pks = |seed: u64| -> Vec<[u8; 32]> {
        deal_2_of_3(&whole, &mut DetRng::new(seed))
            .expect("deal")
            .iter()
            .map(KeyShare::public_key)
            .collect()
    };
    assert_eq!(pks(10), pks(10));
    assert_ne!(pks(10), pks(11));
}

#[test]
fn fr_reg_01_two_of_three_operators_reproduce_the_whole_key_through_the_voprf_flow() {
    let r = rig(5, config);
    let input = b"invoice-key-fr-reg-01";
    let expect = whole_key_output(&r.whole, input);
    let mut rng = DetRng::new(50);
    for (round, (a, b)) in [(0usize, 1usize), (0, 2), (1, 2)].into_iter().enumerate() {
        let intent = intent(1, 1, T0 + 5 * MINUTE, round as u8 + 1); // fresh nonce per round
        let (client, blinded) = blind(input, &mut rng);
        let mut verified = Vec::new();
        for i in [a, b] {
            let out = r.operators[i]
                .evaluate(&intent, &blinded)
                .expect("evaluate");
            verified.push(
                verify_against_share_key(&r.operators[i], input, &client, &out).expect("proof"),
            );
        }
        let tag = combine_and_finalize(input, &client, &verified, 2).expect("combine");
        assert_eq!(tag, expect, "operators {a},{b}");
    }
}

#[test]
fn fr_reg_01_each_operator_publishes_its_share_public_key_for_its_epoch() {
    let r = rig(6, config);
    let keys = share_keys(&r);
    assert_eq!(
        keys.iter().map(|k| k.operator).collect::<Vec<_>>(),
        [OperatorIndex(1), OperatorIndex(2), OperatorIndex(3)]
    );
    assert!(keys.iter().all(|k| k.epoch == epoch()));
    let shares = deal_2_of_3(&r.whole, &mut DetRng::new(6 + 1000)).expect("deal");
    for (key, share) in keys.iter().zip(&shares) {
        assert_eq!(
            key.key,
            share.public_key(),
            "published key is the share's public key"
        );
    }
}

#[test]
fn fr_reg_01_unknown_key_epoch_is_reported() {
    let r = rig(7, config);
    let err = r.operators[0]
        .share_key(factorcheck_domain::shared::KeyEpoch::new(2))
        .expect_err("unknown");
    assert_eq!(err, PortError::UnknownEpoch);
    assert_eq!(err.code(), "port.unknown_epoch");
}

#[test]
fn fr_reg_01_key_share_rejects_zero_and_non_canonical_scalars() {
    assert!(
        KeyShare::from_bytes(OperatorIndex(1), [0; 32]).is_err(),
        "zero share"
    );
    assert!(
        KeyShare::from_bytes(OperatorIndex(1), [0xff; 32]).is_err(),
        "non-canonical scalar"
    );
    assert!(
        KeyShare::from_bytes(OperatorIndex(0), whole_key(8)).is_err(),
        "index 0 is not an evaluation point"
    );
    let ok = KeyShare::from_bytes(OperatorIndex(2), whole_key(8)).expect("valid share");
    assert_eq!(ok.index(), OperatorIndex(2));
    assert_eq!(ok.public_key(), whole_public_key(&whole_key(8)));
}

#[test]
fn fr_reg_01_dealer_rejects_a_zero_or_non_canonical_whole_key() {
    assert!(deal_2_of_3(&[0; 32], &mut DetRng::new(1)).is_err());
    assert!(deal_2_of_3(&[0xff; 32], &mut DetRng::new(1)).is_err());
}

#[test]
fn fr_reg_01_key_shares_are_zeroize_on_drop_and_never_debug_printable() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<KeyShare>();

    // `Debug` must not be implemented or derived: a share can never reach a log line (NFR-04, NFR-05).
    let mut stack = vec![manifest_dir().join("src")];
    let mut found = false;
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)
            .expect("read_dir")
            .filter_map(Result::ok)
        {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|x| x == "rs") {
                let text = std::fs::read_to_string(&path).expect("read");
                assert!(
                    !text.contains("Debug for KeyShare"),
                    "manual Debug impl for KeyShare"
                );
                let lines: Vec<&str> = text.lines().collect();
                if let Some(at) = lines.iter().position(|l| l.contains("struct KeyShare")) {
                    found = true;
                    let mut i = at;
                    while i > 0
                        && (lines[i - 1].trim_start().starts_with("#[")
                            || lines[i - 1].trim_start().starts_with("///"))
                    {
                        i -= 1;
                        assert!(!lines[i].contains("Debug"), "KeyShare derives Debug");
                    }
                }
            }
        }
    }
    assert!(found, "KeyShare is defined under services/operator/src");
}

#[test]
fn fr_reg_01_dealer_prints_a_test_only_warning() {
    let warning = DEALER_WARNING.to_lowercase();
    assert!(
        warning.contains("test-only"),
        "warning says test-only: {DEALER_WARNING}"
    );
    assert!(
        warning.contains("no single party"),
        "warning explains that real deployments never hold the whole key"
    );
}

#[test]
fn fr_reg_01_dealer_code_lives_under_dev_behind_the_dev_dealer_feature_only() {
    let dev = manifest_dir().join("dev");
    let has_rs = std::fs::read_dir(&dev)
        .expect("services/operator/dev exists")
        .filter_map(Result::ok)
        .any(|e| e.path().extension().is_some_and(|x| x == "rs"));
    assert!(has_rs, "services/operator/dev holds the dealer source");

    let manifest = std::fs::read_to_string(manifest_dir().join("Cargo.toml")).expect("manifest");
    assert!(
        manifest.contains("dev-dealer"),
        "feature dev-dealer is declared"
    );

    // Shamir splitting appears only in the dealer (D-08): nothing under src/ mentions it.
    let mut stack = vec![manifest_dir().join("src")];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir)
            .expect("read_dir")
            .filter_map(Result::ok)
        {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|x| x == "rs") {
                let text = std::fs::read_to_string(&path).expect("read").to_lowercase();
                assert!(
                    !text.contains("shamir"),
                    "{} must not contain Shamir splitting",
                    path.display()
                );
                assert!(
                    !text.contains("unsafe "),
                    "{} contains unsafe",
                    path.display()
                );
            }
        }
    }
}
