//! FR-REG-03, D-08 gate 2: RFC 9497 Appendix A.1.2 (ristretto255-SHA512, VOPRF mode) vectors from
//! `testdata/vectors/voprf_ristretto255_sha512.json`.

use crate::common::{array32, array64, hex_decode, DetRng};
use curve25519_dalek::ristretto::CompressedRistretto;
use curve25519_dalek::scalar::Scalar;
use factorcheck_voprf_threshold::{
    combine_and_finalize, finalize_hash, verify_share, Client, ShareEvaluation, ThresholdError,
};
use sha2::{Digest, Sha512};
use voprf::{BlindedElement, Ristretto255, VoprfServer};

struct Vector {
    name: String,
    batch_size: usize,
    inputs: Vec<Vec<u8>>,
    blinds: Vec<[u8; 32]>,
    blinded: Vec<[u8; 32]>,
    evaluated: Vec<[u8; 32]>,
    proof: [u8; 64],
    outputs: Vec<[u8; 64]>,
}

struct Vectors {
    sk: [u8; 32],
    pk: [u8; 32],
    vectors: Vec<Vector>,
}

fn load() -> Vectors {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/vectors/voprf_ristretto255_sha512.json"
    );
    let text = std::fs::read_to_string(path).expect("vector file");
    let json: serde_json::Value = serde_json::from_str(&text).expect("json");
    let list = |v: &serde_json::Value, key: &str| -> Vec<Vec<u8>> {
        v[key]
            .as_array()
            .expect("array")
            .iter()
            .map(|x| hex_decode(x.as_str().expect("string")))
            .collect()
    };
    let vectors = json["vectors"]
        .as_array()
        .expect("vectors")
        .iter()
        .map(|v| Vector {
            name: v["name"].as_str().expect("name").to_string(),
            batch_size: usize::try_from(v["batch_size"].as_u64().expect("batch")).expect("small"),
            inputs: list(v, "inputs"),
            blinds: list(v, "blinds").iter().map(|b| array32(b)).collect(),
            blinded: list(v, "blinded_elements")
                .iter()
                .map(|b| array32(b))
                .collect(),
            evaluated: list(v, "evaluation_elements")
                .iter()
                .map(|b| array32(b))
                .collect(),
            proof: array64(&hex_decode(v["proof"].as_str().expect("proof"))),
            outputs: list(v, "outputs").iter().map(|b| array64(b)).collect(),
        })
        .collect();
    Vectors {
        sk: array32(&hex_decode(json["sk_sm"].as_str().expect("sk"))),
        pk: array32(&hex_decode(json["pk_sm"].as_str().expect("pk"))),
        vectors,
    }
}

fn scalar(bytes: [u8; 32]) -> Scalar {
    Option::from(Scalar::from_canonical_bytes(bytes)).expect("canonical scalar")
}

#[test]
fn fr_reg_03_rfc9497_vector_file_has_the_three_vectors() {
    let v = load();
    let names: Vec<&str> = v.vectors.iter().map(|x| x.name.as_str()).collect();
    assert_eq!(names, ["A.1.2.1", "A.1.2.2", "A.1.2.3"]);
    assert_eq!(
        v.vectors.iter().map(|x| x.batch_size).collect::<Vec<_>>(),
        [1, 1, 2]
    );
}

#[test]
fn fr_reg_03_rfc9497_server_key_gives_the_published_public_key() {
    let v = load();
    let server = VoprfServer::<Ristretto255>::new_with_key(&v.sk).expect("sk_sm");
    assert_eq!(server.get_public_key().compress().to_bytes(), v.pk);
}

#[test]
fn fr_reg_03_rfc9497_server_evaluation_and_prf_output_match_vectors() {
    let v = load();
    let server = VoprfServer::<Ristretto255>::new_with_key(&v.sk).expect("sk_sm");
    let mut rng = DetRng::new(3);
    for vec in &v.vectors {
        for i in 0..vec.batch_size {
            let blinded =
                BlindedElement::<Ristretto255>::deserialize(&vec.blinded[i]).expect("elem");
            let result = server.blind_evaluate(&mut rng, &blinded);
            assert_eq!(
                result.message.serialize().as_slice(),
                vec.evaluated[i],
                "{}",
                vec.name
            );
            let out = server.evaluate(&vec.inputs[i]).expect("evaluate");
            assert_eq!(out.as_slice(), vec.outputs[i], "{} output", vec.name);
        }
    }
}

#[test]
fn fr_reg_03_rfc9497_threshold_verify_and_finalize_match_outputs_for_single_evaluations() {
    let v = load();
    for vec in v.vectors.iter().filter(|x| x.batch_size == 1) {
        let client = Client::deterministic_blind_unchecked(&vec.inputs[0], scalar(vec.blinds[0]))
            .expect("blind")
            .state;
        let share = ShareEvaluation {
            operator: 1,
            evaluated: vec.evaluated[0],
            proof: vec.proof,
        };
        let verified = verify_share(&vec.inputs[0], &client, &share, &v.pk)
            .unwrap_or_else(|e| panic!("{}: proof must verify: {e:?}", vec.name));
        let out = combine_and_finalize(&vec.inputs[0], &client, &[verified], 1).expect("finalize");
        assert_eq!(out, vec.outputs[0], "{}", vec.name);
    }
}

#[test]
fn fr_reg_03_rfc9497_tampered_vector_proof_or_evaluation_fails_verification() {
    let v = load();
    let vec = &v.vectors[0];
    let client = Client::deterministic_blind_unchecked(&vec.inputs[0], scalar(vec.blinds[0]))
        .expect("blind")
        .state;

    let mut bad_proof = vec.proof;
    bad_proof[40] ^= 0x01; // inside s, keeps it canonical
    let share = ShareEvaluation {
        operator: 1,
        evaluated: vec.evaluated[0],
        proof: bad_proof,
    };
    assert!(verify_share(&vec.inputs[0], &client, &share, &v.pk).is_err());

    // A different, valid evaluation element under the genuine proof.
    let other = v.vectors[1].evaluated[0];
    let share = ShareEvaluation {
        operator: 1,
        evaluated: other,
        proof: vec.proof,
    };
    assert!(matches!(
        verify_share(&vec.inputs[0], &client, &share, &v.pk),
        Err(ThresholdError::ProofVerification)
    ));
}

#[test]
fn fr_reg_03_rfc9497_finalize_hash_matches_outputs_including_the_batch_vector() {
    let v = load();
    for vec in &v.vectors {
        for i in 0..vec.batch_size {
            let evaluated = CompressedRistretto(vec.evaluated[i])
                .decompress()
                .expect("point");
            let unblinded = (scalar(vec.blinds[i]).invert() * evaluated)
                .compress()
                .to_bytes();
            let ours = finalize_hash(&vec.inputs[i], &unblinded);
            assert_eq!(ours, vec.outputs[i], "{} item {i}", vec.name);

            // Independent construction, RFC 9497 3.3.3: hashInput = I2OSP(len(input), 2) || input ||
            // I2OSP(len(element), 2) || element || "Finalize", SHA-512.
            let mut h = Sha512::new();
            h.update(
                u16::try_from(vec.inputs[i].len())
                    .expect("small")
                    .to_be_bytes(),
            );
            h.update(&vec.inputs[i]);
            h.update(32u16.to_be_bytes());
            h.update(unblinded);
            h.update(b"Finalize");
            let expect: [u8; 64] = h.finalize().into();
            assert_eq!(ours, expect, "{} item {i} independent", vec.name);
        }
    }
}
