//! FR-REG-03, D-08 gate 1: a single operator holding the whole key gives, byte for byte, the output of the
//! voprf crate's RFC 9497 VOPRF mode.

use crate::common::{
    blind, evaluate, public_key_of, random_scalar, reference_output, server_for, DetRng,
};
use factorcheck_voprf_threshold::{combine_and_finalize, verify_share};

#[test]
fn fr_reg_03_whole_key_single_operator_matches_voprf_crate_byte_for_byte() {
    let mut rng = DetRng::new(1);
    let key = random_scalar(&mut rng);
    let server = server_for(&key);
    let pk = public_key_of(&server);
    let input = b"invoice-key-0001";

    let (client, blinded) = blind(input, &mut rng);
    let share = evaluate(1, &server, &blinded, &mut rng);
    let verified = verify_share(input, &client, &share, &pk).expect("proof verifies");
    let ours = combine_and_finalize(input, &client, &[verified], 1).expect("finalize");

    let reference = reference_output(input, &client, &server, &blinded, &mut rng);
    assert_eq!(
        ours, reference,
        "threshold finalize equals voprf crate finalize"
    );

    let direct: [u8; 64] = server
        .evaluate(input)
        .expect("evaluate")
        .as_slice()
        .try_into()
        .expect("64 bytes");
    assert_eq!(
        ours, direct,
        "equals the non-interactive PRF output of the whole key"
    );
}

#[test]
fn fr_reg_03_whole_key_equivalence_holds_for_many_inputs_and_operator_indices() {
    let mut rng = DetRng::new(2);
    let key = random_scalar(&mut rng);
    let server = server_for(&key);
    let pk = public_key_of(&server);
    for (n, operator) in [1u8, 2, 3, 7, 255].into_iter().enumerate() {
        let input = format!("invoice-{n}").into_bytes();
        let (client, blinded) = blind(&input, &mut rng);
        let share = evaluate(operator, &server, &blinded, &mut rng);
        let verified = verify_share(&input, &client, &share, &pk).expect("verifies");
        assert_eq!(verified.operator(), operator);
        let ours = combine_and_finalize(&input, &client, &[verified], 1).expect("finalize");
        assert_eq!(
            ours,
            reference_output(&input, &client, &server, &blinded, &mut rng)
        );
    }
}
