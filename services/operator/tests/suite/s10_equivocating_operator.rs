//! Golden scenario 10 at component level (I5): "Equivocating operator: one operator answers one factor with a
//! different key; DLEQ verification fails and the evaluation is discarded." Three dealt operators, the
//! `voprf-client` tag derivation, and an operator wrapper that equivocates for one factor only.

use crate::common::*;
use factorcheck_domain::shared::{FactorPseudonym, InvoiceKey, KeyEpoch};
use factorcheck_ports::{
    BlindedElement, DleqProof, EnclaveIntentToken, EvaluatedElement, IntentToken, OperatorIndex,
    OprfOperator, PortError, SharePublicKey,
};
use factorcheck_voprf_client::{derive_tag, Intent, OperatorEndpoint, TagError};

/// Answers `victim` with `rogue`'s key and everyone else with `honest`'s; publishes the honest share key.
struct Equivocator<'a> {
    honest: &'a TestOperator,
    rogue: &'a TestOperator,
    victim: FactorPseudonym,
}

impl OprfOperator for Equivocator<'_> {
    fn share_key(&self, epoch: KeyEpoch) -> Result<SharePublicKey, PortError> {
        self.honest.share_key(epoch)
    }

    fn evaluate(
        &self,
        intent: &IntentToken,
        blinded: &BlindedElement,
    ) -> Result<(EvaluatedElement, DleqProof), PortError> {
        if intent.factor == self.victim {
            self.rogue.evaluate(intent, blinded)
        } else {
            self.honest.evaluate(intent, blinded)
        }
    }

    fn evaluate_for_run(
        &self,
        intent: &EnclaveIntentToken,
        blinded: &BlindedElement,
    ) -> Result<(EvaluatedElement, DleqProof), PortError> {
        self.honest.evaluate_for_run(intent, blinded)
    }
}

fn invoice_key(n: u8) -> InvoiceKey {
    InvoiceKey::from_bytes([n; 32])
}

fn endpoints<'a>(
    ops: &'a [&'a dyn OprfOperator],
    published: &'a [SharePublicKey],
) -> Vec<OperatorEndpoint<'a>> {
    ops.iter()
        .zip(published)
        .map(|(operator, key)| OperatorEndpoint {
            operator: *operator,
            published: *key,
        })
        .collect()
}

fn published(r: &Rig) -> Vec<SharePublicKey> {
    r.operators
        .iter()
        .map(|o| o.share_key(epoch()).expect("published"))
        .collect()
}

#[test]
fn s10_equivocating_operator_fails_dleq_and_its_evaluation_is_discarded() {
    let honest = rig(101, config);
    let rogue = rig(202, config); // the key the equivocator answers the victim with
    let victim = factor(1);
    let eq2 = Equivocator {
        honest: &honest.operators[1],
        rogue: &rogue.operators[1],
        victim,
    };
    let ops: [&dyn OprfOperator; 3] = [&honest.operators[0], &eq2, &honest.operators[2]];
    let published = published(&honest);
    let token = intent(1, 1, T0 + 5 * MINUTE, 1);
    let key = invoice_key(7);

    let derived = derive_tag(
        &key,
        epoch(),
        Intent::Factor(&token),
        &endpoints(&ops, &published),
        &mut DetRng::new(1),
    )
    .expect("operators 1 and 3 still verify");

    assert_eq!(
        derived.discarded,
        [OperatorIndex(2)],
        "the equivocating operator's evaluation is discarded"
    );
    assert_eq!(derived.used, [OperatorIndex(1), OperatorIndex(3)]);
    assert_eq!(
        *derived.tag.value(),
        whole_key_output(&honest.whole, key.as_bytes())[..32],
        "tag is the whole-key tag"
    );
    assert_eq!(derived.tag.epoch(), epoch());
}

#[test]
fn s10_no_tag_is_accepted_when_fewer_than_two_operators_verify() {
    let honest = rig(103, config);
    let rogue = rig(204, config);
    let victim = factor(1);
    let eq2 = Equivocator {
        honest: &honest.operators[1],
        rogue: &rogue.operators[1],
        victim,
    };
    let published = published(&honest);
    let token = intent(1, 1, T0 + 5 * MINUTE, 1);

    // Only operators 1 and the equivocating 2 are consulted: one verified share is not enough (I5).
    let ops: [&dyn OprfOperator; 2] = [&honest.operators[0], &eq2];
    let result = derive_tag(
        &invoice_key(7),
        epoch(),
        Intent::Factor(&token),
        &endpoints(&ops, &published[..2]),
        &mut DetRng::new(2),
    );
    match result {
        Err(TagError::InsufficientShares {
            verified,
            discarded,
        }) => {
            assert_eq!(verified, 1);
            assert_eq!(discarded, [OperatorIndex(2)]);
        }
        other => panic!("expected InsufficientShares, got {other:?}"),
    }
}

#[test]
fn s10_the_same_operator_answers_other_factors_honestly() {
    let honest = rig(105, config);
    let rogue = rig(206, config);
    let eq2 = Equivocator {
        honest: &honest.operators[1],
        rogue: &rogue.operators[1],
        victim: factor(1),
    };
    let ops: [&dyn OprfOperator; 3] = [&honest.operators[0], &eq2, &honest.operators[2]];
    let published = published(&honest);
    let token = intent(2, 1, T0 + 5 * MINUTE, 1); // factor 2 is not the victim
    let key = invoice_key(9);

    let derived = derive_tag(
        &key,
        epoch(),
        Intent::Factor(&token),
        &endpoints(&ops, &published),
        &mut DetRng::new(3),
    )
    .expect("derive");
    assert!(
        derived.discarded.is_empty(),
        "nothing to discard for a non-victim factor"
    );
    assert_eq!(
        derived.used,
        [OperatorIndex(1), OperatorIndex(2), OperatorIndex(3)]
    );
    assert_eq!(
        *derived.tag.value(),
        whole_key_output(&honest.whole, key.as_bytes())[..32]
    );
}

#[test]
fn s10_every_pair_of_honest_operators_derives_the_same_tag_through_the_client() {
    let r = rig(107, config);
    let published = published(&r);
    let token = intent(1, 1, T0 + 5 * MINUTE, 1);
    let key = invoice_key(11);
    let expect = whole_key_output(&r.whole, key.as_bytes());
    for (a, b) in [(0usize, 1usize), (0, 2), (1, 2)] {
        let ops: [&dyn OprfOperator; 2] = [&r.operators[a], &r.operators[b]];
        let pk = [published[a], published[b]];
        let derived = derive_tag(
            &key,
            epoch(),
            Intent::Factor(&token),
            &endpoints(&ops, &pk),
            &mut DetRng::new(4),
        )
        .expect("derive");
        assert_eq!(*derived.tag.value(), expect[..32], "operators {a},{b}");
    }
}

#[test]
fn s10_enclave_principal_derives_tags_through_the_run_path() {
    let r = rig(109, config);
    let published = published(&r);
    let key = invoice_key(13);
    let token = enclave_intent(1, 2, T0 + 5 * MINUTE, 1);
    let ops: [&dyn OprfOperator; 3] = [&r.operators[0], &r.operators[1], &r.operators[2]];
    let derived = derive_tag(
        &key,
        epoch(),
        Intent::Enclave(&token),
        &endpoints(&ops, &published),
        &mut DetRng::new(5),
    )
    .expect("derive");
    assert_eq!(
        *derived.tag.value(),
        whole_key_output(&r.whole, key.as_bytes())[..32]
    );
    // The run quota (2 declared) is consumed per operator by this one tag lookup.
    assert_eq!(r.operators[0].run_usage(&token.run_id), 1);
}
