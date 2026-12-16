//! NFR-11: one threshold evaluation round on localhost: blind, evaluate at three real operators over loopback
//! HTTP, verify each DLEQ proof against the operator's published share key, combine two shares into the tag.

use crate::operators::{BenchKeys, Operators};
use crate::support::{derive, nanos, p99_measurement, setup, sha256, BenchRng, WallClock};
use crate::{BenchError, Measurement, RunConfig};
use ed25519_dalek::{Signer as _, SigningKey};
use factorcheck_domain::shared::{
    Ed25519PublicKey, Ed25519Signature, FactorPseudonym, Instant, InvoiceKey, Nonce, PurchaseId,
    INTENT_SIGNATURE_DOMAIN,
};
use factorcheck_node::HttpOperator;
use factorcheck_ports::{Clock, IntentToken, OprfOperator};
use factorcheck_voprf_client::{derive_tag, Intent, OperatorEndpoint};

/// Factors the rounds rotate over, so that no factor reaches the operators' per-factor quota (FR-REG-06).
const FACTORS: usize = 10;
const WARMUP_ROUNDS: usize = 5;

struct Factor {
    pseudonym: FactorPseudonym,
    key: SigningKey,
}

fn token(factor: &Factor, n: u64, now: Instant) -> IntentToken {
    let purchase = PurchaseId::from_bytes(derive::<16>("purchase", &[&n.to_be_bytes()]));
    let nonce = Nonce::from_bytes(derive::<16>("nonce", &[&n.to_be_bytes()]));
    let expiry = Instant::from_millis(now.millis() + 5 * 60 * 1000);
    let mut message = INTENT_SIGNATURE_DOMAIN.as_bytes().to_vec();
    message.extend_from_slice(factor.pseudonym.as_bytes());
    message.extend_from_slice(purchase.as_bytes());
    message.extend_from_slice(&expiry.millis().to_be_bytes());
    message.extend_from_slice(nonce.as_bytes());
    IntentToken {
        factor: factor.pseudonym,
        purchase_id: purchase,
        expiry,
        nonce,
        signature: Ed25519Signature::from_bytes(factor.key.sign(&message).to_bytes()),
    }
}

pub(crate) fn run(config: &RunConfig) -> Result<Measurement, BenchError> {
    let mut rng = BenchRng::new("threshold-round", 1);
    let mut keys = BenchKeys::default();
    let mut factors = Vec::new();
    for _ in 0..FACTORS {
        let key = SigningKey::from_bytes(&rng.bytes32());
        let public = key.verifying_key().to_bytes();
        let pseudonym = FactorPseudonym::from_bytes(derive::<16>("factor", &[&public]));
        keys.0
            .insert(*pseudonym.as_bytes(), Ed25519PublicKey::from_bytes(public));
        factors.push(Factor { pseudonym, key });
    }
    let (_, shares) = crate::operators::deal(&mut rng);
    let operators = Operators::start(&keys, &shares, 11)?;
    let clients: Vec<HttpOperator> = operators
        .addrs
        .iter()
        .map(|a| HttpOperator::new(*a))
        .collect();
    let mut endpoints = Vec::new();
    for client in &clients {
        let published = client
            .share_key(operators.epoch)
            .map_err(|e| setup("share key", e))?;
        endpoints.push(OperatorEndpoint {
            operator: client,
            published,
        });
    }
    let clock = WallClock;
    let mut samples = Vec::with_capacity(config.round_samples);
    let mut discarded = 0u64;
    for n in 0..(WARMUP_ROUNDS + config.round_samples) as u64 {
        let factor = &factors[usize::try_from(n).unwrap_or(0) % FACTORS];
        let intent = token(factor, n, clock.now());
        let invoice = InvoiceKey::from_bytes(sha256(
            &[b"bench-invoice".as_slice(), &n.to_be_bytes()].concat(),
        ));
        let started = std::time::Instant::now();
        let derived = derive_tag(
            &invoice,
            operators.epoch,
            Intent::Factor(&intent),
            &endpoints,
            &mut rng,
        )
        .map_err(|e| setup("threshold round", e))?;
        let elapsed = nanos(started.elapsed());
        discarded += derived.discarded.len() as u64 + derived.failed.len() as u64;
        if n >= WARMUP_ROUNDS as u64 {
            samples.push(elapsed);
        }
    }
    p99_measurement(
        "threshold_round",
        &samples,
        format!(
            "{} run: {} timed rounds after {WARMUP_ROUNDS} warm-up rounds, three operators, 2 of 3 threshold",
            config.label, config.round_samples
        ),
        "one factor-side tag derivation: blinding the invoice key, one evaluation request to each of the \
         three real operators over loopback HTTP (intent signature, expiry, quota and replay checks and \
         the VOPRF evaluation with its DLEQ proof at the operator), DLEQ verification of every answer \
         against the published share key, and combining two shares into the tag"
            .to_string(),
        "signing the intent token and opening it at the node (registration API), fetching the published \
         share keys (done once before timing), the register call and the tag log"
            .to_string(),
        vec![
            ("operators".to_string(), 3),
            ("threshold".to_string(), 2),
            ("discarded_or_failed_evaluations".to_string(), discarded),
        ],
    )
}
