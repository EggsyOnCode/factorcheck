//! FR-REG-06 and FR-REC-04 `[AMENDED D-43]` with real operators (D-s4-l4e-5): one signed run intent authorizes
//! up to `declared_invoices` evaluations, so a reconciliation over two or more distinct invoice keys works.
//! Before this, the operator kept its replay cache per (run, nonce) and so evaluated one element per run, and
//! every run with two or more invoice keys failed. Two levels here:
//!   - the enclave engine with three real in-process operators (the real VOPRF shares, the real attestation
//!     verifier, real HPKE), and
//!   - the composed node over HTTP with 2 and 3 invoices.

use crate::common::*;
use crate::fr_rec_03_node_enclave::{
    genuine_items, honest_claim, run_claim_with, run_with, world_with,
};
use factorcheck_domain::reconciliation::{
    CustomerSection, EvidenceItem, EvidenceVerification, InvoiceEntry, PseudonymSecret,
    ReconciliationError, RunPeriod, SupplierInput, VerifiedEvidence,
};
use factorcheck_domain::shared::{
    Date, Instant, InvoiceKey, InvoiceStatus, KeyEpoch, Nonce, ParticipantId, ParticipantRole,
    ProgramId, RunId, SEALED_INPUT_INFO,
};
use factorcheck_domain::shared::{Ed25519PublicKey, Ed25519Signature, FactorPseudonym, HexBytes};
use factorcheck_enclave::{
    derive_keypair, generate_keypair, EnclaveError, Engine, EngineConfig, HpkeOpener, HpkeSealer,
    InputKind, OperatorProxy, Parts, ProxyError, RunIntent,
};
use factorcheck_enclave_host::attestation::{
    EnclaveAttestationVerifier, Pcrs, TrustedRoot, VerifierConfig,
};
use factorcheck_operator::{KeyShare, Operator, OperatorConfig};
use factorcheck_ports::{
    AttestationDoc, AttestationKind, BlindedElement, Clock, EnclaveIntentToken, OperatorIndex,
    OprfOperator, ParticipantKeys, PortError,
};
use factorcheck_voprf_threshold::ShareEvaluation;
use rand_core::OsRng;
use std::sync::{Arc, OnceLock};

// ---- the enclave engine with three real operators -----------------------------------------------------------------

struct NoFactors;

impl ParticipantKeys for NoFactors {
    fn signing_key(&self, _: &ParticipantId) -> Result<Option<Ed25519PublicKey>, PortError> {
        Ok(None)
    }
    fn pseudonym_key(
        &self,
        _: &ProgramId,
        _: &FactorPseudonym,
    ) -> Result<Option<Ed25519PublicKey>, PortError> {
        Ok(None)
    }
}

#[derive(Clone)]
struct FixedClock(i64);

impl Clock for FixedClock {
    fn now(&self) -> Instant {
        Instant::from_millis(self.0)
    }
}

type RealOperator = Operator<NoFactors, FixedClock, EnclaveAttestationVerifier, OsRng>;

/// The engine's operator proxy over three real in-process operators: the same relaying as the node's HTTP
/// proxy (the intent plus the attestation document), without the HTTP hop.
struct DirectProxy {
    operators: Vec<Arc<RealOperator>>,
    attestation: Arc<OnceLock<AttestationDoc>>,
}

impl DirectProxy {
    fn operator(&self, index: u8) -> Result<&Arc<RealOperator>, ProxyError> {
        usize::from(index)
            .checked_sub(1)
            .and_then(|i| self.operators.get(i))
            .ok_or(ProxyError::Unavailable)
    }
}

impl OperatorProxy for DirectProxy {
    fn share_public_key(&self, operator: u8, epoch: KeyEpoch) -> Result<[u8; 32], ProxyError> {
        self.operator(operator)?
            .share_key(epoch)
            .map(|k| k.key)
            .map_err(|_| ProxyError::Unavailable)
    }

    fn evaluate(
        &self,
        intent: &RunIntent,
        operator: u8,
        blinded: [u8; 32],
    ) -> Result<ShareEvaluation, ProxyError> {
        let token = EnclaveIntentToken {
            run_id: intent.run_id,
            declared_invoices: intent.declared_invoices,
            expiry: intent.expiry,
            nonce: intent.nonce,
            enclave_key: Ed25519PublicKey::from_bytes(intent.enclave_key),
            attestation: self
                .attestation
                .get()
                .cloned()
                .ok_or(ProxyError::Unavailable)?,
            signature: Ed25519Signature::from_bytes(intent.signature),
        };
        match self
            .operator(operator)?
            .evaluate_for_run(&token, &BlindedElement(blinded))
        {
            Ok((evaluated, proof)) => Ok(ShareEvaluation {
                operator,
                evaluated: evaluated.0,
                proof: proof.0,
            }),
            Err(PortError::RateLimited) => Err(ProxyError::RateLimited),
            Err(PortError::IntentRejected) => Err(ProxyError::IntentRejected),
            Err(_) => Err(ProxyError::Unavailable),
        }
    }
}

/// No entry of these runs carries evidence, so the verifier is never consulted; it refuses anything.
struct NoEvidence;

impl EvidenceVerification for NoEvidence {
    fn verified_evidence(&self, _: &EvidenceItem) -> Result<VerifiedEvidence, ReconciliationError> {
        Err(ReconciliationError::InvalidInput)
    }
}

struct EngineWorld {
    engine: Engine<HpkeSealer<OsRng>, HpkeOpener, NoEvidence, DirectProxy, OsRng>,
    operators: Vec<Arc<RealOperator>>,
    hpke_public: [u8; 32],
}

fn engine_world() -> EngineWorld {
    let now = wall_ms();
    let root = TrustedRoot::from_pem(&env().ca_pem).expect("root");
    let verifier = EnclaveAttestationVerifier::new(VerifierConfig {
        root,
        pcrs: Pcrs {
            pcr0: [0; 48],
            pcr1: [0; 48],
            pcr2: [0; 48],
        },
        accept_simulated_enclave: true,
    });
    let shares = dealt_shares();
    let operators: Vec<Arc<RealOperator>> = (0..3)
        .map(|i| {
            Arc::new(Operator::new(
                OperatorConfig::new(ProgramId::from_bytes([0u8; 32])),
                KeyEpoch::new(1),
                KeyShare::from_bytes(OperatorIndex(i as u8 + 1), shares[i]).expect("share"),
                NoFactors,
                FixedClock(now),
                verifier.clone(),
                OsRng,
            ))
        })
        .collect();
    let attestation = Arc::new(OnceLock::new());
    let (hpke_secret, hpke_public) = derive_keypair(&[5u8; 32]);
    let engine = Engine::new(
        EngineConfig {
            params: factorcheck_domain::reconciliation::RunParams {
                min_grade: factorcheck_domain::shared::EvidenceGrade::A,
                remittance_window_business_days: 5,
                holidays: Vec::new(),
                roll_forward_tolerance: usd(0),
                bucket_bounds_bp: vec![500, 2000, 5000],
                concentration_limit: factorcheck_domain::shared::BasisPoints::new(10_000)
                    .expect("bp"),
            },
            simulated: true,
            key_epoch: KeyEpoch::new(1),
            operators: vec![1, 2, 3],
            threshold: 2,
        },
        ed25519_dalek::SigningKey::from_bytes(&[6u8; 32]),
        hpke_public,
        Parts {
            sealer: HpkeSealer::new(OsRng),
            opener: HpkeOpener::new(hpke_secret),
            verifier: NoEvidence,
            proxy: DirectProxy {
                operators: operators.clone(),
                attestation: attestation.clone(),
            },
            rng: OsRng,
        },
    );
    attestation
        .set(AttestationDoc {
            kind: AttestationKind::Simulated,
            document: HexBytes::new(engine.attestation_document()),
        })
        .expect("set once");
    EngineWorld {
        engine,
        operators,
        hpke_public,
    }
}

/// Runs the engine over `n` distinct invoice keys and returns the engine's answer and the world.
fn compute_with(n: u8) -> (Result<(), EnclaveError>, EngineWorld, RunId) {
    let mut w = engine_world();
    let run = RunId::from_bytes([0x31; 16]);
    let supplier = Actor::new(ParticipantRole::Supplier, 1);
    let input = SupplierInput {
        run_id: run,
        program_id: ProgramId::from_bytes([0x22; 32]),
        participant: supplier.id,
        period: RunPeriod {
            start: Date::from_ymd(2026, 3, 1).expect("date"),
            end: Date::from_ymd(2026, 3, 31).expect("date"),
        },
        pseudonym_secret: PseudonymSecret::from_bytes([9u8; 32]),
        customers: vec![CustomerSection {
            customer: evidence_customer(),
            opening_receivable: usd(0),
            closing_receivable: usd(i128::from(n) * 1_000),
            invoices: (1..=n)
                .map(|i| InvoiceEntry {
                    invoice_key: InvoiceKey::from_bytes([i; 32]),
                    status: InvoiceStatus::Approved,
                    approved: Some(usd(1_000)),
                    paid: usd(0),
                    paid_date: None,
                    credited: usd(0),
                    evidence: Vec::new(),
                })
                .collect(),
        }],
    };
    let (_, reply_public) = generate_keypair(&mut OsRng);
    let mut aad = run.as_bytes().to_vec();
    aad.extend_from_slice(supplier.id.as_bytes());
    aad.push(0x02);
    let sealed = <HpkeSealer<OsRng> as factorcheck_enclave::Sealer>::seal(
        &HpkeSealer::new(OsRng),
        &w.hpke_public,
        SEALED_INPUT_INFO.as_bytes(),
        &aad,
        &serde_json::to_vec(&input).expect("json"),
    )
    .expect("seal");
    w.engine
        .submit(
            run,
            supplier.id,
            reply_public,
            InputKind::SupplierFacts,
            &sealed.enc,
            &sealed.ciphertext,
        )
        .expect("submit");
    let expiry = Instant::from_millis(wall_ms() + 5 * 60_000);
    w.engine
        .run_intent(run, u32::from(n), expiry, Nonce::from_bytes([1; 16]))
        .expect("run intent");
    let result = w.engine.compute(run).map(|_| ());
    (result, w, run)
}

#[test]
fn fr_rec_04_enclave_with_real_operators_one_invoice_works() {
    let (result, w, run) = compute_with(1);
    result.expect("one invoice key, one evaluation per operator asked");
    let asked: u32 = w.operators.iter().map(|o| o.run_usage(&run)).sum();
    assert_eq!(asked, 2, "2 of 3 operators asked once");
}

#[test]
fn fr_reg_06_enclave_with_real_operators_two_invoices_under_one_run_intent_work() {
    let (result, w, run) = compute_with(2);
    result.expect("two distinct invoice keys under one signed run intent");
    let asked: u32 = w.operators.iter().map(|o| o.run_usage(&run)).sum();
    assert_eq!(asked, 4, "two elements at each of the two operators asked");
    assert!(w.operators.iter().all(|o| o.run_usage(&run) <= 2));
}

#[test]
fn fr_reg_06_enclave_with_real_operators_three_invoices_under_one_run_intent_work() {
    let (result, w, run) = compute_with(3);
    result.expect("three distinct invoice keys under one signed run intent");
    let asked: u32 = w.operators.iter().map(|o| o.run_usage(&run)).sum();
    assert_eq!(asked, 6);
    assert!(
        w.operators.iter().all(|o| o.run_usage(&run) <= 3),
        "no operator evaluated more than the declared 3"
    );
}

#[test]
fn fr_reg_06_enclave_with_real_operators_five_invoices_stay_within_the_declared_quota() {
    let (result, w, run) = compute_with(5);
    result.expect("five distinct invoice keys");
    assert!(w.operators.iter().all(|o| o.run_usage(&run) <= 5));
}

// ---- the composed node over HTTP -------------------------------------------------------------------------------------

#[test]
fn fr_reg_06_node_a_run_over_two_invoices_completes() {
    let fx = world_with(&Opts::new());
    let (state, alerts) = run_claim_with(&fx, genuine_items(), &honest_claim(), None, 1, |_| {});
    assert_eq!(
        state, "published",
        "two distinct invoice keys no longer fail with reconciliation.invalid_input"
    );
    assert!(
        alerts.iter().any(|t| t == "over_advance_detected"),
        "the genuine invoice stays usable and its tag joined the factor's purchase: {alerts:?}"
    );
}

#[test]
fn fr_reg_06_node_a_run_over_three_invoices_completes() {
    let fx = world_with(&Opts::new());
    let (state, alerts) = run_claim_with(&fx, genuine_items(), &honest_claim(), None, 2, |_| {});
    assert_eq!(state, "published", "three distinct invoice keys");
    assert!(
        alerts.iter().any(|t| t == "over_advance_detected"),
        "{alerts:?}"
    );
}

#[test]
fn fr_reg_06_node_the_single_invoice_run_is_unchanged() {
    let fx = world_with(&Opts::new());
    let (state, alerts) = run_with(&fx, genuine_items(), |_| {});
    assert_eq!(state, "published");
    assert!(alerts.iter().any(|t| t == "over_advance_detected"));
}
