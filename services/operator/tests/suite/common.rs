//! Shared fixtures: fakes for the operator's collaborators, intent signing per `docs/wire/intent.md`
//! (written independently of the implementation), and a three-operator rig built with the dev dealer.

use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::{Signer as _, SigningKey};
use factorcheck_domain::shared::{
    Ed25519PublicKey, Ed25519Signature, FactorPseudonym, HexBytes, HpkePublicKey, Instant,
    KeyEpoch, Nonce, ProgramId, PurchaseId, RunId, ENCLAVE_INTENT_SIGNATURE_DOMAIN,
    INTENT_SIGNATURE_DOMAIN,
};
use factorcheck_operator::dealer::deal_2_of_3;
use factorcheck_operator::{KeyShare, Operator, OperatorConfig};
use factorcheck_ports::{
    AttestationDoc, AttestationKind, AttestationVerifier, BlindedElement, Clock,
    EnclaveIntentToken, IntentToken, ParticipantKeys, PortError, VerifiedAttestation, VerifyError,
};
use factorcheck_voprf_threshold::Client;
use rand_core::{CryptoRng, RngCore};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

pub const T0: i64 = 1_800_000_000_000;
pub const MINUTE: i64 = 60_000;
pub const HOUR: i64 = 60 * MINUTE;

/// Deterministic test generator (NFR-02).
pub struct DetRng(u64);

impl DetRng {
    pub fn new(seed: u64) -> DetRng {
        DetRng(seed)
    }
}

impl RngCore for DetRng {
    fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for DetRng {}

/// A canonical, non-zero 32-byte scalar derived from `seed`.
pub fn whole_key(seed: u64) -> [u8; 32] {
    let mut rng = DetRng::new(seed);
    let mut wide = [0u8; 64];
    rng.fill_bytes(&mut wide);
    Scalar::from_bytes_mod_order_wide(&wide).to_bytes()
}

#[derive(Clone)]
pub struct TestClock(Arc<AtomicI64>);

impl TestClock {
    pub fn new(millis: i64) -> TestClock {
        TestClock(Arc::new(AtomicI64::new(millis)))
    }

    pub fn set(&self, millis: i64) {
        self.0.store(millis, Ordering::SeqCst);
    }

    pub fn millis(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

impl Clock for TestClock {
    fn now(&self) -> Instant {
        Instant::from_millis(self.millis())
    }
}

pub fn program() -> ProgramId {
    ProgramId::from_bytes([7; 32])
}

/// Pseudonym keys of the factors that exist in `program()`.
#[derive(Clone, Default)]
pub struct TestKeys(BTreeMap<[u8; 16], Ed25519PublicKey>);

impl TestKeys {
    pub fn with_factors(ns: &[u8]) -> TestKeys {
        let mut map = BTreeMap::new();
        for &n in ns {
            map.insert(
                *factor(n).as_bytes(),
                Ed25519PublicKey::from_bytes(factor_key(n).verifying_key().to_bytes()),
            );
        }
        TestKeys(map)
    }
}

impl ParticipantKeys for TestKeys {
    fn signing_key(
        &self,
        _participant: &factorcheck_domain::shared::ParticipantId,
    ) -> Result<Option<Ed25519PublicKey>, PortError> {
        Ok(None)
    }

    fn pseudonym_key(
        &self,
        program_id: &ProgramId,
        factor: &FactorPseudonym,
    ) -> Result<Option<Ed25519PublicKey>, PortError> {
        if *program_id != program() {
            return Ok(None);
        }
        Ok(self.0.get(factor.as_bytes()).copied())
    }
}

/// Attestation verifier fake: accepts the document `b"sim-ok"` and binds `signing_key`.
#[derive(Clone)]
pub struct TestAttestation {
    pub signing_key: Ed25519PublicKey,
}

pub fn good_attestation() -> AttestationDoc {
    AttestationDoc {
        kind: AttestationKind::Simulated,
        document: HexBytes::new(b"sim-ok".to_vec()),
    }
}

pub fn bad_attestation() -> AttestationDoc {
    AttestationDoc {
        kind: AttestationKind::Simulated,
        document: HexBytes::new(b"forged".to_vec()),
    }
}

impl AttestationVerifier for TestAttestation {
    fn verify(
        &self,
        doc: &AttestationDoc,
        _now: Instant,
    ) -> Result<VerifiedAttestation, VerifyError> {
        if doc.document.as_slice() == b"sim-ok" {
            Ok(VerifiedAttestation {
                kind: AttestationKind::Simulated,
                signing_key: self.signing_key,
                hpke_key: HpkePublicKey::from_bytes([9; 32]),
            })
        } else {
            Err(VerifyError::AttestationChainInvalid)
        }
    }
}

pub fn factor(n: u8) -> FactorPseudonym {
    FactorPseudonym::from_bytes([n; 16])
}

pub fn factor_key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n.wrapping_add(100); 32])
}

pub fn enclave_key() -> SigningKey {
    SigningKey::from_bytes(&[200; 32])
}

pub fn enclave_public() -> Ed25519PublicKey {
    Ed25519PublicKey::from_bytes(enclave_key().verifying_key().to_bytes())
}

pub fn nonce(n: u8) -> Nonce {
    Nonce::from_bytes([n; 16])
}

pub fn purchase(n: u8) -> PurchaseId {
    PurchaseId::from_bytes([n; 16])
}

pub fn epoch() -> KeyEpoch {
    KeyEpoch::new(1)
}

/// `docs/wire/intent.md`: 16 factor || 16 purchase || 8 expiry (i64 BE) || 16 nonce, 56 bytes.
pub fn intent_body(
    factor: &FactorPseudonym,
    purchase_id: &PurchaseId,
    expiry: i64,
    nonce: &Nonce,
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(factor.as_bytes());
    body.extend_from_slice(purchase_id.as_bytes());
    body.extend_from_slice(&expiry.to_be_bytes());
    body.extend_from_slice(nonce.as_bytes());
    assert_eq!(body.len(), 56);
    body
}

pub fn sign_with_domain(key: &SigningKey, domain: &str, body: &[u8]) -> Ed25519Signature {
    let mut message = domain.as_bytes().to_vec();
    message.extend_from_slice(body);
    Ed25519Signature::from_bytes(key.sign(&message).to_bytes())
}

/// A correctly signed factor intent for factor `n` (the pseudonym key is `factor_key(n)`).
pub fn intent(n: u8, purchase_n: u8, expiry: i64, nonce_n: u8) -> IntentToken {
    let (f, p, nn) = (factor(n), purchase(purchase_n), nonce(nonce_n));
    let signature = sign_with_domain(
        &factor_key(n),
        INTENT_SIGNATURE_DOMAIN,
        &intent_body(&f, &p, expiry, &nn),
    );
    IntentToken {
        factor: f,
        purchase_id: p,
        expiry: Instant::from_millis(expiry),
        nonce: nn,
        signature,
    }
}

/// `docs/wire/intent.md` enclave form: run_id || declared u32 BE || expiry i64 BE || nonce || enclave_key.
pub fn enclave_body(
    run: &RunId,
    declared: u32,
    expiry: i64,
    nonce: &Nonce,
    key: &Ed25519PublicKey,
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(run.as_bytes());
    body.extend_from_slice(&declared.to_be_bytes());
    body.extend_from_slice(&expiry.to_be_bytes());
    body.extend_from_slice(nonce.as_bytes());
    body.extend_from_slice(key.as_bytes());
    body
}

pub fn run_id(n: u8) -> RunId {
    RunId::from_bytes([n; 16])
}

pub fn enclave_intent(run_n: u8, declared: u32, expiry: i64, nonce_n: u8) -> EnclaveIntentToken {
    let (run, nn, key) = (run_id(run_n), nonce(nonce_n), enclave_public());
    let signature = sign_with_domain(
        &enclave_key(),
        ENCLAVE_INTENT_SIGNATURE_DOMAIN,
        &enclave_body(&run, declared, expiry, &nn, &key),
    );
    EnclaveIntentToken {
        run_id: run,
        declared_invoices: declared,
        expiry: Instant::from_millis(expiry),
        nonce: nn,
        enclave_key: key,
        attestation: good_attestation(),
        signature,
    }
}

pub type TestOperator = Operator<TestKeys, TestClock, TestAttestation, DetRng>;

pub fn config() -> OperatorConfig {
    OperatorConfig::new(program())
}

/// One operator around `share`, with the factors 1 to 3 known and the clock at `T0`.
pub fn operator_with(
    share: KeyShare,
    cfg: OperatorConfig,
    clock: &TestClock,
    seed: u64,
) -> TestOperator {
    Operator::new(
        cfg,
        epoch(),
        share,
        TestKeys::with_factors(&[1, 2, 3]),
        clock.clone(),
        TestAttestation {
            signing_key: enclave_public(),
        },
        DetRng::new(seed),
    )
}

/// Three operators holding the shares of `whole_key(seed)`, plus the whole key.
pub struct Rig {
    pub clock: TestClock,
    pub operators: Vec<TestOperator>,
    pub whole: [u8; 32],
}

pub fn rig(seed: u64, cfg: impl Fn() -> OperatorConfig) -> Rig {
    let clock = TestClock::new(T0);
    let whole = whole_key(seed);
    let shares = deal_2_of_3(&whole, &mut DetRng::new(seed + 1000)).expect("deal");
    let operators = shares
        .into_iter()
        .enumerate()
        .map(|(i, share)| operator_with(share, cfg(), &clock, seed * 10 + i as u64))
        .collect();
    Rig {
        clock,
        operators,
        whole,
    }
}

pub fn blind(input: &[u8], rng: &mut DetRng) -> (Client, BlindedElement) {
    let result = Client::blind(input, rng).expect("blind");
    let bytes: [u8; 32] = result
        .message
        .serialize()
        .as_slice()
        .try_into()
        .expect("32");
    (result.state, BlindedElement(bytes))
}

pub fn whole_key_output(whole: &[u8; 32], input: &[u8]) -> [u8; 64] {
    voprf::VoprfServer::<voprf::Ristretto255>::new_with_key(whole)
        .expect("key")
        .evaluate(input)
        .expect("evaluate")
        .as_slice()
        .try_into()
        .expect("64")
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Verifies `out` (from `op`) against that operator's published share key, as the client does (FR-REG-02).
pub fn verify_against_share_key(
    op: &TestOperator,
    input: &[u8],
    client: &Client,
    out: &(
        factorcheck_ports::EvaluatedElement,
        factorcheck_ports::DleqProof,
    ),
) -> Result<factorcheck_voprf_threshold::VerifiedShare, factorcheck_voprf_threshold::ThresholdError>
{
    use factorcheck_ports::OprfOperator;
    let published = op.share_key(epoch()).expect("share key");
    let evaluation = factorcheck_voprf_threshold::ShareEvaluation {
        operator: published.operator.0,
        evaluated: out.0 .0,
        proof: out.1 .0,
    };
    factorcheck_voprf_threshold::verify_share(input, client, &evaluation, &published.key)
}
