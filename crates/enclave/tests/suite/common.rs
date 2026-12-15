//! Fixtures: fakes for HPKE (TEST ONLY), the operator rig, the evidence verifier, and a small world builder.

use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use factorcheck_domain::reconciliation::{
    evaluate, CustomerSection, EvidenceItem, EvidenceVerification, FactorInput, InvoiceEntry,
    PseudonymSecret, PurchaseEntry, ReceiptEntry, ReconciliationError, RunOutput, RunParams,
    RunPeriod, SupplierInput, VerifiedEvidence, VerifiedStatus,
};
use factorcheck_domain::shared::{
    BasisPoints, CustomerId, CustomerKind, Date, EvidenceGrade, EvidenceMethod, FactorPseudonym,
    HexBytes, Instant, InvoiceKey, InvoiceStatus, KeyEpoch, Money, Nonce, ParticipantId, ProgramId,
    PurchaseId, RunId, SourceId, SourceType, Tag, ENCLAVE_INTENT_SIGNATURE_DOMAIN,
};
use factorcheck_enclave::{
    CryptoError, Engine, EngineConfig, InputKind, Opener, OperatorProxy, Parts, ProxyError,
    RunIntent, Sealed, Sealer,
};
use factorcheck_voprf_threshold::ShareEvaluation;
use rand_core::{CryptoRng, RngCore};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use voprf::{Ristretto255, VoprfServer};

pub const SUPPLIER: u8 = 100;
pub const SECRET: [u8; 32] = [7; 32];
pub const T0: i64 = 1_800_000_000_000;
pub const ENCLAVE_HPKE: [u8; 32] = [9; 32];
/// `enc` of every input sealed by `seal_input` (the fake opener only opens inputs sealed for this key).
pub const INPUT_ENC: [u8; 32] = [0xe0; 32];

// ---- small constructors ---------------------------------------------------------------------------------

pub fn usd(minor: i128) -> Money {
    Money::usd(minor).expect("non-negative")
}

pub fn who(n: u8) -> ParticipantId {
    ParticipantId::from_bytes([n; 16])
}

pub fn run_id() -> RunId {
    RunId::from_bytes([0x11; 16])
}

pub fn program() -> ProgramId {
    ProgramId::from_bytes([0x22; 32])
}

pub fn date(day: u8) -> Date {
    Date::from_ymd(2026, 3, day).expect("date")
}

pub fn period() -> RunPeriod {
    RunPeriod {
        start: date(1),
        end: date(31),
    }
}

pub fn ikey(n: u8) -> InvoiceKey {
    InvoiceKey::from_bytes([n; 32])
}

pub fn reply_key(participant: u8) -> [u8; 32] {
    [0xb0 + participant % 16; 32]
}

pub fn enclave_key() -> SigningKey {
    SigningKey::from_bytes(&[200; 32])
}

pub fn nonce(n: u8) -> Nonce {
    Nonce::from_bytes([n; 16])
}

pub fn params() -> RunParams {
    RunParams {
        min_grade: EvidenceGrade::A,
        remittance_window_business_days: 5,
        holidays: Vec::new(),
        roll_forward_tolerance: usd(0),
        bucket_bounds_bp: vec![500, 2000, 5000],
        concentration_limit: BasisPoints::new(10_000).expect("bp"),
    }
}

pub fn config(simulated: bool) -> EngineConfig {
    EngineConfig {
        params: params(),
        simulated,
        key_epoch: KeyEpoch::new(1),
        operators: vec![1, 2, 3],
        threshold: 2,
    }
}

// ---- deterministic randomness ---------------------------------------------------------------------------

/// Deterministic generator (NFR-02); implements the crypto marker only because the engine's bound asks for it.
#[derive(Clone)]
pub struct DetRng(pub u64);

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

fn scalar_from(seed: u64) -> Scalar {
    let mut wide = [0u8; 64];
    DetRng(seed).fill_bytes(&mut wide);
    Scalar::from_bytes_mod_order_wide(&wide)
}

// ---- TEST-ONLY HPKE fakes -------------------------------------------------------------------------------

/// One recorded call of the sealing seam.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealCall {
    pub recipient_pk: [u8; 32],
    pub info: Vec<u8>,
    pub aad: Vec<u8>,
    pub plaintext: Vec<u8>,
}

/// TEST ONLY identity sealer: `enc` is the recipient key and the ciphertext is the plaintext. It exists only in
/// this test crate; the enclave has no default sealer (D-41).
#[derive(Clone, Default)]
pub struct TestOnlyIdentitySealer {
    pub calls: Rc<RefCell<Vec<SealCall>>>,
    pub fail: Rc<RefCell<bool>>,
}

impl Sealer for TestOnlyIdentitySealer {
    fn seal(
        &self,
        recipient_pk: &[u8; 32],
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Sealed, CryptoError> {
        if *self.fail.borrow() {
            return Err(CryptoError);
        }
        self.calls.borrow_mut().push(SealCall {
            recipient_pk: *recipient_pk,
            info: info.to_vec(),
            aad: aad.to_vec(),
            plaintext: plaintext.to_vec(),
        });
        Ok(Sealed {
            enc: recipient_pk.to_vec(),
            ciphertext: plaintext.to_vec(),
        })
    }
}

/// `aad` of a sealed input per `docs/wire/sealed-input.md`: run (16) || from (16) || kind byte.
pub fn input_aad(run: &RunId, from: &ParticipantId, kind: InputKind) -> Vec<u8> {
    let mut aad = run.as_bytes().to_vec();
    aad.extend_from_slice(from.as_bytes());
    aad.push(match kind {
        InputKind::FactorBook => 0x01,
        InputKind::SupplierFacts => 0x02,
    });
    aad
}

/// `aad` of a sealed output: run (16) || recipient (16).
pub fn output_aad(run: &RunId, recipient: &ParticipantId) -> Vec<u8> {
    let mut aad = run.as_bytes().to_vec();
    aad.extend_from_slice(recipient.as_bytes());
    aad
}

/// Seals `plaintext` for the fake opener: the ciphertext carries the AAD it was sealed under, so the opener
/// fails exactly when the engine presents another AAD (models AEAD associated-data binding).
pub fn seal_input(aad: &[u8], plaintext: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let mut ciphertext = u16::try_from(aad.len())
        .expect("aad")
        .to_be_bytes()
        .to_vec();
    ciphertext.extend_from_slice(aad);
    ciphertext.extend_from_slice(plaintext);
    (INPUT_ENC.to_vec(), ciphertext)
}

/// `(info, aad)` of one open.
pub type OpenCall = (Vec<u8>, Vec<u8>);

/// TEST ONLY opener matching `seal_input`; records `(info, aad)` of every open.
#[derive(Clone, Default)]
pub struct TestOnlyOpener {
    pub calls: Rc<RefCell<Vec<OpenCall>>>,
}

impl Opener for TestOnlyOpener {
    fn open(
        &self,
        info: &[u8],
        aad: &[u8],
        enc: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.calls.borrow_mut().push((info.to_vec(), aad.to_vec()));
        if info != factorcheck_domain::shared::SEALED_INPUT_INFO.as_bytes() || enc != INPUT_ENC {
            return Err(CryptoError);
        }
        let len = usize::from(u16::from_be_bytes(
            ciphertext
                .get(..2)
                .ok_or(CryptoError)?
                .try_into()
                .map_err(|_| CryptoError)?,
        ));
        let sealed_aad = ciphertext.get(2..2 + len).ok_or(CryptoError)?;
        if sealed_aad != aad {
            return Err(CryptoError);
        }
        Ok(ciphertext[2 + len..].to_vec())
    }
}

// ---- evidence verifier ----------------------------------------------------------------------------------

/// Proof bytes the test verifier understands: `<grade>:<customer>:<invoice n>:<approved>`. The verifier proves
/// that grade together with the facts of an unpaid Approved invoice of that customer (D-s4-l4enclavefacts-1).
pub fn proof(grade: u8, customer_n: u8, invoice_n: u8, approved: i128) -> Vec<u8> {
    format!("{}:{customer_n}:{invoice_n}:{approved}", grade as char).into_bytes()
}

/// `proof(..)` of a Paid invoice: paid in full on 2026-03-`day`.
pub fn proof_paid(grade: u8, customer_n: u8, invoice_n: u8, approved: i128, day: u8) -> Vec<u8> {
    format!(
        "{}:{customer_n}:{invoice_n}:{approved}:paid:{day}",
        grade as char
    )
    .into_bytes()
}

/// Verifies `proof(..)` bytes and fails every other proof; records the proofs it was asked about.
#[derive(Clone, Default)]
pub struct TestVerifier {
    pub calls: Rc<RefCell<Vec<Vec<u8>>>>,
    pub reject_all: Rc<RefCell<bool>>,
}

impl EvidenceVerification for TestVerifier {
    fn verified_evidence(
        &self,
        item: &EvidenceItem,
    ) -> Result<VerifiedEvidence, ReconciliationError> {
        self.calls.borrow_mut().push(item.proof.as_slice().to_vec());
        if *self.reject_all.borrow() {
            return Err(ReconciliationError::InvalidInput);
        }
        let text = std::str::from_utf8(item.proof.as_slice())
            .map_err(|_| ReconciliationError::InvalidInput)?;
        let parts: Vec<&str> = text.split(':').collect();
        let (grade, customer_n, invoice_n, approved, paid_day) = match parts.as_slice() {
            [g, c, n, a] => (*g, *c, *n, *a, None),
            [g, c, n, a, "paid", day] => (*g, *c, *n, *a, Some(*day)),
            _ => return Err(ReconciliationError::InvalidInput),
        };
        let grade = match grade {
            "A" => EvidenceGrade::A,
            "B" => EvidenceGrade::B,
            "C" => EvidenceGrade::C,
            _ => return Err(ReconciliationError::InvalidInput),
        };
        let customer_n: u8 = customer_n.parse().map_err(bad_input)?;
        let invoice_n: u8 = invoice_n.parse().map_err(bad_input)?;
        let approved = Money::usd(approved.parse().map_err(bad_input)?).map_err(bad_input)?;
        let status = match paid_day {
            None => VerifiedStatus {
                status: InvoiceStatus::Approved,
                paid: Some(Money::usd(0).map_err(bad_input)?),
                paid_date: None,
            },
            Some(day) => VerifiedStatus {
                status: InvoiceStatus::Paid,
                paid: Some(approved),
                paid_date: Some(
                    Date::from_ymd(2026, 3, day.parse().map_err(bad_input)?).map_err(bad_input)?,
                ),
            },
        };
        Ok(VerifiedEvidence {
            grade,
            captured_at: item.captured_at,
            customer: CustomerId::new(CustomerKind::Ein, &format!("{customer_n:09}"))
                .map_err(bad_input)?,
            invoice_key: ikey(invoice_n),
            paid_status_reported: true,
            approved: Some(approved),
            status: Some(status),
        })
    }
}

// ---- threshold operator rig -----------------------------------------------------------------------------

/// What the rig saw of one `evaluate` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyCall {
    pub operator: u8,
    pub blinded: [u8; 32],
    pub intent: RunIntent,
    /// The intent signature verified under the intent's own `enclave_key`, `docs/wire/intent.md` encoding.
    pub signature_valid: bool,
}

/// Three operators holding Shamir shares `whole + slope * i` of one PRF key. Fault injection per operator.
#[derive(Clone)]
pub struct ProxyRig {
    whole: [u8; 32],
    slope: Scalar,
    pub calls: Rc<RefCell<Vec<ProxyCall>>>,
    pub down: Rc<RefCell<Vec<u8>>>,
    pub equivocating: Rc<RefCell<Vec<u8>>>,
    rng: Rc<RefCell<DetRng>>,
    used: Rc<RefCell<BTreeMap<u8, u32>>>,
}

impl ProxyRig {
    pub fn new(seed: u64) -> ProxyRig {
        ProxyRig {
            whole: scalar_from(seed).to_bytes(),
            slope: scalar_from(seed + 1),
            calls: Rc::default(),
            down: Rc::default(),
            equivocating: Rc::default(),
            rng: Rc::new(RefCell::new(DetRng(seed + 2))),
            used: Rc::default(),
        }
    }

    fn share(&self, operator: u8) -> [u8; 32] {
        let whole: Option<Scalar> = Scalar::from_canonical_bytes(self.whole).into();
        (whole.expect("canonical") + self.slope * Scalar::from(u64::from(operator))).to_bytes()
    }

    fn server(&self, operator: u8) -> VoprfServer<Ristretto255> {
        VoprfServer::<Ristretto255>::new_with_key(&self.share(operator)).expect("share")
    }

    /// The tag the whole key gives to invoice `n` (epoch 1): first 32 bytes of the PRF output (D-s2-l2c-3).
    pub fn tag(&self, n: u8) -> Tag {
        let out = VoprfServer::<Ristretto255>::new_with_key(&self.whole)
            .expect("key")
            .evaluate(ikey(n).as_bytes())
            .expect("evaluate");
        let mut value = [0u8; 32];
        value.copy_from_slice(&out.as_slice()[..32]);
        Tag::new(value, KeyEpoch::new(1))
    }
}

/// `docs/wire/intent.md` enclave intent body, written from the document.
pub fn intent_message(intent: &RunIntent) -> Vec<u8> {
    let mut message = ENCLAVE_INTENT_SIGNATURE_DOMAIN.as_bytes().to_vec();
    message.extend_from_slice(intent.run_id.as_bytes());
    message.extend_from_slice(&intent.declared_invoices.to_be_bytes());
    message.extend_from_slice(&intent.expiry.millis().to_be_bytes());
    message.extend_from_slice(intent.nonce.as_bytes());
    message.extend_from_slice(&intent.enclave_key);
    message
}

pub fn intent_signature_valid(intent: &RunIntent) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(&intent.enclave_key) else {
        return false;
    };
    key.verify_strict(
        &intent_message(intent),
        &Signature::from_bytes(&intent.signature),
    )
    .is_ok()
}

impl OperatorProxy for ProxyRig {
    fn share_public_key(&self, operator: u8, epoch: KeyEpoch) -> Result<[u8; 32], ProxyError> {
        if epoch != KeyEpoch::new(1) {
            return Err(ProxyError::UnknownEpoch);
        }
        Ok(self.server(operator).get_public_key().compress().to_bytes())
    }

    fn evaluate(
        &self,
        intent: &RunIntent,
        operator: u8,
        blinded: [u8; 32],
    ) -> Result<ShareEvaluation, ProxyError> {
        let valid = intent_signature_valid(intent);
        self.calls.borrow_mut().push(ProxyCall {
            operator,
            blinded,
            intent: intent.clone(),
            signature_valid: valid,
        });
        if self.down.borrow().contains(&operator) {
            return Err(ProxyError::Unavailable);
        }
        if !valid {
            return Err(ProxyError::IntentRejected);
        }
        let mut used = self.used.borrow_mut();
        let count = used.entry(operator).or_insert(0);
        *count += 1;
        if *count > intent.declared_invoices {
            return Err(ProxyError::RateLimited);
        }
        let server = if self.equivocating.borrow().contains(&operator) {
            let other = scalar_from(9_999 + u64::from(operator)).to_bytes();
            VoprfServer::<Ristretto255>::new_with_key(&other).expect("key")
        } else {
            self.server(operator)
        };
        let element = voprf::BlindedElement::<Ristretto255>::deserialize(&blinded)
            .map_err(|_| ProxyError::IntentRejected)?;
        let result = server.blind_evaluate(&mut *self.rng.borrow_mut(), &element);
        let evaluated: [u8; 32] = result
            .message
            .serialize()
            .as_slice()
            .try_into()
            .map_err(|_| ProxyError::Unavailable)?;
        let proof: [u8; 64] = result
            .proof
            .serialize()
            .as_slice()
            .try_into()
            .map_err(|_| ProxyError::Unavailable)?;
        Ok(ShareEvaluation {
            operator,
            evaluated,
            proof,
        })
    }
}

// ---- canonical JSON of inputs (test side) ---------------------------------------------------------------

/// Canonical JSON (`docs/wire/canonical-json.md`): sorted keys, no whitespace. Test inputs hold no control
/// characters, so serde_json's string escaping equals the canonical escaping.
pub fn canonical(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let parts: Vec<String> = keys
                .iter()
                .map(|k| {
                    format!(
                        "{}:{}",
                        serde_json::to_string(k).expect("key"),
                        canonical(&map[*k])
                    )
                })
                .collect();
            format!("{{{}}}", parts.join(","))
        }
        serde_json::Value::Array(items) => {
            format!(
                "[{}]",
                items.iter().map(canonical).collect::<Vec<_>>().join(",")
            )
        }
        other => other.to_string(),
    }
}

pub fn canonical_bytes<T: serde::Serialize>(value: &T) -> Vec<u8> {
    canonical(&serde_json::to_value(value).expect("to_value")).into_bytes()
}

// ---- inputs -----------------------------------------------------------------------------------------------

pub fn evidence(proof: &[u8], reported: bool) -> EvidenceItem {
    EvidenceItem {
        source_id: SourceId::new("portal").expect("source"),
        source_type: SourceType::CustomerPortal,
        method: EvidenceMethod::ZkTlsPresentation,
        captured_at: Instant::from_millis(T0),
        paid_status_reported: reported,
        proof: HexBytes::new(proof.to_vec()),
    }
}

pub fn invoice(n: u8, approved: i128) -> InvoiceEntry {
    InvoiceEntry {
        invoice_key: ikey(n),
        status: InvoiceStatus::Approved,
        approved: Some(usd(approved)),
        paid: usd(0),
        paid_date: None,
        credited: usd(0),
        evidence: vec![evidence(&proof(b'A', n, n, approved), true)],
    }
}

pub fn section(c: u8, invoices: Vec<InvoiceEntry>) -> CustomerSection {
    let closing: i128 = invoices
        .iter()
        .map(|i| i.approved.map_or(0, |m| m.minor()))
        .sum();
    CustomerSection {
        customer: CustomerId::new(CustomerKind::Ein, &format!("{c:09}")).expect("customer"),
        opening_receivable: usd(0),
        closing_receivable: usd(closing),
        invoices,
    }
}

pub fn supplier_input(customers: Vec<CustomerSection>) -> SupplierInput {
    SupplierInput {
        run_id: run_id(),
        program_id: program(),
        participant: who(SUPPLIER),
        period: period(),
        pseudonym_secret: PseudonymSecret::from_bytes(SECRET),
        customers,
    }
}

pub fn purchase(
    rig: &ProxyRig,
    p: u8,
    invoice_n: u8,
    face: i128,
    outstanding: i128,
) -> PurchaseEntry {
    PurchaseEntry {
        purchase_id: PurchaseId::from_bytes([0x40 + p; 16]),
        tag: rig.tag(invoice_n),
        face: usd(face),
        outstanding: usd(outstanding),
        receipts: Vec::<ReceiptEntry>::new(),
    }
}

pub fn factor_input(f: u8, purchases: Vec<PurchaseEntry>) -> FactorInput {
    FactorInput {
        run_id: run_id(),
        program_id: program(),
        participant: who(f),
        factor: FactorPseudonym::from_bytes([f; 16]),
        purchases,
    }
}

/// The standard scenario: customer 1 owns invoice 1 (1000) and customer 2 owns invoice 2 (500); factor 1 funded
/// invoice 1 with 1500 outstanding (an over-advance on customer 1, the only alert), factor 2 funded invoice 2
/// cleanly.
pub struct Scenario {
    pub supplier: SupplierInput,
    pub factor1: FactorInput,
    pub factor2: FactorInput,
}

pub fn scenario(rig: &ProxyRig) -> Scenario {
    Scenario {
        supplier: supplier_input(vec![
            section(1, vec![invoice(1, 1000)]),
            section(2, vec![invoice(2, 500)]),
        ]),
        factor1: factor_input(1, vec![purchase(rig, 1, 1, 1000, 1500)]),
        factor2: factor_input(2, vec![purchase(rig, 2, 2, 500, 500)]),
    }
}

/// The scenario with two invoices only for a smaller quota.
pub fn invoice_count(s: &Scenario) -> u32 {
    u32::try_from(
        s.supplier
            .customers
            .iter()
            .map(|c| c.invoices.len())
            .sum::<usize>(),
    )
    .expect("count")
}

// ---- the world --------------------------------------------------------------------------------------------

pub type TestEngine =
    Engine<TestOnlyIdentitySealer, TestOnlyOpener, TestVerifier, ProxyRig, DetRng>;

pub struct World {
    pub engine: TestEngine,
    pub sealer: TestOnlyIdentitySealer,
    pub opener: TestOnlyOpener,
    pub verifier: TestVerifier,
    pub rig: ProxyRig,
}

pub fn world_with(simulated: bool, rng_seed: u64, rig: ProxyRig) -> World {
    let sealer = TestOnlyIdentitySealer::default();
    let opener = TestOnlyOpener::default();
    let verifier = TestVerifier::default();
    let engine = Engine::new(
        config(simulated),
        enclave_key(),
        ENCLAVE_HPKE,
        Parts {
            sealer: sealer.clone(),
            opener: opener.clone(),
            verifier: verifier.clone(),
            proxy: rig.clone(),
            rng: DetRng(rng_seed),
        },
    );
    World {
        engine,
        sealer,
        opener,
        verifier,
        rig,
    }
}

/// Simulated engine over a rig with key seed 1000.
pub fn world() -> World {
    world_with(true, 1, ProxyRig::new(1000))
}

pub fn submit_factor(
    w: &mut World,
    f: &FactorInput,
) -> Result<(), factorcheck_enclave::EnclaveError> {
    let aad = input_aad(&f.run_id, &f.participant, InputKind::FactorBook);
    let (enc, ciphertext) = seal_input(&aad, &canonical_bytes(f));
    w.engine.submit(
        f.run_id,
        f.participant,
        reply_key(f.participant.as_bytes()[0]),
        InputKind::FactorBook,
        &enc,
        &ciphertext,
    )
}

pub fn submit_supplier(
    w: &mut World,
    s: &SupplierInput,
) -> Result<(), factorcheck_enclave::EnclaveError> {
    let aad = input_aad(&s.run_id, &s.participant, InputKind::SupplierFacts);
    let (enc, ciphertext) = seal_input(&aad, &canonical_bytes(s));
    w.engine.submit(
        s.run_id,
        s.participant,
        reply_key(SUPPLIER),
        InputKind::SupplierFacts,
        &enc,
        &ciphertext,
    )
}

pub fn submit_scenario(w: &mut World, s: &Scenario) {
    submit_supplier(w, &s.supplier).expect("supplier");
    submit_factor(w, &s.factor1).expect("factor 1");
    submit_factor(w, &s.factor2).expect("factor 2");
}

pub fn expiry() -> Instant {
    Instant::from_millis(T0 + 5 * 60_000)
}

pub fn declare(w: &mut World, declared: u32) -> RunIntent {
    w.engine
        .run_intent(run_id(), declared, expiry(), nonce(1))
        .expect("run intent")
}

/// A world with the standard scenario submitted and the run intent declared for it.
pub fn ready(simulated: bool, rng_seed: u64) -> (World, Scenario) {
    let rig = ProxyRig::new(1000);
    let s = scenario(&rig);
    let mut w = world_with(simulated, rng_seed, rig);
    submit_scenario(&mut w, &s);
    let n = invoice_count(&s);
    declare(&mut w, n);
    (w, s)
}

/// What the domain engine gives for the scenario with the rig's tags (the reference for the sealed outputs).
pub fn expected_outputs(w: &World, s: &Scenario, simulated: bool) -> Vec<RunOutput> {
    let tags: BTreeMap<InvoiceKey, Tag> =
        [1u8, 2].iter().map(|n| (ikey(*n), w.rig.tag(*n))).collect();
    evaluate(
        &w.verifier,
        &params(),
        &tags,
        &s.supplier,
        &[s.factor1.clone(), s.factor2.clone()],
        simulated,
    )
    .expect("evaluate")
}

fn bad_input<E>(_: E) -> ReconciliationError {
    ReconciliationError::InvalidInput
}
