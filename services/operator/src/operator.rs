//! The operator: intent checks, quota, replay cache and VOPRF evaluation (FR-REG-05, FR-REG-06, D-07, D-43).
//!
//! Evaluation and the DLEQ proof come from the `voprf` crate's server with the key share as its key.

use crate::anchor::AnchorSigner;
use crate::share::KeyShare;
use ed25519_dalek::{Signature, VerifyingKey};
use factorcheck_domain::shared::{
    Ed25519PublicKey, Ed25519Signature, FactorPseudonym, KeyEpoch, ProgramId, RunId,
    ENCLAVE_INTENT_SIGNATURE_DOMAIN, INTENT_SIGNATURE_DOMAIN, MAX_INTENT_LIFETIME_SECS,
};
use factorcheck_ports::{
    AttestationVerifier, BlindedElement, Clock, DleqProof, EnclaveIntentToken, EvaluatedElement,
    IntentToken, OprfOperator, ParticipantKeys, PortError, SharePublicKey,
};
use rand_core::{CryptoRng, RngCore};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Mutex, MutexGuard};

type Evaluation = (EvaluatedElement, DleqProof);

/// Operator settings (config keys `rate_limit`, `intent_expiry_secs`; FR-REG-05, FR-REG-06).
#[derive(Debug, Clone)]
pub struct OperatorConfig {
    /// Program whose pseudonym keys verify factor intents.
    pub program: ProgramId,
    /// Evaluations allowed per factor and window (default 1000, D-07).
    pub rate_limit_max: u32,
    /// Sliding window length in seconds (default 3600).
    pub rate_limit_window_secs: u64,
    /// Maximum intent lifetime from receipt in seconds (default 600).
    pub intent_expiry_secs: u64,
}

impl OperatorConfig {
    /// Defaults of D-07 for `program`.
    pub fn new(program: ProgramId) -> OperatorConfig {
        OperatorConfig {
            program,
            rate_limit_max: 1000,
            rate_limit_window_secs: 3600,
            intent_expiry_secs: MAX_INTENT_LIFETIME_SECS,
        }
    }
}

/// Which principal a replay-cache entry belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Principal {
    Factor([u8; 16]),
    Run([u8; 16]),
}

type SeenKey = (Principal, [u8; 16], [u8; 32]);

#[derive(Default)]
struct State {
    seen: BTreeMap<SeenKey, Evaluation>,
    /// Expiry-ordered index of `seen`: forgetting costs only the entries that expire (NFR-11).
    expiries: BTreeSet<(i64, SeenKey)>,
    windows: BTreeMap<[u8; 16], VecDeque<i64>>,
    runs: BTreeMap<[u8; 16], u32>,
    /// Smallest `declared_invoices` of any valid intent seen per run (D-s4-l4e-5).
    run_limits: BTreeMap<[u8; 16], u32>,
    evaluations: BTreeMap<[u8; 16], u64>,
    limited: BTreeMap<[u8; 16], u64>,
}

/// A threshold VOPRF operator holding one key share.
pub struct Operator<K, C, A, R> {
    config: OperatorConfig,
    epoch: KeyEpoch,
    share: KeyShare,
    keys: K,
    clock: C,
    attestation: A,
    rng: Mutex<R>,
    state: Mutex<State>,
    anchor: Option<AnchorSigner>,
    anchor_any_program: bool,
}

impl State {
    /// Forgets every request whose intent expired at or before `now`.
    fn forget_expired(&mut self, now: i64) {
        while let Some((expiry, key)) = self.expiries.first().copied() {
            if expiry > now {
                break;
            }
            self.expiries.remove(&(expiry, key));
            self.seen.remove(&key);
        }
    }

    fn remember(&mut self, key: SeenKey, expiry: i64, result: Evaluation) {
        self.expiries.insert((expiry, key));
        self.seen.insert(key, result);
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn signature_valid(
    key: &Ed25519PublicKey,
    signature: &Ed25519Signature,
    domain: &str,
    body: &[u8],
) -> bool {
    let Ok(verifying) = VerifyingKey::from_bytes(key.as_bytes()) else {
        return false;
    };
    let mut message = domain.as_bytes().to_vec();
    message.extend_from_slice(body);
    verifying
        .verify_strict(&message, &Signature::from_bytes(signature.as_bytes()))
        .is_ok()
}

impl<K, C, A, R> Operator<K, C, A, R>
where
    K: ParticipantKeys,
    C: Clock,
    A: AttestationVerifier,
    R: RngCore + CryptoRng,
{
    /// Builds an operator for `epoch` around `share`; state starts empty (D-07: in memory).
    pub fn new(
        config: OperatorConfig,
        epoch: KeyEpoch,
        share: KeyShare,
        keys: K,
        clock: C,
        attestation: A,
        rng: R,
    ) -> Self {
        Operator {
            config,
            epoch,
            share,
            keys,
            clock,
            attestation,
            rng: Mutex::new(rng),
            state: Mutex::new(State::default()),
            anchor: None,
            anchor_any_program: false,
        }
    }

    /// Adds the anchor signer that answers `POST /v1/operator/anchor-sign` (FR-REG-09).
    pub fn with_anchor_signer(mut self, signer: AnchorSigner) -> Self {
        self.anchor = Some(signer);
        self
    }

    /// Like [`Operator::with_anchor_signer`] for an operator embedded in a node whose log holds several
    /// programs: the log and the signer's per-program state are the authority, not `OperatorConfig::program`
    /// (D-s5-l5b-6).
    pub fn with_anchor_signer_for_all_programs(mut self, signer: AnchorSigner) -> Self {
        self.anchor = Some(signer);
        self.anchor_any_program = true;
        self
    }

    /// Co-signs an anchor (FR-REG-09): `Unavailable` without a signer, `Integrity` for program or epoch
    /// other than this operator's, otherwise the rules of [`AnchorSigner::sign`].
    pub fn anchor_sign(
        &self,
        program: &ProgramId,
        epoch: u32,
        size: u64,
        root: &[u8; 32],
        nonce: u64,
    ) -> Result<factorcheck_ports::AnchorSignature, PortError> {
        let signer = self.anchor.as_ref().ok_or(PortError::Unavailable)?;
        if (!self.anchor_any_program && *program != self.config.program)
            || epoch != self.epoch.get()
        {
            return Err(PortError::Integrity);
        }
        signer.sign(program, epoch, size, root, nonce)
    }

    /// Accepted evaluations of `factor` inside the sliding window.
    pub fn usage(&self, factor: &FactorPseudonym) -> u32 {
        let now = self.clock.now().millis();
        let mut state = lock(&self.state);
        let window = self.window_ms();
        let units = state.windows.entry(*factor.as_bytes()).or_default();
        Self::prune(units, now, window);
        u32::try_from(units.len()).unwrap_or(u32::MAX)
    }

    /// Evaluations counted against `run`.
    pub fn run_usage(&self, run: &RunId) -> u32 {
        lock(&self.state)
            .runs
            .get(run.as_bytes())
            .copied()
            .unwrap_or(0)
    }

    /// Prometheus text for `docs/wire/metrics.md`: counts per factor, never inputs.
    pub fn metrics_text(&self) -> String {
        let state = lock(&self.state);
        let mut out = String::new();
        out.push_str("# TYPE factorcheck_operator_evaluations_total counter\n");
        for (factor, n) in &state.evaluations {
            out.push_str(&format!(
                "factorcheck_operator_evaluations_total{{factor=\"{}\"}} {n}\n",
                FactorPseudonym::from_bytes(*factor).to_hex()
            ));
        }
        out.push_str("# TYPE factorcheck_operator_rate_limited_total counter\n");
        for (factor, n) in &state.limited {
            out.push_str(&format!(
                "factorcheck_operator_rate_limited_total{{factor=\"{}\"}} {n}\n",
                FactorPseudonym::from_bytes(*factor).to_hex()
            ));
        }
        out
    }

    fn window_ms(&self) -> i64 {
        i64::try_from(self.config.rate_limit_window_secs)
            .unwrap_or(i64::MAX)
            .saturating_mul(1000)
    }

    /// A unit leaves exactly one window after it was counted.
    fn prune(units: &mut VecDeque<i64>, now: i64, window: i64) {
        while units
            .front()
            .is_some_and(|t| now.saturating_sub(*t) >= window)
        {
            units.pop_front();
        }
    }

    /// Expiry must be in the future and at most `intent_expiry_secs` ahead.
    fn expiry_ok(&self, expiry: i64, now: i64) -> bool {
        let max = i64::try_from(self.config.intent_expiry_secs)
            .unwrap_or(i64::MAX)
            .saturating_mul(1000);
        expiry > now && expiry <= now.saturating_add(max)
    }

    /// Replay rule for the Factor principal: one nonce, one element. A repeat with the same blinded element
    /// returns the cached result; another element is rejected.
    fn replay_factor(
        state: &mut State,
        factor: [u8; 16],
        nonce: [u8; 16],
        blinded: &[u8; 32],
        now: i64,
    ) -> Result<Option<Evaluation>, PortError> {
        state.forget_expired(now);
        let principal = Principal::Factor(factor);
        let mut found = state
            .seen
            .range((principal, nonce, [0u8; 32])..=(principal, nonce, [0xffu8; 32]));
        match found.next() {
            None => Ok(None),
            Some(((_, _, element), r)) if element == blinded => Ok(Some(*r)),
            Some(_) => Err(PortError::IntentRejected),
        }
    }

    fn compute(&self, blinded: &BlindedElement) -> Result<Evaluation, PortError> {
        let element = voprf::BlindedElement::<voprf::Ristretto255>::deserialize(&blinded.0)
            .map_err(|_| PortError::InvalidArgument)?;
        let result = self
            .share
            .server()
            .blind_evaluate(&mut *lock(&self.rng), &element);
        let evaluated: [u8; 32] = result
            .message
            .serialize()
            .as_slice()
            .try_into()
            .map_err(|_| PortError::Internal)?;
        let proof: [u8; 64] = result
            .proof
            .serialize()
            .as_slice()
            .try_into()
            .map_err(|_| PortError::Internal)?;
        Ok((EvaluatedElement(evaluated), DleqProof(proof)))
    }
}

impl<K, C, A, R> OprfOperator for Operator<K, C, A, R>
where
    K: ParticipantKeys,
    C: Clock,
    A: AttestationVerifier,
    R: RngCore + CryptoRng,
{
    fn share_key(&self, epoch: KeyEpoch) -> Result<SharePublicKey, PortError> {
        if epoch != self.epoch {
            return Err(PortError::UnknownEpoch);
        }
        Ok(SharePublicKey {
            operator: self.share.index(),
            epoch,
            key: self.share.public_key(),
        })
    }

    fn evaluate(
        &self,
        intent: &IntentToken,
        blinded: &BlindedElement,
    ) -> Result<Evaluation, PortError> {
        let now = self.clock.now().millis();
        let key = self
            .keys
            .pseudonym_key(&self.config.program, &intent.factor)?
            .ok_or(PortError::IntentRejected)?;
        let mut body = Vec::with_capacity(56);
        body.extend_from_slice(intent.factor.as_bytes());
        body.extend_from_slice(intent.purchase_id.as_bytes());
        body.extend_from_slice(&intent.expiry.millis().to_be_bytes());
        body.extend_from_slice(intent.nonce.as_bytes());
        if !signature_valid(&key, &intent.signature, INTENT_SIGNATURE_DOMAIN, &body) {
            return Err(PortError::IntentRejected);
        }
        if !self.expiry_ok(intent.expiry.millis(), now) {
            return Err(PortError::IntentRejected);
        }
        let factor = *intent.factor.as_bytes();
        let mut state = lock(&self.state);
        let principal = Principal::Factor(factor);
        if let Some(cached) = Self::replay_factor(
            &mut state,
            factor,
            *intent.nonce.as_bytes(),
            &blinded.0,
            now,
        )? {
            return Ok(cached);
        }
        let window = self.window_ms();
        let units = state.windows.entry(factor).or_default();
        Self::prune(units, now, window);
        if units.len() >= usize::try_from(self.config.rate_limit_max).unwrap_or(usize::MAX) {
            *state.limited.entry(factor).or_default() += 1;
            return Err(PortError::RateLimited);
        }
        let result = self.compute(blinded)?;
        state.windows.entry(factor).or_default().push_back(now);
        *state.evaluations.entry(factor).or_default() += 1;
        state.remember(
            (principal, *intent.nonce.as_bytes(), blinded.0),
            intent.expiry.millis(),
            result,
        );
        Ok(result)
    }

    fn evaluate_for_run(
        &self,
        intent: &EnclaveIntentToken,
        blinded: &BlindedElement,
    ) -> Result<Evaluation, PortError> {
        let now = self.clock.now().millis();
        let attested = self
            .attestation
            .verify(&intent.attestation, self.clock.now())
            .map_err(|_| PortError::IntentRejected)?;
        if attested.signing_key != intent.enclave_key {
            return Err(PortError::IntentRejected);
        }
        let mut body = Vec::with_capacity(84);
        body.extend_from_slice(intent.run_id.as_bytes());
        body.extend_from_slice(&intent.declared_invoices.to_be_bytes());
        body.extend_from_slice(&intent.expiry.millis().to_be_bytes());
        body.extend_from_slice(intent.nonce.as_bytes());
        body.extend_from_slice(intent.enclave_key.as_bytes());
        if !signature_valid(
            &intent.enclave_key,
            &intent.signature,
            ENCLAVE_INTENT_SIGNATURE_DOMAIN,
            &body,
        ) {
            return Err(PortError::IntentRejected);
        }
        if !self.expiry_ok(intent.expiry.millis(), now) {
            return Err(PortError::IntentRejected);
        }
        let run = *intent.run_id.as_bytes();
        let mut state = lock(&self.state);
        let principal = Principal::Run(run);
        // The limit only ever falls: the smallest declaration of any valid intent for this run.
        let limit = {
            let entry = state
                .run_limits
                .entry(run)
                .or_insert(intent.declared_invoices);
            *entry = (*entry).min(intent.declared_invoices);
            *entry
        };
        state.forget_expired(now);
        let key = (principal, *intent.nonce.as_bytes(), blinded.0);
        if let Some(cached) = state.seen.get(&key) {
            return Ok(*cached);
        }
        if state.runs.get(&run).copied().unwrap_or(0) >= limit {
            return Err(PortError::RateLimited);
        }
        let result = self.compute(blinded)?;
        *state.runs.entry(run).or_default() += 1;
        state.remember(key, intent.expiry.millis(), result);
        Ok(result)
    }
}
