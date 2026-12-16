//! NFR-11: a reconciliation over 100 000 purchases in the simulated enclave. The real enclave engine
//! (`factorcheck_enclave::Engine` behind the `SimEnclave` adapter) opens the participants' sealed inputs, derives
//! the tag of every invoice at three real operators over loopback HTTP (DLEQ-verified, 2 of 3), runs the domain's
//! reconciliation checks and seals one signed output per recipient. The full case is ONE run (one supplier) over
//! all purchases, as NFR-11 words it: a split into several runs that are summed could hide a super-linear cost.
//! The purchases are spread over several factors and customers with a realistic mix of open, paid, short-paid,
//! early-repaid and unmatched purchases.
//!
//! Real zkTLS evidence proofs for 100 000 invoices cannot be made in reasonable time, so inside the engine the
//! verification of an evidence item is a lookup of the facts it proves; what one real proof verification costs is
//! measured separately on real presentations and reported next to the headline, never folded into it.

use crate::operators::{deal, BenchKeys, Operators};
use crate::proving::{amount_minor, ProofWorld};
use crate::support::{derive, nanos, setup, sha256, BenchRng, WallClock};
use crate::{BenchError, Measurement, RunConfig};
use ed25519_dalek::SigningKey;
use factorcheck_domain::reconciliation::{
    evaluate, CustomerSection, EvidenceItem, EvidenceVerification, FactorInput, InvoiceEntry,
    PseudonymSecret, PurchaseEntry, ReceiptEntry, ReconciliationError, RunParams, RunPeriod,
    SupplierInput, VerifiedEvidence, VerifiedStatus,
};
use factorcheck_domain::shared::{
    BasisPoints, CustomerId, CustomerKind, Date, Ed25519PublicKey, EvidenceGrade, EvidenceMethod,
    FactorPseudonym, FreshnessLimit, HexBytes, HpkePublicKey, Instant, InvoiceKey, InvoiceStatus,
    KeyEpoch, Money, Nonce, ParticipantId, ProgramId, PurchaseId, RunId, SourceId, SourceType, Tag,
    SEALED_INPUT_INFO, SEALED_OUTPUT_INFO,
};
use factorcheck_enclave::{
    derive_keypair, generate_keypair, Engine, EngineConfig, HpkeOpener, HpkeSealer, Opener,
    OperatorProxy, Parts, ProxyError, RunIntent, Sealer,
};
use factorcheck_node::HttpOperator;
use factorcheck_ports::{
    AttestationDoc, AttestationKind, BlindedElement, Clock, EnclaveIntentToken, EvidenceVerifier,
    Expectation, OprfOperator, PortError, ProofBlob, ReconciliationEnclave, SealedInput,
    SealedInputKind,
};
use factorcheck_simenclave::SimEnclave;
use factorcheck_voprf_threshold::ShareEvaluation;
use rand_core::RngCore;
use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock, PoisonError, RwLock};

const OPERATORS: u8 = 3;
const THRESHOLD: usize = 2;
const PROBE_INVOICES: usize = 500;
const MILLIS_PER_DAY: i64 = 86_400_000;

/// The facts of every evidence item of the current run, found by the index its proof carries.
#[derive(Clone, Default)]
struct ProvenFacts(Arc<RwLock<Vec<VerifiedEvidence>>>);

impl EvidenceVerification for ProvenFacts {
    fn verified_evidence(
        &self,
        item: &EvidenceItem,
    ) -> Result<VerifiedEvidence, ReconciliationError> {
        let index: [u8; 4] = item
            .proof
            .as_slice()
            .get(..4)
            .and_then(|b| b.try_into().ok())
            .ok_or(ReconciliationError::InvalidInput)?;
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(u32::from_be_bytes(index) as usize)
            .copied()
            .ok_or(ReconciliationError::InvalidInput)
    }
}

/// Relays the enclave's calls to the three operators over HTTP and adds the attestation document to the run
/// intent (the host side of the enclave's operator proxy).
struct HttpProxy {
    operators: [HttpOperator; 3],
    attestation: Arc<OnceLock<AttestationDoc>>,
}

fn proxy_error(error: PortError) -> ProxyError {
    match error {
        PortError::RateLimited => ProxyError::RateLimited,
        PortError::IntentRejected => ProxyError::IntentRejected,
        PortError::UnknownEpoch => ProxyError::UnknownEpoch,
        _ => ProxyError::Unavailable,
    }
}

impl HttpProxy {
    fn operator(&self, index: u8) -> Result<&HttpOperator, ProxyError> {
        usize::from(index)
            .checked_sub(1)
            .and_then(|i| self.operators.get(i))
            .ok_or(ProxyError::Unavailable)
    }
}

impl OperatorProxy for HttpProxy {
    fn share_public_key(&self, operator: u8, epoch: KeyEpoch) -> Result<[u8; 32], ProxyError> {
        self.operator(operator)?
            .share_key(epoch)
            .map(|k| k.key)
            .map_err(proxy_error)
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
            signature: factorcheck_domain::shared::Ed25519Signature::from_bytes(intent.signature),
        };
        let (evaluated, proof) = self
            .operator(operator)?
            .evaluate_for_run(&token, &BlindedElement(blinded))
            .map_err(proxy_error)?;
        Ok(ShareEvaluation {
            operator,
            evaluated: evaluated.0,
            proof: proof.0,
        })
    }
}

type BenchEngine = SimEnclave<HpkeSealer<BenchRng>, HpkeOpener, ProvenFacts, HttpProxy, BenchRng>;

/// What one supplier's run is built from.
struct Plan {
    customers: Vec<CustomerId>,
    factors: usize,
    proof_len: usize,
    epoch: KeyEpoch,
    period: RunPeriod,
    server: voprf::VoprfServer<voprf::Ristretto255>,
}

/// The inputs of one run and what they contain.
struct Built {
    run: RunId,
    supplier: ParticipantId,
    supplier_input: SupplierInput,
    factor_inputs: Vec<FactorInput>,
    tags: BTreeMap<InvoiceKey, Tag>,
    purchases: usize,
    items: usize,
}

fn money(minor: i128) -> Result<Money, BenchError> {
    Money::usd(minor).map_err(|e| setup("money", e))
}

fn day_ms(date: Date) -> i64 {
    i64::from(date.days()) * MILLIS_PER_DAY
}

fn add_days(date: Date, days: i32) -> Result<Date, BenchError> {
    Date::from_days(date.days() + days).map_err(|e| setup("date", e))
}

/// The tag the operators' whole key gives `key` (what the factor holds after its registration).
fn expected_tag(plan: &Plan, key: &InvoiceKey) -> Result<Tag, BenchError> {
    let output = plan
        .server
        .evaluate(key.as_bytes())
        .map_err(|e| setup("tag", e))?;
    let mut value = [0u8; 32];
    value.copy_from_slice(&output.as_slice()[..32]);
    Ok(Tag::new(value, plan.epoch))
}

fn participant(label: &str, a: usize, b: usize) -> ParticipantId {
    ParticipantId::from_bytes(derive::<16>(
        "participant",
        &[label.as_bytes(), &a.to_be_bytes(), &b.to_be_bytes()],
    ))
}

fn blob(index: u32, len: usize, rng: &mut BenchRng) -> HexBytes {
    let mut bytes = vec![0u8; len.max(4)];
    rng.fill_bytes(&mut bytes[4..]);
    bytes[..4].copy_from_slice(&index.to_be_bytes());
    HexBytes::new(bytes)
}

/// The supplier's and the factors' inputs for `count` purchases (invoice numbers `first..first + count`).
/// `with_evidence` false builds bare invoices (the tag derivation probe).
fn build(
    plan: &Plan,
    supplier_index: usize,
    first: usize,
    count: usize,
    table: &mut Vec<VerifiedEvidence>,
    rng: &mut BenchRng,
    with_evidence: bool,
) -> Result<Built, BenchError> {
    let run = RunId::from_bytes(derive::<16>(
        "run",
        &[&supplier_index.to_be_bytes(), &[u8::from(with_evidence)]],
    ));
    let program = ProgramId::from_bytes(derive::<32>("program", &[&supplier_index.to_be_bytes()]));
    let supplier = participant("supplier", supplier_index, 0);
    let factors: Vec<ParticipantId> = (0..plan.factors)
        .map(|f| participant("factor", supplier_index, f))
        .collect();
    let mut sections: Vec<CustomerSection> = plan
        .customers
        .iter()
        .map(|c| -> Result<CustomerSection, BenchError> {
            Ok(CustomerSection {
                customer: *c,
                opening_receivable: money(0)?,
                closing_receivable: money(0)?,
                invoices: Vec::new(),
            })
        })
        .collect::<Result<_, _>>()?;
    let mut books: Vec<Vec<PurchaseEntry>> = vec![Vec::new(); plan.factors];
    let mut items = 0usize;
    let mut tags = BTreeMap::new();
    for local in 0..count {
        let g = first + local;
        let key = InvoiceKey::from_bytes(sha256(
            &[b"bench-invoice-key".as_slice(), &g.to_be_bytes()].concat(),
        ));
        let tag = expected_tag(plan, &key)?;
        let approved = amount_minor(g);
        let advance = approved * 8 / 10;
        let class = g % 10;
        let unmatched = g % 100 == 99;
        let paid_date = add_days(plan.period.start, 3 + i32::try_from(g % 15).unwrap_or(0))?;
        let (status, paid) = match class {
            6..=8 => (InvoiceStatus::Paid, approved),
            9 => (InvoiceStatus::Scheduled, 0),
            _ => (InvoiceStatus::Approved, 0),
        };
        // Receipts at the factor: paid invoices are mostly remitted in full inside the window, some short,
        // some not at all (remittance breaks); a few open invoices show an early repayment.
        let mut receipts = Vec::new();
        if status == InvoiceStatus::Paid {
            match g % 20 {
                0 => {}
                1 => receipts.push(ReceiptEntry {
                    date: add_days(paid_date, 2)?,
                    amount: money(approved / 2)?,
                }),
                _ => receipts.push(ReceiptEntry {
                    date: add_days(paid_date, 2)?,
                    amount: money(approved)?,
                }),
            }
        } else if g.is_multiple_of(97) {
            receipts.push(ReceiptEntry {
                date: add_days(plan.period.start, 2)?,
                amount: money(1_000)?,
            });
        }
        let received: i128 = receipts.iter().map(|r| r.amount.minor()).sum();
        books[g % plan.factors].push(PurchaseEntry {
            purchase_id: PurchaseId::from_bytes(derive::<16>(
                "purchase",
                &[&supplier_index.to_be_bytes(), &g.to_be_bytes()],
            )),
            tag,
            face: money(approved)?,
            outstanding: money((advance - received).max(0))?,
            receipts,
        });
        if unmatched {
            continue;
        }
        tags.insert(key, tag);
        let customer_index = local % plan.customers.len();
        let customer = plan.customers[customer_index];
        let mut evidence = Vec::new();
        if with_evidence {
            let mut add = |status: VerifiedStatus,
                           at: i64,
                           approved: Option<Money>,
                           evidence: &mut Vec<EvidenceItem>|
             -> Result<(), BenchError> {
                let index = u32::try_from(table.len()).map_err(|e| setup("evidence index", e))?;
                table.push(VerifiedEvidence {
                    grade: EvidenceGrade::A,
                    captured_at: Instant::from_millis(at),
                    customer,
                    invoice_key: key,
                    paid_status_reported: true,
                    approved,
                    status: Some(status),
                });
                evidence.push(EvidenceItem {
                    source_id: SourceId::new("portal-a").map_err(|e| setup("source id", e))?,
                    source_type: SourceType::CustomerPortal,
                    method: EvidenceMethod::ZkTlsPresentation,
                    captured_at: Instant::from_millis(at),
                    paid_status_reported: true,
                    proof: blob(index, plan.proof_len, rng),
                });
                Ok(())
            };
            let seen = day_ms(plan.period.start);
            let approved_status = VerifiedStatus {
                status: if status == InvoiceStatus::Scheduled {
                    InvoiceStatus::Scheduled
                } else {
                    InvoiceStatus::Approved
                },
                paid: None,
                paid_date: None,
            };
            add(approved_status, seen, Some(money(approved)?), &mut evidence)?;
            if status == InvoiceStatus::Paid {
                add(
                    VerifiedStatus {
                        status: InvoiceStatus::Paid,
                        paid: Some(money(paid)?),
                        paid_date: Some(paid_date),
                    },
                    day_ms(paid_date) + 3_600_000,
                    None,
                    &mut evidence,
                )?;
            }
        }
        items += evidence.len();
        let section = &mut sections[customer_index];
        let open = (approved - paid).max(0);
        section.closing_receivable = money(section.closing_receivable.minor() + open)?;
        section.invoices.push(InvoiceEntry {
            invoice_key: key,
            status,
            approved: Some(money(approved)?),
            paid: money(paid)?,
            paid_date: (paid > 0).then_some(paid_date),
            credited: money(0)?,
            evidence,
        });
    }
    sections.retain(|s| !s.invoices.is_empty());
    let supplier_input = SupplierInput {
        run_id: run,
        program_id: program,
        participant: supplier,
        period: plan.period,
        pseudonym_secret: PseudonymSecret::from_bytes(derive::<32>(
            "pseudonym-secret",
            &[&supplier_index.to_be_bytes()],
        )),
        customers: sections,
    };
    let factor_inputs = factors
        .iter()
        .zip(books)
        .map(|(id, purchases)| FactorInput {
            run_id: run,
            program_id: program,
            participant: *id,
            factor: FactorPseudonym::from_bytes(derive::<16>("factor-pseudonym", &[id.as_bytes()])),
            purchases,
        })
        .collect();
    Ok(Built {
        run,
        supplier,
        supplier_input,
        factor_inputs,
        tags,
        purchases: count,
        items,
    })
}

/// A sealed input as a participant sends it: JSON, HPKE to the enclave key, with the run and sender as AAD.
fn seal(
    hpke: &[u8; 32],
    rng: &mut BenchRng,
    run: RunId,
    from: ParticipantId,
    kind: SealedInputKind,
    plaintext: &[u8],
) -> Result<(SealedInput, [u8; 32], usize), BenchError> {
    let (reply_secret, reply_public) = generate_keypair(rng);
    let mut aad = run.as_bytes().to_vec();
    aad.extend_from_slice(from.as_bytes());
    aad.push(match kind {
        SealedInputKind::FactorBook => 0x01,
        SealedInputKind::SupplierFacts => 0x02,
    });
    let sealed = HpkeSealer::new(BenchRng::new("seal", u64::from(rng.next_u32())))
        .seal(hpke, SEALED_INPUT_INFO.as_bytes(), &aad, plaintext)
        .map_err(|e| setup("seal", e))?;
    Ok((
        SealedInput {
            run_id: run,
            from,
            reply_key: HpkePublicKey::from_bytes(reply_public),
            kind,
            enc: HexBytes::new(sealed.enc),
            ciphertext: HexBytes::new(sealed.ciphertext),
        },
        reply_secret,
        plaintext.len(),
    ))
}

/// What one run produced.
struct Outcome {
    elapsed: u64,
    alerts: u64,
    input_bytes: u64,
}

/// Seals the inputs (not timed), then times the enclave: submit, run intent, compute (tag derivation, checks,
/// sealing of the outputs). The outputs are opened afterwards, as each recipient would, to count the alerts.
fn run_one(
    enclave: &BenchEngine,
    hpke: &[u8; 32],
    built: &Built,
    rng: &mut BenchRng,
    timed: bool,
) -> Result<Outcome, BenchError> {
    let mut inputs = Vec::new();
    let mut replies: BTreeMap<ParticipantId, [u8; 32]> = BTreeMap::new();
    let mut input_bytes = 0u64;
    let plaintext = serde_json::to_vec(&built.supplier_input).map_err(|e| setup("json", e))?;
    let (input, secret, len) = seal(
        hpke,
        rng,
        built.run,
        built.supplier,
        SealedInputKind::SupplierFacts,
        &plaintext,
    )?;
    drop(plaintext);
    replies.insert(built.supplier, secret);
    input_bytes += len as u64;
    inputs.push(input);
    for factor in &built.factor_inputs {
        let plaintext = serde_json::to_vec(factor).map_err(|e| setup("json", e))?;
        let (input, secret, len) = seal(
            hpke,
            rng,
            built.run,
            factor.participant,
            SealedInputKind::FactorBook,
            &plaintext,
        )?;
        replies.insert(factor.participant, secret);
        input_bytes += len as u64;
        inputs.push(input);
    }
    let declared = u32::try_from(
        built
            .supplier_input
            .customers
            .iter()
            .map(|c| c.invoices.len())
            .sum::<usize>(),
    )
    .map_err(|e| setup("declared invoices", e))?;
    let expiry = Instant::from_millis(WallClock.now().millis() + 10 * 60 * 1000);
    let nonce = Nonce::from_bytes(derive::<16>("nonce", &[built.run.as_bytes()]));

    let started = std::time::Instant::now();
    for input in inputs {
        enclave
            .submit(built.run, input)
            .map_err(|e| setup("submit sealed input", e))?;
    }
    enclave
        .run_intent(built.run, declared, expiry, nonce)
        .map_err(|e| setup("run intent", e))?;
    let output = enclave
        .compute(built.run)
        .map_err(|e| setup("compute", e))?;
    let elapsed = if timed { nanos(started.elapsed()) } else { 0 };

    let mut alerts = 0u64;
    if output.outputs.len() != replies.len() {
        return Err(setup("outputs", output.outputs.len()));
    }
    for out in &output.outputs {
        let secret = replies
            .get(&out.recipient)
            .ok_or_else(|| setup("recipient", "unknown"))?;
        let mut aad = built.run.as_bytes().to_vec();
        aad.extend_from_slice(out.recipient.as_bytes());
        let plain = HpkeOpener::new(*secret)
            .open(
                SEALED_OUTPUT_INFO.as_bytes(),
                &aad,
                out.sealed.enc.as_slice(),
                out.sealed.ciphertext.as_slice(),
            )
            .map_err(|e| setup("open output", e))?;
        let parsed: serde_json::Value =
            serde_json::from_slice(&plain).map_err(|e| setup("output json", e))?;
        alerts += parsed["alerts"].as_array().map_or(0, |a| a.len() as u64);
    }
    Ok(Outcome {
        elapsed,
        alerts,
        input_bytes,
    })
}

/// The p50 of one real presentation verification, measured on real presentations: the real verifier of the
/// portal adapter against the notary key and trust root, and the length of one proof.
fn price_proof(samples: usize) -> Result<(u64, usize), BenchError> {
    let world = ProofWorld::start(samples.max(1))?;
    let mut records = Vec::new();
    for n in 0..samples.max(1) {
        records.push(world.prove(n)?);
    }
    let verifier = world.verifier();
    let config = world.config();
    let expect = Expectation {
        source_id: config.adapter.clone(),
        source_type: SourceType::CustomerPortal,
        expected_host: Some(config.host.clone()),
        expected_fields: config.fields.keys().cloned().collect(),
        notary_key: Some(world.notary_key()),
        signer_key: None,
        now: WallClock.now(),
        freshness: FreshnessLimit::from_secs(86_400).map_err(|e| setup("freshness", e))?,
    };
    let mut timings = Vec::new();
    let mut length = 0;
    for record in &records {
        let first = record.first().ok_or_else(|| setup("proof", "no record"))?;
        let proof = ProofBlob {
            method: EvidenceMethod::ZkTlsPresentation,
            bytes: first.raw.as_slice().to_vec(),
        };
        length = proof.bytes.len();
        let started = std::time::Instant::now();
        verifier
            .verify(&proof, &expect)
            .map_err(|e| setup("proof verification", e))?;
        timings.push(nanos(started.elapsed()));
    }
    let median = crate::percentile(&timings, 50).ok_or_else(|| setup("no samples", "proofs"))?;
    Ok((median, length))
}

pub(crate) fn run(config: &RunConfig) -> Result<Measurement, BenchError> {
    let (proof_nanos, proof_len) = price_proof(config.proof_verify_samples)?;

    let mut rng = BenchRng::new("recon", 1);
    let (whole, shares) = deal(&mut rng);
    let operators = Operators::start(&BenchKeys::default(), &shares, 21)?;
    let epoch = operators.epoch;
    let attestation = Arc::new(OnceLock::new());
    let (hpke_secret, hpke_public) = derive_keypair(&rng.bytes32());
    let facts = ProvenFacts::default();
    let params = RunParams {
        min_grade: EvidenceGrade::A,
        remittance_window_business_days: 5,
        holidays: Vec::new(),
        roll_forward_tolerance: money(100)?,
        bucket_bounds_bp: vec![500, 2000, 5000],
        concentration_limit: BasisPoints::new(2_500).map_err(|e| setup("basis points", e))?,
    };
    let engine = Engine::new(
        EngineConfig {
            params: params.clone(),
            simulated: true,
            key_epoch: epoch,
            operators: (1..=OPERATORS).collect(),
            threshold: THRESHOLD,
        },
        SigningKey::from_bytes(&rng.bytes32()),
        hpke_public,
        Parts {
            sealer: HpkeSealer::new(BenchRng::new("enclave-sealer", 1)),
            opener: HpkeOpener::new(hpke_secret),
            verifier: facts.clone(),
            proxy: HttpProxy {
                operators: operators.addrs.map(HttpOperator::new),
                attestation: attestation.clone(),
            },
            rng: BenchRng::new("enclave-engine", 1),
        },
    );
    let document = AttestationDoc {
        kind: AttestationKind::Simulated,
        document: HexBytes::new(engine.attestation_document()),
    };
    let _ = attestation.set(document);
    let enclave: BenchEngine = SimEnclave::new(engine);

    let customer_count = config.recon_customers.max(1);
    let customers = (0..customer_count)
        .map(|c| {
            CustomerId::new(CustomerKind::Ein, &format!("{:09}", 100_000_000 + c))
                .map_err(|e| setup("customer id", e))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let period = RunPeriod {
        start: Date::from_ymd(2026, 3, 1).map_err(|e| setup("date", e))?,
        end: Date::from_ymd(2026, 3, 31).map_err(|e| setup("date", e))?,
    };
    let plan = Plan {
        customers,
        factors: config.recon_factors.max(1),
        proof_len,
        epoch,
        period,
        server: voprf::VoprfServer::<voprf::Ristretto255>::new_with_key(&whole)
            .map_err(|e| setup("whole key", e))?,
    };

    // Tag derivation priced alone: a run of bare invoices (no evidence), so its compute is the derivation.
    let suppliers = config.recon_suppliers.max(1);
    let probe_count = (config.recon_purchases / suppliers).clamp(1, PROBE_INVOICES);
    let mut table = Vec::new();
    let probe = build(
        &plan,
        suppliers,
        0,
        probe_count,
        &mut table,
        &mut rng,
        false,
    )?;
    let priced = run_one(&enclave, &hpke_public, &probe, &mut rng, true)?;
    let derivation = (priced.elapsed / probe_count as u64).max(1);
    drop(probe);

    let mut total = 0u64;
    let mut checks = 0u64;
    let mut purchases = 0usize;
    let mut items = 0usize;
    let mut alerts = 0u64;
    let mut input_bytes = 0u64;
    let mut first = 0usize;
    for s in 0..suppliers {
        let count = config.recon_purchases / suppliers
            + usize::from(s < config.recon_purchases % suppliers);
        table.clear();
        let built = build(&plan, s, first, count, &mut table, &mut rng, true)?;
        *facts.0.write().unwrap_or_else(PoisonError::into_inner) = std::mem::take(&mut table);
        let outcome = run_one(&enclave, &hpke_public, &built, &mut rng, true)?;
        // The domain checks alone, on the same inputs with the known tags: the part of the run that is not
        // tag derivation, input opening or output sealing.
        let started = std::time::Instant::now();
        evaluate(
            &facts,
            &params,
            &built.tags,
            &built.supplier_input,
            &built.factor_inputs,
            true,
        )
        .map_err(|e| setup("reconciliation checks", e))?;
        checks = checks.saturating_add(nanos(started.elapsed()));
        total = total.saturating_add(outcome.elapsed);
        alerts += outcome.alerts;
        input_bytes += outcome.input_bytes;
        purchases += built.purchases;
        items += built.items;
        first += count;
    }
    let verification_of_all = proof_nanos.saturating_mul(items as u64);
    let nanos_per_purchase = total / (purchases as u64).max(1);
    Ok(Measurement {
        name: "reconciliation".to_string(),
        metric: "total".to_string(),
        measured_nanos: total.max(1),
        budget_nanos: crate::budget_nanos("reconciliation")
            .ok_or_else(|| setup("budget", "reconciliation"))?,
        samples: purchases,
        scale: format!(
            "{} run: {purchases} purchases and {items} evidence proofs in {suppliers} run(s) (one supplier each; the full case is one run, several runs are summed), {} factors and {customer_count} customers, \
             {input_bytes} bytes of sealed input",
            config.label, plan.factors
        ),
        includes: "the engine's whole work on sealed inputs in the simulated enclave (real engine and real HPKE, \
                   run once per supplier and summed): opening and parsing every participant's sealed input, \
                   the signed run intent, tag derivation for every invoice (blinding, evaluations at three \
                   real operators over loopback HTTP asked until two answers verify, DLEQ verification, combining), \
                   the reconciliation checks I7 to I10 over all purchases, and signing and sealing one output per recipient"
            .to_string(),
        excludes: "proof verification inside the engine: an evidence item's proven facts come from a table instead of \
                   verifying its presentation (what one real verification costs is proof_verify_per_proof_nanos, and \
                   total_with_proof_verification_nanos adds it for every proof), zkTLS proving, building and sealing \
                   the inputs at the participants, opening the outputs, and the application's scheduling and storage"
            .to_string(),
        breakdown: vec![
            ("purchases_reconciled".to_string(), purchases as u64),
            ("factors".to_string(), plan.factors as u64),
            ("suppliers".to_string(), suppliers as u64),
            (
                "unattributed_nanos".to_string(),
                total
                    .saturating_sub(derivation.saturating_mul(purchases as u64))
                    .saturating_sub(checks),
            ),
            ("customers".to_string(), customer_count as u64),
            ("evidence_proofs".to_string(), items as u64),
            ("proof_bytes_each".to_string(), proof_len as u64),
            ("alerts_produced".to_string(), alerts),
            ("domain_checks_nanos".to_string(), checks),
            ("engine_nanos_per_purchase".to_string(), nanos_per_purchase),
            ("proof_verify_per_proof_nanos".to_string(), proof_nanos),
            ("tag_derivation_per_invoice_nanos".to_string(), derivation),
            (
                "tag_derivation_all_invoices_nanos".to_string(),
                derivation.saturating_mul(purchases as u64),
            ),
            (
                "proof_verification_all_proofs_nanos".to_string(),
                verification_of_all,
            ),
            (
                "total_with_proof_verification_nanos".to_string(),
                total.saturating_add(verification_of_all),
            ),
        ],
    })
}
