//! NFR-11: offer to activation through the composed node over HTTP, without zkTLS proving. A real node (the
//! application over its store, log and bus, three real operator services, the simulated enclave, the zkTLS verifier
//! and the source adapters) serves signed requests on loopback; the supplier and the factors are real clients
//! of its HTTP API. Presentations are proven before timing starts and are then ingested, verified by the node,
//! offered, registered through the threshold tag derivation and activated.

use crate::proving::{amount_minor, invoice_ref, po_number, ProofWorld};
use crate::support::{derive, nanos, p99_measurement, setup, sha256, BenchRng, WallClock};
use crate::{BenchError, Measurement, RunConfig};
use ed25519_dalek::SigningKey;
use factorcheck_app::{
    CreateProgram, EvidenceService, FinancingService, IngestSourceRecords, LogRecord, LogSink,
    OpenRegistrationIntent, ProgramService, Register, RegisterParticipant, RegistryService,
    SubmitOffer,
};
use factorcheck_domain::financing::PurchaseState;
use factorcheck_domain::receivables::derive_invoice_key;
use factorcheck_domain::shared::{
    BasisPoints, Ed25519PublicKey, EvidenceGrade, FreshnessLimit, Instant, InvoiceKey,
    InvoiceStatus, KeyEpoch, Money, Nonce, ParticipantId, ParticipantRole, ProgramId, ProgramTerms,
};
use factorcheck_node::{
    HttpOperator, KeyringSigner, Node, NodeConfig, NodeRuntime, RemoteServices,
};
use factorcheck_ports::{OprfOperator, Signer, SourceRecord};
use factorcheck_voprf_client::{derive_tag, Intent, OperatorEndpoint};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Name of the environment variable the node reads the portal credentials from.
pub(crate) const CREDENTIALS_ENV: &str = "FACTORCHECK_BENCH_PORTAL_CREDENTIALS";
const WARMUP_OFFERS: usize = 3;
const FACTORS: usize = 3;

struct NullLogs;

impl LogSink for NullLogs {
    fn log(&self, _record: LogRecord) {}
}

fn identity(rng: &mut BenchRng) -> (SigningKey, ParticipantId) {
    let key = SigningKey::from_bytes(&rng.bytes32());
    let id = ParticipantId::from_bytes(derive::<16>(
        "participant",
        &[&key.verifying_key().to_bytes()],
    ));
    (key, id)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn money(minor: i128) -> Result<Money, BenchError> {
    Money::usd(minor).map_err(|e| setup("money", e))
}

fn node_yaml(
    proofs: &ProofWorld,
    shares: &[[u8; 32]; 3],
    portal: std::net::SocketAddr,
    notary: std::net::SocketAddr,
) -> String {
    let root = proofs.scratch.root();
    let notary_key = hex(proofs.notary_key().as_bytes());
    let mut y = String::from("listen: 127.0.0.1:0\n");
    y.push_str(
        "core:\n  features: { dev_dealer: false, accept_simulated_enclave: true }\n  \
         evidence_freshness_secs: 86400\n  remittance_window_business_days: 5\n  \
         roll_forward_tolerance: 0\n  min_grade: A\n  concentration_limit: { per_customer_bp: 10000 }\n",
    );
    y.push_str(&format!(
        "adapters_dir: {0}/adapters\nnormalization_dir: {0}/normalization\n",
        root.display()
    ));
    y.push_str(&format!(
        "zktls:\n  trusted_roots_pem_file: {}/ca.pem\n  notary_key: {notary_key}\n  notary_addr: {notary}\n",
        root.display()
    ));
    y.push_str(&format!(
        "sources:\n  - adapter: portal-a\n    server_addr: {portal}\n    currency: USD\n    credentials_env: {CREDENTIALS_ENV}\n"
    ));
    y.push_str("operators:\n  epoch: 1\n  shares:\n");
    for (i, share) in shares.iter().enumerate() {
        y.push_str(&format!(
            "    - {{ index: {}, share: {} }}\n",
            i + 1,
            hex(share)
        ));
    }
    y.push_str("scheduler: { tick_millis: 0 }\n");
    y
}

pub(crate) fn run(config: &RunConfig) -> Result<Measurement, BenchError> {
    let total = WARMUP_OFFERS + config.offer_samples;
    let proofs = ProofWorld::start(total)?;
    // Proving is excluded from the figure: every presentation is made before timing starts.
    let mut records: Vec<Vec<SourceRecord>> = Vec::with_capacity(total);
    for n in 0..total {
        records.push(proofs.prove(n)?);
    }

    let mut rng = BenchRng::new("offer-world", 1);
    let (supplier_key, supplier) = identity(&mut rng);
    let mut keyring = BTreeMap::new();
    keyring.insert(supplier, supplier_key.clone());
    let mut signers: BTreeMap<ParticipantId, Arc<dyn Signer + Send + Sync>> = BTreeMap::new();
    let mut factors = Vec::new();
    for _ in 0..FACTORS {
        let (key, id) = identity(&mut rng);
        signers.insert(id, Arc::new(KeyringSigner::new(id, rng.bytes32())));
        keyring.insert(id, key.clone());
        factors.push((id, key));
    }
    let (_, shares) = crate::operators::deal(&mut rng);
    let yaml = node_yaml(
        &proofs,
        &shares,
        proofs.portal_addr()?,
        proofs.notary_addr()?,
    );
    let node_config =
        NodeConfig::from_yaml_str(&yaml).map_err(|e| setup("node configuration", e.code()))?;
    let node = Node::start(
        node_config,
        NodeRuntime {
            clock: Arc::new(WallClock),
            signers: signers.clone(),
            rng_seed: rng.bytes32(),
            logs: Arc::new(NullLogs),
            warnings: Box::new(std::io::sink()),
            base_dir: proofs.scratch.root().to_path_buf(),
        },
    )
    .map_err(|e| setup("node start", e.code()))?;
    let outcome = drive(
        config,
        &proofs,
        &node,
        records,
        &mut rng,
        Actors {
            supplier,
            supplier_key,
            factors,
            signers,
            keyring,
        },
    );
    node.shutdown();
    outcome
}

/// The participants of the world: the supplier, the factors and their keys.
struct Actors {
    supplier: ParticipantId,
    supplier_key: SigningKey,
    factors: Vec<(ParticipantId, SigningKey)>,
    signers: BTreeMap<ParticipantId, Arc<dyn Signer + Send + Sync>>,
    keyring: BTreeMap<ParticipantId, SigningKey>,
}

fn drive(
    config: &RunConfig,
    proofs: &ProofWorld,
    node: &Node,
    records: Vec<Vec<SourceRecord>>,
    rng: &mut BenchRng,
    actors: Actors,
) -> Result<Measurement, BenchError> {
    let Actors {
        supplier,
        supplier_key,
        factors,
        signers,
        keyring,
    } = actors;
    let remote = RemoteServices::new(node.api_addr(), keyring, Arc::new(WallClock), rng.bytes32());
    let boot = |what: &str, e: factorcheck_ports::AppError| setup(what, e.code());
    let public = |key: &SigningKey| Ed25519PublicKey::from_bytes(key.verifying_key().to_bytes());
    remote
        .register_participant(RegisterParticipant {
            idempotency_key: "boot-supplier".to_string(),
            actor: supplier,
            program_id: None,
            role: ParticipantRole::Supplier,
            label: "supplier".to_string(),
            signing_key: public(&supplier_key),
            pseudonym_key: None,
            anchor_address: None,
        })
        .map_err(|e| boot("register supplier", e))?;
    for (i, (id, key)) in factors.iter().enumerate() {
        remote
            .register_participant(RegisterParticipant {
                idempotency_key: format!("boot-factor-{i}"),
                actor: *id,
                program_id: None,
                role: ParticipantRole::Factor,
                label: format!("factor {i}"),
                signing_key: public(key),
                pseudonym_key: None,
                anchor_address: None,
            })
            .map_err(|e| boot("register factor", e))?;
    }
    let terms = ProgramTerms::new(
        [InvoiceStatus::Approved, InvoiceStatus::Scheduled]
            .into_iter()
            .collect(),
        EvidenceGrade::A,
        BasisPoints::new(8_000).map_err(|e| setup("basis points", e))?,
        BasisPoints::new(10_000).map_err(|e| setup("basis points", e))?,
        5,
        FreshnessLimit::from_secs(86_400).map_err(|e| setup("freshness", e))?,
        money(0)?,
    )
    .map_err(|e| setup("program terms", e))?;
    let epoch = KeyEpoch::new(1);
    let program: ProgramId = remote
        .create_program(CreateProgram {
            idempotency_key: "boot-program".to_string(),
            actor: supplier,
            terms,
            key_epoch: epoch,
        })
        .map_err(|e| boot("create program", e))?;
    for (i, (id, key)) in factors.iter().enumerate() {
        let (_, pseudonym_key) = signers
            .get(id)
            .ok_or_else(|| setup("factor signer", i))?
            .identity(&program)
            .map_err(|e| setup("factor identity", e))?;
        remote
            .register_participant(RegisterParticipant {
                idempotency_key: format!("boot-join-{i}"),
                actor: *id,
                program_id: Some(program),
                role: ParticipantRole::Factor,
                label: format!("factor {i}"),
                signing_key: public(key),
                pseudonym_key: Some(pseudonym_key),
                anchor_address: None,
            })
            .map_err(|e| boot("join program", e))?;
    }

    let profile = factorcheck_normalization_yaml::load_profile(
        &proofs.scratch.normalization().join("retailer-a@3.yaml"),
    )
    .map_err(|e| setup("normalization profile", e))?;
    let clients: Vec<HttpOperator> = node
        .operator_addrs()
        .into_iter()
        .map(HttpOperator::new)
        .collect();
    let mut published = Vec::new();
    for client in &clients {
        published.push(client.share_key(epoch).map_err(|e| setup("share key", e))?);
    }
    let endpoints: Vec<OperatorEndpoint<'_>> = clients
        .iter()
        .zip(published)
        .map(|(operator, published)| OperatorEndpoint {
            operator,
            published,
        })
        .collect();

    let mut whole = Vec::new();
    let mut ingest = Vec::new();
    let mut activated = 0u64;
    for (n, recs) in records.into_iter().enumerate() {
        let (factor, _) = factors[n % factors.len()];
        let customer = proofs.customer();
        let po = factorcheck_domain::shared::PoNumber::new(&po_number(n))
            .map_err(|e| setup("po number", e))?;
        let reference = factorcheck_domain::shared::CustomerInvoiceRef::new(&invoice_ref(n))
            .map_err(|e| setup("invoice reference", e))?;
        let invoice_key: InvoiceKey = derive_invoice_key(
            &customer,
            &profile
                .normalize_po(&po)
                .map_err(|e| setup("normalize po", e))?,
            &profile
                .normalize_ref(&reference)
                .map_err(|e| setup("normalize reference", e))?,
        );
        let face = amount_minor(n);
        let started = std::time::Instant::now();
        let evidence_ids = remote
            .ingest(IngestSourceRecords {
                idempotency_key: format!("ingest-{n}"),
                actor: supplier,
                program_id: program,
                records: recs,
            })
            .map_err(|e| boot("ingest", e))?;
        let ingested = nanos(started.elapsed());
        let purchase = remote
            .submit_offer(SubmitOffer {
                idempotency_key: format!("offer-{n}"),
                actor: supplier,
                program_id: program,
                factor,
                invoice_key,
                face: money(face)?,
                requested_advance: money(face * 8 / 10)?,
                evidence_ids,
            })
            .map_err(|e| boot("submit offer", e))?;
        let expiry = Instant::from_millis(
            factorcheck_ports::Clock::now(&WallClock).millis() + 5 * 60 * 1000,
        );
        let nonce = Nonce::from_bytes(derive::<16>("nonce", &[&sha256(&n.to_be_bytes())]));
        let token = remote
            .open_intent(OpenRegistrationIntent {
                idempotency_key: format!("intent-{n}"),
                actor: factor,
                purchase_id: purchase,
                expiry,
                nonce,
            })
            .map_err(|e| boot("open intent", e))?;
        let derived = derive_tag(&invoice_key, epoch, Intent::Factor(&token), &endpoints, rng)
            .map_err(|e| setup("tag derivation", e))?;
        remote
            .register(Register {
                idempotency_key: format!("register-{n}"),
                actor: factor,
                purchase_id: purchase,
                tag: derived.tag,
            })
            .map_err(|e| boot("register", e))?;
        let elapsed = nanos(started.elapsed());
        let status = remote
            .status(purchase, factor)
            .map_err(|e| boot("purchase status", e))?;
        if n >= WARMUP_OFFERS {
            whole.push(elapsed);
            ingest.push(ingested);
            if status.state == PurchaseState::Active {
                activated += 1;
            }
        }
    }
    let after_ingest: Vec<u64> = whole
        .iter()
        .zip(&ingest)
        .map(|(all, part)| all.saturating_sub(*part).max(1))
        .collect();
    let without_ingest = crate::percentile(&after_ingest, 99).unwrap_or(0);
    let ingest_p99 = crate::percentile(&ingest, 99).unwrap_or(0);
    p99_measurement(
        "offer_to_activation",
        &whole,
        format!(
            "{} run: {} timed offers after {WARMUP_OFFERS} warm-up offers, {} factors, one supplier, grade A evidence",
            config.label, config.offer_samples, FACTORS
        ),
        "the whole path over HTTP on loopback with signed requests against the composed node: ingest of the \
         zkTLS presentation, the offer (the node verifies the presentation, maps its facts and grades it \
         when it checks the offer, I2), the registration intent, the threshold tag derivation at three real operators over HTTP \
         with DLEQ verification, and the registration that appends the leaf to the tag log and activates \
         the purchase (I2, I3)"
            .to_string(),
        "zkTLS proving (the presentations are made before timing starts), fetching the published share \
         keys (once), the later status read and everything after activation"
            .to_string(),
        vec![
            ("activated".to_string(), activated),
            ("ingest_only_p99_nanos".to_string(), ingest_p99),
            (
                "offer_to_activation_without_ingest_p99_nanos".to_string(),
                without_ingest,
            ),
        ],
    )
}
