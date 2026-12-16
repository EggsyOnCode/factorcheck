//! The running node: composition of the application, the operators, the enclave, the verifiers and the
//! sources, and the HTTP API on top (D-s4-l4node-1 to -8).

use crate::config::{AnchorConfig, NodeConfig, ShareSource};
use crate::infra::{
    locked, ClockRef, MemNonces, MemProofs, PromMetrics, SharedStore, StoredKeys,
    UnconfiguredAnchor,
};
use crate::operators::HttpOperator;
use crate::rng::{derive, SeededRng};
use crate::verify::{
    EnclaveVerification, HttpProxy, Route, RoutedVerifier, SimulatedOnlyAttestation,
};
use crate::NodeError;
use ed25519_dalek::SigningKey;
use factorcheck_alertsink::RecordingSink;
use factorcheck_anchor_evm::{AnchorEvmConfig, EvmAnchor, SenderKey};
use factorcheck_app::{App, AppDeps, LogSink, Scheduler};
use factorcheck_config::Grade;
use factorcheck_domain::reconciliation::{Alert, RunParams};
use factorcheck_domain::shared::{
    BasisPoints, CustomerId, Ed25519PublicKey, EvidenceGrade, FreshnessLimit, Instant, InvoiceKey,
    KeyEpoch, Money, Nonce, ParticipantId, ProgramId, RunId, SourceType, Tag,
};
use factorcheck_enclave::{derive_keypair, Engine, EngineConfig, HpkeOpener, HpkeSealer, Parts};
use factorcheck_http::{Api, HttpResponse, Server};
use factorcheck_membus::MemBus;
use factorcheck_memstore::MemStore;
use factorcheck_operator::{
    http::handle, AnchorKey, AnchorSigner, KeyShare, Operator, OperatorConfig,
};
use factorcheck_ports::{
    Anchor, AnchorCoSigner, AppError, AttestationDoc, Clock, EnclaveIntentToken, FetchScope,
    IntentToken, OperatorIndex, OprfOperator, PortError, ReconciliationEnclave, SealedInput,
    SharePublicKey, SignedRunOutput, Signer, SourceAdapter, SourceError, SourceRecord, TagLogStore,
};
use factorcheck_simenclave::SimEnclave;
use factorcheck_src_cxml::{
    CxmlNetworkAdapter, CxmlNetworkConfig, CxmlNetworkRuntime, CxmlPresentationVerifier,
};
use factorcheck_src_portal::{PortalAdapter, PortalConfig, PortalRuntime};
use factorcheck_taglog::MemTagLog;
use factorcheck_voprf_client::{derive_tag, HttpCoSigner, Intent, OperatorEndpoint, TagError};
use factorcheck_zktls::PresentationVerifier;
use rand_core::RngCore;
use std::collections::BTreeMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::Duration;
use zeroize::Zeroizing;

/// Everything injected into a node (nothing here is read from the environment by the library, apart from the
/// variables a source names in its own `credentials_env`).
pub struct NodeRuntime {
    /// The only time source (D-33): the app, the API, the operators and the enclave all read it.
    pub clock: Arc<dyn Clock + Send + Sync>,
    /// The factors' nodes: one `Signer` per factor, keyed by `ParticipantId` (D-42).
    pub signers: BTreeMap<ParticipantId, Arc<dyn Signer + Send + Sync>>,
    /// Seed of every random choice the node makes (blinding, operator nonces, enclave and HPKE keys). Equal
    /// seeds, clocks and inputs give equal observable output (NFR-02).
    pub rng_seed: [u8; 32],
    /// Structured logs of the application (NFR-12, NFR-05).
    pub logs: Arc<dyn LogSink + Send + Sync>,
    /// Where startup warnings go (the test-only dealer warning, simulated-enclave notice, anchor status);
    /// `bin/factorcheck` passes stderr.
    pub warnings: Box<dyn Write + Send>,
    /// Directory against which relative paths of the configuration are resolved.
    pub base_dir: PathBuf,
}

/// State of the anchor publisher (FR-REG-09, Stage 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorStatus {
    /// No anchor publisher is configured; the node says so at startup and in [`NodeStatus`].
    Unconfigured,
    /// The `anchor:` section is configured: the three operators co-sign and the log is anchored on chain.
    Configured,
}

/// A snapshot of what the node is running.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeStatus {
    /// Where the HTTP API listens.
    pub api_addr: SocketAddr,
    /// Operator services currently answering (0 to 3).
    pub operators_up: usize,
    /// True when the key shares came from the test-only dealer.
    pub dev_dealer: bool,
    /// True: this node always runs the simulated enclave until Stage 7.
    pub simulated_enclave: bool,
    /// Anchor publisher state.
    pub anchor: AnchorStatus,
}

/// A source adapter's configuration; the adapter is built per fetch because it owns a boxed clock.
enum Source {
    Portal {
        config: PortalConfig,
        runtime: PortalRuntime,
    },
    /// A `kind: cxml_network` source (D-s4-l4cxml-9).
    Cxml {
        config: CxmlNetworkConfig,
        runtime: CxmlNetworkRuntime,
    },
}

/// The background scheduler thread and the channel that stops it.
struct Ticker {
    stop: Sender<()>,
    handle: JoinHandle<()>,
}

/// A running node: the HTTP API and three operator services bound to loopback ports.
pub struct Node {
    api: Server,
    operators: [Mutex<Option<Server>>; 3],
    restart: Restart,
    operator_addrs: [SocketAddr; 3],
    share_keys: [SharePublicKey; 3],
    epoch: KeyEpoch,
    app: Arc<App<SharedStore>>,
    clock: ClockRef,
    sink: RecordingSink,
    sources: BTreeMap<String, Source>,
    client_rng: Mutex<SeededRng>,
    dev_dealer: bool,
    anchor_configured: bool,
    ticker: Option<Ticker>,
}

/// What `restart_operator` needs to start a stopped operator again exactly as `Node::start` did.
struct Restart {
    config: NodeConfig,
    rng_seed: [u8; 32],
    roots: String,
    keys: StoredKeys,
    clock: ClockRef,
    base_dir: PathBuf,
    tag_log: Arc<MemTagLog>,
    chain: Option<Arc<EvmAnchor>>,
}

const SIMULATED_NOTICE: &str =
    "NOTICE: the enclave is simulated (test-only attestation); every run output is marked simulated.";
const ANCHOR_CONFIGURED_NOTICE: &str =
    "NOTICE: log roots are anchored on chain; each operator co-signs with its own anchor key.";
const ANCHOR_NOTICE: &str =
    "NOTICE: no anchor publisher is configured; log roots are not anchored on chain until Stage 5.";

fn resolve(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

fn read_file(path: &Path) -> Result<String, NodeError> {
    std::fs::read_to_string(path)
        .map_err(|e| NodeError::Io(format!("{}: {}", path.display(), e.kind())))
}

fn config_error(key: &str, reason: &str) -> NodeError {
    NodeError::Config(format!("{key}: {reason}"))
}

/// The three key shares: dealt by the test-only dealer (flag required) or given explicitly.
fn key_shares(
    config: &NodeConfig,
    warnings: &mut dyn Write,
) -> Result<([KeyShare; 3], bool), NodeError> {
    match &config.shares {
        ShareSource::Dealer { whole_key, seed } => {
            if !config.core().features.dev_dealer {
                return Err(NodeError::DevDealerNotEnabled);
            }
            Ok((deal(whole_key, seed, warnings)?, true))
        }
        ShareSource::Shares(shares) => {
            let build = |i: usize| {
                KeyShare::from_bytes(OperatorIndex(i as u8 + 1), shares[i])
                    .map_err(|_| config_error("operators.shares", "not a valid key share"))
            };
            Ok(([build(0)?, build(1)?, build(2)?], false))
        }
    }
}

#[cfg(feature = "dev-dealer")]
fn deal(
    whole_key: &[u8; 32],
    seed: &[u8; 32],
    warnings: &mut dyn Write,
) -> Result<[KeyShare; 3], NodeError> {
    let _ = writeln!(warnings, "{}", factorcheck_operator::dealer::DEALER_WARNING);
    let mut rng = SeededRng::new(seed, "dealer");
    factorcheck_operator::dealer::deal_2_of_3(whole_key, &mut rng)
        .map_err(|_| config_error("operators.dev_dealer.whole_key", "not a valid key"))
}

#[cfg(not(feature = "dev-dealer"))]
fn deal(
    _whole_key: &[u8; 32],
    _seed: &[u8; 32],
    warnings: &mut dyn Write,
) -> Result<[KeyShare; 3], NodeError> {
    let _ = warnings;
    Err(NodeError::DevDealerNotEnabled)
}

/// Parses `[["Header", "value"], ...]` from the environment variable a source names; the error names the
/// variable, never its value.
fn credentials(variable: &str) -> Result<Vec<(String, String)>, NodeError> {
    let key = "sources.credentials_env";
    let text = std::env::var(variable)
        .map_err(|_| config_error(key, &format!("variable `{variable}` is not set")))?;
    serde_json::from_str::<Vec<(String, String)>>(&text).map_err(|_| {
        config_error(
            key,
            &format!("variable `{variable}` is not a JSON array of [header, value] pairs"),
        )
    })
}

/// The source adapters and the verifier routes of the configured sources.
fn sources(
    config: &NodeConfig,
    base: &Path,
    roots: &str,
    clock: &ClockRef,
) -> Result<(BTreeMap<String, Source>, RoutedVerifier), NodeError> {
    let notary_key = Ed25519PublicKey::from_bytes(config.notary_key);
    let freshness = FreshnessLimit::from_secs(config.core().evidence_freshness_secs)
        .map_err(|_| config_error("evidence_freshness_secs", "must be positive"))?;
    let mut sources = BTreeMap::new();
    let mut routes = BTreeMap::new();
    let Some(adapters_dir) = &config.adapters_dir else {
        return Ok((sources, RoutedVerifier { routes, notary_key }));
    };
    let adapters = PortalConfig::load_dir(&resolve(base, adapters_dir))
        .map_err(|e| NodeError::Source(format!("adapters_dir: {}", e.code())))?;
    // cXML network files live under `<adapters_dir>/cxml/`; a node without that directory behaves as before.
    let cxml_dir = resolve(base, adapters_dir).join("cxml");
    let cxml_adapters = if cxml_dir.is_dir() {
        CxmlNetworkConfig::load_dir(&cxml_dir)
            .map_err(|e| NodeError::Source(format!("adapters_dir/cxml: {}", e.code())))?
    } else {
        Vec::new()
    };
    let profiles = config
        .normalization_dir
        .as_deref()
        .map(|d| resolve(base, d))
        .ok_or_else(|| config_error("normalization_dir", "required when sources are configured"));
    for source in &config.sources {
        if let Some(network) = cxml_adapters
            .iter()
            .find(|a| a.adapter.as_str() == source.adapter)
        {
            let customer = network
                .resolve_customer(profiles.as_ref().map_err(Clone::clone)?)
                .map_err(|e| NodeError::Source(format!("normalization profile: {}", e.code())))?;
            let runtime = CxmlNetworkRuntime {
                customer,
                server_addr: source.server_addr,
                credentials: credentials(&source.credentials_env)?,
                freshness,
                notary_addr: config
                    .notary_addr
                    .ok_or_else(|| config_error("zktls.notary_addr", "required"))?,
                notary_key,
                trusted_root_pem: roots.to_string(),
            };
            routes.insert(
                source.adapter.clone(),
                Route {
                    verifier: Box::new(CxmlPresentationVerifier::new(customer, roots)),
                    host: network.host.clone(),
                    fields: Vec::new(),
                    source_type: SourceType::CustomerNetwork,
                    paid_status_reported: network.paid_status_reported,
                    accepts_unproven: true,
                },
            );
            sources.insert(
                source.adapter.clone(),
                Source::Cxml {
                    config: network.clone(),
                    runtime,
                },
            );
            continue;
        }
        let portal = adapters
            .iter()
            .find(|a| a.adapter.as_str() == source.adapter)
            .ok_or_else(|| config_error("sources.adapter", "no such adapter in adapters_dir"))?;
        let currency = factorcheck_domain::shared::Currency::parse(&source.currency)
            .ok_or_else(|| config_error("sources.currency", "unknown currency"))?;
        let customer = portal
            .resolve_customer(profiles.as_ref().map_err(Clone::clone)?)
            .map_err(|e| NodeError::Source(format!("normalization profile: {}", e.code())))?;
        let runtime = PortalRuntime {
            customer,
            currency,
            server_addr: source.server_addr,
            credentials: credentials(&source.credentials_env)?,
            freshness,
            notary_addr: config
                .notary_addr
                .ok_or_else(|| config_error("zktls.notary_addr", "required"))?,
            notary_key,
            trusted_root_pem: roots.to_string(),
        };
        routes.insert(
            source.adapter.clone(),
            Route {
                verifier: Box::new(PresentationVerifier::new(
                    portal.fact_mapping(customer, currency),
                    roots,
                )),
                host: portal.host.clone(),
                fields: portal.fields.keys().cloned().collect(),
                source_type: SourceType::CustomerPortal,
                paid_status_reported: portal.paid_status_reported,
                accepts_unproven: false,
            },
        );
        sources.insert(
            source.adapter.clone(),
            Source::Portal {
                config: portal.clone(),
                runtime,
            },
        );
    }
    let _ = clock;
    Ok((sources, RoutedVerifier { routes, notary_key }))
}

fn run_params(config: &NodeConfig) -> Result<RunParams, NodeError> {
    let core = config.core();
    let bad = |key: &str| config_error(key, "invalid value");
    Ok(RunParams {
        min_grade: match core.min_grade {
            Grade::A => EvidenceGrade::A,
            Grade::B => EvidenceGrade::B,
            Grade::C => EvidenceGrade::C,
        },
        remittance_window_business_days: core.remittance_window_business_days,
        holidays: Vec::new(),
        roll_forward_tolerance: Money::usd(i128::from(core.roll_forward_tolerance))
            .map_err(|_| bad("roll_forward_tolerance"))?,
        bucket_bounds_bp: core.disclosure_buckets_bp.clone(),
        concentration_limit: BasisPoints::new(core.concentration_limit.per_customer_bp)
            .map_err(|_| bad("concentration_limit.per_customer_bp"))?,
    })
}

/// What distinguishes one operator of the three: its index, its key share and its anchor signer, if any.
struct OperatorParts {
    index: u8,
    share: KeyShare,
    anchor: Option<AnchorSigner>,
}

/// One operator service on a loopback port: the real `Operator` behind `factorcheck_operator::http::handle`.
fn start_operator(
    config: &NodeConfig,
    runtime_seed: &[u8; 32],
    parts: OperatorParts,
    keys: StoredKeys,
    clock: &ClockRef,
    attestation: SimulatedOnlyAttestation,
    bind: SocketAddr,
) -> Result<Server, NodeError> {
    let OperatorParts {
        index,
        share,
        anchor,
    } = parts;
    let mut settings = OperatorConfig::new(ProgramId::from_bytes([0u8; 32]));
    settings.rate_limit_max = config.core().rate_limit.max_requests;
    settings.rate_limit_window_secs = config.core().rate_limit.window_secs;
    settings.intent_expiry_secs = config.core().intent_expiry_secs;
    let operator = Operator::new(
        settings,
        KeyEpoch::new(config.epoch),
        share,
        keys,
        clock.clone(),
        attestation,
        SeededRng::new(runtime_seed, &format!("operator-{index}")),
    );
    let operator = Arc::new(match anchor {
        Some(signer) => operator.with_anchor_signer_for_all_programs(signer),
        None => operator,
    });
    let handler = Arc::new(move |request: factorcheck_http::HttpRequest| {
        let path = request.target.split('?').next().unwrap_or("");
        let answer = handle(operator.as_ref(), &request.method, path, &request.body);
        let content_type = if path == "/metrics" {
            "text/plain; version=0.0.4; charset=utf-8"
        } else {
            "application/json"
        };
        HttpResponse {
            status: answer.status,
            headers: vec![("Content-Type".to_string(), content_type.to_string())],
            body: answer.body.into_bytes(),
        }
    });
    Server::start_with(handler, bind)
        .map_err(|e| NodeError::Io(format!("operator {index}: {}", e.kind())))
}

/// How long the node waits for one operator's co-signature before treating the operator as unavailable.
const COSIGN_TIMEOUT: Duration = Duration::from_secs(10);

/// The chain publisher, the operators' anchor signers over the node's log, and their addresses.
struct AnchorWiring {
    publisher: Arc<EvmAnchor>,
    signers: Vec<AnchorSigner>,
    addresses: [[u8; 20]; 3],
}

/// Opens operator `i`'s (0 to 2) anchor signer from `state_dir`/operator-N-anchor.state with the node's log and
/// the chain it reads the latest anchor from (D-s5-l5c-1). A missing state file is a first run.
fn open_signer(
    config: &AnchorConfig,
    i: usize,
    state_dir: &Path,
    tag_log: &Arc<MemTagLog>,
    chain: &Arc<EvmAnchor>,
) -> Result<AnchorSigner, NodeError> {
    let text: Zeroizing<String> = Zeroizing::new(
        config.operator_keys[i]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    );
    let key = AnchorKey::from_hex(&text)
        .map_err(|_| config_error("anchor.operators.key", "not a valid key"))?;
    AnchorSigner::open(
        config.chain_id,
        config.contract,
        key,
        tag_log.clone() as Arc<dyn TagLogStore + Send + Sync>,
        chain.clone() as Arc<dyn Anchor + Send + Sync>,
        &state_dir.join(format!("operator-{}-anchor.state", i + 1)),
    )
    .map_err(|e| {
        NodeError::Config(format!(
            "anchor.state_dir: operator {} state is not usable ({})",
            i + 1,
            e.code()
        ))
    })
}

/// Connects to the chain (refusing to start when it is unreachable or not the configured contract) and opens
/// each operator's anchor signer with its own persistent state under `anchor.state_dir`. No error message
/// carries a key.
fn anchor_wiring(
    config: &AnchorConfig,
    base: &Path,
    tag_log: &Arc<MemTagLog>,
) -> Result<AnchorWiring, NodeError> {
    let hex: Zeroizing<String> = Zeroizing::new(
        config
            .sender_key
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    );
    let sender = SenderKey::from_hex(&hex)
        .map_err(|_| config_error("anchor.sender_key", "not a valid key"))?;
    let publisher = EvmAnchor::connect(AnchorEvmConfig {
        rpc_url: config.rpc_url.clone(),
        chain_id: config.chain_id,
        contract: config.contract,
        sender,
        receipt_timeout: Duration::from_secs(config.receipt_timeout_secs),
    })
    .map_err(|e| {
        NodeError::Config(format!(
            "anchor: the chain or contract is not usable ({})",
            e.code()
        ))
    })?;
    let publisher = Arc::new(publisher);
    let state_dir = resolve(base, &config.state_dir);
    let mut signers = Vec::new();
    let mut addresses = [[0u8; 20]; 3];
    for (i, slot) in addresses
        .iter_mut()
        .enumerate()
        .take(config.operator_keys.len())
    {
        let signer = open_signer(config, i, &state_dir, tag_log, &publisher)?;
        *slot = signer.address();
        signers.push(signer);
    }
    Ok(AnchorWiring {
        publisher,
        signers,
        addresses,
    })
}

impl Node {
    /// Builds and starts the node from `config` (the single library entry point of the composition).
    pub fn start(config: NodeConfig, runtime: NodeRuntime) -> Result<Node, NodeError> {
        let NodeRuntime {
            clock,
            signers,
            rng_seed,
            logs,
            mut warnings,
            base_dir,
        } = runtime;
        if !config.core().features.accept_simulated_enclave {
            return Err(NodeError::SimulatedEnclaveNotAccepted);
        }
        let roots_path = resolve(&base_dir, &config.roots_file);
        let roots = read_file(&roots_path)?;
        let key = "zktls.trusted_roots_pem_file";
        if roots.trim().is_empty() {
            return Err(config_error(key, "the trust roots file is empty"));
        }
        let attestation = || {
            SimulatedOnlyAttestation::new(&roots)
                .map_err(|_| config_error(key, "no parsable certificate in the trust roots file"))
        };
        let clock_ref = ClockRef(clock.clone());
        let (sources, verifier) = sources(&config, &base_dir, &roots, &clock_ref)?;
        let verifier = Arc::new(verifier);
        let profiles = match &config.normalization_dir {
            Some(dir) => factorcheck_normalization_yaml::load_dir(&resolve(&base_dir, dir))
                .map_err(|e| NodeError::Config(format!("normalization_dir: {}", e.code())))?
                .into_iter()
                .map(|p| (*p.customer(), p))
                .collect::<BTreeMap<CustomerId, _>>(),
            None => BTreeMap::new(),
        };
        let (shares, dev_dealer) = key_shares(&config, warnings.as_mut())?;
        let share_keys = [0, 1, 2].map(|i| SharePublicKey {
            operator: OperatorIndex(i as u8 + 1),
            epoch: KeyEpoch::new(config.epoch),
            key: shares[i].public_key(),
        });

        let store = SharedStore::new(MemStore::new());
        let keys = StoredKeys::new(store.clone());
        let tag_log: Arc<MemTagLog> = Arc::new(MemTagLog::new());
        let restart_config = config.clone();
        let restart_roots = roots.clone();
        let restart_base = base_dir.clone();
        let (anchor_chain, anchor_signers) = match &config.anchor {
            Some(anchor) => {
                let wiring = anchor_wiring(anchor, &base_dir, &tag_log)?;
                (Some((wiring.publisher, wiring.addresses)), wiring.signers)
            }
            None => (None, Vec::new()),
        };
        let restart_chain = anchor_chain.as_ref().map(|(chain, _)| chain.clone());
        let restart_log = tag_log.clone();
        let restart_keys = keys.clone();
        let restart_clock = clock_ref.clone();
        let mut anchor_signers = anchor_signers.into_iter();
        let mut started = Vec::new();
        let mut shares = shares.into_iter();
        for index in 1..=3u8 {
            let share = shares.next().ok_or(NodeError::TagDerivation)?;
            let server = start_operator(
                &config,
                &rng_seed,
                OperatorParts {
                    index,
                    share,
                    anchor: anchor_signers.next(),
                },
                keys.clone(),
                &clock_ref,
                attestation()?,
                SocketAddr::from(([127, 0, 0, 1], 0)),
            );
            match server {
                Ok(server) => started.push(server),
                Err(error) => {
                    started.into_iter().for_each(Server::shutdown);
                    return Err(error);
                }
            }
        }
        let operator_addrs = [started[0].addr(), started[1].addr(), started[2].addr()];
        match Node::assemble(
            &config,
            Assembly {
                clock,
                signers,
                rng_seed,
                logs,
                store,
                keys,
                verifier,
                profiles,
                operator_addrs,
                sources,
                share_keys,
                dev_dealer,
                tag_log,
                anchor_chain,
            },
        ) {
            Ok(parts) => {
                let [a, b, c]: [Server; 3] =
                    started.try_into().map_err(|_| NodeError::TagDerivation)?;
                let node = parts.finish(
                    [
                        Mutex::new(Some(a)),
                        Mutex::new(Some(b)),
                        Mutex::new(Some(c)),
                    ],
                    Restart {
                        config: restart_config,
                        rng_seed,
                        roots: restart_roots,
                        keys: restart_keys,
                        clock: restart_clock,
                        base_dir: restart_base,
                        tag_log: restart_log,
                        chain: restart_chain,
                    },
                );
                if dev_dealer {
                    // The dealer warning was written while dealing; nothing more to say about it.
                }
                let _ = writeln!(warnings, "{SIMULATED_NOTICE}");
                let notice = if config.anchor.is_some() {
                    ANCHOR_CONFIGURED_NOTICE
                } else {
                    ANCHOR_NOTICE
                };
                let _ = writeln!(warnings, "{notice}");
                let _ = warnings.flush();
                Ok(node)
            }
            Err(error) => {
                started.into_iter().for_each(Server::shutdown);
                Err(error)
            }
        }
    }

    fn assemble(config: &NodeConfig, a: Assembly) -> Result<Parts2, NodeError> {
        let clock_ref = ClockRef(a.clock.clone());
        let freshness = FreshnessLimit::from_secs(config.core().evidence_freshness_secs)
            .map_err(|_| config_error("evidence_freshness_secs", "must be positive"))?;
        let epoch = KeyEpoch::new(config.epoch);

        // The simulated enclave with real HPKE, its operator proxy and its in-enclave verification.
        let attestation = Arc::new(OnceLock::new());
        let (hpke_secret, hpke_public) = derive_keypair(&derive(&a.rng_seed, "enclave-hpke"));
        let engine = Engine::new(
            EngineConfig {
                params: run_params(config)?,
                simulated: true,
                key_epoch: epoch,
                operators: vec![1, 2, 3],
                threshold: 2,
            },
            SigningKey::from_bytes(&derive(&a.rng_seed, "enclave-signing")),
            hpke_public,
            Parts {
                sealer: HpkeSealer::new(SeededRng::new(&a.rng_seed, "enclave-sealer")),
                opener: HpkeOpener::new(hpke_secret),
                verifier: EnclaveVerification {
                    verifier: a.verifier.clone(),
                    clock: clock_ref.clone(),
                    freshness,
                    profiles: a.profiles.clone(),
                },
                proxy: HttpProxy {
                    operators: a.operator_addrs.map(HttpOperator::new),
                    attestation: attestation.clone(),
                },
                rng: SeededRng::new(&a.rng_seed, "enclave-engine"),
            },
        );
        let sim = Arc::new(SimEnclave::new(engine));
        let document = sim
            .attestation()
            .map_err(|_| NodeError::SimulatedEnclaveNotAccepted)?;
        let _ = attestation.set(document);

        let sink = RecordingSink::new();
        let anchor_configured = a.anchor_chain.is_some();
        let (anchor, cosigners): (
            Arc<dyn Anchor + Send + Sync>,
            Vec<Arc<dyn AnchorCoSigner + Send + Sync>>,
        ) = match a.anchor_chain {
            Some((publisher, addresses)) => (
                publisher,
                a.operator_addrs
                    .iter()
                    .zip(addresses)
                    .map(|(addr, signer)| {
                        Arc::new(HttpCoSigner::new(*addr, signer, COSIGN_TIMEOUT))
                            as Arc<dyn AnchorCoSigner + Send + Sync>
                    })
                    .collect(),
            ),
            None => (Arc::new(UnconfiguredAnchor), Vec::new()),
        };
        let metrics = Arc::new(PromMetrics::default());
        let deps = AppDeps {
            clock: a.clock.clone(),
            tag_log: a.tag_log.clone() as Arc<dyn TagLogStore + Send + Sync>,
            signers: a.signers,
            metrics: metrics.clone(),
            logs: a.logs,
            verifier: a.verifier,
            proofs: Arc::new(MemProofs::default()),
            enclave: Arc::new(IntentIssuing {
                inner: sim,
                clock: clock_ref.clone(),
                rng: Mutex::new(SeededRng::new(&a.rng_seed, "run-intent")),
                declared_invoices: config.core().rate_limit.max_requests,
                expiry_secs: config.core().intent_expiry_secs,
            }),
            alert_sink: Arc::new(sink.clone()),
            publisher: Arc::new(MemBus::new()),
            anchor,
            cosigners,
            profiles: a.profiles,
        };
        let app = Arc::new(App::new(a.store, deps, config.core().clone()));
        let api = Arc::new(Api::new(
            app.clone(),
            Arc::new(a.keys),
            a.tag_log,
            a.clock,
            Arc::new(MemNonces::default()),
            metrics.clone(),
            metrics,
        ));
        let server = Server::start(api, config.listen)
            .map_err(|e| NodeError::Io(format!("listen {}: {}", config.listen, e.kind())))?;
        let ticker = (config.tick_millis > 0).then(|| {
            let (stop, receiver) = channel::<()>();
            let tick_app = app.clone();
            let tick_clock = clock_ref.clone();
            let period = Duration::from_millis(config.tick_millis);
            let handle = std::thread::spawn(move || {
                while receiver.recv_timeout(period) == Err(RecvTimeoutError::Timeout) {
                    let _ = tick_app.tick(tick_clock.now());
                }
            });
            Ticker { stop, handle }
        });
        Ok(Parts2 {
            api: server,
            operator_addrs: a.operator_addrs,
            share_keys: a.share_keys,
            epoch,
            app,
            clock: clock_ref,
            sink,
            sources: a.sources,
            client_rng: SeededRng::new(&a.rng_seed, "client"),
            dev_dealer: a.dev_dealer,
            anchor_configured,
            ticker,
        })
    }

    /// Address of the HTTP API (loopback).
    pub fn api_addr(&self) -> SocketAddr {
        self.api.addr()
    }

    /// Addresses of operators 1, 2 and 3 (loopback), in index order.
    pub fn operator_addrs(&self) -> [SocketAddr; 3] {
        self.operator_addrs
    }

    /// Stops operator `index` (1 to 3): its listener closes and connections to it are refused. Returns false for
    /// an unknown or already stopped operator. Fault injection for the "one operator down" behaviour.
    pub fn stop_operator(&self, index: u8) -> bool {
        let Some(slot) = usize::from(index)
            .checked_sub(1)
            .and_then(|i| self.operators.get(i))
        else {
            return false;
        };
        let server = locked(slot).take();
        match server {
            Some(server) => {
                server.shutdown();
                true
            }
            None => false,
        }
    }

    /// Starts a stopped operator `index` (1 to 3) again on the SAME address, reopening its anchor signer from its
    /// state file (a missing file is a first run) with the node's log and chain (D-s5-l5c-1). False for an
    /// unknown or running operator, or when the operator cannot be started. Fault injection like `stop_operator`.
    pub fn restart_operator(&self, index: u8) -> bool {
        let Some(slot) = usize::from(index)
            .checked_sub(1)
            .and_then(|i| self.operators.get(i).map(|s| (i, s)))
        else {
            return false;
        };
        let (i, slot) = slot;
        let mut guard = locked(slot);
        if guard.is_some() {
            return false;
        }
        match self.start_again(i) {
            Some(server) => {
                *guard = Some(server);
                true
            }
            None => false,
        }
    }

    fn start_again(&self, i: usize) -> Option<Server> {
        let r = &self.restart;
        let (shares, _) = key_shares(&r.config, &mut std::io::sink()).ok()?;
        let share = shares.into_iter().nth(i)?;
        let anchor = match (&r.config.anchor, &r.chain) {
            (Some(config), Some(chain)) => {
                let state_dir = resolve(&r.base_dir, &config.state_dir);
                Some(open_signer(config, i, &state_dir, &r.tag_log, chain).ok()?)
            }
            _ => None,
        };
        let attestation = SimulatedOnlyAttestation::new(&r.roots).ok()?;
        start_operator(
            &r.config,
            &r.rng_seed,
            OperatorParts {
                index: u8::try_from(i + 1).ok()?,
                share,
                anchor,
            },
            r.keys.clone(),
            &r.clock,
            attestation,
            self.operator_addrs[i],
        )
        .ok()
    }

    /// The factor client of FR-REG-02: blinds `invoice_key` once, sends the blinded element with the signed
    /// `intent` to every operator over HTTP, verifies each DLEQ proof against that operator's published share
    /// key, and combines at least two evaluations into the tag for `epoch`. The same invoice key gives the same
    /// tag whichever two or three operators answer.
    pub fn derive_tag(
        &self,
        intent: &IntentToken,
        invoice_key: &InvoiceKey,
        epoch: KeyEpoch,
    ) -> Result<Tag, NodeError> {
        if epoch != self.epoch {
            return Err(NodeError::TagDerivation);
        }
        let clients = self.operator_addrs.map(HttpOperator::new);
        let endpoints: Vec<OperatorEndpoint<'_>> = clients
            .iter()
            .zip(self.share_keys)
            .map(|(operator, published)| OperatorEndpoint {
                operator: operator as &dyn OprfOperator,
                published,
            })
            .collect();
        let mut rng = locked(&self.client_rng);
        match derive_tag(
            invoice_key,
            epoch,
            Intent::Factor(intent),
            &endpoints,
            &mut *rng,
        ) {
            Ok(derived) => Ok(derived.tag),
            Err(TagError::InsufficientShares { verified, .. }) => {
                Err(NodeError::InsufficientOperators {
                    available: verified,
                    required: factorcheck_voprf_client::THRESHOLD,
                })
            }
            Err(TagError::Blind) => Err(NodeError::TagDerivation),
        }
    }

    /// Fetches records from the source adapter configured for `scope.source_id` (the adapter name of
    /// `config/adapters/*.yaml`): the source adapters are routed by that name. An unconfigured source is
    /// `SourceError::ConfigInvalid`. The records carry real zkTLS evidence for portal sources.
    pub fn fetch(&self, scope: &FetchScope) -> Result<Vec<SourceRecord>, SourceError> {
        let source = self
            .sources
            .get(scope.source_id.as_str())
            .ok_or(SourceError::ConfigInvalid)?;
        match source {
            Source::Portal { config, runtime } => PortalAdapter::new(
                config.clone(),
                runtime.clone(),
                Box::new(self.clock.clone()),
            )
            .fetch(scope),
            Source::Cxml { config, runtime } => CxmlNetworkAdapter::new(
                config.clone(),
                runtime.clone(),
                Box::new(self.clock.clone()),
            )
            .fetch(scope),
        }
    }

    /// Names of the configured sources, sorted.
    pub fn source_ids(&self) -> Vec<String> {
        self.sources.keys().cloned().collect()
    }

    /// Runs one scheduler tick at the injected clock's now (staleness, settlement, runs, anchors, outbox).
    pub fn tick(&self) -> Result<(), AppError> {
        self.app.tick(self.clock.now())
    }

    /// Alerts the alert sink has delivered so far, with their recipients.
    pub fn delivered_alerts(&self) -> Vec<(ParticipantId, Alert)> {
        self.sink.delivered()
    }

    /// A snapshot of the running node.
    pub fn status(&self) -> NodeStatus {
        NodeStatus {
            api_addr: self.api.addr(),
            operators_up: self
                .operators
                .iter()
                .filter(|slot| locked(slot).is_some())
                .count(),
            dev_dealer: self.dev_dealer,
            simulated_enclave: true,
            anchor: if self.anchor_configured {
                AnchorStatus::Configured
            } else {
                AnchorStatus::Unconfigured
            },
        }
    }

    /// Stops the API, the operators and the scheduler and joins their threads.
    pub fn shutdown(self) {
        if let Some(ticker) = self.ticker {
            drop(ticker.stop);
            let _ = ticker.handle.join();
        }
        self.api.shutdown();
        for slot in &self.operators {
            if let Some(server) = locked(slot).take() {
                server.shutdown();
            }
        }
    }
}

/// Everything `Node::assemble` needs besides the configuration.
struct Assembly {
    clock: Arc<dyn Clock + Send + Sync>,
    signers: BTreeMap<ParticipantId, Arc<dyn Signer + Send + Sync>>,
    rng_seed: [u8; 32],
    logs: Arc<dyn LogSink + Send + Sync>,
    store: SharedStore,
    keys: StoredKeys,
    verifier: Arc<RoutedVerifier>,
    profiles: BTreeMap<CustomerId, factorcheck_domain::receivables::NormalizationProfile>,
    operator_addrs: [SocketAddr; 3],
    sources: BTreeMap<String, Source>,
    share_keys: [SharePublicKey; 3],
    dev_dealer: bool,
    tag_log: Arc<MemTagLog>,
    anchor_chain: Option<(Arc<EvmAnchor>, [[u8; 20]; 3])>,
}

/// The assembled node before the operator servers are attached.
struct Parts2 {
    api: Server,
    operator_addrs: [SocketAddr; 3],
    share_keys: [SharePublicKey; 3],
    epoch: KeyEpoch,
    app: Arc<App<SharedStore>>,
    clock: ClockRef,
    sink: RecordingSink,
    sources: BTreeMap<String, Source>,
    client_rng: SeededRng,
    dev_dealer: bool,
    anchor_configured: bool,
    ticker: Option<Ticker>,
}

impl Parts2 {
    fn finish(self, operators: [Mutex<Option<Server>>; 3], restart: Restart) -> Node {
        Node {
            restart,
            api: self.api,
            operators,
            operator_addrs: self.operator_addrs,
            share_keys: self.share_keys,
            epoch: self.epoch,
            app: self.app,
            clock: self.clock,
            sink: self.sink,
            sources: self.sources,
            client_rng: Mutex::new(self.client_rng),
            dev_dealer: self.dev_dealer,
            anchor_configured: self.anchor_configured,
            ticker: self.ticker,
        }
    }
}

/// Safety margin under the operators' maximum intent expiry (D-s4-l4nodetests-1).
const INTENT_EXPIRY_MARGIN_SECS: u64 = 5;

/// Decorates the enclave handed to the application: `compute` first has the enclave issue its run intent
/// (D-43, FR-REC-04), because the engine refuses to compute without one (D-s4-l4nodetests-1).
struct IntentIssuing<E> {
    inner: Arc<E>,
    clock: ClockRef,
    rng: Mutex<SeededRng>,
    declared_invoices: u32,
    expiry_secs: u64,
}

impl<E: ReconciliationEnclave> ReconciliationEnclave for IntentIssuing<E> {
    fn attestation(&self) -> Result<AttestationDoc, PortError> {
        self.inner.attestation()
    }

    fn submit(&self, run: RunId, input: SealedInput) -> Result<(), PortError> {
        self.inner.submit(run, input)
    }

    fn run_intent(
        &self,
        run: RunId,
        declared_invoices: u32,
        expiry: Instant,
        nonce: Nonce,
    ) -> Result<EnclaveIntentToken, PortError> {
        self.inner.run_intent(run, declared_invoices, expiry, nonce)
    }

    fn compute(&self, run: RunId) -> Result<SignedRunOutput, PortError> {
        let ahead = self
            .expiry_secs
            .saturating_sub(INTENT_EXPIRY_MARGIN_SECS)
            .max(1);
        let expiry = self
            .clock
            .now()
            .checked_add_millis(ahead.saturating_mul(1000))
            .map_err(|_| PortError::Internal)?;
        let mut bytes = [0u8; 16];
        locked(&self.rng).fill_bytes(&mut bytes);
        self.inner.run_intent(
            run,
            self.declared_invoices,
            expiry,
            Nonce::from_bytes(bytes),
        )?;
        self.inner.compute(run)
    }
}
