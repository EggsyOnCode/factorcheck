//! Shared fixtures of the node tests (test author, lane L4node): one notary and one TLS 1.2 mock portal per test
//! binary, a manual clock, an injected factor `Signer`, a minimal HTTP/1.1 client over a real loopback socket and
//! a signing client that builds requests exactly as `docs/api.md` section 2 describes (independently of the
//! code under test). Nothing here stands in for a component the brief asks to be real: the node under test is
//! always the real composition.

use ed25519_dalek::{Signer as DalekSigner, SigningKey};
use factorcheck_app::{LogRecord, LogSink};
use factorcheck_domain::receivables::derive_invoice_key;
use factorcheck_domain::shared::{
    BasisPoints, CustomerInvoiceRef, Ed25519PublicKey, Ed25519Signature, EvidenceGrade,
    FactorPseudonym, FreshnessLimit, Instant, InvoiceKey, InvoiceStatus, KeyEpoch, Leaf, LeafIndex,
    LeafType, Money, Nonce, ParticipantId, ParticipantRole, PoNumber, ProgramId, ProgramTerms,
    PurchaseId, SourceId, Tag, ID_DERIVATION_DOMAIN, INTENT_SIGNATURE_DOMAIN,
};
use factorcheck_mock_portal::certs::{Ca, DEFAULT_NAMES};
use factorcheck_mock_portal::{
    sample_invoices, Config as PortalServerConfig, Server, Tls, TlsMode,
};
use factorcheck_node::{Node, NodeConfig, NodeError, NodeRuntime};
use factorcheck_ports::{
    Clock, FetchScope, IntentToken, PortError, Signer, SourceAdapter, SourceRecord,
};
use factorcheck_src_portal::{PortalAdapter, PortalConfig, PortalRuntime};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const NOTARY_SEED: [u8; 32] = [7u8; 32];
pub const PORTAL_TOKEN: &str = "test-token";
pub const PORTAL_TRACKER: &str = "abc123zz";
pub const CREDENTIALS_ENV: &str = "FACTORCHECK_TEST_PORTAL_A_CREDENTIALS";
pub const SOURCE: &str = "portal-a";
pub const INVOICE_REF: &str = "INV-1001";
pub const INVOICE_PO: &str = "PO-77";
/// Approved amount of INV-1001 on the mock portal: 1250.50 USD.
pub const APPROVED_MINOR: i128 = 125_050;
pub const ADVANCE_MINOR: i128 = 100_040;

pub fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

pub fn wall_ms() -> i64 {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after epoch");
    i64::try_from(d.as_millis()).expect("fits")
}

// ---------------------------------------------------------------------------------------------------------
// Injected ports

/// The clock injected into the node and used by the signing client.
pub struct ManualClock(AtomicI64);

impl ManualClock {
    pub fn new(ms: i64) -> ManualClock {
        ManualClock(AtomicI64::new(ms))
    }
    pub fn millis(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
    pub fn advance(&self, ms: i64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Instant {
        Instant::from_millis(self.millis())
    }
}

/// A shared byte buffer usable as the node's warning writer.
#[derive(Clone, Default)]
pub struct SharedBuf(pub Arc<Mutex<Vec<u8>>>);

impl SharedBuf {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().expect("buf")).to_string()
    }
}

impl Write for SharedBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("buf").extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Collects every log record of the application as one line each.
#[derive(Default)]
pub struct CollectLogs(Mutex<Vec<String>>);

impl CollectLogs {
    pub fn text(&self) -> String {
        self.0.lock().expect("logs").join("\n")
    }
}

impl LogSink for CollectLogs {
    fn log(&self, record: LogRecord) {
        let fields: Vec<String> = record
            .fields
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        self.0
            .lock()
            .expect("logs")
            .push(format!("{} {}", record.event, fields.join(" ")));
    }
}

fn derive16(kind: &str, inputs: &[&[u8]]) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(ID_DERIVATION_DOMAIN.as_bytes());
    h.update(kind.as_bytes());
    h.update([0u8]);
    for part in inputs {
        h.update(part);
    }
    let d = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

/// A factor's node: the ed25519 pseudonym key behind the `Signer` port (D-42), written independently of
/// `factorcheck_node::KeyringSigner`.
pub struct TestSigner {
    factor: ParticipantId,
    key: SigningKey,
}

impl TestSigner {
    pub fn new(factor: ParticipantId, seed: [u8; 32]) -> TestSigner {
        TestSigner {
            factor,
            key: SigningKey::from_bytes(&seed),
        }
    }
    pub fn public(&self) -> Ed25519PublicKey {
        Ed25519PublicKey::from_bytes(self.key.verifying_key().to_bytes())
    }
    pub fn pseudonym(&self, program: &ProgramId) -> FactorPseudonym {
        FactorPseudonym::from_bytes(derive16(
            "factor_pseudonym",
            &[program.as_bytes(), self.factor.as_bytes()],
        ))
    }
}

impl Signer for TestSigner {
    fn identity(
        &self,
        program: &ProgramId,
    ) -> Result<(FactorPseudonym, Ed25519PublicKey), PortError> {
        Ok((self.pseudonym(program), self.public()))
    }

    fn sign_leaf(
        &self,
        _program: &ProgramId,
        tag: &Tag,
        leaf_type: LeafType,
        ref_index: LeafIndex,
    ) -> Result<Ed25519Signature, PortError> {
        let message = Leaf::signing_message(tag, leaf_type, ref_index);
        Ok(Ed25519Signature::from_bytes(
            self.key.sign(&message).to_bytes(),
        ))
    }

    fn sign_intent(
        &self,
        program: &ProgramId,
        purchase_id: PurchaseId,
        expiry: Instant,
        nonce: Nonce,
    ) -> Result<IntentToken, PortError> {
        let pseudonym = self.pseudonym(program);
        let mut message = INTENT_SIGNATURE_DOMAIN.as_bytes().to_vec();
        message.extend_from_slice(pseudonym.as_bytes());
        message.extend_from_slice(purchase_id.as_bytes());
        message.extend_from_slice(&expiry.millis().to_be_bytes());
        message.extend_from_slice(nonce.as_bytes());
        Ok(IntentToken {
            factor: pseudonym,
            purchase_id,
            expiry,
            nonce,
            signature: Ed25519Signature::from_bytes(self.key.sign(&message).to_bytes()),
        })
    }
}

// ---------------------------------------------------------------------------------------------------------
// Participants

/// A participant: its request-signing key and, for a factor, its pseudonym key seed.
pub struct Actor {
    pub key: SigningKey,
    pub id: ParticipantId,
    pub role: ParticipantRole,
    pub pseudonym_seed: [u8; 32],
}

impl Actor {
    pub fn new(role: ParticipantRole, seed: u8) -> Actor {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let id =
            ParticipantId::from_bytes(derive16("participant", &[&key.verifying_key().to_bytes()]));
        Actor {
            key,
            id,
            role,
            pseudonym_seed: [seed.wrapping_add(100); 32],
        }
    }
    pub fn public(&self) -> Ed25519PublicKey {
        Ed25519PublicKey::from_bytes(self.key.verifying_key().to_bytes())
    }
    pub fn pseudonym_public(&self) -> Ed25519PublicKey {
        TestSigner::new(self.id, self.pseudonym_seed).public()
    }
    pub fn id_hex(&self) -> String {
        self.id.to_hex()
    }
}

// ---------------------------------------------------------------------------------------------------------
// The environment shared by every test of the binary: notary, TLS 1.2 mock portal, CA

pub struct Env {
    pub notary_addr: SocketAddr,
    pub notary_key: Ed25519PublicKey,
    pub portal_addr: SocketAddr,
    pub ca_pem: String,
    pub other_ca_pem: String,
}

pub fn env() -> &'static Env {
    static ENV: OnceLock<Env> = OnceLock::new();
    ENV.get_or_init(|| {
        let notary = factorcheck_notary::Server::start(factorcheck_notary::Config {
            port: 0,
            signing_seed: NOTARY_SEED,
        })
        .expect("start notary");
        let notary_addr = notary.addr();
        let notary_key = Ed25519PublicKey::from_bytes(notary.public_key());
        let _ = Box::leak(Box::new(notary));
        let ca = Ca::generate().expect("ca");
        let ca_pem = ca.cert_pem();
        let leaf = ca.issue_server(DEFAULT_NAMES).expect("server cert");
        let portal = Server::start(PortalServerConfig {
            port: 0,
            token: PORTAL_TOKEN.to_string(),
            invoices: sample_invoices(),
            tls: Some(Tls {
                mode: TlsMode::Tls12Only,
                cert_pem: leaf.cert_pem,
                key_pem: leaf.key_pem,
            }),
        })
        .expect("start portal");
        let portal_addr = portal.addr();
        let _ = Box::leak(Box::new(portal));
        let other_ca_pem = Ca::generate().expect("other ca").cert_pem();
        std::env::set_var(
            CREDENTIALS_ENV,
            json!([
                ["Authorization", format!("Bearer {PORTAL_TOKEN}")],
                [
                    "Cookie",
                    format!("session={PORTAL_TOKEN}; tracker={PORTAL_TRACKER}")
                ]
            ])
            .to_string(),
        );
        Env {
            notary_addr,
            notary_key,
            portal_addr,
            ca_pem,
            other_ca_pem,
        }
    })
}

pub fn portal_config() -> PortalConfig {
    let text = std::fs::read_to_string(repo_root().join("config/adapters/portal-a.yaml"))
        .expect("shipped portal-a config");
    PortalConfig::parse(&text).expect("portal-a parses")
}

struct WallClock;
impl Clock for WallClock {
    fn now(&self) -> Instant {
        Instant::from_millis(wall_ms())
    }
}

/// Real zkTLS evidence of INV-1001 from the mock portal (one MPC session per test binary), produced with the
/// shipped portal adapter and the same notary and CA the node is configured with.
pub fn evidence_records() -> &'static Vec<SourceRecord> {
    static RECORDS: OnceLock<Vec<SourceRecord>> = OnceLock::new();
    RECORDS.get_or_init(|| {
        let e = env();
        let config = portal_config();
        let customer = config
            .resolve_customer(&repo_root().join("config/normalization"))
            .expect("customer");
        let runtime = PortalRuntime {
            customer,
            currency: factorcheck_domain::shared::Currency::Usd,
            server_addr: e.portal_addr,
            credentials: vec![
                (
                    "Authorization".to_string(),
                    format!("Bearer {PORTAL_TOKEN}"),
                ),
                (
                    "Cookie".to_string(),
                    format!("session={PORTAL_TOKEN}; tracker={PORTAL_TRACKER}"),
                ),
            ],
            freshness: FreshnessLimit::from_secs(86_400).expect("freshness"),
            notary_addr: e.notary_addr,
            notary_key: e.notary_key,
            trusted_root_pem: e.ca_pem.clone(),
        };
        let adapter = PortalAdapter::new(config, runtime, Box::new(WallClock));
        adapter.fetch(&scope()).expect("fetch INV-1001")
    })
}

pub fn scope() -> FetchScope {
    FetchScope {
        source_id: SourceId::new(SOURCE).expect("source id"),
        customer: None,
        references: vec![CustomerInvoiceRef::new(INVOICE_REF).expect("ref")],
        since: None,
    }
}

/// The invoice key a factor holds in clear for INV-1001 (D-06), derived with the shipped normalization profile
/// exactly as the application derives it at ingest.
pub fn invoice_key() -> InvoiceKey {
    let profiles =
        factorcheck_normalization_yaml::load_dir(&repo_root().join("config/normalization"))
            .expect("profiles");
    let profile = profiles
        .iter()
        .find(|p| *p.customer() == evidence_customer())
        .expect("profile of the portal's customer");
    derive_invoice_key(
        profile.customer(),
        &profile
            .normalize_po(&PoNumber::new(INVOICE_PO).expect("po"))
            .expect("po"),
        &profile
            .normalize_ref(&CustomerInvoiceRef::new(INVOICE_REF).expect("ref"))
            .expect("ref"),
    )
}

pub fn evidence_customer() -> factorcheck_domain::shared::CustomerId {
    portal_config()
        .resolve_customer(&repo_root().join("config/normalization"))
        .expect("customer")
}

pub fn usd(minor: i128) -> Money {
    Money::usd(minor).expect("money")
}

pub fn terms() -> ProgramTerms {
    ProgramTerms::new(
        vec![InvoiceStatus::Approved, InvoiceStatus::Scheduled],
        EvidenceGrade::A,
        BasisPoints::new(8000).expect("bp"),
        BasisPoints::new(10_000).expect("bp"),
        5,
        FreshnessLimit::from_secs(86_400).expect("freshness"),
        Money::usd(0).expect("money"),
    )
    .expect("terms")
}

// ---------------------------------------------------------------------------------------------------------
// HTTP over a real socket

#[derive(Debug, Clone)]
pub struct Resp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Resp {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|e| {
            panic!(
                "body is JSON ({e}): {}",
                String::from_utf8_lossy(&self.body)
            )
        })
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    pub fn code(&self) -> String {
        self.json()["error"]["code"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    }
}

/// One HTTP/1.1 exchange over a fresh TCP connection (`Connection: close`).
pub fn http(
    addr: SocketAddr,
    method: &str,
    target: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Resp {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .expect("timeout");
    let mut raw = format!("{method} {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n").into_bytes();
    for (n, v) in headers {
        raw.extend_from_slice(format!("{n}: {v}\r\n").as_bytes());
    }
    raw.extend_from_slice(
        format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .as_bytes(),
    );
    raw.extend_from_slice(body);
    stream.write_all(&raw).expect("write");
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).expect("read");
    let split = bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no header end in {:?}", String::from_utf8_lossy(&bytes)));
    let head = String::from_utf8(bytes[..split].to_vec()).expect("head");
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("code")
        .parse()
        .expect("number");
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_string(), v.trim().to_string()))
        .collect();
    Resp {
        status,
        headers,
        body: bytes[split + 4..].to_vec(),
    }
}

pub fn public_get(addr: SocketAddr, target: &str) -> Resp {
    http(addr, "GET", target, &[], &[])
}

pub fn can_connect(addr: SocketAddr) -> bool {
    TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_ok()
}

// ---------------------------------------------------------------------------------------------------------
// The node under test

#[derive(Clone)]
pub struct Opts {
    /// `core.features.dev_dealer`.
    pub dev_dealer_flag: bool,
    /// Use explicit shares (dealt by the test) instead of the dealer.
    pub explicit_shares: bool,
    /// `core.features.accept_simulated_enclave`.
    pub accept_simulated: bool,
    /// Configure the portal source.
    pub with_source: bool,
    /// Roots written to the roots file; `None` omits the `zktls.trusted_roots_pem_file` key.
    pub roots: Option<String>,
    /// Notary key as hex; `None` omits `zktls.notary_key`.
    pub notary_key: Option<String>,
    /// Node RNG seed byte.
    pub seed: u8,
    /// Extra YAML lines appended at the top level.
    pub extra: String,
    /// Extra YAML lines appended inside `core:` (two-space indent), for example `  anchor: {...}` (lane l5b).
    pub core_extra: String,
    /// Directory of adapter YAML files; `None` uses the shipped `config/adapters` (lane l4nodetests: lets a test
    /// give the verifier another host or another field map than the evidence was made with).
    pub adapters_dir: Option<PathBuf>,
}

impl Opts {
    pub fn new() -> Opts {
        Opts {
            dev_dealer_flag: true,
            explicit_shares: false,
            accept_simulated: true,
            with_source: true,
            roots: Some(env().ca_pem.clone()),
            notary_key: Some(hex(env().notary_key.as_bytes())),
            seed: 1,
            extra: String::new(),
            core_extra: String::new(),
            adapters_dir: None,
        }
    }
}

/// A canonical non-zero scalar used as the PRF key of the dev dealer and as the reference key of the tests.
pub fn whole_key() -> [u8; 32] {
    let mut k = [0x42u8; 32];
    k[31] = 0x01;
    k
}

pub fn dealer_seed() -> [u8; 32] {
    [0x24u8; 32]
}

/// Shares of `whole_key()` dealt by the test (degree-1 Shamir at x = 1, 2, 3), for the explicit-shares mode.
pub fn dealt_shares() -> [[u8; 32]; 3] {
    use curve25519_dalek::scalar::Scalar;
    let secret = Scalar::from_canonical_bytes(whole_key()).expect("canonical");
    let mut slope_bytes = [0x11u8; 32];
    slope_bytes[31] = 0x02;
    let slope = Scalar::from_canonical_bytes(slope_bytes).expect("canonical");
    [1u64, 2, 3].map(|x| (secret + slope * Scalar::from(x)).to_bytes())
}

pub fn scratch_dir(label: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "l4node-{label}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

pub fn config_yaml(opts: &Opts, dir: &Path) -> String {
    let e = env();
    let mut y = String::new();
    y.push_str("listen: 127.0.0.1:0\n");
    y.push_str(&format!(
        "core:\n  features: {{ dev_dealer: {}, accept_simulated_enclave: {} }}\n",
        opts.dev_dealer_flag, opts.accept_simulated
    ));
    y.push_str(&opts.core_extra);
    y.push_str(&format!(
        "adapters_dir: {}\nnormalization_dir: {}\n",
        opts.adapters_dir
            .clone()
            .unwrap_or_else(|| repo_root().join("config/adapters"))
            .display(),
        repo_root().join("config/normalization").display()
    ));
    y.push_str("zktls:\n");
    if let Some(roots) = &opts.roots {
        let path = dir.join("roots.pem");
        std::fs::write(&path, roots).expect("roots file");
        y.push_str(&format!("  trusted_roots_pem_file: {}\n", path.display()));
    }
    if let Some(key) = &opts.notary_key {
        y.push_str(&format!("  notary_key: {key}\n"));
    }
    y.push_str(&format!("  notary_addr: {}\n", e.notary_addr));
    if opts.with_source {
        y.push_str(&format!(
            "sources:\n  - adapter: {SOURCE}\n    server_addr: {}\n    currency: USD\n    credentials_env: {CREDENTIALS_ENV}\n",
            e.portal_addr
        ));
    }
    y.push_str("operators:\n  epoch: 1\n");
    if opts.explicit_shares {
        y.push_str("  shares:\n");
        for (i, share) in dealt_shares().iter().enumerate() {
            y.push_str(&format!(
                "    - {{ index: {}, share: {} }}\n",
                i + 1,
                hex(share)
            ));
        }
    } else {
        y.push_str(&format!(
            "  dev_dealer:\n    whole_key: {}\n    seed: {}\n",
            hex(&whole_key()),
            hex(&dealer_seed())
        ));
    }
    y.push_str("scheduler: { tick_millis: 0 }\n");
    y.push_str(&opts.extra);
    y
}

pub struct Fixture {
    pub node: Option<Node>,
    pub addr: SocketAddr,
    pub clock: Arc<ManualClock>,
    pub warnings: SharedBuf,
    pub logs: Arc<CollectLogs>,
    pub supplier: Actor,
    pub f1: Actor,
    pub f2: Actor,
    counter: AtomicU64,
    pub program: String,
    evidence_ids: Mutex<Vec<String>>,
}

impl Fixture {
    pub fn actors() -> (Actor, Actor, Actor) {
        (
            Actor::new(ParticipantRole::Supplier, 1),
            Actor::new(ParticipantRole::Factor, 2),
            Actor::new(ParticipantRole::Factor, 3),
        )
    }

    pub fn try_start(opts: &Opts) -> Result<Fixture, NodeError> {
        let dir = scratch_dir("fx");
        let yaml = config_yaml(opts, &dir);
        let (supplier, f1, f2) = Fixture::actors();
        let clock = Arc::new(ManualClock::new(wall_ms()));
        let warnings = SharedBuf::default();
        let logs = Arc::new(CollectLogs::default());
        let mut signers: BTreeMap<ParticipantId, Arc<dyn Signer + Send + Sync>> = BTreeMap::new();
        for f in [&f1, &f2] {
            signers.insert(f.id, Arc::new(TestSigner::new(f.id, f.pseudonym_seed)));
        }
        let config = NodeConfig::from_yaml_str(&yaml)?;
        let node = Node::start(
            config,
            NodeRuntime {
                clock: clock.clone(),
                signers,
                rng_seed: [opts.seed; 32],
                logs: logs.clone(),
                warnings: Box::new(warnings.clone()),
                base_dir: dir,
            },
        )?;
        let addr = node.api_addr();
        Ok(Fixture {
            node: Some(node),
            addr,
            clock,
            warnings,
            logs,
            supplier,
            f1,
            f2,
            counter: AtomicU64::new(1),
            program: String::new(),
            evidence_ids: Mutex::new(Vec::new()),
        })
    }

    pub fn start() -> Fixture {
        Fixture::try_start(&Opts::new()).expect("node starts")
    }

    /// A node with the supplier, both factors and a program set up over signed HTTP requests.
    pub fn world() -> Fixture {
        let mut fx = Fixture::start();
        fx.bootstrap();
        fx
    }

    pub fn node(&self) -> &Node {
        self.node.as_ref().expect("node running")
    }

    pub fn key(&self, label: &str) -> String {
        format!("{label}-{}", self.counter.fetch_add(1, Ordering::SeqCst))
    }

    pub fn nonce(&self) -> String {
        format!(
            "{:032x}",
            self.counter.fetch_add(1, Ordering::SeqCst) + 0x1000
        )
    }

    /// A request signed as described in `docs/api.md` section 2, built here independently of the code under test.
    pub fn signed_headers(
        &self,
        who: &Actor,
        method: &str,
        target: &str,
        body: &[u8],
        idempotency_key: Option<&str>,
    ) -> Vec<(String, String)> {
        let ts = self.clock.millis().to_string();
        let nonce = self.nonce();
        sign_headers(
            &who.key,
            &who.id_hex(),
            method,
            target,
            body,
            (&ts, &nonce),
            idempotency_key,
        )
    }

    pub fn call(
        &self,
        who: &Actor,
        method: &str,
        target: &str,
        body: Option<&Value>,
        idempotency_key: Option<&str>,
    ) -> Resp {
        let bytes = body
            .map(|b| serde_json::to_vec(b).expect("json"))
            .unwrap_or_default();
        let mut headers = self.signed_headers(who, method, target, &bytes, idempotency_key);
        if !bytes.is_empty() {
            headers.push(("Content-Type".to_string(), "application/json".to_string()));
        }
        http(self.addr, method, target, &headers, &bytes)
    }

    pub fn post(&self, who: &Actor, target: &str, body: &Value, key: &str) -> Resp {
        self.call(who, "POST", target, Some(body), Some(key))
    }

    pub fn get(&self, who: &Actor, target: &str) -> Resp {
        self.call(who, "GET", target, None, None)
    }

    pub fn register_participant(&self, who: &Actor, program: Option<&str>) -> Resp {
        let mut body = json!({
            "role": who.role,
            "label": format!("label-{}", who.id_hex()),
            "signing_key": who.public(),
        });
        if let Some(program) = program {
            body["program_id"] = json!(program);
            if who.role == ParticipantRole::Factor {
                body["pseudonym_key"] = json!(who.pseudonym_public());
            }
        }
        let key = self.key("register");
        self.post(who, "/v1/participants", &body, &key)
    }

    /// Registers the three actors, creates the program and joins the factors.
    pub fn bootstrap(&mut self) {
        for who in [&self.supplier, &self.f1, &self.f2] {
            let r = self.register_participant(who, None);
            assert_eq!(r.status, 201, "register {}", r.text());
        }
        let created = self.post(
            &self.supplier,
            "/v1/programs",
            &json!({"terms": terms(), "key_epoch": KeyEpoch::new(1)}),
            "boot-program",
        );
        assert_eq!(created.status, 201, "create program {}", created.text());
        self.program = created.json()["program_id"]
            .as_str()
            .expect("program_id")
            .to_string();
        for who in [&self.f1, &self.f2] {
            let r = self.register_participant(who, Some(&self.program));
            assert_eq!(r.status, 201, "join {}", r.text());
        }
    }

    /// Ingests the real zkTLS evidence of INV-1001 (once per fixture) and returns its evidence ids.
    pub fn ingest(&self) -> Vec<String> {
        let mut ids = self.evidence_ids.lock().expect("ids");
        if ids.is_empty() {
            let r = self.post(
                &self.supplier,
                &format!("/v1/programs/{}/evidence", self.program),
                &json!({"records": evidence_records()}),
                "ingest-inv-1001",
            );
            assert_eq!(r.status, 201, "ingest {}", r.text());
            let mut found: Vec<String> = r.json()["evidence_ids"]
                .as_array()
                .expect("ids")
                .iter()
                .map(|v| v.as_str().expect("hex").to_string())
                .collect();
            found.sort();
            found.dedup();
            *ids = found;
        }
        ids.clone()
    }

    /// The supplier offers INV-1001 to `factor`; returns the response.
    pub fn offer_response(&self, factor: &Actor) -> Resp {
        let evidence = self.ingest();
        self.post(
            &self.supplier,
            &format!("/v1/programs/{}/offers", self.program),
            &json!({
                "factor": factor.id,
                "invoice_key": invoice_key(),
                "face": usd(APPROVED_MINOR),
                "requested_advance": usd(ADVANCE_MINOR),
                "evidence_ids": evidence,
            }),
            &self.key(&format!("offer-{}", factor.id_hex())),
        )
    }

    /// A purchase of INV-1001 in state `verified` at `factor`.
    pub fn offered(&self, factor: &Actor) -> String {
        let r = self.offer_response(factor);
        assert_eq!(r.status, 201, "offer {}", r.text());
        r.json()["purchase_id"]
            .as_str()
            .expect("purchase_id")
            .to_string()
    }

    pub fn purchase_state(&self, who: &Actor, purchase: &str) -> String {
        let r = self.get(who, &format!("/v1/purchases/{purchase}"));
        assert_eq!(r.status, 200, "status {}", r.text());
        r.json()["state"].as_str().expect("state").to_string()
    }

    /// POST /intents as `factor`: the signed token of FR-REG-05.
    pub fn open_intent(&self, factor: &Actor, purchase: &str) -> (Resp, Option<IntentToken>) {
        let expiry = Instant::from_millis(self.clock.millis() + 300_000);
        let nonce = Nonce::from_bytes({
            let mut n = [0u8; 16];
            n[8..].copy_from_slice(&self.counter.fetch_add(1, Ordering::SeqCst).to_be_bytes());
            n
        });
        let r = self.post(
            factor,
            &format!("/v1/purchases/{purchase}/intents"),
            &json!({"expiry": expiry, "nonce": nonce}),
            &self.key("intent"),
        );
        let token = (r.status == 201).then(|| parse_intent(&r.json()));
        (r, token)
    }

    /// POST /registrations with `tag`.
    pub fn register_tag(&self, factor: &Actor, purchase: &str, tag: &Tag, key: &str) -> Resp {
        self.post(
            factor,
            &format!("/v1/purchases/{purchase}/registrations"),
            &json!({"tag": tag}),
            key,
        )
    }

    /// The whole factor flow of FR-REG-02: intent over HTTP, blind and evaluate at the operators, combine, then
    /// register over HTTP.
    pub fn register_through_operators(&self, factor: &Actor, purchase: &str) -> Resp {
        let (r, token) = self.open_intent(factor, purchase);
        assert_eq!(r.status, 201, "intent {}", r.text());
        let tag = self
            .node()
            .derive_tag(&token.expect("token"), &invoice_key(), KeyEpoch::new(1))
            .expect("tag from the operators");
        self.register_tag(factor, purchase, &tag, &self.key("register-tag"))
    }

    pub fn log_head(&self) -> (u64, String) {
        let r = public_get(
            self.addr,
            &format!("/v1/programs/{}/log/head", self.program),
        );
        assert_eq!(r.status, 200, "head {}", r.text());
        let j = r.json();
        (
            j["tree_size"].as_u64().expect("tree_size"),
            j["root"].as_str().expect("root").to_string(),
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(node) = self.node.take() {
            node.shutdown();
        }
    }
}

pub fn sign_headers(
    key: &SigningKey,
    participant_hex: &str,
    method: &str,
    target: &str,
    body: &[u8],
    (ts, nonce): (&str, &str),
    idempotency_key: Option<&str>,
) -> Vec<(String, String)> {
    let message = format!(
        "factorcheck/request/v1\n{method}\n{target}\n{}\n{ts}\n{nonce}\n{}",
        sha256_hex(body),
        idempotency_key.unwrap_or("")
    );
    let sig = key.sign(message.as_bytes());
    let mut headers = vec![
        (
            "X-FactorCheck-Participant".to_string(),
            participant_hex.to_string(),
        ),
        ("X-FactorCheck-Timestamp".to_string(), ts.to_string()),
        ("X-FactorCheck-Nonce".to_string(), nonce.to_string()),
        ("X-FactorCheck-Signature".to_string(), hex(&sig.to_bytes())),
    ];
    if let Some(k) = idempotency_key {
        headers.push(("Idempotency-Key".to_string(), k.to_string()));
    }
    headers
}

pub fn parse_intent(j: &Value) -> IntentToken {
    IntentToken {
        factor: serde_json::from_value(j["factor"].clone()).expect("factor"),
        purchase_id: serde_json::from_value(j["purchase_id"].clone()).expect("purchase_id"),
        expiry: serde_json::from_value(j["expiry"].clone()).expect("expiry"),
        nonce: serde_json::from_value(j["nonce"].clone()).expect("nonce"),
        signature: serde_json::from_value(j["signature"].clone()).expect("signature"),
    }
}

/// The PRF output of the whole key for `input`, the reference the combined threshold tag must equal (FR-REG-03).
pub fn whole_key_tag(input: &[u8]) -> [u8; 32] {
    let out: [u8; 64] = voprf::VoprfServer::<voprf::Ristretto255>::new_with_key(&whole_key())
        .expect("key")
        .evaluate(input)
        .expect("evaluate")
        .as_slice()
        .try_into()
        .expect("64 bytes");
    let mut tag = [0u8; 32];
    tag.copy_from_slice(&out[..32]);
    tag
}
