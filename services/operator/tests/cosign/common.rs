//! Fixtures of the co-signing tests: an operator with an anchor signer over a swappable tag log, an
//! independent EIP-712 digest and signature check (written from `docs/wire/anchor.md`, not from the
//! implementation), and request helpers.
//!
//! The private keys are the PUBLIC Anvil development keys (accounts 1 to 3); they hold no value anywhere.

use factorcheck_domain::shared::{
    ConsistencyProof, Ed25519PublicKey, Ed25519Signature, FactorPseudonym, InclusionProof, Instant,
    KeyEpoch, Leaf, LeafIndex, MerkleRoot, ParticipantId, ProgramId, Tag, TreeSize,
};
use factorcheck_operator::dealer::deal_2_of_3;
use factorcheck_operator::http::{handle, HttpResponse};
use factorcheck_operator::{AnchorKey, AnchorSigner, Operator, OperatorConfig};
use factorcheck_ports::{
    Anchor, AnchorSignature, AttestationDoc, AttestationVerifier, Clock, ParticipantKeys,
    PortError, SignedAnchor, TagLogStore, TxRef, VerifiedAttestation, VerifyError,
};
use factorcheck_taglog::MemTagLog;
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use rand_core::OsRng;
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub const CHAIN_ID: u64 = 31337;
pub const CONTRACT: [u8; 20] = [0xaa; 20];
pub const T0: i64 = 1_800_000_000_000;
/// PUBLIC Anvil key, account 1; address 0x70997970C51812dc3A010C7d01b50e0d17dc79C8.
pub const KEY_1: &str = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";
pub const ADDRESS_1: [u8; 20] = [
    0x70, 0x99, 0x79, 0x70, 0xC5, 0x18, 0x12, 0xdc, 0x3A, 0x01, 0x0C, 0x7d, 0x01, 0xb5, 0x0e, 0x0d,
    0x17, 0xdc, 0x79, 0xC8,
];

/// PUBLIC Anvil keys, accounts 2 and 3 (the other two operators of a node).
pub const KEY_2: &str = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a";
pub const KEY_3: &str = "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6";

/// Addresses of KEY_2 and KEY_3 (Anvil accounts 2 and 3).
pub const ADDRESS_2: [u8; 20] = [
    0x3C, 0x44, 0xcd, 0xdd, 0xB6, 0xa9, 0x00, 0xfa, 0x2b, 0x58, 0x5d, 0xd2, 0x99, 0xe0, 0x3d, 0x12,
    0xFA, 0x42, 0x93, 0xBC,
];
pub const ADDRESS_3: [u8; 20] = [
    0x90, 0xF7, 0x9b, 0xf6, 0xEB, 0x2c, 0x4f, 0x87, 0x03, 0x65, 0xE7, 0x85, 0x98, 0x2E, 0x1f, 0x10,
    0x1E, 0x93, 0xb9, 0x06,
];

pub fn program() -> ProgramId {
    ProgramId::from_bytes([7; 32])
}

pub fn epoch() -> KeyEpoch {
    KeyEpoch::new(1)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

pub fn keccak(data: &[u8]) -> [u8; 32] {
    Keccak256::digest(data).into()
}

fn word(v: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

/// Independent EIP-712 digest of `Anchor(programId, epoch, size, root, nonce)` for the test domain.
pub fn ref_digest(
    program: &ProgramId,
    epoch: u32,
    size: u64,
    root: &[u8; 32],
    nonce: u64,
) -> [u8; 32] {
    let mut d = Vec::new();
    d.extend_from_slice(&keccak(
        b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
    ));
    d.extend_from_slice(&keccak(b"FactorCheck LogAnchor"));
    d.extend_from_slice(&keccak(b"1"));
    d.extend_from_slice(&word(CHAIN_ID));
    let mut contract = [0u8; 32];
    contract[12..].copy_from_slice(&CONTRACT);
    d.extend_from_slice(&contract);
    let domain = keccak(&d);
    let mut s = Vec::new();
    s.extend_from_slice(&keccak(
        b"Anchor(bytes32 programId,uint32 epoch,uint64 size,bytes32 root,uint64 nonce)",
    ));
    s.extend_from_slice(program.as_bytes());
    s.extend_from_slice(&word(u64::from(epoch)));
    s.extend_from_slice(&word(size));
    s.extend_from_slice(root);
    s.extend_from_slice(&word(nonce));
    let mut m = vec![0x19, 0x01];
    m.extend_from_slice(&domain);
    m.extend_from_slice(&keccak(&s));
    keccak(&m)
}

/// Recovers the signer address of a 65-byte `r || s || v` signature over `digest`; checks `v` and low-`s`.
pub fn recover(digest: &[u8; 32], signature: &[u8]) -> [u8; 20] {
    assert_eq!(signature.len(), 65, "r || s || v");
    assert!(signature[64] == 27 || signature[64] == 28, "v is 27 or 28");
    let sig = Signature::from_slice(&signature[..64]).expect("signature");
    assert!(sig.normalize_s().is_none(), "low-s");
    let rid = RecoveryId::from_byte(signature[64] - 27).expect("recovery id");
    let key = VerifyingKey::recover_from_prehash(digest, &sig, rid).expect("recover");
    let point = key.to_encoded_point(false);
    keccak(&point.as_bytes()[1..])[12..].try_into().expect("20")
}

/// A leaf that depends on `variant` and `i` only.
pub fn leaf(variant: u8, i: u64) -> Leaf {
    let mut tag = [variant; 32];
    tag[..8].copy_from_slice(&i.to_be_bytes());
    Leaf::register(
        Tag::new(tag, epoch()),
        Ed25519Signature::from_bytes([variant; 64]),
    )
}

pub fn log_of(variant: u8, size: u64) -> Arc<MemTagLog> {
    let log = Arc::new(MemTagLog::new());
    for i in 0..size {
        log.append(&program(), leaf(variant, i)).expect("append");
    }
    log
}

/// The chain's anchor record as the operator sees it through the `Anchor` port (D-s5-l5c-1): one chain of
/// anchors per program, `publish` enforces what the LogAnchor contract enforces (nonce = latest + 1, size
/// strictly greater, at least two signatures), `latest` can be switched off to model an unreachable chain.
pub struct FakeChain {
    latest: Mutex<Option<SignedAnchor>>,
    down: AtomicBool,
    reads: AtomicU64,
}

impl FakeChain {
    pub fn new() -> Arc<FakeChain> {
        Arc::new(FakeChain {
            latest: Mutex::new(None),
            down: AtomicBool::new(false),
            reads: AtomicU64::new(0),
        })
    }
    pub fn set_down(&self, down: bool) {
        self.down.store(down, Ordering::SeqCst);
    }
    /// How often an operator asked the chain for the latest anchor.
    pub fn reads(&self) -> u64 {
        self.reads.load(Ordering::SeqCst)
    }
    pub fn latest_nonce(&self) -> u64 {
        self.latest
            .lock()
            .expect("lock")
            .as_ref()
            .map_or(0, |a| a.nonce)
    }
    /// Somebody publishes an anchor (as the contract would accept it): `epoch`, `size`, `root`, `nonce`.
    pub fn publish_raw(&self, epoch: u32, size: u64, root: &[u8; 32], nonce: u64) {
        let signature = |n: u8| AnchorSignature {
            signer: [n; 20],
            signature: [n; 65],
        };
        self.publish(&SignedAnchor {
            program_id: program(),
            epoch: KeyEpoch::new(epoch),
            size: TreeSize::new(size),
            root: MerkleRoot::from_bytes(*root),
            nonce,
            signatures: vec![signature(1), signature(2)],
        })
        .expect("the contract accepts the anchor");
    }
}

impl Anchor for FakeChain {
    fn publish(&self, a: &SignedAnchor) -> Result<TxRef, PortError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(PortError::Unavailable);
        }
        let mut latest = self.latest.lock().expect("lock");
        let (last_nonce, last_size) = latest.as_ref().map_or((0, 0), |l| (l.nonce, l.size.get()));
        if a.nonce != last_nonce + 1 || a.size.get() <= last_size || a.signatures.len() < 2 {
            return Err(PortError::Integrity);
        }
        *latest = Some(a.clone());
        Ok(TxRef("0x00".to_string()))
    }
    fn latest(&self, p: &ProgramId) -> Result<Option<SignedAnchor>, PortError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        if self.down.load(Ordering::SeqCst) {
            return Err(PortError::Unavailable);
        }
        assert_eq!(p, &program(), "only the test program is asked for");
        Ok(self.latest.lock().expect("lock").clone())
    }
}

/// The operator's own copy of the log, replaceable to model a tampered or rewritten history, and the chain
/// the operators read.
pub struct SwapLog(Mutex<Arc<MemTagLog>>, Arc<FakeChain>);

impl SwapLog {
    pub fn new(variant: u8, size: u64) -> Arc<SwapLog> {
        Arc::new(SwapLog(Mutex::new(log_of(variant, size)), FakeChain::new()))
    }
    pub fn chain(&self) -> Arc<FakeChain> {
        self.1.clone()
    }
    pub fn replace(&self, variant: u8, size: u64) {
        *self.0.lock().expect("lock") = log_of(variant, size);
    }
    pub fn grow_to(&self, variant: u8, size: u64) {
        let inner = self.0.lock().expect("lock");
        let (have, _) = inner.head(&program()).expect("head");
        for i in have.get()..size {
            inner.append(&program(), leaf(variant, i)).expect("append");
        }
    }
    fn inner(&self) -> Arc<MemTagLog> {
        self.0.lock().expect("lock").clone()
    }
    pub fn root(&self, size: u64) -> [u8; 32] {
        *self
            .root_at(&program(), TreeSize::new(size))
            .expect("root")
            .as_bytes()
    }
}

impl TagLogStore for SwapLog {
    fn append(
        &self,
        p: &ProgramId,
        l: Leaf,
    ) -> Result<(LeafIndex, TreeSize, MerkleRoot), PortError> {
        self.inner().append(p, l)
    }
    fn inclusion(
        &self,
        p: &ProgramId,
        i: LeafIndex,
        s: TreeSize,
    ) -> Result<InclusionProof, PortError> {
        self.inner().inclusion(p, i, s)
    }
    fn consistency(
        &self,
        p: &ProgramId,
        o: TreeSize,
        n: TreeSize,
    ) -> Result<ConsistencyProof, PortError> {
        self.inner().consistency(p, o, n)
    }
    fn leaves(&self, p: &ProgramId, a: LeafIndex, b: LeafIndex) -> Result<Vec<Leaf>, PortError> {
        self.inner().leaves(p, a, b)
    }
    fn head(&self, p: &ProgramId) -> Result<(TreeSize, MerkleRoot), PortError> {
        self.inner().head(p)
    }
    fn root_at(&self, p: &ProgramId, s: TreeSize) -> Result<MerkleRoot, PortError> {
        self.inner().root_at(p, s)
    }
}

pub struct FixedClock;
impl Clock for FixedClock {
    fn now(&self) -> Instant {
        Instant::from_millis(T0)
    }
}

pub struct NoKeys;
impl ParticipantKeys for NoKeys {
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

pub struct NoAttestation;
impl AttestationVerifier for NoAttestation {
    fn verify(&self, _: &AttestationDoc, _: Instant) -> Result<VerifiedAttestation, VerifyError> {
        Err(VerifyError::AttestationChainInvalid)
    }
}

pub type TestOperator = Operator<NoKeys, FixedClock, NoAttestation, OsRng>;

fn plain_operator() -> TestOperator {
    let mut whole = [0x42u8; 32];
    whole[31] = 0x01;
    let share = deal_2_of_3(&whole, &mut OsRng)
        .expect("deal")
        .into_iter()
        .next()
        .expect("share");
    Operator::new(
        OperatorConfig::new(program()),
        epoch(),
        share,
        NoKeys,
        FixedClock,
        NoAttestation,
        OsRng,
    )
}

/// A scratch path unique to this call (state files).
pub fn state_path(label: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "l5b-{label}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir.join("anchor-state")
}

pub fn open_with(
    log: &Arc<SwapLog>,
    path: &std::path::Path,
    key: &str,
) -> Result<AnchorSigner, PortError> {
    AnchorSigner::open(
        CHAIN_ID,
        CONTRACT,
        AnchorKey::from_hex(key).expect("key"),
        log.clone(),
        log.chain(),
        path,
    )
}

pub fn open(log: &Arc<SwapLog>, path: &std::path::Path) -> Result<AnchorSigner, PortError> {
    open_with(log, path, KEY_1)
}

pub fn operator_over(log: &Arc<SwapLog>, path: &std::path::Path) -> TestOperator {
    plain_operator().with_anchor_signer(open(log, path).expect("open signer"))
}

/// An operator with the anchor key `key` (KEY_1 to KEY_3).
pub fn operator_keyed(log: &Arc<SwapLog>, path: &std::path::Path, key: &str) -> TestOperator {
    plain_operator().with_anchor_signer(open_with(log, path, key).expect("open signer"))
}

pub fn plain() -> TestOperator {
    plain_operator()
}

pub fn request(program: &ProgramId, epoch: u32, size: u64, root: &[u8; 32], nonce: u64) -> Vec<u8> {
    json!({
        "program_id": hex(program.as_bytes()),
        "epoch": epoch,
        "size": size,
        "root": hex(root),
        "nonce": nonce,
    })
    .to_string()
    .into_bytes()
}

pub fn post(op: &TestOperator, body: &[u8]) -> HttpResponse {
    handle(op, "POST", "/v1/operator/anchor-sign", body)
}

/// Asks to sign the log's own root at `size` with `nonce` (program and epoch correct) and does not publish
/// the answer: a proposal whose anchor never reaches the chain (the publish failed, or too few signed).
pub fn propose_unpublished(
    op: &TestOperator,
    log: &SwapLog,
    size: u64,
    nonce: u64,
) -> HttpResponse {
    post(op, &request(&program(), 1, size, &log.root(size), nonce))
}

/// Like [`propose_unpublished`], but a signed answer is published on the fake chain at once, as the
/// application does when at least two operators answered: the chain then holds (size, root, nonce).
pub fn propose(op: &TestOperator, log: &SwapLog, size: u64, nonce: u64) -> HttpResponse {
    let r = propose_unpublished(op, log, size, nonce);
    if r.status == 200 {
        let chain = log.chain();
        if chain.latest_nonce() + 1 == nonce {
            chain.publish_raw(1, size, &log.root(size), nonce);
        }
    }
    r
}

pub fn json_of(r: &HttpResponse) -> Value {
    serde_json::from_str(&r.body).expect("json body")
}

/// Asserts a 200 answer, checks signer and signature against the independent digest, and returns the signature.
pub fn assert_signed(r: &HttpResponse, size: u64, root: &[u8; 32], nonce: u64) -> Vec<u8> {
    assert_signed_by(r, &ADDRESS_1, size, root, nonce)
}

/// Like [`assert_signed`] for the operator whose anchor key has address `expected`.
pub fn assert_signed_by(
    r: &HttpResponse,
    expected: &[u8; 20],
    size: u64,
    root: &[u8; 32],
    nonce: u64,
) -> Vec<u8> {
    assert_eq!(r.status, 200, "{}", r.body);
    let j = json_of(r);
    let signer = unhex(j["signer"].as_str().expect("signer"));
    let signature = unhex(j["signature"].as_str().expect("signature"));
    assert_eq!(signer, expected.to_vec());
    let digest = ref_digest(&program(), 1, size, root, nonce);
    assert_eq!(recover(&digest, &signature).to_vec(), signer);
    signature
}

/// Asserts a refusal: 409 with the stable code `port.integrity` and no signature in the body.
pub fn assert_refused(r: &HttpResponse) {
    assert_eq!(r.status, 409, "{}", r.body);
    let j = json_of(r);
    assert_eq!(j["error"]["code"], "port.integrity", "{}", r.body);
    assert!(
        j.get("signature").is_none(),
        "a refusal carries no signature"
    );
}
