//! Shared fixtures of the anchor-evm tests (FR-ANC-04): a private Anvil process per test, raw JSON-RPC over
//! std TCP (no HTTP client dependency), the LogAnchor deployment, independent EIP-712 signing with k256.
//!
//! The private keys below are the PUBLIC Anvil development keys of the well-known test mnemonic
//! ("test test ... junk"). They are test fixtures only and hold no value on any real chain.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use factorcheck_domain::shared::{KeyEpoch, MerkleRoot, ProgramId, TreeSize};
use factorcheck_ports::{AnchorSignature, SignedAnchor};
use k256::ecdsa::SigningKey;
use serde_json::{json, Value};
use sha3::{Digest, Keccak256};

pub const MNEMONIC: &str = "test test test test test test test test test test test junk";
/// PUBLIC Anvil dev key, account 0: the gas-paying sender in tests.
pub const SENDER_KEY: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
/// PUBLIC Anvil dev keys, accounts 1 to 3: the three LogAnchor operators in tests.
pub const OPERATOR_KEYS: [&str; 3] = [
    "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
    "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
    "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
];
/// PUBLIC Anvil dev key, account 4: a signer that is NOT an operator.
pub const FOREIGN_KEY: &str = "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a";
/// Account 9 address of the Anvil mnemonic, used as an unlocked deployer.
pub const DEPLOYER_9: &str = "0xa0Ee7A142d267C1f36714E4a8F75612F20a79720";

pub fn keccak(data: &[u8]) -> [u8; 32] {
    let mut h = Keccak256::new();
    h.update(data);
    h.finalize().into()
}

pub fn hex_decode(s: &str) -> Vec<u8> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

pub fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn key_bytes(hex: &str) -> [u8; 32] {
    hex_decode(hex).try_into().expect("32 bytes")
}

pub fn signing_key(hex: &str) -> SigningKey {
    SigningKey::from_bytes(&key_bytes(hex).into()).expect("key")
}

pub fn address_of(hex: &str) -> [u8; 20] {
    let sk = signing_key(hex);
    let point = sk.verifying_key().to_encoded_point(false);
    let h = keccak(&point.as_bytes()[1..]);
    h[12..].try_into().expect("20")
}

pub fn operator_addresses() -> [[u8; 20]; 3] {
    [
        address_of(OPERATOR_KEYS[0]),
        address_of(OPERATOR_KEYS[1]),
        address_of(OPERATOR_KEYS[2]),
    ]
}

fn word_u64(v: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

fn word_addr(a: &[u8; 20]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}

/// Independent EIP-712 digest (docs/wire/anchor.md), written from the spec, not from the adapter.
pub fn ref_digest(chain_id: u64, contract: &[u8; 20], a: &SignedAnchor) -> [u8; 32] {
    let domain_typehash = keccak(
        b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
    );
    let mut d = Vec::new();
    d.extend_from_slice(&domain_typehash);
    d.extend_from_slice(&keccak(b"FactorCheck LogAnchor"));
    d.extend_from_slice(&keccak(b"1"));
    d.extend_from_slice(&word_u64(chain_id));
    d.extend_from_slice(&word_addr(contract));
    let domain_sep = keccak(&d);
    let typehash =
        keccak(b"Anchor(bytes32 programId,uint32 epoch,uint64 size,bytes32 root,uint64 nonce)");
    let mut s = Vec::new();
    s.extend_from_slice(&typehash);
    s.extend_from_slice(a.program_id.as_bytes());
    s.extend_from_slice(&word_u64(u64::from(a.epoch.get())));
    s.extend_from_slice(&word_u64(a.size.get()));
    s.extend_from_slice(a.root.as_bytes());
    s.extend_from_slice(&word_u64(a.nonce));
    let struct_hash = keccak(&s);
    let mut m = vec![0x19, 0x01];
    m.extend_from_slice(&domain_sep);
    m.extend_from_slice(&struct_hash);
    keccak(&m)
}

/// Signs `digest` with the key; 65 bytes `r || s || v`, v 27 or 28, low-s.
pub fn sign(key_hex: &str, digest: &[u8; 32]) -> AnchorSignature {
    let sk = signing_key(key_hex);
    let (sig, rec) = sk.sign_prehash_recoverable(digest).expect("sign");
    let mut out = [0u8; 65];
    out[..64].copy_from_slice(&sig.to_bytes());
    out[64] = 27 + rec.to_byte();
    AnchorSignature {
        signer: address_of(key_hex),
        signature: out,
    }
}

/// Builds an anchor signed by `signers` (keys), ordered by ascending signer address (D-49.6).
pub fn anchor(
    domain: (u64, &[u8; 20]),
    program: u8,
    epoch: u32,
    size: u64,
    root_seed: u8,
    nonce: u64,
    signers: &[&str],
) -> SignedAnchor {
    let mut a = SignedAnchor {
        program_id: ProgramId::from_bytes([program; 32]),
        epoch: KeyEpoch::new(epoch),
        size: TreeSize::new(size),
        root: MerkleRoot::from_bytes([root_seed; 32]),
        nonce,
        signatures: Vec::new(),
    };
    let digest = ref_digest(domain.0, domain.1, &a);
    let mut sigs: Vec<AnchorSignature> = signers.iter().map(|k| sign(k, &digest)).collect();
    sigs.sort_by_key(|s| s.signer);
    a.signatures = sigs;
    a
}

pub fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind");
    l.local_addr().expect("addr").port()
}

/// A private anvil process on a free port; killed on drop. Fails loudly (panics) when `anvil` is missing.
pub struct Anvil {
    child: Child,
    pub port: u16,
    pub chain_id: u64,
}

impl Anvil {
    pub fn start() -> Anvil {
        Anvil::start_with(31337, None)
    }

    pub fn start_with(chain_id: u64, block_time_secs: Option<u64>) -> Anvil {
        let port = free_port();
        let mut cmd = Command::new("anvil");
        cmd.args(["--host", "127.0.0.1", "--port", &port.to_string()])
            .args(["--mnemonic", MNEMONIC])
            .args(["--chain-id", &chain_id.to_string()])
            .arg("--silent")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(s) = block_time_secs {
            cmd.args(["--block-time", &s.to_string()]);
        }
        let child = cmd.spawn().expect(
            "anvil must be installed and on PATH: this test must fail, not skip, without it",
        );
        let me = Anvil {
            child,
            port,
            chain_id,
        };
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Ok(v) = try_rpc(port, "eth_chainId", json!([])) {
                if v.get("result").is_some() {
                    break;
                }
            }
            assert!(Instant::now() < deadline, "anvil did not become ready");
            std::thread::sleep(Duration::from_millis(100));
        }
        me
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    pub fn rpc(&self, method: &str, params: Value) -> Value {
        let v = try_rpc(self.port, method, params).expect("rpc io");
        assert!(v.get("error").is_none(), "rpc error: {v}");
        v["result"].clone()
    }

    /// eth_call returning the raw bytes.
    pub fn call(&self, to: &[u8; 20], data: &[u8]) -> Vec<u8> {
        let r = self.rpc(
            "eth_call",
            json!([{"to": format!("0x{}", hex_encode(to)), "data": format!("0x{}", hex_encode(data))}, "latest"]),
        );
        hex_decode(r.as_str().expect("str"))
    }

    pub fn next_nonce(&self, contract: &[u8; 20], program: u8) -> u64 {
        let mut data = keccak(b"nextNonce(bytes32)")[..4].to_vec();
        data.extend_from_slice(&[program; 32]);
        let out = self.call(contract, &data);
        u64::from_be_bytes(out[24..32].try_into().expect("8"))
    }

    /// Number of AnchorPublished logs of the contract (all programs).
    pub fn published_logs(&self, contract: &[u8; 20]) -> Vec<Value> {
        let topic = format!(
            "0x{}",
            hex_encode(&keccak(
                b"AnchorPublished(bytes32,uint32,uint64,bytes32,uint64,uint64)"
            ))
        );
        let r = self.rpc(
            "eth_getLogs",
            json!([{"address": format!("0x{}", hex_encode(contract)), "topics": [topic], "fromBlock": "0x0", "toBlock": "latest"}]),
        );
        r.as_array().expect("array").clone()
    }

    pub fn tx_count(&self, addr: &[u8; 20]) -> u64 {
        let r = self.rpc(
            "eth_getTransactionCount",
            json!([format!("0x{}", hex_encode(addr)), "latest"]),
        );
        u64::from_str_radix(r.as_str().expect("str").trim_start_matches("0x"), 16).expect("n")
    }

    pub fn receipt(&self, tx_hash: &str) -> Value {
        self.rpc("eth_getTransactionReceipt", json!([tx_hash]))
    }

    /// Deploys LogAnchor from the unlocked account 9 and returns its address.
    pub fn deploy(&self) -> [u8; 20] {
        self.deploy_from(DEPLOYER_9)
    }

    pub fn deploy_from(&self, from: &str) -> [u8; 20] {
        let mut data = loganchor_bytecode();
        for op in operator_addresses() {
            data.extend_from_slice(&word_addr(&op));
        }
        let tx = self.rpc(
            "eth_sendTransaction",
            json!([{"from": from, "data": format!("0x{}", hex_encode(&data)), "gas": "0x1000000"}]),
        );
        let hash = tx.as_str().expect("hash").to_string();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let r = self.receipt(&hash);
            if !r.is_null() {
                assert_eq!(r["status"], "0x1", "deploy failed: {r}");
                let addr = r["contractAddress"].as_str().expect("addr");
                return hex_decode(addr).try_into().expect("20");
            }
            assert!(Instant::now() < deadline, "deploy not mined");
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

impl Drop for Anvil {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn try_rpc(port: u16, method: &str, params: Value) -> std::io::Result<Value> {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).to_string();
    let mut s = TcpStream::connect(("127.0.0.1", port))?;
    s.set_read_timeout(Some(Duration::from_secs(30)))?;
    let req = format!(
        "POST / HTTP/1.0\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    s.write_all(req.as_bytes())?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);
    let body = text.split("\r\n\r\n").nth(1).unwrap_or("");
    serde_json::from_str(body)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
}

pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repo root")
}

pub fn contracts_dir() -> PathBuf {
    repo_root().join("contracts")
}

/// Runs `forge` in contracts/ with scratch out and cache dirs (never touches contracts/out).
pub fn forge(args: &[&str], scratch: &str) -> String {
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(scratch);
    std::fs::create_dir_all(&base).expect("scratch");
    let out = Command::new("forge")
        .args(args)
        .current_dir(contracts_dir())
        .env("FOUNDRY_OUT", base.join("out"))
        .env("FOUNDRY_CACHE_PATH", base.join("cache"))
        .output()
        .expect("forge must be installed and on PATH: this test must fail, not skip, without it");
    assert!(
        out.status.success(),
        "forge {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf8")
}

pub fn loganchor_bytecode() -> Vec<u8> {
    static CODE: OnceLock<Vec<u8>> = OnceLock::new();
    CODE.get_or_init(|| {
        let s = forge(&["inspect", "LogAnchor", "bytecode"], "forge-bytecode");
        hex_decode(s.trim())
    })
    .clone()
}

/// Config for the adapter against a running anvil.
pub fn config(
    anvil: &Anvil,
    contract: [u8; 20],
    receipt_timeout: Duration,
) -> factorcheck_anchor_evm::AnchorEvmConfig {
    factorcheck_anchor_evm::AnchorEvmConfig {
        rpc_url: anvil.url(),
        chain_id: anvil.chain_id,
        contract,
        sender: factorcheck_anchor_evm::SenderKey::from_hex(SENDER_KEY).expect("sender key"),
        receipt_timeout,
    }
}

pub fn connect(anvil: &Anvil, contract: [u8; 20]) -> factorcheck_anchor_evm::EvmAnchor {
    factorcheck_anchor_evm::EvmAnchor::connect(config(anvil, contract, Duration::from_secs(30)))
        .expect("connect")
}
