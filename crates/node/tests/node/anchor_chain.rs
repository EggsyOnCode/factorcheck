//! A real Anvil chain with the real LogAnchor contract for the node's anchoring tests (lane L5b): a private
//! `anvil` process per test on a free loopback port, raw JSON-RPC over std TCP, the contract deployed from the
//! forge build output. Fails loudly, never skips, when `anvil` or `forge` is missing. Never a public network.
//!
//! The private keys are the PUBLIC Anvil development keys of the well-known test mnemonic ("test test ...
//! junk"): fixtures only, they hold no value on any real chain.

use crate::common::{hex, repo_root, scratch_dir, Fixture, Opts};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const MNEMONIC: &str = "test test test test test test test test test test test junk";
/// PUBLIC Anvil key, account 0: the gas payer (`anchor.sender_key`).
pub const SENDER_KEY: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
/// PUBLIC Anvil keys, accounts 1 to 3: the three operators' anchor keys (`anchor.operators[].key`).
pub const OPERATOR_KEYS: [&str; 3] = [
    "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
    "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
    "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
];
/// Addresses of accounts 1 to 3 (constructor arguments of the contract).
pub const OPERATOR_ADDRESSES: [[u8; 20]; 3] = [
    [
        0x70, 0x99, 0x79, 0x70, 0xC5, 0x18, 0x12, 0xdc, 0x3A, 0x01, 0x0C, 0x7d, 0x01, 0xb5, 0x0e,
        0x0d, 0x17, 0xdc, 0x79, 0xC8,
    ],
    [
        0x3C, 0x44, 0xcd, 0xdd, 0xB6, 0xa9, 0x00, 0xfa, 0x2b, 0x58, 0x5d, 0xd2, 0x99, 0xe0, 0x3d,
        0x12, 0xFA, 0x42, 0x93, 0xBC,
    ],
    [
        0x90, 0xF7, 0x9b, 0xf6, 0xEB, 0x2c, 0x4f, 0x87, 0x03, 0x65, 0xE7, 0x85, 0x98, 0x2E, 0x1f,
        0x10, 0x1E, 0x93, 0xb9, 0x06,
    ],
];
const DEPLOYER: &str = "0xa0Ee7A142d267C1f36714E4a8F75612F20a79720";
pub const CHAIN_ID: u64 = 31337;
/// Anvil account 0, the gas payer (`SENDER_KEY`).
pub const SENDER_ADDRESS: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
/// 10 000 ETH, the Anvil default balance.
pub const FUNDED: &str = "0x21e19e0c9bab2400000";

fn hex_decode(s: &str) -> Vec<u8> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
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

/// A private anvil process, killed on drop.
pub struct Anvil {
    child: Child,
    pub port: u16,
}

impl Anvil {
    pub fn start() -> Anvil {
        let port = {
            let l = TcpListener::bind("127.0.0.1:0").expect("bind");
            l.local_addr().expect("addr").port()
        };
        let child = Command::new("anvil")
            .args(["--host", "127.0.0.1", "--port", &port.to_string()])
            .args(["--mnemonic", MNEMONIC])
            .args(["--chain-id", &CHAIN_ID.to_string()])
            .arg("--silent")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect(
                "anvil must be installed and on PATH: this test must fail, not skip, without it",
            );
        let me = Anvil { child, port };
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

    fn rpc(&self, method: &str, params: Value) -> Value {
        let v = try_rpc(self.port, method, params).expect("rpc io");
        assert!(v.get("error").is_none(), "rpc error: {v}");
        v["result"].clone()
    }

    /// Deploys LogAnchor (operators: accounts 1 to 3) and returns its address.
    pub fn deploy(&self) -> [u8; 20] {
        let mut data = loganchor_bytecode();
        for op in OPERATOR_ADDRESSES {
            data.extend_from_slice(&[0u8; 12]);
            data.extend_from_slice(&op);
        }
        let tx = self.rpc(
            "eth_sendTransaction",
            json!([{"from": DEPLOYER, "data": format!("0x{}", hex(&data)), "gas": "0x1000000"}]),
        );
        let hash = tx.as_str().expect("hash").to_string();
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let r = self.rpc("eth_getTransactionReceipt", json!([hash]));
            if !r.is_null() {
                assert_eq!(r["status"], "0x1", "deploy failed: {r}");
                return hex_decode(r["contractAddress"].as_str().expect("addr"))
                    .try_into()
                    .expect("20");
            }
            assert!(Instant::now() < deadline, "deploy not mined");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// `LogAnchor.nextNonce(program)`: 1 before the first anchor.
    pub fn next_nonce(&self, contract: &[u8; 20], program_hex: &str) -> u64 {
        use sha3::{Digest, Keccak256};
        let mut data = Keccak256::digest(b"nextNonce(bytes32)")[..4].to_vec();
        data.extend_from_slice(&hex_decode(program_hex));
        let r = self.rpc(
            "eth_call",
            json!([{"to": format!("0x{}", hex(contract)), "data": format!("0x{}", hex(&data))}, "latest"]),
        );
        let out = hex_decode(r.as_str().expect("str"));
        u64::from_be_bytes(out[24..32].try_into().expect("8"))
    }

    /// Number of `AnchorPublished` logs of the contract.
    pub fn published(&self, contract: &[u8; 20]) -> usize {
        use sha3::{Digest, Keccak256};
        let topic = format!(
            "0x{}",
            hex(&Keccak256::digest(
                b"AnchorPublished(bytes32,uint32,uint64,bytes32,uint64,uint64)"
            ))
        );
        let r = self.rpc(
            "eth_getLogs",
            json!([{"address": format!("0x{}", hex(contract)), "topics": [topic], "fromBlock": "0x0", "toBlock": "latest"}]),
        );
        r.as_array().expect("array").len()
    }

    /// Sets the balance of an account (`anvil_setBalance`): with 0 the gas payer cannot publish, while every
    /// read (the contract's latest anchor, the chain id) keeps working. Fault injection for a failed publish.
    pub fn set_balance(&self, address: &str, wei_hex: &str) {
        self.rpc("anvil_setBalance", json!([address, wei_hex]));
    }

    /// Stops the chain (the RPC endpoint stops answering).
    pub fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Anvil {
    fn drop(&mut self) {
        self.stop();
    }
}

fn loganchor_bytecode() -> Vec<u8> {
    static CODE: OnceLock<Vec<u8>> = OnceLock::new();
    CODE.get_or_init(|| {
        let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("l5b-forge-bytecode");
        std::fs::create_dir_all(&base).expect("scratch");
        let out = Command::new("forge")
            .args(["inspect", "LogAnchor", "bytecode"])
            .current_dir(repo_root().join("contracts"))
            .env("FOUNDRY_OUT", base.join("out"))
            .env("FOUNDRY_CACHE_PATH", base.join("cache"))
            .output()
            .expect(
                "forge must be installed and on PATH: this test must fail, not skip, without it",
            );
        assert!(
            out.status.success(),
            "forge: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        hex_decode(String::from_utf8(out.stdout).expect("utf8").trim())
    })
    .clone()
}

/// The `anchor:` configuration section for a node that anchors to `contract` on `rpc_url`.
pub fn anchor_yaml(
    rpc_url: &str,
    chain_id: u64,
    contract: &[u8; 20],
    state_dir: &std::path::Path,
) -> String {
    format!(
        "anchor:\n  rpc_url: {rpc_url}\n  chain_id: {chain_id}\n  contract: 0x{}\n  sender_key: {SENDER_KEY}\n  state_dir: {}\n  receipt_timeout_secs: 30\n  operators:\n    - {{ index: 1, key: {} }}\n    - {{ index: 2, key: {} }}\n    - {{ index: 3, key: {} }}\n",
        hex(contract),
        state_dir.display(),
        OPERATOR_KEYS[0],
        OPERATOR_KEYS[1],
        OPERATOR_KEYS[2],
    )
}

/// A bootstrapped node anchoring to a private Anvil chain. Field order matters: the node stops before the chain.
pub struct Anchored {
    pub fx: Fixture,
    pub chain: Anvil,
    pub contract: [u8; 20],
    /// `anchor.state_dir`: the operators' state files `operator-N-anchor.state` (N = 1 to 3).
    pub state_dir: PathBuf,
}

impl Anchored {
    /// `max_leaves` is `core.anchor.max_leaves` (the period stays at the default 600 s).
    pub fn start(max_leaves: u64) -> Anchored {
        let chain = Anvil::start();
        let contract = chain.deploy();
        let state_dir = scratch_dir("anchor-state");
        let mut opts = Opts::new();
        opts.core_extra = format!("  anchor: {{ period_secs: 600, max_leaves: {max_leaves} }}\n");
        opts.extra = anchor_yaml(&chain.url(), CHAIN_ID, &contract, &state_dir);
        let mut fx = Fixture::try_start(&opts).expect("node starts against the chain");
        fx.bootstrap();
        Anchored {
            fx,
            chain,
            contract,
            state_dir,
        }
    }

    /// The state file of operator `index` (1 to 3).
    pub fn state_file(&self, index: u8) -> PathBuf {
        self.state_dir
            .join(format!("operator-{index}-anchor.state"))
    }

    /// A second leaf for the program (the first is `register_leaf`): the second factor registers a tag of its own
    /// through the HTTP API (the HTTP flow of the node derives one tag per invoice, D-s5-l5b-5, so a tag the
    /// registry has not seen is registered directly). The log has two leaves afterwards.
    pub fn add_leaf(&self) {
        use factorcheck_domain::shared::{KeyEpoch, Tag};
        let p = self.fx.offered(&self.fx.f2);
        let (r, token) = self.fx.open_intent(&self.fx.f2, &p);
        assert_eq!(r.status, 201, "intent {}", r.text());
        assert!(token.is_some());
        let tag = Tag::new([0x42; 32], KeyEpoch::new(1));
        let r = self
            .fx
            .register_tag(&self.fx.f2, &p, &tag, &self.fx.key("register-extra-tag"));
        assert_eq!(r.status, 201, "{}", r.text());
        assert_eq!(self.fx.log_head().0, 2);
    }

    /// One factor registers the invoice through the operators: the log has one leaf.
    pub fn register_leaf(&self) {
        let p = self.fx.offered(&self.fx.f1);
        let r = self.fx.register_through_operators(&self.fx.f1, &p);
        assert_eq!(r.status, 201, "{}", r.text());
        assert_eq!(self.fx.log_head().0, 1);
    }

    /// Published anchors on the chain.
    pub fn published(&self) -> usize {
        self.chain.published(&self.contract)
    }
}
