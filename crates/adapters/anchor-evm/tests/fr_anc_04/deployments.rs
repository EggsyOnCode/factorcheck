//! FR-ANC-04 (D-17): deployment files pin chain ids and addresses; the deploy script reproduces the pinned
//! Anvil address on a fresh chain. Files: `contracts/deployments/anvil.json` and `base-sepolia.json`, each
//! `{"network", "chain_id", "contract": "LogAnchor", "address"}`; Base Sepolia `address` is `null` until the
//! user-run broadcast (D-17). PROVISIONAL D-s5-l5a-4.

use super::common::*;
use std::path::PathBuf;
use std::process::Command;

use factorcheck_anchor_evm::Deployment;
use factorcheck_ports::PortError;
use serde_json::Value;

const ANVIL_ADDRESS: &str = "0x5FbDB2315678afecb367f032d93F642f64180aa3";

fn dep_dir() -> PathBuf {
    contracts_dir().join("deployments")
}

fn read(name: &str) -> Value {
    let text = std::fs::read_to_string(dep_dir().join(name)).expect("deployment file exists");
    serde_json::from_str(&text).expect("valid json")
}

fn scratch_file(name: &str, content: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("deployments");
    std::fs::create_dir_all(&dir).expect("dir");
    let p = dir.join(name);
    std::fs::write(&p, content).expect("write");
    p
}

#[test]
fn fr_anc_04_anvil_deployment_file_pins_chain_31337_and_the_deterministic_address() {
    let v = read("anvil.json");
    assert_eq!(v["chain_id"], 31337);
    assert_eq!(v["contract"], "LogAnchor");
    assert_eq!(v["network"], "anvil");
    assert_eq!(
        v["address"].as_str().expect("address").to_lowercase(),
        ANVIL_ADDRESS.to_lowercase()
    );
}

#[test]
fn fr_anc_04_base_sepolia_deployment_file_pins_chain_84532_with_address_pending() {
    let v = read("base-sepolia.json");
    assert_eq!(v["chain_id"], 84532);
    assert_eq!(v["contract"], "LogAnchor");
    assert_eq!(v["network"], "base-sepolia");
    assert!(
        v["address"].is_null(),
        "address stays null until the user-run broadcast (D-17)"
    );
}

#[test]
fn fr_anc_04_only_the_two_pinned_chains_have_deployment_files_and_no_key_material() {
    let mut names: Vec<String> = std::fs::read_dir(dep_dir())
        .expect("contracts/deployments exists")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["anvil.json", "base-sepolia.json"]);
    for n in &names {
        let text = std::fs::read_to_string(dep_dir().join(n)).expect("read");
        let mut run = 0;
        for ch in text.chars() {
            run = if ch.is_ascii_hexdigit() { run + 1 } else { 0 };
            assert!(
                run < 64,
                "{n} holds a 64-digit hex string (key material is never stored)"
            );
        }
    }
}

#[test]
fn fr_anc_04_deployment_load_reads_both_files() {
    let anvil = Deployment::load(&dep_dir().join("anvil.json")).expect("anvil");
    assert_eq!(anvil.chain_id, 31337);
    assert_eq!(anvil.address, Some(address_bytes(ANVIL_ADDRESS)));
    let base = Deployment::load(&dep_dir().join("base-sepolia.json")).expect("base");
    assert_eq!(base.chain_id, 84532);
    assert_eq!(base.address, None);
}

fn address_bytes(s: &str) -> [u8; 20] {
    hex_decode(s).try_into().expect("20 bytes")
}

#[test]
fn fr_anc_04_deployment_load_rejects_missing_and_malformed_files() {
    let missing = dep_dir().join("does-not-exist.json");
    assert_eq!(Deployment::load(&missing), Err(PortError::NotFound));
    for (name, body) in [
        ("bad-json.json", "{not json"),
        (
            "no-chain.json",
            r#"{"contract":"LogAnchor","address":null}"#,
        ),
        (
            "bad-address.json",
            r#"{"chain_id":31337,"contract":"LogAnchor","address":"0x1234"}"#,
        ),
        (
            "string-chain.json",
            r#"{"chain_id":"31337","contract":"LogAnchor","address":null}"#,
        ),
    ] {
        let p = scratch_file(name, body);
        assert_eq!(
            Deployment::load(&p),
            Err(PortError::InvalidArgument),
            "{name}"
        );
    }
}

#[test]
fn fr_anc_04_deploy_script_reproduces_the_pinned_anvil_address_on_a_fresh_chain() {
    let anvil = Anvil::start();
    let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("forge-script");
    std::fs::create_dir_all(&base).expect("scratch");
    let ops = operator_addresses();
    let mut cmd = Command::new("forge");
    cmd.args([
        "script",
        "script/DeployLogAnchor.s.sol:DeployLogAnchor",
        "--rpc-url",
        &anvil.url(),
    ])
    .args(["--broadcast", "--private-key", SENDER_KEY])
    .current_dir(contracts_dir())
    .env("FOUNDRY_OUT", base.join("out"))
    .env("FOUNDRY_CACHE_PATH", base.join("cache"));
    for (i, op) in ops.iter().enumerate() {
        cmd.env(format!("OPERATOR_{i}"), format!("0x{}", hex_encode(op)));
    }
    let out = cmd
        .output()
        .expect("forge must be installed: this test must fail, not skip");
    assert!(
        out.status.success(),
        "forge script failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pinned = address_bytes(ANVIL_ADDRESS);
    let code = anvil.rpc(
        "eth_getCode",
        serde_json::json!([format!("0x{}", hex_encode(&pinned)), "latest"]),
    );
    assert!(
        code.as_str().expect("code").len() > 2,
        "LogAnchor deployed at the pinned address"
    );
    // The pinned address is usable: the adapter connects to it with the pinned chain id.
    let d = Deployment::load(&dep_dir().join("anvil.json")).expect("anvil.json");
    let adapter = factorcheck_anchor_evm::EvmAnchor::connect(config(
        &anvil,
        d.address.expect("address"),
        std::time::Duration::from_secs(30),
    ));
    assert!(adapter.is_ok());
}

#[test]
fn fr_anc_04_deploy_script_source_pins_both_chain_ids() {
    let src = std::fs::read_to_string(contracts_dir().join("script/DeployLogAnchor.s.sol"))
        .expect("script");
    assert!(src.contains("31337") && src.contains("84532"));
    assert!(
        !src.contains("0x") || !src.to_lowercase().contains("privatekey"),
        "no key literal in the script"
    );
}
