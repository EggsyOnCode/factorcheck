//! FR-ANC-04 (lane notes): the adapter holds no operator signing keys; the transaction sender key is
//! configuration (environment variable or key file), never printed, never in repo files except the public
//! Anvil development keys. PROVISIONAL D-s5-l5a-5: missing variable or file `NotFound`, malformed key
//! `InvalidArgument`.

use super::common::*;
use std::path::PathBuf;
use std::time::Duration;

use factorcheck_anchor_evm::{AnchorEvmConfig, SenderKey};
use factorcheck_ports::PortError;

fn key_digits() -> &'static str {
    &SENDER_KEY[2..]
}

fn scratch(name: &str, content: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("sender-key");
    std::fs::create_dir_all(&dir).expect("dir");
    let p = dir.join(name);
    std::fs::write(&p, content).expect("write");
    p
}

#[test]
fn fr_anc_04_sender_key_accepts_hex_with_or_without_prefix_and_whitespace() {
    for text in [
        SENDER_KEY.to_string(),
        key_digits().to_string(),
        format!("  {SENDER_KEY}\n"),
        SENDER_KEY.to_uppercase().replace("0X", "0x"),
    ] {
        assert!(SenderKey::from_hex(&text).is_ok(), "{text:?}");
    }
}

#[test]
fn fr_anc_04_sender_key_rejects_malformed_keys() {
    for text in [
        "",
        "0x",
        "0x1234",
        "zz",
        &"0".repeat(64),
        &format!("{}00", key_digits()),
    ] {
        assert_eq!(
            SenderKey::from_hex(text).err(),
            Some(PortError::InvalidArgument),
            "{text:?}"
        );
    }
}

#[test]
fn fr_anc_04_sender_key_is_read_from_an_environment_variable() {
    std::env::set_var("FC_L5A_TEST_SENDER_KEY_OK", SENDER_KEY);
    assert!(SenderKey::from_env("FC_L5A_TEST_SENDER_KEY_OK").is_ok());
    std::env::set_var("FC_L5A_TEST_SENDER_KEY_BAD", "nope");
    assert_eq!(
        SenderKey::from_env("FC_L5A_TEST_SENDER_KEY_BAD").err(),
        Some(PortError::InvalidArgument)
    );
    assert_eq!(
        SenderKey::from_env("FC_L5A_TEST_SENDER_KEY_UNSET_9f3").err(),
        Some(PortError::NotFound)
    );
}

#[test]
fn fr_anc_04_sender_key_is_read_from_a_key_file() {
    let ok = scratch("ok.key", &format!("{SENDER_KEY}\n"));
    assert!(SenderKey::from_file(&ok).is_ok());
    let bad = scratch("bad.key", "not a key");
    assert_eq!(
        SenderKey::from_file(&bad).err(),
        Some(PortError::InvalidArgument)
    );
    let missing = scratch("x", "").with_file_name("missing.key");
    assert_eq!(
        SenderKey::from_file(&missing).err(),
        Some(PortError::NotFound)
    );
}

#[test]
fn fr_anc_04_sender_key_and_config_debug_never_reveal_the_key() {
    let key = SenderKey::from_hex(SENDER_KEY).expect("key");
    let shown = format!("{key:?}");
    assert!(
        !shown.to_lowercase().contains(&key_digits()[..16]),
        "{shown}"
    );
    let cfg = AnchorEvmConfig {
        rpc_url: "http://127.0.0.1:1".into(),
        chain_id: 31337,
        contract: [1; 20],
        sender: key,
        receipt_timeout: Duration::from_secs(1),
    };
    let shown = format!("{cfg:?}");
    assert!(
        !shown.to_lowercase().contains(&key_digits()[..16]),
        "{shown}"
    );
    assert!(
        !shown.contains(&format!("{:?}", key_bytes(SENDER_KEY))),
        "raw bytes"
    );
}

#[test]
fn fr_anc_04_adapter_sources_hold_no_operator_or_foreign_signing_keys() {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = vec![src];
    let mut text = String::new();
    while let Some(p) = files.pop() {
        if p.is_dir() {
            files.extend(
                std::fs::read_dir(&p)
                    .expect("dir")
                    .map(|e| e.expect("e").path()),
            );
        } else {
            text.push_str(&std::fs::read_to_string(&p).expect("read"));
        }
    }
    let lower = text.to_lowercase();
    for key in OPERATOR_KEYS.iter().chain([&FOREIGN_KEY, &SENDER_KEY]) {
        assert!(
            !lower.contains(&key[2..].to_lowercase()),
            "production source embeds a private key"
        );
    }
}
