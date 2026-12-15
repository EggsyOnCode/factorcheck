//! D-41 / D-45 exit gate: the enclave ships only the real HPKE sealer and opener. No fake or identity sealer
//! or opener may exist in non-test production code, so a release build cannot construct one; `hpke` is the only
//! HPKE crate and enters as a normal dependency of the enclave; the suite crates are not used directly.

use std::fs;
use std::path::PathBuf;

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn production_sources() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for entry in fs::read_dir(crate_dir().join("src")).expect("src") {
        let path = entry.expect("entry").path();
        if path.extension().is_some_and(|e| e == "rs") {
            let text = fs::read_to_string(&path).expect("read");
            out.push((path.display().to_string(), text));
        }
    }
    out
}

/// Text before the first `#[cfg(test)]`: everything after it is test-only code.
fn non_test_part(text: &str) -> &str {
    text.split("#[cfg(test)]").next().unwrap_or(text)
}

#[test]
fn fr_rec_09_hpke_only_the_real_sealer_and_opener_implement_the_traits_in_production_code() {
    let mut seen_sealer = false;
    let mut seen_opener = false;
    for (path, text) in production_sources() {
        for line in non_test_part(&text).lines() {
            let l = line.trim();
            if l.starts_with("impl") && l.contains(" Sealer for ") {
                assert!(l.contains("HpkeSealer"), "{path}: {l}");
                seen_sealer = true;
            }
            if l.starts_with("impl") && l.contains(" Opener for ") {
                assert!(l.contains("HpkeOpener"), "{path}: {l}");
                seen_opener = true;
            }
        }
    }
    assert!(seen_sealer && seen_opener, "the real impls must exist");
}

#[test]
fn fr_rec_09_hpke_no_identity_or_fake_sealer_names_in_production_code() {
    for (path, text) in production_sources() {
        let body = non_test_part(&text).to_lowercase();
        for banned in [
            "identitysealer",
            "fakesealer",
            "fakeopener",
            "testonly",
            "noopsealer",
            "nullsealer",
        ] {
            assert!(!body.contains(banned), "{path} contains {banned}");
        }
    }
}

fn dependency_names(section: &str) -> Vec<String> {
    let manifest = fs::read_to_string(crate_dir().join("Cargo.toml")).expect("manifest");
    let mut inside = false;
    let mut names = Vec::new();
    for line in manifest.lines() {
        let l = line.trim();
        if l.starts_with('[') {
            inside = l == section;
            continue;
        }
        if inside && !l.is_empty() && !l.starts_with('#') {
            if let Some((name, _)) = l.split_once('=') {
                names.push(name.trim().to_string());
            }
        }
    }
    names
}

#[test]
fn fr_rec_09_hpke_crate_is_a_normal_dependency_and_the_suite_crates_are_not_used_directly() {
    let normal = dependency_names("[dependencies]");
    assert!(normal.iter().any(|n| n == "hpke"), "{normal:?}");
    for banned in [
        "x25519-dalek",
        "chacha20poly1305",
        "hkdf",
        "hpke-rs",
        "hpke-ng",
    ] {
        assert!(!normal.iter().any(|n| n == banned), "direct {banned}");
    }
    let dev = dependency_names("[dev-dependencies]");
    for banned in [
        "x25519-dalek",
        "chacha20poly1305",
        "hkdf",
        "hpke-rs",
        "hpke-ng",
    ] {
        assert!(!dev.iter().any(|n| n == banned), "direct dev {banned}");
    }
}

#[test]
fn fr_rec_09_hpke_production_code_has_no_unsafe_and_no_lint_suppression() {
    for (path, text) in production_sources() {
        let body = non_test_part(&text);
        assert!(
            !body.contains("unsafe {") && !body.contains("unsafe fn"),
            "{path}"
        );
        assert!(
            !body.contains("#[allow") && !body.contains("#![allow"),
            "{path}"
        );
    }
}
