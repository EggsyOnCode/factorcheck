//! FR-REG-03, D-08 gate 4 and the lane's boundary rules for `crates/voprf-threshold`: no unsafe, only the
//! allowed dependencies, no in-house scalar or field types (all secret-dependent arithmetic via dalek).

use std::path::{Path, PathBuf};

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read_dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn all_sources() -> Vec<(PathBuf, String)> {
    let mut files = Vec::new();
    sources(&crate_dir().join("src"), &mut files);
    assert!(!files.is_empty(), "src has sources");
    files
        .into_iter()
        .map(|p| {
            let text = std::fs::read_to_string(&p).expect("read");
            (p, text)
        })
        .collect()
}

#[test]
fn fr_reg_03_gate_threshold_crate_has_no_unsafe_and_forbids_it() {
    let lib = std::fs::read_to_string(crate_dir().join("src/lib.rs")).expect("lib.rs");
    assert!(
        lib.contains("#![forbid(unsafe_code)]"),
        "lib.rs forbids unsafe code"
    );
    for (path, text) in all_sources() {
        for line in text.lines() {
            let code = line
                .split("//")
                .next()
                .unwrap_or("")
                .replace("forbid(unsafe_code)", "");
            assert!(
                !code.contains("unsafe"),
                "{} contains unsafe: {line}",
                path.display()
            );
        }
    }
}

#[test]
fn fr_reg_03_gate_threshold_crate_dependencies_are_limited_to_the_allowlist() {
    let manifest = std::fs::read_to_string(crate_dir().join("Cargo.toml")).expect("Cargo.toml");
    let allowed = [
        "curve25519-dalek",
        "sha2",
        "voprf",
        "subtle",
        "zeroize",
        "thiserror",
    ];
    let mut in_deps = false;
    let mut seen = Vec::new();
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_deps = line == "[dependencies]";
            continue;
        }
        if in_deps && !line.is_empty() && !line.starts_with('#') {
            let name = line.split('=').next().unwrap_or("").trim().to_string();
            assert!(
                allowed.contains(&name.as_str()),
                "dependency {name} is outside the D-08/D-27 allowlist"
            );
            seen.push(name);
        }
    }
    for needed in ["curve25519-dalek", "sha2", "voprf"] {
        assert!(seen.iter().any(|s| s == needed), "{needed} is a dependency");
    }
}

#[test]
fn fr_reg_03_gate_threshold_crate_defines_no_scalar_or_group_arithmetic_of_its_own() {
    for (path, text) in all_sources() {
        for banned in [
            "struct Scalar",
            "struct FieldElement",
            "struct RistrettoPoint",
            "BigUint",
            "num_bigint",
            "fn hash_to_group",
            "fn hash_to_curve",
            "fn generate_proof",
            "fn blind_evaluate",
        ] {
            assert!(
                !text.contains(banned),
                "{} defines or imports {banned}: outside the D-08 boundary",
                path.display()
            );
        }
    }
}
