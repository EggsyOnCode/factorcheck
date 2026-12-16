//! NFR-04 / D-50: the curve25519-dalek AVX-512 / SIMD backend must never be enabled (RUSTSEC-2026-0620).
//!
//! Expected deliverables (lane s2-tooling):
//!   * `deny.toml` `[advisories] ignore` holds exactly RUSTSEC-2026-0620 and RUSTSEC-2026-0387, each as
//!     `{ id = "...", reason = "..." }`; both reasons cite D-50; the 0387 reason says it is a fallback to remove
//!     if L2c drops crypto-bigint; the 0620 reason says the backend needs nightly and we pin stable (D-35).
//!   * `docs/decisions.md` gains a CONFIRMED `D-50` entry naming both advisories.
//!   * `contracts/lib/forge-std` is an upstream release tag with `contracts/lib/FORGE_STD_PROVENANCE.md`
//!     (tag `vX.Y.Z`, 40-hex commit, upstream URL) and `contracts/foundry.toml` remappings for `forge-std/`.
//!
//! The guard itself (`d50_violations`) takes a root directory so the negative self-tests run on fixtures.
mod common;
use common::*;
use std::fs;
use std::path::{Path, PathBuf};

fn read_in(root: &Path, rel: &str) -> String {
    fs::read_to_string(root.join(rel)).unwrap_or_default()
}

fn toml_str(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let l = l.trim();
        let rest = l.strip_prefix(key)?.trim_start().strip_prefix('=')?.trim();
        Some(rest.trim_matches('"').to_string())
    })
}

fn is_exact_stable(v: &str) -> bool {
    let p: Vec<&str> = v.split('.').collect();
    p.len() == 3
        && p[0] == "1"
        && p.iter()
            .all(|x| !x.is_empty() && x.chars().all(|c| c.is_ascii_digit()))
}

/// Files whose content can steer the dalek backend selection: build files, scripts, CI, cargo config.
fn config_files(root: &Path) -> Vec<PathBuf> {
    fn walk(dir: &Path, root: &Path, out: &mut Vec<PathBuf>) {
        let Ok(rd) = fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let p = e.path();
            let rel = p.strip_prefix(root).unwrap().to_string_lossy().into_owned();
            let name = e.file_name().to_string_lossy().into_owned();
            if p.is_dir() {
                if matches!(name.as_str(), "target" | ".git" | "node_modules")
                    || rel == "contracts/lib"
                    || rel == "crates/archtest/tests"
                {
                    continue;
                }
                walk(&p, root, out);
            } else if name == "Makefile"
                || name == "Cargo.toml"
                || name.starts_with("rust-toolchain")
                || name.ends_with(".sh")
                || (rel.starts_with(".cargo/") && name.starts_with("config"))
                || (rel.contains(".cargo/") && name.starts_with("config"))
                || (rel.starts_with(".github/workflows/"))
            {
                out.push(p);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

/// Every reason the SIMD/AVX-512 backend could be enabled under `root`. Empty means safe.
fn d50_violations(root: &Path) -> Vec<String> {
    let mut v = Vec::new();
    let tc = read_in(root, "rust-toolchain.toml");
    match toml_str(&tc, "channel") {
        Some(ch) if is_exact_stable(&ch) => {}
        other => v.push(format!(
            "toolchain channel is not an exact stable version: {other:?}"
        )),
    }
    for f in config_files(root) {
        let rel = f.strip_prefix(root).unwrap().to_string_lossy().into_owned();
        let text = fs::read_to_string(&f).unwrap_or_default();
        let is_cargo_cfg = rel.contains(".cargo/");
        for (n, line) in text.lines().enumerate() {
            let l = line.trim();
            if l.starts_with('#') {
                continue;
            }
            let low = l.to_ascii_lowercase();
            if low.contains("curve25519_dalek_backend") {
                v.push(format!("{rel}:{}: sets curve25519_dalek_backend", n + 1));
            }
            let is_toml = rel.ends_with(".toml") || is_cargo_cfg;
            if (is_toml && low.starts_with("rustflags"))
                || (!is_toml && low.contains("rustflags"))
                || low.contains("rustc_flags")
            {
                v.push(format!("{rel}:{}: sets rustflags", n + 1));
            }
            if low.contains("rustup_toolchain=nightly") || low.contains("+nightly") {
                v.push(format!("{rel}:{}: selects nightly", n + 1));
            }
            if rel.ends_with("Cargo.toml") && low.contains("dalek") {
                for bad in ["simd", "avx", "unstable", "nightly"] {
                    if low.contains(bad) {
                        v.push(format!("{rel}:{}: dalek feature `{bad}`", n + 1));
                    }
                }
            }
        }
    }
    v
}

fn tree(tag: &str, files: &[(&str, &str)]) -> PathBuf {
    let d = scratch_dir(&format!("d50-{tag}"));
    for (p, c) in files {
        let path = d.join(p);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, c).unwrap();
    }
    d
}

const GOOD_TC: (&str, &str) = ("rust-toolchain.toml", "[toolchain]\nchannel = \"1.95.0\"\n");

#[test]
fn nfr_04_d50_guard_passes_on_the_real_workspace() {
    let v = d50_violations(&workspace_root());
    assert!(
        v.is_empty(),
        "AVX-512/SIMD dalek backend could be enabled: {v:#?}"
    );
}

#[test]
fn nfr_04_d50_guard_passes_on_a_clean_fixture() {
    let d = tree(
        "clean",
        &[
            GOOD_TC,
            ("Makefile", "ci:\n\tcargo test\n"),
            ("Cargo.toml", "[dependencies]\ncurve25519-dalek = \"4\"\n"),
            (".cargo/config.toml", "[net]\nretry = 3\n"),
        ],
    );
    assert!(d50_violations(&d).is_empty());
}

#[test]
fn nfr_04_d50_guard_rejects_nightly_or_unpinned_toolchain() {
    for ch in ["nightly", "nightly-2026-01-01", "stable", "beta", "1.95"] {
        let d = tree(
            "tc",
            &[(
                "rust-toolchain.toml",
                &format!("[toolchain]\nchannel = \"{ch}\"\n"),
            )],
        );
        assert!(
            !d50_violations(&d).is_empty(),
            "channel {ch} must be rejected"
        );
    }
    let d = tree("tc-missing", &[("Makefile", "ci:\n")]);
    assert!(
        !d50_violations(&d).is_empty(),
        "missing toolchain file must be rejected"
    );
}

#[test]
fn nfr_04_d50_guard_rejects_cargo_config_rustflags_and_backend_cfg() {
    for (name, body) in [
        ("config.toml", "[build]\nrustflags = [\"-C\", \"target-cpu=native\"]\n"),
        ("config", "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"--cfg\", \"curve25519_dalek_backend=\\\"simd\\\"\"]\n"),
        ("config.toml", "[build]\nrustflags = [\"--cfg=curve25519_dalek_backend=\\\"simd\\\"\"]\n"),
    ] {
        let d = tree("cfg", &[GOOD_TC, (&format!(".cargo/{name}"), body)]);
        assert!(!d50_violations(&d).is_empty(), "{name}: {body}");
    }
}

#[test]
fn nfr_04_d50_guard_rejects_cargo_toml_target_rustflags() {
    let d = tree(
        "cargo-toml",
        &[
            GOOD_TC,
            ("Cargo.toml", "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-feature=+avx512f\"]\n"),
        ],
    );
    assert!(!d50_violations(&d).is_empty());
}

#[test]
fn nfr_04_d50_guard_rejects_makefile_and_script_rustflags() {
    for (file, body) in [
        (
            "Makefile",
            "ci:\n\tRUSTFLAGS='--cfg curve25519_dalek_backend=\"simd\"' cargo test\n",
        ),
        ("Makefile", "export RUSTFLAGS := -C target-cpu=native\n"),
        ("Makefile", "ci:\n\tRUSTUP_TOOLCHAIN=nightly cargo test\n"),
        (
            "scripts/build.sh",
            "RUSTFLAGS=\"--cfg curve25519_dalek_backend=simd\" cargo build\n",
        ),
        (
            ".github/workflows/ci.yml",
            "env:\n  RUSTFLAGS: --cfg curve25519_dalek_backend=\"simd\"\n",
        ),
    ] {
        let d = tree("mk", &[GOOD_TC, (file, body)]);
        assert!(!d50_violations(&d).is_empty(), "{file}: {body}");
    }
}

#[test]
fn nfr_04_d50_guard_rejects_unstable_dalek_features() {
    for body in [
        "[dependencies]\ncurve25519-dalek = { version = \"4\", features = [\"simd_backend\"] }\n",
        "[dependencies]\ncurve25519-dalek = { version = \"4\", features = [\"unstable\"] }\n",
        "[dependencies]\ned25519-dalek = { version = \"2\", features = [\"nightly\"] }\n",
    ] {
        let d = tree("feat", &[GOOD_TC, ("crates/x/Cargo.toml", body)]);
        assert!(!d50_violations(&d).is_empty(), "{body}");
    }
}

#[test]
fn nfr_04_d50_guard_ignores_comments() {
    let d = tree(
        "comments",
        &[
            GOOD_TC,
            (
                "Makefile",
                "# never set RUSTFLAGS or curve25519_dalek_backend here (D-50)\nci:\n\ttrue\n",
            ),
        ],
    );
    assert!(d50_violations(&d).is_empty());
}

// ---- deny.toml ignores -------------------------------------------------------------------------------

fn ignore_entries(deny: &str) -> Vec<(String, String)> {
    let start = deny.find("ignore").map(|i| &deny[i..]).unwrap_or("");
    let body = start.split(']').next().unwrap_or("");
    body.split("{")
        .skip(1)
        .map(|e| {
            let e = e.split('}').next().unwrap_or("");
            let id = e
                .split("id")
                .nth(1)
                .and_then(|r| r.split('"').nth(1))
                .unwrap_or("")
                .to_string();
            let reason = e
                .split("reason")
                .nth(1)
                .and_then(|r| r.split('"').nth(1))
                .unwrap_or("")
                .to_string();
            (id, reason)
        })
        .collect()
}

#[test]
fn nfr_04_d50_deny_toml_ignores_the_d50_pair_with_reasons_and_only_d53_extras() {
    let deny = fs::read_to_string(workspace_root().join("deny.toml")).unwrap();
    let adv = deny.split("[licenses]").next().unwrap();
    let entries = ignore_entries(adv);
    let mut ids: Vec<&str> = entries.iter().map(|(i, _)| i.as_str()).collect();
    ids.sort();
    assert_eq!(
        ids,
        [
            "RUSTSEC-2024-0436",
            "RUSTSEC-2025-0134",
            "RUSTSEC-2025-0141",
            "RUSTSEC-2026-0387",
            "RUSTSEC-2026-0620"
        ],
        "{entries:?}"
    );
    for (id, reason) in &entries {
        let decision = if id == "RUSTSEC-2024-0436" {
            "D-s5-l5a-8"
        } else if id.starts_with("RUSTSEC-2025-") {
            "D-53"
        } else {
            "D-50"
        };
        assert!(
            reason.contains(decision),
            "{id}: reason must cite {decision}: {reason:?}"
        );
        assert!(reason.len() >= 40, "{id}: reason too short: {reason:?}");
    }
    let r0387 = &entries
        .iter()
        .find(|(i, _)| i == "RUSTSEC-2026-0387")
        .unwrap()
        .1
        .to_lowercase();
    assert!(r0387.contains("fallback"), "{r0387}");
    assert!(
        r0387.contains("remove") && r0387.contains("l2c") && r0387.contains("crypto-bigint"),
        "{r0387}"
    );
    let r0620 = &entries
        .iter()
        .find(|(i, _)| i == "RUSTSEC-2026-0620")
        .unwrap()
        .1
        .to_lowercase();
    assert!(
        r0620.contains("nightly") && r0620.contains("stable") && r0620.contains("d-35"),
        "{r0620}"
    );
    assert!(
        r0620.contains("avx-512") || r0620.contains("avx512"),
        "{r0620}"
    );
}

#[test]
fn nfr_04_d50_deny_toml_each_ignore_has_a_comment() {
    let deny = fs::read_to_string(workspace_root().join("deny.toml")).unwrap();
    for id in ["RUSTSEC-2026-0387", "RUSTSEC-2026-0620"] {
        let lines: Vec<&str> = deny.lines().collect();
        let at = lines
            .iter()
            .position(|l| l.contains(id))
            .unwrap_or_else(|| panic!("{id} absent"));
        let commented = (at.saturating_sub(4)..=at)
            .any(|i| lines[i].trim_start().starts_with('#') && lines[i].contains("D-50"))
            || lines[at].contains("# ");
        assert!(
            commented,
            "{id} needs a comment referencing D-50 near the entry"
        );
    }
}

// ---- decision entry ----------------------------------------------------------------------------------

#[test]
fn nfr_04_d50_decision_is_recorded_as_confirmed() {
    let log = fs::read_to_string(workspace_root().join("docs/decisions.md")).unwrap();
    let at = log
        .lines()
        .position(|l| {
            l.starts_with('#')
                && l.contains("D-50")
                && l.contains("CONFIRMED")
                && !l.contains("D-50.")
        })
        .expect("heading with D-50 and (CONFIRMED)");
    let body: String = log
        .lines()
        .skip(at + 1)
        .take_while(|l| !l.starts_with("## ") && !l.starts_with("### "))
        .collect::<Vec<_>>()
        .join("\n");
    for needle in [
        "RUSTSEC-2026-0387",
        "RUSTSEC-2026-0620",
        "ristretto255",
        "nightly",
        "D-35",
        "crypto-bigint",
        "curve25519-dalek",
    ] {
        assert!(body.contains(needle), "D-50 body lacks {needle}:\n{body}");
    }
}

// ---- forge-std provenance ----------------------------------------------------------------------------

#[test]
fn nfr_04_forge_std_provenance_records_release_tag_and_commit() {
    let root = workspace_root();
    let p = fs::read_to_string(root.join("contracts/lib/FORGE_STD_PROVENANCE.md"))
        .expect("FORGE_STD_PROVENANCE.md");
    assert!(p.contains("github.com/foundry-rs/forge-std"), "{p}");
    let tag = p
        .split_whitespace()
        .map(|w| w.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.'))
        .find(|w| {
            w.strip_prefix('v').is_some_and(|r| {
                let parts: Vec<&str> = r.split('.').collect();
                parts.len() == 3
                    && parts
                        .iter()
                        .all(|x| !x.is_empty() && x.chars().all(|c| c.is_ascii_digit()))
            })
        })
        .expect("a release tag vX.Y.Z");
    assert!(
        p.split(|c: char| !c.is_ascii_hexdigit())
            .any(|w| w.len() == 40),
        "40-hex commit sha missing:\n{p}"
    );
    let pkg = fs::read_to_string(root.join("contracts/lib/forge-std/package.json")).unwrap();
    assert!(
        pkg.contains(&format!("\"version\": \"{}\"", &tag[1..])),
        "package.json version must match tag {tag}"
    );
}

#[test]
fn nfr_04_forge_std_is_a_plain_copy_without_git_metadata() {
    let d = workspace_root().join("contracts/lib/forge-std");
    assert!(d.join("src/Test.sol").is_file() && d.join("src/Script.sol").is_file());
    assert!(!d.join(".git").exists(), "no nested .git (use --no-git)");
    assert!(d.join("LICENSE-MIT").is_file() && d.join("LICENSE-APACHE").is_file());
}

#[test]
fn nfr_04_forge_std_foundry_toml_has_remappings() {
    let f = fs::read_to_string(workspace_root().join("contracts/foundry.toml")).unwrap();
    assert!(
        f.lines().any(|l| l.trim_start().starts_with("remappings")
            && l.contains("forge-std/=lib/forge-std/src/")),
        "remappings = [\"forge-std/=lib/forge-std/src/\"] expected:\n{f}"
    );
    assert!(f.contains("solc = \"0.8.28\""), "solc pin must stay");
}

#[test]
fn nfr_04_forge_std_forge_test_still_passes() {
    let (ok, out) = run("bash", &["-c", "cd contracts && forge test"]);
    assert!(ok, "{out}");
}
