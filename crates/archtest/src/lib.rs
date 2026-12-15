//! Architecture tests (NFR-04, SRS 6.3 rules 1 to 5, D-24, D-27, D-34).
//!
//! Layers are identified by workspace-relative directory, never by package name. The dependency graph comes
//! from `cargo metadata --format-version 1`; source-level rules (domain context isolation, NFR-02 hash
//! collections) scan `crates/domain/src`.

use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub enum Error {
    Io(String),
    Json(String),
    Metadata(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(m) => write!(f, "io error: {m}"),
            Error::Json(m) => write!(f, "cargo metadata json error: {m}"),
            Error::Metadata(m) => write!(f, "cargo metadata failed: {m}"),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Rule {
    DomainAllowlist,
    PortsAllowlist,
    AppAllowlist,
    ContextIsolation,
    NoHashCollections,
    AppNoAdapters,
    EnclaveIsolation,
    ThresholdMinimal,
    TestkitDevOnly,
    CryptoAllowlist,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Violation {
    pub rule: Rule,
    pub package: String,
    pub dependency: String,
}

fn violation(rule: Rule, package: &str, dependency: &str) -> Violation {
    Violation {
        rule,
        package: package.to_string(),
        dependency: dependency.to_string(),
    }
}

// ---- metadata model ----------------------------------------------------------------------------

#[derive(Deserialize)]
struct Metadata {
    packages: Vec<RawPackage>,
    workspace_members: Vec<String>,
    workspace_root: String,
    resolve: Option<Resolve>,
}

#[derive(Deserialize)]
struct RawPackage {
    name: String,
    id: String,
    manifest_path: String,
}

#[derive(Deserialize)]
struct Resolve {
    nodes: Vec<Node>,
}

#[derive(Deserialize)]
struct Node {
    id: String,
    #[serde(default)]
    deps: Vec<NodeDep>,
}

#[derive(Deserialize)]
struct NodeDep {
    pkg: String,
    #[serde(default)]
    dep_kinds: Vec<DepKind>,
}

#[derive(Deserialize)]
struct DepKind {
    kind: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    /// Normal and build dependencies: both end up in shipped artifacts' dependency closure.
    Normal,
    Dev,
}

#[derive(Debug)]
struct Pkg {
    name: String,
    /// Workspace-relative directory; `None` for external packages.
    dir: Option<String>,
    /// (dependency package index, kind), sorted.
    deps: Vec<(usize, Kind)>,
}

#[derive(Debug)]
pub struct Graph {
    pkgs: Vec<Pkg>,
}

impl Graph {
    pub fn from_metadata_json(json: &str) -> Result<Graph, Error> {
        let md: Metadata = serde_json::from_str(json).map_err(|e| Error::Json(e.to_string()))?;
        let root = md.workspace_root.trim_end_matches('/').to_string();
        let members: BTreeSet<&str> = md.workspace_members.iter().map(String::as_str).collect();
        let index: BTreeMap<&str, usize> = md
            .packages
            .iter()
            .enumerate()
            .map(|(i, p)| (p.id.as_str(), i))
            .collect();
        let mut pkgs: Vec<Pkg> = md
            .packages
            .iter()
            .map(|p| Pkg {
                name: p.name.clone(),
                dir: if members.contains(p.id.as_str()) {
                    member_dir(&root, &p.manifest_path)
                } else {
                    None
                },
                deps: Vec::new(),
            })
            .collect();
        if let Some(resolve) = &md.resolve {
            for node in &resolve.nodes {
                let Some(&from) = index.get(node.id.as_str()) else {
                    continue;
                };
                let mut edges = BTreeSet::new();
                for d in &node.deps {
                    let Some(&to) = index.get(d.pkg.as_str()) else {
                        continue;
                    };
                    for k in &d.dep_kinds {
                        let kind = if k.kind.as_deref() == Some("dev") {
                            Kind::Dev
                        } else {
                            Kind::Normal
                        };
                        edges.insert((to, kind));
                    }
                }
                pkgs[from].deps = edges.into_iter().collect();
            }
        }
        Ok(Graph { pkgs })
    }

    /// Runs `cargo metadata --format-version 1 --locked` for the given manifest.
    pub fn load(manifest_path: &Path) -> Result<Graph, Error> {
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let out = std::process::Command::new(cargo)
            .args([
                "metadata",
                "--format-version",
                "1",
                "--locked",
                "--manifest-path",
            ])
            .arg(manifest_path)
            .output()
            .map_err(|e| Error::Io(e.to_string()))?;
        if !out.status.success() {
            return Err(Error::Metadata(
                String::from_utf8_lossy(&out.stderr).into_owned(),
            ));
        }
        Graph::from_metadata_json(&String::from_utf8_lossy(&out.stdout))
    }

    /// Workspace-relative member directories, sorted.
    pub fn workspace_dirs(&self) -> Vec<String> {
        let mut v: Vec<String> = self.pkgs.iter().filter_map(|p| p.dir.clone()).collect();
        v.sort();
        v
    }
}

fn member_dir(root: &str, manifest_path: &str) -> Option<String> {
    let dir = manifest_path.strip_suffix("/Cargo.toml")?;
    let rel = dir.strip_prefix(root)?.trim_start_matches('/');
    Some(rel.to_string())
}

// ---- layers ------------------------------------------------------------------------------------

const DOMAIN: &str = "crates/domain";
const PORTS: &str = "crates/ports";
const APP: &str = "crates/app";
const CONFIG: &str = "crates/config";
const ENCLAVE: &str = "crates/enclave";
const THRESHOLD: &str = "crates/voprf-threshold";
const HPKE: &str = "hpke";
const ELLIPTIC_CURVE: &str = "elliptic-curve";
const TESTKIT: &str = "crates/testkit";

fn is_adapter(dir: &str) -> bool {
    dir.starts_with("crates/adapters/")
}

/// Direct normal-dependency allowlists (D-40, D-41, D-44, D-46). `*_WORKSPACE` lists workspace-relative
/// directories; the other lists are external crate names. Anything else is a violation.
const DOMAIN_NORMAL: &[&str] = &["sha2", "thiserror", "regex", "serde", "hmac"];
const DOMAIN_DEV: &[&str] = &["proptest"];
const PORTS_WORKSPACE: &[&str] = &[DOMAIN];
const PORTS_EXTERNAL: &[&str] = &["serde", "thiserror"];
const APP_WORKSPACE: &[&str] = &[DOMAIN, PORTS, CONFIG];
const APP_EXTERNAL: &[&str] = &["serde", "thiserror"];
const ENCLAVE_WORKSPACE: &[&str] = &[DOMAIN, THRESHOLD];
const ENCLAVE_EXTERNAL: &[&str] = &[
    "sha2",
    "serde",
    "thiserror",
    "ed25519-dalek",
    "tlsn-core",
    "curve25519-dalek",
    "zeroize",
    "rand_core",
    "getrandom",
    "aws-nitro-enclaves-nsm-api",
    // D-41 CONFIRMED: the one HPKE crate (sealing outputs, opening inputs).
    "hpke",
    // SRS 6.3 rule 4: the vsock transport is the enclave's only I/O.
    "vsock",
    "tokio-vsock",
];
const THRESHOLD_ALLOWED: &[&str] = &[
    "curve25519-dalek",
    "sha2",
    "voprf",
    "subtle",
    "zeroize",
    "thiserror",
];

/// Suite crates that may appear in the enclave only below the `hpke` edge (D-41 CONFIRMED).
/// `aes` and `aes-gcm` are non-optional dependencies of hpke 0.12 (D-s3-l3chpke-1).
const HPKE_OWN_DEPS: &[&str] = &["x25519-dalek", "chacha20poly1305", "hkdf", "aes", "aes-gcm"];

/// Networking crates the enclave, domain and threshold crates must never reach over normal edges (SRS 6.3
/// rule 4). The vsock transport and tokio are not listed.
const NETWORKING: &[&str] = &[
    "reqwest",
    "hyper",
    "hyper-util",
    "hyper-tls",
    "hyper-rustls",
    "axum",
    "rustls",
    "tokio-rustls",
    "openssl",
    "openssl-sys",
    "native-tls",
    "tonic",
    "h2",
    "ureq",
    "isahc",
    "surf",
    "curl",
    "attohttpc",
    "warp",
    "actix-web",
    "tungstenite",
    "tokio-tungstenite",
];

/// Registry of known crypto crates (NFR-04, D-41); `tlsn` and `alloy` also match their `-*` families.
const KNOWN_CRYPTO: &[&str] = &[
    // approved subset
    "sha2",
    "voprf",
    "curve25519-dalek",
    "ed25519-dalek",
    "aws-nitro-enclaves-nsm-api",
    "hmac",
    "k256",
    "sha3",
    "rand_core",
    "getrandom",
    "zeroize",
    "subtle",
    "tlsn",
    "alloy",
    // not approved until a later decision
    "openssl",
    "openssl-sys",
    "ring",
    "rsa",
    "md5",
    "md-5",
    "sha1",
    "blake2",
    "blake3",
    "aes",
    "aes-gcm",
    "chacha20poly1305",
    "hkdf",
    "pbkdf2",
    "argon2",
    "scrypt",
    "bcrypt",
    "p256",
    "p384",
    "secp256k1",
    "x25519-dalek",
    "hpke",
    "hpke-rs",
    "boring",
    "sodiumoxide",
    "orion",
    "rust-crypto",
];

/// Approved subset of [`KNOWN_CRYPTO`] for adapters, services and bin (D-41).
const APPROVED_CRYPTO: &[&str] = &[
    "sha2",
    "voprf",
    "curve25519-dalek",
    "ed25519-dalek",
    "aws-nitro-enclaves-nsm-api",
    "hmac",
    "k256",
    "sha3",
    "rand_core",
    "getrandom",
    "zeroize",
    "subtle",
    "tlsn",
    "alloy",
];

/// D-51: (package directory, crate) pairs exempt from the unapproved-crypto rule, for every dependency kind.
/// Scoped per directory, never global; `p384` stays in the registry and out of the approved subset.
const SCOPED_CRYPTO: &[(&str, &str)] = &[
    ("crates/adapters/enclave-host", "p384"),
    ("crates/testkit", "p384"),
];

fn scoped_crypto(dir: &str, name: &str) -> bool {
    SCOPED_CRYPTO.contains(&(dir, name))
}

/// `tlsn` and `alloy` stand for the whole `tlsn-*` / `alloy-*` families.
fn family_match(list: &[&str], name: &str) -> bool {
    list.iter().any(|e| {
        name == *e || (matches!(*e, "tlsn" | "alloy") && name.starts_with(&format!("{e}-")))
    })
}

fn is_known_crypto(name: &str) -> bool {
    family_match(KNOWN_CRYPTO, name)
}

fn is_unapproved_crypto(name: &str) -> bool {
    is_known_crypto(name) && !family_match(APPROVED_CRYPTO, name)
}

/// Checks SRS 6.3 rules 1 and 3 to 5 plus D-24, D-27, D-40 to D-46 and NFR-04 on the dependency graph.
pub fn check_all(g: &Graph) -> Vec<Violation> {
    let mut out = BTreeSet::new();
    for (i, p) in g.pkgs.iter().enumerate() {
        let Some(dir) = p.dir.as_deref() else {
            continue;
        };
        match dir {
            DOMAIN => domain_rule(g, i, &mut out),
            PORTS => allowlist_rule(
                g,
                p,
                Rule::PortsAllowlist,
                PORTS_WORKSPACE,
                PORTS_EXTERNAL,
                &mut out,
            ),
            APP => {
                allowlist_rule(
                    g,
                    p,
                    Rule::AppAllowlist,
                    APP_WORKSPACE,
                    APP_EXTERNAL,
                    &mut out,
                );
                app_rule(g, i, &mut out);
            }
            ENCLAVE => enclave_rule(g, i, &mut out),
            THRESHOLD => threshold_rule(g, i, &mut out),
            _ => {}
        }
        for &(to, kind) in &p.deps {
            let dep = &g.pkgs[to];
            if kind == Kind::Normal && dep.dir.as_deref() == Some(TESTKIT) {
                out.insert(violation(Rule::TestkitDevOnly, &p.name, &dep.name));
            }
            let enclave_hpke = dir == ENCLAVE && dep.name == HPKE;
            if dep.dir.is_none()
                && !enclave_hpke
                && is_unapproved_crypto(&dep.name)
                && !scoped_crypto(dir, &dep.name)
            {
                out.insert(violation(Rule::CryptoAllowlist, &p.name, &dep.name));
            }
        }
    }
    out.into_iter().collect()
}

/// Strict direct normal-dependency allowlist: workspace crates by directory, external crates by name.
fn allowlist_rule(
    g: &Graph,
    p: &Pkg,
    rule: Rule,
    workspace: &[&str],
    external: &[&str],
    out: &mut BTreeSet<Violation>,
) {
    for &(to, kind) in &p.deps {
        if kind != Kind::Normal {
            continue;
        }
        let dep = &g.pkgs[to];
        let ok = match dep.dir.as_deref() {
            Some(d) => workspace.contains(&d),
            None => external.contains(&dep.name.as_str()),
        };
        if !ok {
            out.insert(violation(rule, &p.name, &dep.name));
        }
    }
}

/// Packages reachable from `start` over normal edges (excluding `start`), in discovery order.
fn reachable_normal(g: &Graph, start: usize) -> Vec<usize> {
    let mut seen = BTreeSet::from([start]);
    let mut queue = VecDeque::from([start]);
    let mut order = Vec::new();
    while let Some(i) = queue.pop_front() {
        for &(to, kind) in &g.pkgs[i].deps {
            if kind == Kind::Normal && seen.insert(to) {
                order.push(to);
                queue.push_back(to);
            }
        }
    }
    order
}

/// Transitive check: no networking crate and no unapproved crypto crate over normal edges.
fn transitive_rule(
    g: &Graph,
    start: usize,
    rule: Rule,
    skip_hpke_subtree: bool,
    out: &mut BTreeSet<Violation>,
) {
    let skipped = if skip_hpke_subtree {
        hpke_subtree_only(g, start)
    } else {
        BTreeSet::new()
    };
    // D-s3-l3b-12: `hkdf` below `elliptic-curve` (its `ecdh` feature, unified in by tlsn's p256 and k256) is not
    // a direct use of the crate; it is accepted only when no other path reaches it.
    let ecdh_only = subtree_only(g, start, &[HPKE, ELLIPTIC_CURVE]);
    for to in reachable_normal(g, start) {
        let dep = &g.pkgs[to];
        if skipped.contains(&to) || (dep.name == "hkdf" && ecdh_only.contains(&to)) {
            continue;
        }
        if dep.dir.is_none()
            && (NETWORKING.contains(&dep.name.as_str()) || is_unapproved_crypto(&dep.name))
        {
            out.insert(violation(rule, &g.pkgs[start].name, &dep.name));
        }
    }
}

/// Packages reachable from `start` only through an external `hpke` package (not by any walk that avoids it).
fn hpke_subtree_only(g: &Graph, start: usize) -> BTreeSet<usize> {
    subtree_only(g, start, &[HPKE])
}

/// Packages reachable from `start` only through external packages named in `via`.
fn subtree_only(g: &Graph, start: usize, via: &[&str]) -> BTreeSet<usize> {
    let mut seen = BTreeSet::from([start]);
    let mut queue = VecDeque::from([start]);
    while let Some(i) = queue.pop_front() {
        for &(to, kind) in &g.pkgs[i].deps {
            let is_via = g.pkgs[to].dir.is_none() && via.contains(&g.pkgs[to].name.as_str());
            if kind == Kind::Normal && !is_via && seen.insert(to) {
                queue.push_back(to);
            }
        }
    }
    let all: BTreeSet<usize> = reachable_normal(g, start).into_iter().collect();
    all.difference(&seen).copied().collect()
}

fn domain_rule(g: &Graph, i: usize, out: &mut BTreeSet<Violation>) {
    let p = &g.pkgs[i];
    for &(to, kind) in &p.deps {
        let dep = &g.pkgs[to];
        let ok = match kind {
            Kind::Normal => dep.dir.is_none() && DOMAIN_NORMAL.contains(&dep.name.as_str()),
            Kind::Dev => {
                dep.dir.as_deref() == Some(TESTKIT)
                    || (dep.dir.is_none() && DOMAIN_DEV.contains(&dep.name.as_str()))
            }
        };
        if !ok {
            out.insert(violation(Rule::DomainAllowlist, &p.name, &dep.name));
        }
    }
    transitive_rule(g, i, Rule::DomainAllowlist, false, out);
}

fn app_rule(g: &Graph, app: usize, out: &mut BTreeSet<Violation>) {
    let p = &g.pkgs[app];
    for &(to, _) in &p.deps {
        let dep = &g.pkgs[to];
        if dep.dir.as_deref().is_some_and(is_adapter) {
            out.insert(violation(Rule::AppNoAdapters, &p.name, &dep.name));
        }
    }
    for to in reachable_normal(g, app) {
        let dep = &g.pkgs[to];
        if dep.dir.as_deref().is_some_and(is_adapter) {
            out.insert(violation(Rule::AppNoAdapters, &p.name, &dep.name));
        }
    }
}

fn enclave_rule(g: &Graph, enclave: usize, out: &mut BTreeSet<Violation>) {
    let p = &g.pkgs[enclave];
    for &(to, kind) in &p.deps {
        let dep = &g.pkgs[to];
        let ok = match (kind, dep.dir.as_deref()) {
            (Kind::Normal, Some(d)) => ENCLAVE_WORKSPACE.contains(&d),
            (Kind::Normal, None) => ENCLAVE_EXTERNAL.contains(&dep.name.as_str()),
            (Kind::Dev, Some(d)) => d == TESTKIT || ENCLAVE_WORKSPACE.contains(&d),
            (Kind::Dev, None) => true,
        };
        if !ok {
            out.insert(violation(Rule::EnclaveIsolation, &p.name, &dep.name));
        }
    }
    // The hpke edge is exempt for its own dependency set only: it is not followed by the general walk and
    // is walked separately, accepting just `HPKE_OWN_DEPS` there.
    transitive_rule(g, enclave, Rule::EnclaveIsolation, true, out);
    for to in reachable_normal(g, enclave) {
        if g.pkgs[to].dir.is_none() && g.pkgs[to].name == HPKE {
            for sub in reachable_normal(g, to) {
                let dep = &g.pkgs[sub];
                if dep.dir.is_none()
                    && (NETWORKING.contains(&dep.name.as_str())
                        || (is_unapproved_crypto(&dep.name)
                            && !HPKE_OWN_DEPS.contains(&dep.name.as_str())))
                {
                    out.insert(violation(Rule::EnclaveIsolation, &p.name, &dep.name));
                }
            }
        }
    }
}

fn threshold_rule(g: &Graph, i: usize, out: &mut BTreeSet<Violation>) {
    let p = &g.pkgs[i];
    for &(to, kind) in &p.deps {
        let dep = &g.pkgs[to];
        if kind == Kind::Normal
            && !(dep.dir.is_none() && THRESHOLD_ALLOWED.contains(&dep.name.as_str()))
        {
            out.insert(violation(Rule::ThresholdMinimal, &p.name, &dep.name));
        }
    }
    transitive_rule(g, i, Rule::ThresholdMinimal, false, out);
}

// ---- source rules --------------------------------------------------------------------------------

const DOMAIN_SRC: &str = "crates/domain/src/";
const SHARED_MODULES: &[&str] = &["shared", "events"];
const HASH_TOKENS: &[&str] = &["HashMap", "HashSet", "hash_map", "hash_set"];

/// Checks domain sources: no HashMap/HashSet (NFR-02) and no context module using another (rules 1, 2).
/// Input is (workspace-relative path, file text); only files under `crates/domain/src/` are inspected.
pub fn check_sources(files: &[(&str, &str)]) -> Vec<Violation> {
    let mut out = BTreeSet::new();
    for (path, text) in files {
        let Some(rel) = path.strip_prefix(DOMAIN_SRC) else {
            continue;
        };
        let code = strip_line_comments(text);
        for tok in idents(&code) {
            if HASH_TOKENS.contains(&tok) {
                out.insert(violation(Rule::NoHashCollections, path, tok));
            }
        }
        if let Some(ctx) = context_of(rel) {
            for used in crate_path_heads(&code) {
                if used != ctx && !SHARED_MODULES.contains(&used.as_str()) && is_module_name(&used)
                {
                    out.insert(violation(Rule::ContextIsolation, path, &used));
                }
            }
        }
    }
    out.into_iter().collect()
}

/// Reads `crates/domain/src/**/*.rs` under `workspace_root` and runs [`check_sources`].
pub fn scan_domain(workspace_root: &Path) -> Result<Vec<Violation>, Error> {
    let src = workspace_root.join("crates/domain/src");
    let mut files = Vec::new();
    collect_rs(&src, &mut files)?;
    files.sort();
    let mut loaded = Vec::new();
    for f in files {
        let text =
            std::fs::read_to_string(&f).map_err(|e| Error::Io(format!("{}: {e}", f.display())))?;
        let rel = f
            .strip_prefix(workspace_root)
            .map_err(|e| Error::Io(e.to_string()))?
            .to_string_lossy()
            .replace('\\', "/");
        loaded.push((rel, text));
    }
    let refs: Vec<(&str, &str)> = loaded
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    Ok(check_sources(&refs))
}

fn collect_rs(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), Error> {
    let rd = std::fs::read_dir(dir).map_err(|e| Error::Io(format!("{}: {e}", dir.display())))?;
    for entry in rd {
        let path = entry.map_err(|e| Error::Io(e.to_string()))?.path();
        if path.is_dir() {
            collect_rs(&path, out)?;
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

/// The context module a file belongs to: first path component below `src/`, without `.rs`.
/// Crate-root files and the shared modules have none.
fn context_of(rel: &str) -> Option<String> {
    let (first, rest) = match rel.split_once('/') {
        Some((a, b)) => (a, Some(b)),
        None => (rel, None),
    };
    let name = if rest.is_none() {
        first.strip_suffix(".rs")?
    } else {
        first
    };
    if rest.is_none() && matches!(name, "lib" | "main") {
        return None;
    }
    if SHARED_MODULES.contains(&name) {
        return None;
    }
    Some(name.to_string())
}

fn is_module_name(s: &str) -> bool {
    s.chars().next().is_some_and(|c| c.is_ascii_lowercase())
}

fn strip_line_comments(text: &str) -> String {
    text.lines()
        .map(|l| l.split("//").next().unwrap_or(""))
        .collect::<Vec<_>>()
        .join("\n")
}

fn idents(code: &str) -> impl Iterator<Item = &str> {
    code.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|s| !s.is_empty())
}

/// First path segment after every `crate::`, including items inside `crate::{a::b, c}` groups.
fn crate_path_heads(code: &str) -> Vec<String> {
    let mut heads = Vec::new();
    let mut rest = code;
    while let Some(pos) = rest.find("crate::") {
        let before_ok = rest[..pos]
            .chars()
            .next_back()
            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'));
        rest = &rest[pos + "crate::".len()..];
        if !before_ok {
            continue;
        }
        if let Some(group) = rest.strip_prefix('{') {
            let end = matching_brace(group);
            for item in split_top_level(&group[..end]) {
                if let Some(h) = leading_ident(item.trim()) {
                    heads.push(h);
                }
            }
        } else if let Some(h) = leading_ident(rest) {
            heads.push(h);
        }
    }
    heads
}

/// Index of the `}` closing a group whose opening brace was already consumed.
fn matching_brace(s: &str) -> usize {
    let mut depth = 1usize;
    for (i, c) in s.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return i;
                }
            }
            _ => {}
        }
    }
    s.len()
}

fn split_top_level(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0;
    for (i, c) in s.char_indices() {
        match c {
            '{' => depth += 1,
            '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&s[start..]);
    parts
}

fn leading_ident(s: &str) -> Option<String> {
    let id: String = s
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if id.is_empty() {
        None
    } else {
        Some(id)
    }
}
