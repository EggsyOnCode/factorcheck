//! Fake `cargo metadata` builder for archtest negative self-tests. Test code only.
//!
//! `Ws` builds a fake `cargo metadata --format-version 1` document so the
//! negative self-tests exercise the same parser as the real workspace load.
#![allow(dead_code)]

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Normal,
    Dev,
}

pub fn n(name: &str) -> (String, Kind) {
    (name.to_string(), Kind::Normal)
}
pub fn dev(name: &str) -> (String, Kind) {
    (name.to_string(), Kind::Dev)
}

struct P {
    name: String,
    dir: Option<String>, // None = external (registry) package
    deps: Vec<(String, Kind)>,
}

#[derive(Default)]
pub struct Ws {
    pkgs: Vec<P>,
}

type Entry = (String, Option<String>, Vec<(String, Kind)>);

pub const ROOT: &str = "/fake/ws";

impl Ws {
    pub fn new() -> Self {
        Self::default()
    }
    /// A workspace member at a workspace-relative directory.
    pub fn member(mut self, name: &str, dir: &str, deps: Vec<(String, Kind)>) -> Self {
        self.pkgs.push(P {
            name: name.into(),
            dir: Some(dir.into()),
            deps,
        });
        self
    }
    /// An external (registry) package with its own dependencies, for transitive checks.
    pub fn ext(mut self, name: &str, deps: Vec<(String, Kind)>) -> Self {
        self.pkgs.push(P {
            name: name.into(),
            dir: None,
            deps,
        });
        self
    }

    fn id(&self, name: &str) -> String {
        match self.pkgs.iter().find(|p| p.name == name) {
            Some(P { dir: Some(d), .. }) => format!("{name} 0.1.0 (path+file://{ROOT}/{d})"),
            _ => format!("{name} 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)"),
        }
    }

    pub fn json(&self) -> String {
        // every dependency name that is not declared as a package becomes an external leaf
        let mut all: Vec<Entry> = self
            .pkgs
            .iter()
            .map(|p| (p.name.clone(), p.dir.clone(), p.deps.clone()))
            .collect();
        for p in &self.pkgs {
            for (d, _) in &p.deps {
                if !all.iter().any(|(nm, _, _)| nm == d) {
                    all.push((d.clone(), None, vec![]));
                }
            }
        }
        let kind = |k: Kind| match k {
            Kind::Normal => "null",
            Kind::Dev => "\"dev\"",
        };
        let mut packages = vec![];
        let mut nodes = vec![];
        let mut members = vec![];
        for (name, dir, deps) in &all {
            let id = self.id(name);
            let (source, manifest) = match dir {
                Some(d) => ("null".to_string(), format!("{ROOT}/{d}/Cargo.toml")),
                None => (
                    "\"registry+https://github.com/rust-lang/crates.io-index\"".to_string(),
                    format!("/home/u/.cargo/registry/src/x/{name}-1.0.0/Cargo.toml"),
                ),
            };
            if dir.is_some() {
                members.push(format!("\"{id}\""));
            }
            let decl: Vec<String> = deps
                .iter()
                .map(|(d, k)| {
                    format!(
                        "{{\"name\":\"{d}\",\"source\":null,\"req\":\"*\",\"kind\":{},\"optional\":false,\"uses_default_features\":true,\"features\":[],\"target\":null,\"rename\":null,\"registry\":null}}",
                        kind(*k)
                    )
                })
                .collect();
            packages.push(format!(
                "{{\"name\":\"{name}\",\"version\":\"0.1.0\",\"id\":\"{id}\",\"source\":{source},\"manifest_path\":\"{manifest}\",\"dependencies\":[{}],\"targets\":[],\"features\":{{}},\"edition\":\"2021\"}}",
                decl.join(",")
            ));
            let rdeps: Vec<String> = deps
                .iter()
                .map(|(d, k)| {
                    format!(
                        "{{\"name\":\"{}\",\"pkg\":\"{}\",\"dep_kinds\":[{{\"kind\":{},\"target\":null}}]}}",
                        d.replace('-', "_"),
                        self.id(d),
                        kind(*k)
                    )
                })
                .collect();
            let ids: Vec<String> = deps
                .iter()
                .map(|(d, _)| format!("\"{}\"", self.id(d)))
                .collect();
            nodes.push(format!(
                "{{\"id\":\"{id}\",\"dependencies\":[{}],\"deps\":[{}],\"features\":[]}}",
                ids.join(","),
                rdeps.join(",")
            ));
        }
        format!(
            "{{\"packages\":[{}],\"workspace_members\":[{}],\"workspace_default_members\":[{}],\"resolve\":{{\"nodes\":[{}],\"root\":null}},\"target_directory\":\"{ROOT}/target\",\"version\":1,\"workspace_root\":\"{ROOT}\",\"metadata\":null}}",
            packages.join(","),
            members.join(","),
            members.join(","),
            nodes.join(",")
        )
    }

    pub fn graph(&self) -> archtest::Graph {
        archtest::Graph::from_metadata_json(&self.json()).expect("fixture metadata must parse")
    }
}

/// A healthy miniature workspace that obeys every rule; negative tests add one violation to it.
pub fn healthy() -> Ws {
    Ws::new()
        .member(
            "factorcheck-domain",
            "crates/domain",
            vec![n("sha2"), n("thiserror"), dev("proptest")],
        )
        .member(
            "factorcheck-ports",
            "crates/ports",
            vec![n("factorcheck-domain")],
        )
        .member("factorcheck-config", "crates/config", vec![n("serde")])
        .member(
            "factorcheck-app",
            "crates/app",
            vec![
                n("factorcheck-domain"),
                n("factorcheck-ports"),
                n("factorcheck-config"),
                dev("factorcheck-testkit"),
            ],
        )
        .member(
            "factorcheck-clock",
            "crates/adapters/clock",
            vec![n("factorcheck-ports"), n("factorcheck-domain")],
        )
        .member(
            "factorcheck-memstore",
            "crates/adapters/memstore",
            vec![n("factorcheck-app"), n("factorcheck-ports")],
        )
        .member(
            "factorcheck-voprf-threshold",
            "crates/voprf-threshold",
            vec![n("voprf"), n("curve25519-dalek"), n("sha2")],
        )
        .member(
            "factorcheck-enclave",
            "crates/enclave",
            vec![
                n("factorcheck-domain"),
                n("factorcheck-voprf-threshold"),
                n("tokio-vsock"),
                n("sha2"),
            ],
        )
        .member(
            "factorcheck-testkit",
            "crates/testkit",
            vec![
                n("factorcheck-domain"),
                n("factorcheck-ports"),
                n("factorcheck-memstore"),
            ],
        )
        .member(
            "factorcheck-operator",
            "services/operator",
            vec![n("factorcheck-voprf-threshold"), n("ed25519-dalek")],
        )
        .member(
            "factorcheck",
            "bin/factorcheck",
            vec![
                n("factorcheck-app"),
                n("factorcheck-clock"),
                n("factorcheck-config"),
            ],
        )
}

impl Ws {
    /// The builder appends; drop every earlier declaration of `name`, keeping the last one.
    pub fn without_earlier(mut self, name: &str) -> Ws {
        if let Some(last) = self.pkgs.iter().rposition(|p| p.name == name) {
            let mut i = 0;
            self.pkgs.retain(|p| {
                let keep = p.name != name || i == last;
                i += 1;
                keep
            });
        }
        self
    }
}
