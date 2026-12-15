//! Shared helpers (no archtest dependency, so non-archtest tests compile on their own).
#![allow(dead_code)]

use std::path::{Path, PathBuf};

pub fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

/// Run a command in the workspace root; returns (exit_ok, stdout+stderr).
pub fn run(cmd: &str, args: &[&str]) -> (bool, String) {
    let out = std::process::Command::new(cmd)
        .args(args)
        .current_dir(workspace_root())
        .output()
        .unwrap_or_else(|e| panic!("cannot run {cmd}: {e}"));
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), s)
}

pub fn scratch_dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("factorcheck-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// llvm-cov JSON export (`cargo llvm-cov --json`, version 2.0.1 shape) for `(workspace-relative path,
/// covered lines, total lines)` entries; filenames are absolute under `root`, as llvm-cov writes them.
pub fn llvm_json(root: &str, files: &[(&str, u32, u32)]) -> String {
    let entries: Vec<String> = files
        .iter()
        .map(|(p, c, t)| {
            let pct = if *t == 0 { 0.0 } else { *c as f64 * 100.0 / *t as f64 };
            format!(
                "{{\"filename\":\"{root}/{p}\",\"summary\":{{\"lines\":{{\"count\":{t},\"covered\":{c},\"percent\":{pct}}},\"functions\":{{\"count\":1,\"covered\":1,\"percent\":100.0}},\"regions\":{{\"count\":{t},\"covered\":{c},\"notcovered\":{},\"percent\":{pct}}}}}}}",
                t - c
            )
        })
        .collect();
    format!(
        "{{\"data\":[{{\"files\":[{}],\"functions\":[],\"totals\":{{\"lines\":{{\"count\":0,\"covered\":0,\"percent\":0.0}}}}}}],\"type\":\"llvm.coverage.json.export\",\"version\":\"2.0.1\"}}",
        entries.join(",")
    )
}
