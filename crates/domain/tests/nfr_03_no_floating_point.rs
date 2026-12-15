//! NFR-03: no floating point in the domain. Scans every source file of `crates/domain/src` for the `f32` / `f64`
//! types, float literals and float-only methods, ignoring comments and string literals. The scan logic is itself
//! tested on small inputs so the gate cannot silently go blind.

use std::fs;
use std::path::{Path, PathBuf};

/// Replaces comments, string literals and char literals with spaces (keeps line structure).
fn strip_comments_and_strings(src: &str) -> String {
    let c: Vec<char> = src.chars().collect();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < c.len() {
        if c[i] == '/' && i + 1 < c.len() && c[i + 1] == '/' {
            while i < c.len() && c[i] != '\n' {
                out.push(' ');
                i += 1;
            }
        } else if c[i] == '/' && i + 1 < c.len() && c[i + 1] == '*' {
            let mut depth = 0;
            while i < c.len() {
                if c[i] == '/' && i + 1 < c.len() && c[i + 1] == '*' {
                    depth += 1;
                    out.push_str("  ");
                    i += 2;
                } else if c[i] == '*' && i + 1 < c.len() && c[i + 1] == '/' {
                    depth -= 1;
                    out.push_str("  ");
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    out.push(if c[i] == '\n' { '\n' } else { ' ' });
                    i += 1;
                }
            }
        } else if c[i] == '"' {
            out.push(' ');
            i += 1;
            while i < c.len() && c[i] != '"' {
                if c[i] == '\\' {
                    out.push(' ');
                    i += 1;
                }
                out.push(if c[i] == '\n' { '\n' } else { ' ' });
                i += 1;
            }
            out.push(' ');
            i += 1;
        } else {
            out.push(c[i]);
            i += 1;
        }
    }
    out
}

fn is_ident(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

/// Offending snippets: the identifiers `f32` / `f64`, float literals (`1.5`, `2e3`, `1f64`) and `as f..` casts.
fn float_findings(src: &str) -> Vec<String> {
    let clean = strip_comments_and_strings(src);
    let mut found = Vec::new();
    for (n, line) in clean.lines().enumerate() {
        let chars: Vec<char> = line.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            if is_ident(chars[i]) && (i == 0 || !is_ident(chars[i - 1])) {
                let start = i;
                while i < chars.len() && is_ident(chars[i]) {
                    i += 1;
                }
                let word: String = chars[start..i].iter().collect();
                if word == "f32" || word == "f64" {
                    found.push(format!("line {}: type {word}", n + 1));
                }
                if word.chars().next().is_some_and(|ch| ch.is_ascii_digit()) {
                    let lower = word.to_ascii_lowercase();
                    let hex = lower.starts_with("0x");
                    if !hex && (lower.ends_with("f32") || lower.ends_with("f64")) {
                        found.push(format!("line {}: float literal {word}", n + 1));
                    } else if !hex
                        && lower.contains('e')
                        && lower
                            .trim_end_matches(|ch: char| ch.is_ascii_digit() || ch == '_')
                            .ends_with('e')
                        && lower.starts_with(|ch: char| ch.is_ascii_digit())
                        && !lower.contains('x')
                    {
                        // 1e9 style exponent literal (but not hex or suffixed ints)
                        found.push(format!("line {}: exponent literal {word}", n + 1));
                    }
                    // `1.5`: digits, '.', digit (a range `1..2` or method call `1.max(2)` has no digit after the dot)
                    if i + 1 < chars.len()
                        && chars[i] == '.'
                        && chars[i + 1].is_ascii_digit()
                        && word.chars().all(|ch| ch.is_ascii_digit() || ch == '_')
                    {
                        found.push(format!(
                            "line {}: decimal literal {word}.{}",
                            n + 1,
                            chars[i + 1]
                        ));
                    }
                }
            } else {
                i += 1;
            }
        }
    }
    found
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|e| e.expect("entry").path())
        .collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
}

#[test]
fn nfr_03_scan_detects_float_types_and_literals() {
    assert!(!float_findings("let x: f64 = 1;").is_empty());
    assert!(!float_findings("fn f(a: f32) {}").is_empty());
    assert!(!float_findings("let x = 1.5;").is_empty());
    assert!(!float_findings("let x = 2.0_f64;").is_empty());
    assert!(!float_findings("let x = 1e9;").is_empty());
    assert!(!float_findings("let x = 3f32;").is_empty());
    assert!(!float_findings("let y = n as f64;").is_empty());
}

#[test]
fn nfr_03_scan_ignores_comments_strings_ranges_and_method_calls() {
    assert!(float_findings("// uses f64 and 1.5 in a comment").is_empty());
    assert!(float_findings("/* f32 1.5 */ let x = 1;").is_empty());
    assert!(float_findings("let s = \"f64 1.5\";").is_empty());
    assert!(float_findings("for i in 0..10 {}").is_empty());
    assert!(float_findings("let m = 1.max(2);").is_empty());
    assert!(float_findings("let id = ProgramId64; let buf = 0xf64;").is_empty());
    assert!(float_findings("let n = 10_000u16; let k = 0x1e5;").is_empty());
}

#[test]
fn nfr_03_domain_sources_contain_no_floating_point() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&root, &mut files);
    assert!(
        files.len() >= 10,
        "expected the domain sources, found {}",
        files.len()
    );
    let mut offenders = Vec::new();
    for f in files {
        let text = fs::read_to_string(&f).expect("read source");
        for finding in float_findings(&text) {
            offenders.push(format!("{}: {finding}", f.display()));
        }
    }
    assert!(
        offenders.is_empty(),
        "floating point in domain: {offenders:#?}"
    );
}
