//! `scripts/certs.sh` and the Makefile `certs` target (D-15; the stub that exited 1 is replaced).

use std::path::PathBuf;
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn run_script(dir: &std::path::Path, bin: &str) -> std::process::Output {
    Command::new("bash")
        .arg(root().join("scripts/certs.sh"))
        .env("GEN_CERTS_BIN", bin)
        .env("CERTS_DIR", dir)
        .current_dir(root())
        .output()
        .expect("run scripts/certs.sh")
}

#[test]
fn support_certs_script_uses_gen_certs_bin_and_certs_dir_and_is_repeatable() {
    let dir =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("script-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for _ in 0..2 {
        let out = run_script(&dir, env!("CARGO_BIN_EXE_gen-certs"));
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        for f in ["ca.pem", "server.pem", "server.key"] {
            assert!(dir.join(f).is_file(), "{f}");
        }
    }
}

#[test]
fn support_certs_script_fails_loudly_when_the_generator_fails_or_is_missing() {
    assert!(
        root().join("scripts/certs.sh").is_file(),
        "scripts/certs.sh must exist"
    );
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("script-bad-{}", std::process::id()));
    assert!(!run_script(&dir, "/nonexistent/gen-certs").status.success());
    assert!(!run_script(&dir, "false").status.success());
}

#[test]
fn support_certs_script_edits_no_etc_hosts() {
    let text =
        std::fs::read_to_string(root().join("scripts/certs.sh")).expect("scripts/certs.sh exists");
    assert!(text.starts_with("#!"), "shebang");
    for line in text.lines().filter(|l| !l.trim_start().starts_with('#')) {
        assert!(!line.contains("/etc/hosts"), "{line}");
    }
}

#[test]
fn support_certs_default_output_directory_is_git_ignored() {
    for f in ["target/certs/ca.pem", "target/certs/server.key"] {
        let ok = Command::new("git")
            .args(["check-ignore", "-q", f])
            .current_dir(root())
            .status()
            .expect("git");
        assert!(ok.success(), "{f} must be git-ignored");
    }
}

#[test]
fn support_certs_make_certs_target_runs_the_script_instead_of_failing_by_design() {
    let out = Command::new("make")
        .args(["-n", "certs"])
        .current_dir(root())
        .output()
        .expect("make -n certs");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("scripts/certs.sh"), "{text}");
    assert!(!text.contains("not implemented"), "{text}");
}
