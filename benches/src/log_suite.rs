//! NFR-11: log append at 10^6 leaves, on the real tag log (the application's registration path: the domain
//! `TagLog` duplicate check, the `TagLogStore` append and the domain's record of the appended leaf).

use crate::support::{nanos, p99_measurement, setup, sha256};
use crate::{BenchError, Measurement, RunConfig};
use factorcheck_domain::registry::TagLog;
use factorcheck_domain::shared::{
    Ed25519Signature, Instant, KeyEpoch, Leaf, ProgramId, Tag, TreeSize,
};
use factorcheck_ports::TagLogStore;
use factorcheck_taglog::{FileTagLog, MemTagLog};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

fn leaf(n: u64) -> Leaf {
    let tag = sha256(&[b"bench-tag".as_slice(), &n.to_be_bytes()].concat());
    let half = sha256(&[b"bench-sig".as_slice(), &n.to_be_bytes()].concat());
    let mut signature = [0u8; 64];
    signature[..32].copy_from_slice(&half);
    signature[32..].copy_from_slice(&sha256(&half));
    Leaf::register(
        Tag::new(tag, KeyEpoch::new(1)),
        Ed25519Signature::from_bytes(signature),
    )
}

/// One registration's log work: the domain duplicate check, the store append, the domain record.
fn append(
    domain: &mut TagLog,
    store: &MemTagLog,
    program: &ProgramId,
    leaf: Leaf,
) -> Result<(), BenchError> {
    let now = Instant::from_millis(0);
    domain
        .check_append(&leaf)
        .map_err(|e| setup("duplicate check", e))?;
    let (index, size, root) = store
        .append(program, leaf.clone())
        .map_err(|e| setup("append", e))?;
    domain
        .record_appended(&leaf, index, size, root, None, now)
        .map_err(|e| setup("record", e))?;
    Ok(())
}

/// A scratch directory removed when dropped.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// p99 of appends to the durable file-backed log (one `sync_data` per append), prefilled by writing the leaf
/// file directly and opening it, so the prefill does not cost 10^6 syncs.
fn file_log_p99(config: &RunConfig, program: &ProgramId) -> Result<u64, BenchError> {
    static RUNS: AtomicU64 = AtomicU64::new(0);
    let dir = Scratch(std::env::temp_dir().join(format!(
        "factorcheck-bench-log-{}-{}",
        std::process::id(),
        RUNS.fetch_add(1, Ordering::Relaxed)
    )));
    std::fs::create_dir_all(&dir.0).map_err(|e| setup("scratch directory", e.kind()))?;
    let path = dir.0.join(format!("{}.log", program.to_hex()));
    let mut file = std::io::BufWriter::new(
        std::fs::File::create(&path).map_err(|e| setup("leaf file", e.kind()))?,
    );
    for n in 0..config.log_prefill_leaves {
        file.write_all(&leaf(n).to_wire_bytes())
            .map_err(|e| setup("leaf file", e.kind()))?;
    }
    file.flush().map_err(|e| setup("leaf file", e.kind()))?;
    drop(file);
    let store = FileTagLog::open(&dir.0).map_err(|e| setup("open file log", e))?;
    let samples = (config.log_samples / 10).max(20);
    let mut timings = Vec::with_capacity(samples);
    for n in 0..samples as u64 {
        let next = leaf(config.log_prefill_leaves + n);
        let started = std::time::Instant::now();
        store
            .append(program, next)
            .map_err(|e| setup("file append", e))?;
        timings.push(nanos(started.elapsed()));
    }
    crate::percentile(&timings, 99).ok_or_else(|| setup("no samples", "file log"))
}

pub(crate) fn run(config: &RunConfig) -> Result<Measurement, BenchError> {
    let program = ProgramId::from_bytes([0x42; 32]);
    let store = MemTagLog::new();
    let mut domain = TagLog::new(program);
    for n in 0..config.log_prefill_leaves {
        append(&mut domain, &store, &program, leaf(n))?;
    }
    let (before, _) = store.head(&program).map_err(|e| setup("head", e))?;
    let mut samples = Vec::with_capacity(config.log_samples);
    for n in 0..config.log_samples as u64 {
        let next = leaf(config.log_prefill_leaves + n);
        let started = std::time::Instant::now();
        append(&mut domain, &store, &program, next)?;
        samples.push(nanos(started.elapsed()));
    }
    let (after, _) = store.head(&program).map_err(|e| setup("head", e))?;
    let size = |s: TreeSize| s.get();
    let file_p99 = file_log_p99(config, &program)?;
    p99_measurement(
        "log_append",
        &samples,
        format!(
            "{} run: log prefilled to {} leaves, then {} timed appends",
            config.label, config.log_prefill_leaves, config.log_samples
        ),
        "one registration's log work on the real in-memory tag log: the domain duplicate check of the \
         tag, the append of the leaf with its RFC 9162 subtree hashes and the new root, and the domain's \
         record of the appended leaf"
            .to_string(),
        "file persistence (the headline is the in-memory log the node composes; the p99 of the durable \
         file-backed log, one sync per append, is reported next to it as file_log_append_p99_nanos), the \
         leaf signature check, anchoring, inclusion proofs and everything outside the log"
            .to_string(),
        vec![
            ("leaves_before_timing".to_string(), size(before)),
            ("leaves_after_timing".to_string(), size(after)),
            ("file_log_append_p99_nanos".to_string(), file_p99),
        ],
    )
}
