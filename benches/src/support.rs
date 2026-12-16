//! Small shared pieces of the benchmarks: the wall clock, a seeded random source, id derivation and sampling.

use crate::{percentile, BenchError, Measurement};
use factorcheck_domain::shared::{Instant, ID_DERIVATION_DOMAIN};
use factorcheck_ports::Clock;
use rand_core::{CryptoRng, Error, RngCore};
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) fn setup(what: &str, detail: impl std::fmt::Debug) -> BenchError {
    BenchError::Setup(format!("{what}: {detail:?}"))
}

pub(crate) fn nanos(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX).max(1)
}

pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// `SHA-256("factorcheck/id/v1" || kind || 0x00 || inputs)` truncated to `N` bytes (D-49.2).
pub(crate) fn derive<const N: usize>(kind: &str, inputs: &[&[u8]]) -> [u8; N] {
    let mut hasher = Sha256::new();
    hasher.update(ID_DERIVATION_DOMAIN.as_bytes());
    hasher.update(kind.as_bytes());
    hasher.update([0u8]);
    for part in inputs {
        hasher.update(part);
    }
    let digest = hasher.finalize();
    let mut out = [0u8; N];
    out.copy_from_slice(&digest[..N]);
    out
}

/// The system clock as the application's only time source for a benchmark world.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct WallClock;

impl Clock for WallClock {
    fn now(&self) -> Instant {
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
        Instant::from_millis(millis)
    }
}

/// Seeded randomness: a SHA-256 counter-mode stream (NFR-02). Benchmarks are repeatable in what they compute.
pub(crate) struct BenchRng {
    key: [u8; 32],
    counter: u64,
    block: [u8; 32],
    used: usize,
}

impl BenchRng {
    pub(crate) fn new(label: &str, seed: u64) -> BenchRng {
        BenchRng {
            key: sha256(format!("factorcheck/bench/seed/v1/{label}/{seed}").as_bytes()),
            counter: 0,
            block: [0u8; 32],
            used: 32,
        }
    }

    fn refill(&mut self) {
        let mut hasher = Sha256::new();
        hasher.update(self.key);
        hasher.update(self.counter.to_be_bytes());
        self.block = hasher.finalize().into();
        self.counter += 1;
        self.used = 0;
    }

    pub(crate) fn bytes32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        self.fill_bytes(&mut out);
        out
    }
}

impl RngCore for BenchRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for byte in dest {
            if self.used == 32 {
                self.refill();
            }
            *byte = self.block[self.used];
            self.used += 1;
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for BenchRng {}

/// p99 of `samples` as a measurement, plus the usual spread numbers in the breakdown.
pub(crate) fn p99_measurement(
    name: &str,
    samples: &[u64],
    scale: String,
    includes: String,
    excludes: String,
    mut breakdown: Vec<(String, u64)>,
) -> Result<Measurement, BenchError> {
    let p99 = percentile(samples, 99).ok_or_else(|| setup("no samples", name))?;
    let mut spread = vec![
        (
            "p50_nanos".to_string(),
            percentile(samples, 50).unwrap_or(0),
        ),
        (
            "max_nanos".to_string(),
            percentile(samples, 100).unwrap_or(0),
        ),
    ];
    spread.append(&mut breakdown);
    Ok(Measurement {
        name: name.to_string(),
        metric: "p99".to_string(),
        measured_nanos: p99,
        budget_nanos: crate::budget_nanos(name).ok_or_else(|| setup("unknown suite", name))?,
        samples: samples.len(),
        scale,
        includes,
        excludes,
        breakdown: spread,
    })
}
