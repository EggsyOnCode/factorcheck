//! Small support pieces of the replay world: the injected clock, the seeded randomness and a silent log sink.
//! Everything else in the world is a real component (D-s4-l4wire-1).

use factorcheck_app::{LogRecord, LogSink};
use factorcheck_domain::shared::{Instant, ID_DERIVATION_DOMAIN};
use factorcheck_ports::Clock;
use rand_core::{CryptoRng, Error, RngCore};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;

pub(crate) fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// `SHA-256("factorcheck/id/v1" || kind || 0x00 || inputs)` truncated to `N` bytes (D-49.2), the derivation the
/// application uses for identifiers.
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

/// Seeded randomness (NFR-02): a SHA-256 counter-mode stream keyed by the scenario id and a label. Blinding,
/// nonces, key shares and HPKE randomness of the replay all come from streams like this one.
pub(crate) struct SeededRng {
    key: [u8; 32],
    counter: u64,
    block: [u8; 32],
    used: usize,
}

impl SeededRng {
    pub(crate) fn new(scenario: &str, label: &str) -> SeededRng {
        let key = sha256(format!("factorcheck/harness/seed/v2/{scenario}/{label}").as_bytes());
        SeededRng {
            key,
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

impl RngCore for SeededRng {
    fn next_u32(&mut self) -> u32 {
        let mut bytes = [0u8; 4];
        self.fill_bytes(&mut bytes);
        u32::from_be_bytes(bytes)
    }

    fn next_u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        self.fill_bytes(&mut bytes);
        u64::from_be_bytes(bytes)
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

impl CryptoRng for SeededRng {}

/// The only source of `now` (D-33): moved by the replay from each timeline `at`.
#[derive(Debug, Clone)]
pub(crate) struct HarnessClock(Arc<AtomicI64>);

impl HarnessClock {
    pub(crate) fn new(start_millis: i64) -> HarnessClock {
        HarnessClock(Arc::new(AtomicI64::new(start_millis)))
    }
    pub(crate) fn set(&self, instant: Instant) {
        self.0.store(instant.millis(), Ordering::SeqCst);
    }
    pub(crate) fn instant(&self) -> Instant {
        Instant::from_millis(self.0.load(Ordering::SeqCst))
    }
}

impl Clock for HarnessClock {
    fn now(&self) -> Instant {
        self.instant()
    }
}

/// Logs are not part of a scenario report.
pub(crate) struct NullLogs;

impl LogSink for NullLogs {
    fn log(&self, _record: LogRecord) {}
}
