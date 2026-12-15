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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fr_scn_04_seeded_rng_words_are_the_big_endian_stream_prefix() {
        let mut reference = SeededRng::new("scn-a", "label");
        let mut bytes = [0u8; 12];
        reference.fill_bytes(&mut bytes);
        let mut rng = SeededRng::new("scn-a", "label");
        assert_eq!(
            rng.next_u32(),
            u32::from_be_bytes(bytes[..4].try_into().unwrap())
        );
        assert_eq!(
            rng.next_u64(),
            u64::from_be_bytes(bytes[4..12].try_into().unwrap())
        );
    }

    #[test]
    fn fr_scn_04_seeded_rng_streams_are_keyed_by_scenario_and_label() {
        let mut a = SeededRng::new("scn-a", "x");
        let mut same = SeededRng::new("scn-a", "x");
        let mut other_label = SeededRng::new("scn-a", "y");
        let mut other_scenario = SeededRng::new("scn-b", "x");
        let first = a.bytes32();
        assert_eq!(first, same.bytes32());
        assert_ne!(first, other_label.bytes32());
        assert_ne!(first, other_scenario.bytes32());
        assert_ne!(first, a.bytes32(), "the stream advances past one block");
    }

    #[test]
    fn fr_scn_04_seeded_rng_try_fill_matches_fill() {
        let mut a = SeededRng::new("scn-a", "t");
        let mut b = SeededRng::new("scn-a", "t");
        let mut filled = [0u8; 40];
        let mut tried = [0u8; 40];
        a.fill_bytes(&mut filled);
        b.try_fill_bytes(&mut tried).expect("infallible");
        assert_eq!(filled, tried);
    }

    #[test]
    fn fr_scn_04_harness_clock_is_moved_only_by_set() {
        let clock = HarnessClock::new(1_000);
        let clone = clock.clone();
        assert_eq!(clock.now().millis(), 1_000);
        clone.set(Instant::from_millis(86_400_000));
        assert_eq!(clock.instant().millis(), 86_400_000);
        assert_eq!(Clock::now(&clock).millis(), 86_400_000);
    }

    #[test]
    fn fr_scn_04_derive_is_domain_separated_by_kind() {
        let a: [u8; 16] = derive("kind-a", &[b"x"]);
        let b: [u8; 16] = derive("kind-b", &[b"x"]);
        let again: [u8; 16] = derive("kind-a", &[b"x"]);
        assert_eq!(a, again);
        assert_ne!(a, b);
    }
}
