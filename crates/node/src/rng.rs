//! The seeded random source of the node (NFR-02): a SHA-256 counter-mode generator. Every random choice the
//! node makes (blinding, operator nonces, enclave and HPKE keys) comes from one injected seed, separated by a
//! label, so equal seeds give equal observable output.

use rand_core::{CryptoRng, Error, RngCore};
use sha2::{Digest, Sha256};

/// 32 bytes derived from the seed for one purpose: `SHA-256(domain || label || seed)`.
pub(crate) fn derive(seed: &[u8; 32], label: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"factorcheck/node/derive/v1");
    hasher.update((label.len() as u64).to_be_bytes());
    hasher.update(label.as_bytes());
    hasher.update(seed);
    hasher.finalize().into()
}

/// A deterministic byte stream keyed by (seed, label).
pub(crate) struct SeededRng {
    key: [u8; 32],
    counter: u64,
    block: [u8; 32],
    used: usize,
}

impl SeededRng {
    pub(crate) fn new(seed: &[u8; 32], label: &str) -> SeededRng {
        SeededRng {
            key: derive(seed, label),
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
            if self.used == self.block.len() {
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
