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

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(seed: &[u8; 32], label: &str, n: usize) -> Vec<u8> {
        let mut out = vec![0u8; n];
        SeededRng::new(seed, label).fill_bytes(&mut out);
        out
    }

    #[test]
    fn fr_api_01_node_rng_equal_seed_and_label_give_equal_streams() {
        let seed = [7u8; 32];
        assert_eq!(bytes(&seed, "a", 200), bytes(&seed, "a", 200));
    }

    #[test]
    fn fr_api_01_node_rng_the_label_and_the_seed_each_separate_streams() {
        let seed = [7u8; 32];
        assert_ne!(bytes(&seed, "a", 32), bytes(&seed, "b", 32));
        assert_ne!(bytes(&seed, "a", 32), bytes(&[8u8; 32], "a", 32));
        // The label is length-prefixed: moving a byte between label and seed cannot collide.
        assert_ne!(derive(&seed, "ab"), derive(&seed, "a"));
        assert_ne!(derive(&seed, "a"), derive(&seed, "b"));
    }

    #[test]
    fn fr_api_01_node_rng_derive_is_pinned_so_a_seed_keeps_its_keys_across_releases() {
        // SHA-256(domain || be64(len(label)) || label || seed): recomputed here independently of `derive`.
        let seed = [1u8; 32];
        let mut input = b"factorcheck/node/derive/v1".to_vec();
        input.extend_from_slice(&7u64.to_be_bytes());
        input.extend_from_slice(b"enclave");
        input.extend_from_slice(&seed);
        let expected: [u8; 32] = Sha256::digest(&input).into();
        assert_eq!(derive(&seed, "enclave"), expected);
    }

    #[test]
    fn fr_api_01_node_rng_the_stream_is_the_counter_mode_blocks_in_order() {
        // Block i is SHA-256(key || be64(i)); a read across the 32-byte block boundary continues the stream.
        let seed = [3u8; 32];
        let key = derive(&seed, "blocks");
        let mut expected = Vec::new();
        for counter in 0u64..3 {
            let mut hasher = Sha256::new();
            hasher.update(key);
            hasher.update(counter.to_be_bytes());
            expected.extend_from_slice(&hasher.finalize());
        }
        assert_eq!(bytes(&seed, "blocks", 96), expected);
        assert_eq!(bytes(&seed, "blocks", 33), expected[..33].to_vec());
    }

    #[test]
    fn fr_api_01_node_rng_chunked_reads_equal_one_read() {
        let seed = [9u8; 32];
        let whole = bytes(&seed, "chunks", 100);
        let mut rng = SeededRng::new(&seed, "chunks");
        let mut pieces = Vec::new();
        for size in [1usize, 5, 26, 32, 7, 29] {
            let mut part = vec![0u8; size];
            rng.fill_bytes(&mut part);
            pieces.extend_from_slice(&part);
        }
        assert_eq!(pieces, whole);
    }

    #[test]
    fn fr_api_01_node_rng_integer_draws_are_big_endian_reads_of_the_stream() {
        let seed = [5u8; 32];
        let stream = bytes(&seed, "ints", 12);
        let mut rng = SeededRng::new(&seed, "ints");
        assert_eq!(
            rng.next_u32(),
            u32::from_be_bytes(stream[..4].try_into().expect("4"))
        );
        assert_eq!(
            rng.next_u64(),
            u64::from_be_bytes(stream[4..12].try_into().expect("8"))
        );
    }

    #[test]
    fn fr_api_01_node_rng_try_fill_bytes_never_fails_and_matches_fill_bytes() {
        let seed = [4u8; 32];
        let mut a = SeededRng::new(&seed, "try");
        let mut out = [0u8; 70];
        a.try_fill_bytes(&mut out).expect("infallible");
        assert_eq!(out.to_vec(), bytes(&seed, "try", 70));
        // An empty read changes nothing.
        let mut empty: [u8; 0] = [];
        a.try_fill_bytes(&mut empty).expect("empty");
        let mut next = [0u8; 4];
        a.fill_bytes(&mut next);
        assert_eq!(next.to_vec(), bytes(&seed, "try", 74)[70..].to_vec());
    }
}
