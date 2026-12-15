//! Independent reference for RFC 9162 section 2.1 (tree hash, inclusion path, consistency proof) over leaf
//! hashes, written from the RFC text. It is validated against `merkle_rfc9162.json` before any test uses it
//! as an oracle. Shared by L2b test files through `#[path]`; every item is used by each including file.

use sha2::{Digest, Sha256};

pub type Hash = [u8; 32];

pub fn leaf_hash(leaf_bytes: &[u8]) -> Hash {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(leaf_bytes);
    h.finalize().into()
}

fn node(left: &Hash, right: &Hash) -> Hash {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// Largest power of two strictly less than `n` (n >= 2).
fn split(n: usize) -> usize {
    let mut k = 1;
    while k * 2 < n {
        k *= 2;
    }
    k
}

/// MTH (RFC 9162 2.1.1).
pub fn mth(hashes: &[Hash]) -> Hash {
    match hashes.len() {
        0 => Sha256::digest([]).into(),
        1 => hashes[0],
        n => {
            let k = split(n);
            node(&mth(&hashes[..k]), &mth(&hashes[k..]))
        }
    }
}

/// PATH(m, D[n]) (RFC 9162 2.1.3.1), leaf to root order.
pub fn inclusion_path(m: usize, hashes: &[Hash]) -> Vec<Hash> {
    let n = hashes.len();
    if n <= 1 {
        return Vec::new();
    }
    let k = split(n);
    if m < k {
        let mut path = inclusion_path(m, &hashes[..k]);
        path.push(mth(&hashes[k..]));
        path
    } else {
        let mut path = inclusion_path(m - k, &hashes[k..]);
        path.push(mth(&hashes[..k]));
        path
    }
}

fn subproof(m: usize, hashes: &[Hash], complete: bool) -> Vec<Hash> {
    let n = hashes.len();
    if m == n {
        return if complete {
            Vec::new()
        } else {
            vec![mth(hashes)]
        };
    }
    let k = split(n);
    if m <= k {
        let mut proof = subproof(m, &hashes[..k], complete);
        proof.push(mth(&hashes[k..]));
        proof
    } else {
        let mut proof = subproof(m - k, &hashes[k..], false);
        proof.push(mth(&hashes[..k]));
        proof
    }
}

/// PROOF(m, D[n]) (RFC 9162 2.1.4.1); requires 0 < m <= n.
pub fn consistency_proof(m: usize, hashes: &[Hash]) -> Vec<Hash> {
    subproof(m, hashes, true)
}
