//! FR-REG-08, FR-REG-09: the operator obtains the RFC 9162 consistency proof from its own log copy and verifies
//! it before signing; a log that cannot prove consistency is never anchored, and a log that is only temporarily
//! unavailable is retried without a lasting refusal.

use crate::common::*;
use factorcheck_domain::shared::{
    ConsistencyProof, InclusionProof, Leaf, LeafIndex, MerkleRoot, ProgramId, TreeSize,
};
use factorcheck_ports::{PortError, TagLogStore};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

const HONEST: u8 = 0;
const BAD_PROOF: u8 = 1;
const DOWN: u8 = 2;

/// The log with a switch: honest, serving corrupted consistency proofs, or failing.
struct Faulty {
    inner: Arc<SwapLog>,
    mode: AtomicU8,
}

impl TagLogStore for Faulty {
    fn append(
        &self,
        p: &ProgramId,
        l: Leaf,
    ) -> Result<(LeafIndex, TreeSize, MerkleRoot), PortError> {
        self.inner.append(p, l)
    }
    fn inclusion(
        &self,
        p: &ProgramId,
        i: LeafIndex,
        s: TreeSize,
    ) -> Result<InclusionProof, PortError> {
        self.inner.inclusion(p, i, s)
    }
    fn consistency(
        &self,
        p: &ProgramId,
        o: TreeSize,
        n: TreeSize,
    ) -> Result<ConsistencyProof, PortError> {
        match self.mode.load(Ordering::SeqCst) {
            DOWN => Err(PortError::Unavailable),
            BAD_PROOF => {
                let mut proof = self.inner.consistency(p, o, n)?;
                if let Some(first) = proof.path.first_mut() {
                    *first = factorcheck_domain::shared::NodeHash::from_bytes([0xee; 32]);
                } else {
                    proof
                        .path
                        .push(factorcheck_domain::shared::NodeHash::from_bytes([0xee; 32]));
                }
                Ok(proof)
            }
            _ => self.inner.consistency(p, o, n),
        }
    }
    fn leaves(&self, p: &ProgramId, a: LeafIndex, b: LeafIndex) -> Result<Vec<Leaf>, PortError> {
        self.inner.leaves(p, a, b)
    }
    fn head(&self, p: &ProgramId) -> Result<(TreeSize, MerkleRoot), PortError> {
        self.inner.head(p)
    }
    fn root_at(&self, p: &ProgramId, s: TreeSize) -> Result<MerkleRoot, PortError> {
        self.inner.root_at(p, s)
    }
}

fn faulty_operator(size: u64, label: &str) -> (Arc<Faulty>, TestOperator) {
    let log = Arc::new(Faulty {
        inner: SwapLog::new(1, size),
        mode: AtomicU8::new(HONEST),
    });
    let signer = factorcheck_operator::AnchorSigner::open(
        CHAIN_ID,
        CONTRACT,
        factorcheck_operator::AnchorKey::from_hex(KEY_1).expect("key"),
        log.clone(),
        log.inner.chain(),
        &state_path(label),
    )
    .expect("signer");
    (log, plain().with_anchor_signer(signer))
}

#[test]
fn fr_reg_08_cosign_signs_only_when_the_consistency_proof_from_the_previous_anchor_verifies() {
    let (log, op) = faulty_operator(3, "proof-ok");
    let root3 = log.inner.root(3);
    assert_signed(
        &post(&op, &request(&program(), 1, 3, &root3, 1)),
        3,
        &root3,
        1,
    );
    // the anchor of nonce 1 reaches the chain (D-s5-l5c-1: nonce = chain latest + 1)
    log.inner.chain().publish_raw(1, 3, &root3, 1);
    log.inner.grow_to(1, 9);
    let root9 = log.inner.root(9);
    log.mode.store(BAD_PROOF, Ordering::SeqCst);
    assert_refused(&post(&op, &request(&program(), 1, 9, &root9, 2)));
    log.mode.store(HONEST, Ordering::SeqCst);
    assert_signed(
        &post(&op, &request(&program(), 1, 9, &root9, 2)),
        9,
        &root9,
        2,
    );
}

#[test]
fn fr_reg_08_cosign_a_log_that_cannot_serve_proofs_is_unavailable_and_recovers() {
    let (log, op) = faulty_operator(3, "proof-down");
    let root3 = log.inner.root(3);
    assert_signed(
        &post(&op, &request(&program(), 1, 3, &root3, 1)),
        3,
        &root3,
        1,
    );
    // the anchor of nonce 1 reaches the chain (D-s5-l5c-1: nonce = chain latest + 1)
    log.inner.chain().publish_raw(1, 3, &root3, 1);
    log.inner.grow_to(1, 5);
    let root5 = log.inner.root(5);
    log.mode.store(DOWN, Ordering::SeqCst);
    let r = post(&op, &request(&program(), 1, 5, &root5, 2));
    assert_eq!(r.status, 503, "{}", r.body);
    assert_eq!(json_of(&r)["error"]["code"], "port.unavailable");
    log.mode.store(HONEST, Ordering::SeqCst);
    assert_signed(
        &post(&op, &request(&program(), 1, 5, &root5, 2)),
        5,
        &root5,
        2,
    );
}
