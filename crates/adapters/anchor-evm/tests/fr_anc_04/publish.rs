//! FR-ANC-04: `publish` and `latest` work against a real chain; `latest` returns exactly a `SignedAnchor`.

use super::common::*;
use factorcheck_domain::shared::ProgramId;
use factorcheck_ports::Anchor;

const OPS: [&str; 3] = OPERATOR_KEYS;

#[test]
fn fr_anc_04_publish_returns_mined_successful_transaction() {
    let anvil = Anvil::start();
    let c = anvil.deploy();
    let adapter = connect(&anvil, c);
    let a = anchor((31337, &c), 1, 1, 10, 0xaa, 1, &[OPS[0], OPS[2]]);
    let tx = adapter.publish(&a).expect("publish");
    assert!(
        tx.0.len() == 66
            && tx.0.starts_with("0x")
            && tx.0[2..]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "TxRef is 0x plus 64 lowercase hex digits: {}",
        tx.0
    );
    let r = anvil.receipt(&tx.0);
    assert!(
        !r.is_null(),
        "publish returns only after the transaction is mined"
    );
    assert_eq!(r["status"], "0x1");
    assert_eq!(anvil.published_logs(&c).len(), 1);
    assert_eq!(anvil.next_nonce(&c, 1), 2);
}

#[test]
fn fr_anc_04_latest_is_none_before_first_anchor() {
    let anvil = Anvil::start();
    let c = anvil.deploy();
    let adapter = connect(&anvil, c);
    assert_eq!(
        adapter
            .latest(&ProgramId::from_bytes([1; 32]))
            .expect("latest"),
        None
    );
}

#[test]
fn fr_anc_04_latest_returns_exactly_the_published_signed_anchor() {
    let anvil = Anvil::start();
    let c = anvil.deploy();
    let adapter = connect(&anvil, c);
    let a = anchor((31337, &c), 1, 3, 10, 0xaa, 1, &[OPS[1], OPS[0]]);
    adapter.publish(&a).expect("publish");
    let got = adapter
        .latest(&a.program_id)
        .expect("latest")
        .expect("some");
    assert_eq!(
        got, a,
        "program, epoch, size, root, nonce and both signatures in ascending signer order"
    );
    assert_eq!(got.signatures.len(), 2);
    assert!(got.signatures[0].signer < got.signatures[1].signer);
}

#[test]
fn fr_anc_04_latest_follows_the_newest_anchor_and_keeps_three_signatures() {
    let anvil = Anvil::start();
    let c = anvil.deploy();
    let adapter = connect(&anvil, c);
    let a1 = anchor((31337, &c), 1, 1, 10, 0x01, 1, &[OPS[0], OPS[1]]);
    let a2 = anchor((31337, &c), 1, 1, 25, 0x02, 2, &OPS);
    adapter.publish(&a1).expect("p1");
    adapter.publish(&a2).expect("p2");
    let got = adapter
        .latest(&a1.program_id)
        .expect("latest")
        .expect("some");
    assert_eq!(got, a2);
    assert_eq!(got.signatures.len(), 3);
}

#[test]
fn fr_anc_04_latest_is_scoped_per_program() {
    let anvil = Anvil::start();
    let c = anvil.deploy();
    let adapter = connect(&anvil, c);
    let a = anchor((31337, &c), 1, 1, 10, 0x01, 1, &[OPS[0], OPS[1]]);
    let b = anchor((31337, &c), 2, 5, 3, 0x02, 1, &[OPS[1], OPS[2]]);
    adapter.publish(&a).expect("pa");
    adapter.publish(&b).expect("pb");
    assert_eq!(adapter.latest(&a.program_id).expect("la"), Some(a));
    assert_eq!(adapter.latest(&b.program_id).expect("lb"), Some(b));
    assert_eq!(
        adapter.latest(&ProgramId::from_bytes([3; 32])).expect("lc"),
        None
    );
}

#[test]
fn fr_anc_04_latest_needs_no_adapter_state_a_fresh_adapter_recovers_signatures() {
    let anvil = Anvil::start();
    let c = anvil.deploy();
    let a = anchor((31337, &c), 1, 1, 10, 0x01, 1, &[OPS[0], OPS[2]]);
    connect(&anvil, c).publish(&a).expect("publish");
    let fresh = connect(&anvil, c);
    assert_eq!(fresh.latest(&a.program_id).expect("latest"), Some(a));
}

#[test]
fn fr_anc_04_published_signatures_verify_under_the_rust_digest() {
    let anvil = Anvil::start();
    let c = anvil.deploy();
    let adapter = connect(&anvil, c);
    let a = anchor((31337, &c), 4, 2, 8, 0x07, 1, &[OPS[0], OPS[1]]);
    adapter.publish(&a).expect("publish");
    let got = adapter
        .latest(&a.program_id)
        .expect("latest")
        .expect("some");
    let digest = factorcheck_anchor_evm::anchor_digest(
        31337,
        &c,
        &factorcheck_ports::AnchorProposal {
            program_id: got.program_id,
            epoch: got.epoch,
            size: got.size,
            root: got.root,
            nonce: got.nonce,
        },
    );
    for s in &got.signatures {
        assert!(s.signature[64] == 27 || s.signature[64] == 28);
        assert!(operator_addresses().contains(&s.signer));
        assert_eq!(sign_by_address(&s.signer, &digest), s.signature);
    }
}

fn sign_by_address(addr: &[u8; 20], digest: &[u8; 32]) -> [u8; 65] {
    let key = OPS
        .iter()
        .find(|k| &address_of(k) == addr)
        .expect("operator key");
    sign(key, digest).signature
}

#[tokio::test(flavor = "current_thread")]
async fn fr_anc_04_sync_publish_works_inside_a_current_thread_runtime() {
    let anvil = Anvil::start();
    let c = anvil.deploy();
    let adapter = connect(&anvil, c);
    let a = anchor((31337, &c), 1, 1, 10, 0x01, 1, &[OPS[0], OPS[1]]);
    adapter.publish(&a).expect("publish from async context");
    assert_eq!(adapter.latest(&a.program_id).expect("latest"), Some(a));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fr_anc_04_sync_publish_works_inside_a_multi_thread_runtime() {
    let anvil = Anvil::start();
    let c = anvil.deploy();
    let adapter = connect(&anvil, c);
    let a = anchor((31337, &c), 1, 1, 10, 0x01, 1, &[OPS[1], OPS[2]]);
    adapter.publish(&a).expect("publish from async context");
    assert_eq!(adapter.latest(&a.program_id).expect("latest"), Some(a));
}

#[test]
fn fr_anc_04_adapter_is_usable_from_several_threads() {
    let anvil = Anvil::start();
    let c = anvil.deploy();
    let adapter = std::sync::Arc::new(connect(&anvil, c));
    let a = anchor((31337, &c), 1, 1, 10, 0x01, 1, &[OPS[0], OPS[1]]);
    adapter.publish(&a).expect("publish");
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let ad = adapter.clone();
            let pid = a.program_id;
            std::thread::spawn(move || ad.latest(&pid).expect("latest"))
        })
        .collect();
    for h in handles {
        assert_eq!(h.join().expect("join"), Some(a.clone()));
    }
}
