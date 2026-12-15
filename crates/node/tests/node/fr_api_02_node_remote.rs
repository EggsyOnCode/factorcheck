//! FR-API-02 in the composition: the CLI's use-case commands work against a running node through `RemoteServices`
//! (signed HTTP) instead of the `Detached` stand-in, and the key-file formats of `bin/factorcheck serve`.

use crate::common::*;
use ed25519_dalek::SigningKey;
use factorcheck_app::{
    CreateProgram, EvidenceService, FinancingService, ProgramService, ReconciliationService,
    RegisterParticipant, RegistryService,
};
use factorcheck_domain::shared::{
    KeyEpoch, LeafIndex, LeafType, Nonce, ParticipantRole, ProgramId, PurchaseId, Tag, TreeSize,
};
use factorcheck_node::{
    keyring_from_json, signers_from_json, KeyringSigner, NodeError, RemoteServices,
};
use factorcheck_ports::{AttestationKind, Signer};
use serde_json::json;
use std::collections::BTreeMap;
use std::sync::Arc;

fn remote(fx: &Fixture, who: &[&Actor]) -> RemoteServices {
    let mut keyring: BTreeMap<_, SigningKey> = BTreeMap::new();
    for a in who {
        keyring.insert(a.id, a.key.clone());
    }
    RemoteServices::new(fx.addr, keyring, fx.clock.clone(), [3u8; 32])
}

fn register_cmd(a: &Actor, program: Option<ProgramId>, key: &str) -> RegisterParticipant {
    RegisterParticipant {
        idempotency_key: key.to_string(),
        actor: a.id,
        program_id: program,
        role: a.role,
        label: format!("label-{}", a.id_hex()),
        signing_key: a.public(),
        pseudonym_key: (program.is_some() && a.role == ParticipantRole::Factor)
            .then(|| a.pseudonym_public()),
        anchor_address: None,
    }
}

#[test]
fn fr_api_02_node_remote_services_run_the_use_cases_against_the_node() {
    let fx = Fixture::start();
    let (supplier, f1) = (&fx.supplier, &fx.f1);
    let svc = remote(&fx, &[supplier, f1]);
    assert_eq!(
        svc.register_participant(register_cmd(supplier, None, "r-sup"))
            .expect("supplier"),
        supplier.id
    );
    assert_eq!(
        svc.register_participant(register_cmd(f1, None, "r-f1"))
            .expect("factor"),
        f1.id
    );
    let program = svc
        .create_program(CreateProgram {
            idempotency_key: "r-prog".to_string(),
            actor: supplier.id,
            terms: terms(),
            key_epoch: KeyEpoch::new(1),
        })
        .expect("program");
    svc.register_participant(register_cmd(f1, Some(program), "r-join"))
        .expect("join");
    // The same command again is a replay (same idempotency key), not a second program.
    let again = svc
        .create_program(CreateProgram {
            idempotency_key: "r-prog".to_string(),
            actor: supplier.id,
            terms: terms(),
            key_epoch: KeyEpoch::new(1),
        })
        .expect("replay");
    assert_eq!(again, program);
    // Public routes need no key.
    assert_eq!(svc.latest_anchor(program).expect("anchor"), None);
    // The route is public: the request reaches the real log without any signature. A (0, 0) range is not a
    // valid RFC 9162 consistency request (FR-REG-08), so the real app and tag log answer with the real error code
    // (and not `app.unauthenticated`, which a keyless call to a protected route would give).
    let consistency = svc
        .consistency(program, TreeSize::new(0), TreeSize::new(0))
        .expect_err("a (0,0) range is rejected by the real tag log");
    assert_eq!(consistency.code(), "port.invalid_argument");
    let attestation = svc.attestation().expect("attestation");
    assert_eq!(attestation.kind, AttestationKind::Simulated);
}

#[test]
fn fr_api_02_node_remote_services_map_a_403_back_to_app_forbidden_from_the_real_app() {
    let fx = Fixture::world();
    let p1 = fx.offered(&fx.f1);
    let purchase = PurchaseId::from_hex(&p1).expect("id");
    let as_f2 = remote(&fx, &[&fx.f2]);
    let err = as_f2
        .status(purchase, fx.f2.id)
        .expect_err("another factor's purchase");
    assert_eq!(err.code(), "app.forbidden");
    let as_f1 = remote(&fx, &[&fx.f1]);
    let view = as_f1.status(purchase, fx.f1.id).expect("owner reads");
    assert_eq!(view.factor, fx.f1.id);
    assert_eq!(view.state.as_str(), "verified");
}

#[test]
fn fr_api_02_node_remote_services_without_a_key_for_the_actor_are_unauthenticated() {
    let fx = Fixture::world();
    // Nothing listens on this address: the failure must come before any connection is attempted.
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().expect("addr")
    };
    let svc = RemoteServices::new(closed, BTreeMap::new(), fx.clock.clone(), [1u8; 32]);
    let err = svc
        .evidence(
            factorcheck_domain::shared::EvidenceId::from_bytes([1; 16]),
            fx.f1.id,
        )
        .expect_err("no key");
    assert_eq!(err.code(), "app.unauthenticated");
}

#[test]
fn fr_api_02_node_remote_services_to_an_unreachable_node_are_port_unavailable() {
    let fx = Fixture::world();
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        l.local_addr().expect("addr")
    };
    let svc = RemoteServices::new(
        closed,
        BTreeMap::from([(fx.f1.id, fx.f1.key.clone())]),
        fx.clock.clone(),
        [1u8; 32],
    );
    let err = svc.alerts(fx.f1.id).expect_err("nobody listens");
    assert_eq!(err.code(), "port.unavailable");
}

#[test]
fn fr_api_02_node_the_keyring_file_roundtrips_and_rejects_malformed_entries() {
    let a = Actor::new(ParticipantRole::Factor, 2);
    let text = json!({ a.id_hex(): hex(&[2u8; 32]) }).to_string();
    let keyring = keyring_from_json(&text).expect("keyring");
    assert_eq!(keyring.len(), 1);
    assert_eq!(keyring[&a.id].verifying_key(), a.key.verifying_key());
    for bad in [
        "not json".to_string(),
        json!({ "zz": hex(&[2u8; 32]) }).to_string(),
        json!({ a.id_hex(): "abcd" }).to_string(),
    ] {
        match keyring_from_json(&bad) {
            Err(NodeError::Config(_)) => {}
            other => panic!("{bad}: expected Config error, got {other:?}"),
        }
    }
}

#[test]
fn fr_api_02_node_keyring_signer_matches_an_independent_signer_byte_for_byte() {
    let a = Actor::new(ParticipantRole::Factor, 2);
    let program = ProgramId::from_bytes([0x21; 32]);
    let ours = KeyringSigner::new(a.id, a.pseudonym_seed);
    let reference = TestSigner::new(a.id, a.pseudonym_seed);
    assert_eq!(
        ours.identity(&program).expect("id"),
        reference.identity(&program).expect("id")
    );
    let tag = Tag::new([0x44; 32], KeyEpoch::new(1));
    assert_eq!(
        ours.sign_leaf(&program, &tag, LeafType::Register, LeafIndex::new(0))
            .expect("sig"),
        reference
            .sign_leaf(&program, &tag, LeafType::Register, LeafIndex::new(0))
            .expect("sig")
    );
    assert_eq!(
        ours.sign_leaf(&program, &tag, LeafType::Release, LeafIndex::new(7))
            .expect("sig"),
        reference
            .sign_leaf(&program, &tag, LeafType::Release, LeafIndex::new(7))
            .expect("sig")
    );
    let purchase = PurchaseId::from_bytes([0x31; 16]);
    let expiry = factorcheck_domain::shared::Instant::from_millis(1_800_000_000_000);
    let nonce = Nonce::from_bytes([0x52; 16]);
    assert_eq!(
        ours.sign_intent(&program, purchase, expiry, nonce)
            .expect("intent"),
        reference
            .sign_intent(&program, purchase, expiry, nonce)
            .expect("intent")
    );
}

#[test]
fn fr_api_02_node_signers_file_builds_one_signer_per_factor() {
    let f1 = Actor::new(ParticipantRole::Factor, 2);
    let f2 = Actor::new(ParticipantRole::Factor, 3);
    let text =
        json!({ f1.id_hex(): hex(&f1.pseudonym_seed), f2.id_hex(): hex(&f2.pseudonym_seed) })
            .to_string();
    let signers = signers_from_json(&text).expect("signers");
    assert_eq!(signers.len(), 2);
    let program = ProgramId::from_bytes([0x21; 32]);
    let (_, key) = signers[&f1.id].identity(&program).expect("identity");
    assert_eq!(key, f1.pseudonym_public());
    assert!(matches!(
        signers_from_json("[1]"),
        Err(NodeError::Config(_))
    ));
}

#[test]
fn fr_api_02_node_a_node_built_with_signers_from_a_file_serves_the_same_flow() {
    // The `serve` path: factor signers come from a signers file, not from test doubles.
    let (supplier, f1, f2) = Fixture::actors();
    let text =
        json!({ f1.id_hex(): hex(&f1.pseudonym_seed), f2.id_hex(): hex(&f2.pseudonym_seed) })
            .to_string();
    let signers = signers_from_json(&text).expect("signers");
    let dir = scratch_dir("signers");
    let yaml = config_yaml(&Opts::new(), &dir);
    let clock = Arc::new(ManualClock::new(wall_ms()));
    let node = factorcheck_node::Node::start(
        factorcheck_node::NodeConfig::from_yaml_str(&yaml).expect("config"),
        factorcheck_node::NodeRuntime {
            clock: clock.clone(),
            signers,
            rng_seed: [4; 32],
            logs: Arc::new(CollectLogs::default()),
            warnings: Box::new(SharedBuf::default()),
            base_dir: dir,
        },
    )
    .expect("start");
    let svc = RemoteServices::new(
        node.api_addr(),
        BTreeMap::from([(supplier.id, supplier.key.clone()), (f1.id, f1.key.clone())]),
        clock,
        [5u8; 32],
    );
    svc.register_participant(register_cmd(&supplier, None, "s-sup"))
        .expect("supplier");
    svc.register_participant(register_cmd(&f1, None, "s-f1"))
        .expect("factor");
    let program = svc
        .create_program(CreateProgram {
            idempotency_key: "s-prog".to_string(),
            actor: supplier.id,
            terms: terms(),
            key_epoch: KeyEpoch::new(1),
        })
        .expect("program");
    svc.register_participant(register_cmd(&f1, Some(program), "s-join"))
        .expect("join");
    node.shutdown();
}
