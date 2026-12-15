//! FR-API-02 (lane l4nodetests): every use case of `RemoteServices` against a real node, in the order a program
//! lives: participants, program, evidence, offers, registration with the real operators, the duplicate, the
//! public log, receipts, close, a reconciliation run with a sealed input, alerts and consent. Each call goes
//! over signed HTTP; the assertions are on what the node did, not on what the client sent.

use crate::common::*;
use ed25519_dalek::SigningKey;
use factorcheck_app::{
    ClosePurchase, ConsentToDisclose, CreateProgram, EvidenceService, FinancingService,
    IngestSourceRecords, OpenRegistrationIntent, ProgramService, ReconciliationService,
    RecordReceipt, Register, RegisterParticipant, RegistryService, ScheduleRun, SubmitOffer,
    SubmitSealedInput,
};
use factorcheck_domain::financing::CloseReason;
use factorcheck_domain::reconciliation::RunPeriod;
use factorcheck_domain::shared::{
    Date, HexBytes, HpkePublicKey, KeyEpoch, LeafIndex, Nonce, ParticipantRole, TreeSize,
};
use factorcheck_enclave::{HpkeSealer, Sealer};
use factorcheck_ports::{AppError, SealedInput, SealedInputKind};
use rand_core::OsRng;
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn remote(fx: &Fixture) -> RemoteServices {
    let mut keyring: BTreeMap<_, SigningKey> = BTreeMap::new();
    for a in [&fx.supplier, &fx.f1, &fx.f2] {
        keyring.insert(a.id, a.key.clone());
    }
    RemoteServices::new(fx.addr, keyring, fx.clock.clone(), [8u8; 32])
}

use factorcheck_node::RemoteServices;

fn register_cmd(
    a: &Actor,
    program: Option<factorcheck_domain::shared::ProgramId>,
    key: &str,
) -> RegisterParticipant {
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
fn fr_api_02_node_remote_services_cover_the_whole_use_case_surface() {
    let fx = Fixture::start();
    let svc = remote(&fx);
    let (supplier, f1, f2) = (&fx.supplier, &fx.f1, &fx.f2);

    // Participants and program.
    for (a, key) in [(supplier, "l-sup"), (f1, "l-f1"), (f2, "l-f2")] {
        assert_eq!(
            svc.register_participant(register_cmd(a, None, key))
                .expect("participant"),
            a.id
        );
    }
    let program = svc
        .create_program(CreateProgram {
            idempotency_key: "l-prog".to_string(),
            actor: supplier.id,
            terms: terms(),
            key_epoch: KeyEpoch::new(1),
        })
        .expect("program");
    for (a, key) in [(f1, "l-join1"), (f2, "l-join2")] {
        svc.register_participant(register_cmd(a, Some(program), key))
            .expect("join");
    }

    // Evidence: ingest, read, verify.
    let ids = svc
        .ingest(IngestSourceRecords {
            idempotency_key: "l-ingest".to_string(),
            actor: supplier.id,
            program_id: program,
            records: evidence_records().clone(),
        })
        .expect("ingest");
    assert!(!ids.is_empty());
    let read = svc.evidence(ids[0], supplier.id).expect("evidence");
    assert_eq!(read.state.as_str(), "pending");
    let verified = svc.verify(ids[0], supplier.id).expect("verify");
    assert_eq!(verified.state.as_str(), "verified");
    let unknown = svc
        .evidence(
            factorcheck_domain::shared::EvidenceId::from_bytes([9; 16]),
            supplier.id,
        )
        .expect_err("unknown evidence");
    assert_eq!(unknown.code(), "app.not_found");

    // Offers to both factors, then registration through the real operators.
    let offer = |factor: &Actor, key: &str| {
        svc.submit_offer(SubmitOffer {
            idempotency_key: key.to_string(),
            actor: supplier.id,
            program_id: program,
            factor: factor.id,
            invoice_key: invoice_key(),
            face: usd(APPROVED_MINOR),
            requested_advance: usd(ADVANCE_MINOR),
            evidence_ids: ids.clone(),
        })
        .expect("offer")
    };
    let p1 = offer(f1, "l-offer1");
    let p2 = offer(f2, "l-offer2");
    assert_eq!(svc.status(p1, f1.id).expect("status").factor, f1.id);

    let register = |factor: &Actor, purchase, key: &str| {
        let token = svc
            .open_intent(OpenRegistrationIntent {
                idempotency_key: format!("{key}-intent"),
                actor: factor.id,
                purchase_id: purchase,
                expiry: factorcheck_domain::shared::Instant::from_millis(
                    fx.clock.millis() + 300_000,
                ),
                nonce: Nonce::from_bytes([key.len() as u8; 16]),
            })
            .expect("intent");
        let tag = fx
            .node()
            .derive_tag(&token, &invoice_key(), KeyEpoch::new(1))
            .expect("tag");
        svc.register(Register {
            idempotency_key: format!("{key}-register"),
            actor: factor.id,
            purchase_id: purchase,
            tag,
        })
    };
    let receipt = register(f1, p1, "l-r1").expect("first registration");
    assert_eq!(receipt.leaf_index(), LeafIndex::new(0));
    // The second factor registers the same invoice: the duplicate keeps its details through the client.
    match register(f2, p2, "l-r22").expect_err("duplicate") {
        AppError::Registry(
            factorcheck_domain::registry::RegistryError::DuplicateRegistration {
                winning_leaf_index,
                tree_size,
            },
        ) => {
            assert_eq!(winning_leaf_index, LeafIndex::new(0));
            assert_eq!(tree_size, TreeSize::new(1));
        }
        other => panic!("expected the duplicate rejection, got {other:?}"),
    }

    // The public log and anchors (no key needed).
    let audit = svc.audit(program, TreeSize::new(1)).expect("audit");
    assert!(audit.anchors_consistent);
    let inclusion = svc
        .inclusion(program, LeafIndex::new(0), TreeSize::new(1))
        .expect("inclusion");
    assert_eq!(inclusion.leaf_index, LeafIndex::new(0));
    svc.consistency(program, TreeSize::new(1), TreeSize::new(1))
        .expect("consistency");
    assert_eq!(svc.latest_anchor(program).expect("anchor"), None);

    // Receipt and close on the active purchase.
    svc.record_receipt(RecordReceipt {
        idempotency_key: "l-receipt".to_string(),
        actor: f1.id,
        purchase_id: p1,
        date: Date::from_ymd(2025, 11, 3).expect("date"),
        amount: usd(1_000),
    })
    .expect("receipt");
    svc.close(ClosePurchase {
        idempotency_key: "l-close".to_string(),
        actor: f1.id,
        purchase_id: p1,
        reason: CloseReason::Repurchased,
    })
    .expect("close");

    // A run: schedule, attestation, a sealed supplier input, the result view.
    let period = RunPeriod {
        start: Date::from_ymd(2025, 10, 1).expect("date"),
        end: Date::from_ymd(2025, 10, 31).expect("date"),
    };
    let run = svc
        .schedule(ScheduleRun {
            idempotency_key: "l-run".to_string(),
            actor: supplier.id,
            program_id: program,
            period,
        })
        .expect("schedule");
    let attestation = svc.attestation().expect("attestation");
    let attested: Value = serde_json::from_slice(attestation.document.as_slice()).expect("json");
    let hpke: [u8; 32] = HexBytes::from_hex(attested["hpke_public_key"].as_str().expect("key"))
        .expect("hex")
        .as_slice()
        .try_into()
        .expect("32");
    let input = json!({
        "run_id": run, "program_id": program, "participant": supplier.id,
        "period": period, "pseudonym_secret": hex(&[9u8; 32]), "customers": [],
    });
    let mut aad = run.as_bytes().to_vec();
    aad.extend_from_slice(supplier.id.as_bytes());
    aad.push(0x02);
    let sealed = HpkeSealer::new(OsRng)
        .seal(
            &hpke,
            b"factorcheck/sealed-input/v1",
            &aad,
            &serde_json::to_vec(&input).expect("json"),
        )
        .expect("seal");
    let (_, reply_public) = factorcheck_enclave::generate_keypair(&mut OsRng);
    svc.submit_input(SubmitSealedInput {
        idempotency_key: "l-input".to_string(),
        actor: supplier.id,
        run_id: run,
        input: SealedInput {
            run_id: run,
            from: supplier.id,
            reply_key: HpkePublicKey::from_bytes(reply_public),
            kind: SealedInputKind::SupplierFacts,
            enc: HexBytes::new(sealed.enc.to_vec()),
            ciphertext: HexBytes::new(sealed.ciphertext),
        },
    })
    .expect("sealed input");
    let view = svc.result(run, supplier.id).expect("result");
    assert_eq!(view.program_id, program);
    assert!(
        view.output.is_none(),
        "nothing is published before the run completes"
    );

    // Alerts from the duplicate, delivered by the scheduler, and the consent flow.
    fx.node().tick().expect("tick");
    let alerts = svc.alerts(f2.id).expect("alerts");
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    let consented = svc
        .consent(ConsentToDisclose {
            idempotency_key: "l-consent".to_string(),
            actor: f2.id,
            alert_id: alerts[0].id,
        })
        .expect("consent");
    assert_eq!(consented.id, alerts[0].id);
    assert!(
        consented.counterparty.is_none(),
        "the counterparty stays hidden until both factors consent (D-10)"
    );
}
