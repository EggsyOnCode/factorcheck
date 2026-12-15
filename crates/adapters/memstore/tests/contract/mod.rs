//! Reusable contract suite for `UnitOfWork` adapters (NFR-06, NFR-07, NFR-08; D-14; D-s4-l4a-5).
//!
//! Every function takes a factory returning handles to ONE shared database (clones of the same store) so that a
//! future persistent adapter (PostgreSQL, SRS 7.3) can run the identical suite: include this module with
//! `#[path = "../../memstore/tests/contract/mod.rs"] mod contract;` and call each function with a factory.
//! The suite uses only the frozen ports and the domain constructors.
//!
//! Version rule (D-s4-l4a-5): domain aggregates report `version() == 0` as loaded and offer no way to restore a
//! stored version, so an adapter tracks versions itself. `save(x, expected)` is compared with the stored
//! version the transaction last observed for that aggregate (by `load`), or with `expected` when it did not load
//! it; a new aggregate is saved with `expected == 0`. A mismatch is `PortError::Conflict`, surfaced either by
//! `save` or by the commit; in both cases `run` returns `Err(AppError::Port(PortError::Conflict))`.

use factorcheck_domain::events::{AggregateId, Event};
use factorcheck_domain::evidence::EvidenceRecord;
use factorcheck_domain::financing::{Offer, Purchase};
use factorcheck_domain::program::Program;
use factorcheck_domain::receivables::Invoice;
use factorcheck_domain::reconciliation::{
    Alert, AlertContent, DeliveryStatus, ReconciliationRun, RunPeriod,
};
use factorcheck_domain::shared::{
    AlertId, BasisPoints, CustomerId, CustomerKind, Date, EvidenceGrade, EvidenceId,
    EvidenceMethod, EvidenceRef, FreshnessLimit, Instant, InvoiceKey, InvoiceStatus, KeyEpoch,
    Money, ParticipantId, ProgramId, ProgramTerms, ProofRef, PurchaseId, RejectReason, RunId,
    SourceId, SourceType,
};
use factorcheck_ports::{AppError, IdempotencyRecord, OutboxEntry, PortError, UnitOfWork};

pub fn program_id(n: u8) -> ProgramId {
    ProgramId::from_bytes([n; 32])
}

pub fn participant(n: u8) -> ParticipantId {
    ParticipantId::from_bytes([n; 16])
}

pub fn now() -> Instant {
    Instant::from_millis(1_700_000_000_000)
}

pub fn purchase(program: u8, n: u8) -> (Purchase, Vec<Event>) {
    let offer = Offer {
        purchase_id: PurchaseId::from_bytes([n; 16]),
        program_id: program_id(program),
        factor: participant(2),
        invoice_key: InvoiceKey::from_bytes([n; 32]),
        face: Money::usd(10_000).expect("money"),
        requested_advance: Money::usd(8_000).expect("money"),
        evidence: vec![],
    };
    Purchase::submit(offer, now()).expect("offer")
}

pub fn terms() -> ProgramTerms {
    ProgramTerms::new(
        vec![InvoiceStatus::Approved],
        EvidenceGrade::A,
        BasisPoints::new(8000).expect("bp"),
        BasisPoints::new(2500).expect("bp"),
        5,
        FreshnessLimit::from_secs(86_400).expect("fresh"),
        Money::usd(0).expect("money"),
    )
    .expect("terms")
}

pub fn invoice(program: u8, n: u8) -> Invoice {
    let evidence = EvidenceRef {
        id: EvidenceId::from_bytes([n; 16]),
        grade: EvidenceGrade::A,
        captured_at: now(),
    };
    Invoice::open(
        program_id(program),
        InvoiceKey::from_bytes([n; 32]),
        CustomerId::new(CustomerKind::Ein, "123456789").expect("customer"),
        &evidence,
    )
    .expect("invoice")
}

pub fn evidence_record(n: u8) -> EvidenceRecord {
    EvidenceRecord::ingest(
        EvidenceId::from_bytes([n; 16]),
        SourceId::new("portal-a").expect("source"),
        SourceType::CustomerPortal,
        EvidenceMethod::SignedMessage,
        now(),
        ProofRef::from_bytes([n; 32]),
    )
}

pub fn run_record(n: u8) -> ReconciliationRun {
    let period = RunPeriod {
        start: Date::from_ymd(2026, 1, 1).expect("date"),
        end: Date::from_ymd(2026, 1, 31).expect("date"),
    };
    ReconciliationRun::schedule(RunId::from_bytes([n; 16]), program_id(1), period, now())
}

pub fn alert(n: u8, to: u8) -> Alert {
    Alert::raise(
        AlertId::from_bytes([n; 16]),
        program_id(1),
        participant(to),
        AlertContent::RunCompleted,
        None,
        Instant::from_millis(1_700_000_000_000 + i64::from(n)),
    )
}

/// Commit on Ok, rollback on Err for every repository, the event store, the outbox, the idempotency store and
/// the alert log (NFR-06, D-14).
pub fn commit_and_rollback<U: UnitOfWork>(make: &dyn Fn() -> U) {
    let uow = make();
    let (p, events) = purchase(1, 1);
    let rejected: Result<(), AppError> = uow.run(|tx| {
        tx.purchases().save(&p, 0)?;
        tx.events().append(&events)?;
        tx.outbox().enqueue(&events)?;
        tx.alerts().append(&alert(1, 3))?;
        tx.idempotency().put(
            &participant(9),
            "k-rollback",
            IdempotencyRecord {
                request_hash: [1; 32],
                response: vec![1],
                stored_at: now(),
            },
        )?;
        Err(AppError::Forbidden)
    });
    assert_eq!(
        rejected,
        Err(AppError::Forbidden),
        "the closure error is returned unchanged"
    );
    uow.run(|tx| {
        assert!(
            tx.purchases().load(p.id())?.is_none(),
            "purchase rolled back"
        );
        assert!(tx.events().scan(0, 100)?.is_empty(), "events rolled back");
        assert!(tx.outbox().pending(100)?.is_empty(), "outbox rolled back");
        assert!(
            tx.alerts().load(&AlertId::from_bytes([1; 16]))?.is_none(),
            "alert rolled back"
        );
        assert!(
            tx.idempotency()
                .get(&participant(9), "k-rollback")?
                .is_none(),
            "idempotency record rolled back"
        );
        Ok(())
    })
    .expect("read tx");

    let committed: Result<u32, AppError> = uow.run(|tx| {
        tx.purchases().save(&p, 0)?;
        tx.events().append(&events)?;
        tx.outbox().enqueue(&events)?;
        Ok(7)
    });
    assert_eq!(committed, Ok(7), "run returns the closure value");
    uow.run(|tx| {
        assert_eq!(tx.purchases().load(p.id())?, Some(p.clone()));
        assert_eq!(tx.events().scan(0, 100)?.len(), events.len());
        assert_eq!(tx.outbox().pending(100)?.len(), events.len());
        Ok(())
    })
    .expect("read tx");
}

/// A transaction sees its own uncommitted writes (NFR-06).
pub fn read_your_writes<U: UnitOfWork>(make: &dyn Fn() -> U) {
    let uow = make();
    let (p, _) = purchase(1, 2);
    uow.run(|tx| {
        assert!(tx.purchases().load(p.id())?.is_none());
        tx.purchases().save(&p, 0)?;
        assert_eq!(
            tx.purchases().load(p.id())?,
            Some(p.clone()),
            "own write visible"
        );
        Ok(())
    })
    .expect("tx");
}

/// A new aggregate is saved with expected version 0; saving it again as new conflicts (NFR-06).
pub fn new_aggregate_twice_conflicts<U: UnitOfWork>(make: &dyn Fn() -> U) {
    let uow = make();
    let (p, _) = purchase(1, 3);
    uow.run(|tx| Ok(tx.purchases().save(&p, 0)?))
        .expect("first save");
    let second: Result<(), AppError> = uow.run(|tx| Ok(tx.purchases().save(&p, 0)?));
    assert_eq!(second, Err(AppError::Port(PortError::Conflict)));
}

/// Load, modify, save with the loaded version works in sequence, repeatedly (NFR-06, D-s4-l4a-5).
pub fn load_modify_save_in_sequence<U: UnitOfWork>(make: &dyn Fn() -> U) {
    let uow = make();
    let (p, _) = purchase(1, 4);
    uow.run(|tx| Ok(tx.purchases().save(&p, 0)?))
        .expect("create");
    uow.run(|tx| {
        let mut loaded = tx.purchases().load(p.id())?.expect("exists");
        loaded.mark_verified(now()).expect("verified");
        Ok(tx.purchases().save(&loaded, loaded.version())?)
    })
    .expect("second save");
    uow.run(|tx| {
        let mut loaded = tx.purchases().load(p.id())?.expect("exists");
        loaded
            .reject(RejectReason::EvidenceFailed, now())
            .expect("rejected");
        Ok(tx.purchases().save(&loaded, loaded.version())?)
    })
    .expect("third save");
    uow.run(|tx| {
        let loaded = tx.purchases().load(p.id())?.expect("exists");
        assert_eq!(loaded.reject_reason(), Some(RejectReason::EvidenceFailed));
        Ok(())
    })
    .expect("read");
}

/// A concurrent writer that commits between this transaction's load and save makes the save conflict
/// (optimistic concurrency, NFR-06). The suite nests a second `run` on a clone: `run` must not hold a
/// store-wide lock while the closure executes.
pub fn concurrent_writer_conflicts<U: UnitOfWork + Clone>(make: &dyn Fn() -> U) {
    let uow = make();
    let other = uow.clone();
    let (p, _) = purchase(1, 5);
    uow.run(|tx| Ok(tx.purchases().save(&p, 0)?))
        .expect("create");
    let result: Result<(), AppError> = uow.run(|tx| {
        let mut mine = tx.purchases().load(p.id())?.expect("exists");
        other.run(|tx2| {
            let mut theirs = tx2.purchases().load(p.id())?.expect("exists");
            theirs.mark_verified(now()).expect("verified");
            Ok(tx2.purchases().save(&theirs, theirs.version())?)
        })?;
        mine.reject(RejectReason::EvidenceStale, now())
            .expect("rejected");
        Ok(tx.purchases().save(&mine, mine.version())?)
    });
    assert_eq!(result, Err(AppError::Port(PortError::Conflict)));
    uow.run(|tx| {
        let loaded = tx.purchases().load(p.id())?.expect("exists");
        assert_eq!(
            loaded.state(),
            factorcheck_domain::financing::PurchaseState::Verified,
            "the winner's write stands, the loser's did not apply"
        );
        Ok(())
    })
    .expect("read");
}

/// Every repository round-trips its aggregate and lists `by_program` in id order (NFR-02, SRS 7.2).
pub fn repositories_round_trip_and_order<U: UnitOfWork>(make: &dyn Fn() -> U) {
    let uow = make();
    let (p3, _) = purchase(1, 3);
    let (p1, _) = purchase(1, 1);
    let (p2, _) = purchase(1, 2);
    let (other_program, _) = purchase(2, 9);
    let inv_b = invoice(1, 8);
    let inv_a = invoice(1, 7);
    let ev = evidence_record(5);
    let program = Program::create(program_id(1), participant(1), terms(), KeyEpoch::new(1));
    let run = run_record(6);
    uow.run(|tx| {
        for p in [&p3, &p1, &p2, &other_program] {
            tx.purchases().save(p, 0)?;
        }
        tx.invoices().save(&inv_b, 0)?;
        tx.invoices().save(&inv_a, 0)?;
        tx.evidence().save(&ev, 0)?;
        tx.programs().save(&program, 0)?;
        tx.runs().save(&run, 0)?;
        Ok(())
    })
    .expect("save all");
    uow.run(|tx| {
        let listed = tx.purchases().by_program(&program_id(1))?;
        let ids: Vec<PurchaseId> = listed.iter().map(|p| *p.id()).collect();
        assert_eq!(
            ids,
            vec![*p1.id(), *p2.id(), *p3.id()],
            "ordered by purchase id, other programs excluded"
        );
        let keys: Vec<InvoiceKey> = tx
            .invoices()
            .by_program(&program_id(1))?
            .iter()
            .map(|i| *i.key())
            .collect();
        assert_eq!(
            keys,
            vec![*inv_a.key(), *inv_b.key()],
            "ordered by invoice key"
        );
        assert_eq!(
            tx.invoices().load(&program_id(1), inv_a.key())?,
            Some(inv_a.clone())
        );
        assert_eq!(tx.invoices().load(&program_id(2), inv_a.key())?, None);
        assert_eq!(tx.evidence().load(ev.id())?, Some(ev.clone()));
        assert_eq!(
            tx.evidence().by_proof_ref(ev.proof_ref())?,
            Some(ev.clone()),
            "content-addressed lookup (FR-ZK-05)"
        );
        assert_eq!(
            tx.evidence()
                .by_proof_ref(&ProofRef::from_bytes([99; 32]))?,
            None
        );
        assert_eq!(tx.programs().load(&program_id(1))?, Some(program.clone()));
        assert_eq!(tx.runs().load(run.id())?, Some(run.clone()));
        assert_eq!(tx.runs().load(&RunId::from_bytes([77; 16]))?, None);
        Ok(())
    })
    .expect("read");
}

/// The event store is append-only and ordered; sequence numbers are consecutive (NFR-08, D-14).
pub fn event_store_is_append_only_and_ordered<U: UnitOfWork>(make: &dyn Fn() -> U) {
    let uow = make();
    let (mut a, mut a_events) = purchase(1, 1);
    let (_b, b_events) = purchase(1, 2);
    let closed = a
        .reject(RejectReason::EvidenceFailed, now())
        .expect("reject");
    a_events.extend(closed);
    let first_seq = uow
        .run(|tx| Ok(tx.events().append(&a_events)?))
        .expect("append a");
    let second_seq = uow
        .run(|tx| Ok(tx.events().append(&b_events)?))
        .expect("append b");
    assert_eq!(
        second_seq,
        first_seq + a_events.len() as u64,
        "sequence numbers are consecutive across batches"
    );
    uow.run(|tx| {
        let all = tx.events().scan(first_seq, 100)?;
        let seqs: Vec<u64> = all.iter().map(|(s, _)| *s).collect();
        let expected_seqs: Vec<u64> =
            (first_seq..first_seq + (a_events.len() + b_events.len()) as u64).collect();
        assert_eq!(seqs, expected_seqs);
        let events: Vec<Event> = all.into_iter().map(|(_, e)| e).collect();
        let mut expected = a_events.clone();
        expected.extend(b_events.clone());
        assert_eq!(
            events, expected,
            "events come back unchanged and in append order"
        );
        let limited = tx.events().scan(first_seq + 1, 1)?;
        assert_eq!(limited.len(), 1);
        assert_eq!(limited[0].0, first_seq + 1);
        let own = tx
            .events()
            .load_aggregate(&AggregateId::Purchase(*a.id()))?;
        assert_eq!(
            own, a_events,
            "load_aggregate returns one aggregate's events in order"
        );
        assert!(tx
            .events()
            .load_aggregate(&AggregateId::Purchase(PurchaseId::from_bytes([200; 16])))?
            .is_empty());
        Ok(())
    })
    .expect("read");
}

/// Outbox: strictly increasing sequence numbers, oldest first, `mark_delivered` removes, state survives across
/// transactions (D-14).
pub fn outbox_orders_limits_and_marks<U: UnitOfWork>(make: &dyn Fn() -> U) {
    let uow = make();
    let (_a, a_events) = purchase(1, 1);
    let (_b, b_events) = purchase(1, 2);
    let (mut c, mut c_events) = purchase(1, 3);
    c_events.extend(c.reject(RejectReason::DuplicateTag, now()).expect("reject"));
    uow.run(|tx| Ok(tx.outbox().enqueue(&a_events)?))
        .expect("a");
    uow.run(|tx| {
        tx.outbox().enqueue(&b_events)?;
        Ok(tx.outbox().enqueue(&c_events)?)
    })
    .expect("b and c");
    let total = a_events.len() + b_events.len() + c_events.len();
    let pending: Vec<OutboxEntry> = uow
        .run(|tx| Ok(tx.outbox().pending(100)?))
        .expect("pending");
    assert_eq!(pending.len(), total);
    assert!(
        pending.windows(2).all(|w| w[0].seq < w[1].seq),
        "strictly increasing sequence numbers"
    );
    let mut expected = a_events.clone();
    expected.extend(b_events.clone());
    expected.extend(c_events.clone());
    let got: Vec<Event> = pending.iter().map(|e| e.event.clone()).collect();
    assert_eq!(got, expected, "delivery order is enqueue order");
    let limited = uow.run(|tx| Ok(tx.outbox().pending(2)?)).expect("limited");
    assert_eq!(limited.len(), 2.min(total));
    assert_eq!(limited[0], pending[0]);
    uow.run(|tx| Ok(tx.outbox().mark_delivered(pending[0].seq)?))
        .expect("mark");
    let after = uow.run(|tx| Ok(tx.outbox().pending(100)?)).expect("after");
    assert_eq!(after.len(), total - 1);
    assert_eq!(after[0], pending[1], "delivered entry is gone, order kept");
    uow.run(|tx| {
        for entry in &pending {
            tx.outbox().mark_delivered(entry.seq)?;
        }
        Ok(())
    })
    .expect("mark all");
    assert!(uow
        .run(|tx| Ok(tx.outbox().pending(100)?))
        .expect("empty")
        .is_empty());
}

/// Idempotency store: keyed by (caller, key), duplicate put conflicts, callers are independent (NFR-07).
pub fn idempotency_store_contract<U: UnitOfWork>(make: &dyn Fn() -> U) {
    let uow = make();
    let record = IdempotencyRecord {
        request_hash: [7; 32],
        response: vec![1, 2, 3],
        stored_at: now(),
    };
    uow.run(|tx| {
        assert!(tx.idempotency().get(&participant(1), "k1")?.is_none());
        tx.idempotency()
            .put(&participant(1), "k1", record.clone())?;
        assert_eq!(
            tx.idempotency().get(&participant(1), "k1")?,
            Some(record.clone())
        );
        Ok(())
    })
    .expect("put");
    let again: Result<(), AppError> = uow.run(|tx| {
        Ok(tx
            .idempotency()
            .put(&participant(1), "k1", record.clone())?)
    });
    assert_eq!(again, Err(AppError::Port(PortError::Conflict)));
    uow.run(|tx| {
        assert!(
            tx.idempotency().get(&participant(2), "k1")?.is_none(),
            "scoped by caller"
        );
        assert!(
            tx.idempotency().get(&participant(1), "k2")?.is_none(),
            "scoped by key"
        );
        tx.idempotency()
            .put(&participant(2), "k1", record.clone())?;
        Ok(())
    })
    .expect("other caller");
}

/// Alert log: append sets Pending, deliveries update the latest status, consent is recorded, listing is in
/// raise order (FR-ALR-03, D-10).
pub fn alert_log_contract<U: UnitOfWork>(make: &dyn Fn() -> U) {
    let uow = make();
    let a1 = alert(1, 3);
    let a2 = alert(2, 3);
    let a3 = alert(3, 4);
    uow.run(|tx| {
        tx.alerts().append(&a2)?;
        tx.alerts().append(&a1)?;
        tx.alerts().append(&a3)?;
        Ok(())
    })
    .expect("append");
    uow.run(|tx| {
        assert_eq!(tx.alerts().load(a1.id())?, Some(a1.clone()));
        assert_eq!(
            tx.alerts().delivery_status(a1.id())?,
            Some(DeliveryStatus::Pending)
        );
        let listed = tx.alerts().for_recipient(&participant(3))?;
        let ids: Vec<AlertId> = listed.iter().map(|a| *a.id()).collect();
        assert_eq!(
            ids,
            vec![*a2.id(), *a1.id()],
            "for_recipient lists in append (raise) order"
        );
        tx.alerts()
            .record_delivery(a1.id(), DeliveryStatus::Failed, now())?;
        tx.alerts()
            .record_delivery(a1.id(), DeliveryStatus::Delivered, now())?;
        assert_eq!(
            tx.alerts().delivery_status(a1.id())?,
            Some(DeliveryStatus::Delivered),
            "latest status wins"
        );
        tx.alerts().record_consent(a1.id(), &participant(3))?;
        let loaded = tx.alerts().load(a1.id())?.expect("alert");
        assert_eq!(loaded.consented(), &[participant(3)]);
        assert_eq!(
            tx.alerts()
                .delivery_status(&AlertId::from_bytes([42; 16]))?,
            None
        );
        Ok(())
    })
    .expect("read");
}

/// Handles are shared across threads; commits from several threads all land (NFR-06).
pub fn parallel_commits_all_land<U: UnitOfWork + Clone + Send + Sync + 'static>(
    make: &dyn Fn() -> U,
) {
    let uow = make();
    let mut handles = Vec::new();
    for n in 1..=8u8 {
        let handle = uow.clone();
        handles.push(std::thread::spawn(move || {
            let (p, _) = purchase(3, n);
            handle.run(|tx| Ok(tx.purchases().save(&p, 0)?))
        }));
    }
    for h in handles {
        h.join().expect("thread").expect("commit");
    }
    uow.run(|tx| {
        assert_eq!(tx.purchases().by_program(&program_id(3))?.len(), 8);
        Ok(())
    })
    .expect("read");
}
