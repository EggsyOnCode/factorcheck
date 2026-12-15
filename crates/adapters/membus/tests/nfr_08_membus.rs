//! NFR-08 and D-14 (SRS 7.3 `membus`): synchronous, ordered in-process event delivery. Expected API:
//! `factorcheck_membus::MemBus::new()`, `subscribe(Handler)`, `EventPublisher::publish` (D-s4-l4a-5).

use factorcheck_domain::events::Event;
use factorcheck_domain::financing::{Offer, Purchase};
use factorcheck_domain::shared::{
    Instant, InvoiceKey, Money, ParticipantId, ProgramId, PurchaseId, RejectReason,
};
use factorcheck_membus::MemBus;
use factorcheck_ports::{EventPublisher, PortError};
use std::sync::{Arc, Mutex};

fn events(n: u8) -> Vec<Event> {
    let offer = Offer {
        purchase_id: PurchaseId::from_bytes([n; 16]),
        program_id: ProgramId::from_bytes([1; 32]),
        factor: ParticipantId::from_bytes([2; 16]),
        invoice_key: InvoiceKey::from_bytes([n; 32]),
        face: Money::usd(100).expect("money"),
        requested_advance: Money::usd(80).expect("money"),
        evidence: vec![],
    };
    let now = Instant::from_millis(1_700_000_000_000);
    let (mut purchase, mut out) = Purchase::submit(offer, now).expect("offer");
    out.extend(
        purchase
            .reject(RejectReason::EvidenceFailed, now)
            .expect("reject"),
    );
    out
}

type Log = Arc<Mutex<Vec<(&'static str, Event)>>>;

fn recorder(bus: &MemBus, name: &'static str, log: &Log) {
    let log = Arc::clone(log);
    bus.subscribe(Box::new(move |e: &Event| {
        log.lock().expect("lock").push((name, e.clone()));
        Ok(())
    }));
}

#[test]
fn nfr_08_membus_publish_without_subscribers_succeeds() {
    let bus = MemBus::new();
    assert_eq!(bus.publish(&events(1)), Ok(()));
    assert_eq!(bus.publish(&[]), Ok(()));
}

#[test]
fn nfr_08_membus_delivers_every_event_to_every_subscriber_in_order() {
    let bus = MemBus::new();
    let log: Log = Arc::default();
    recorder(&bus, "first", &log);
    recorder(&bus, "second", &log);
    let batch = events(1);
    bus.publish(&batch).expect("publish");
    let seen = log.lock().expect("lock").clone();
    let mut expected = Vec::new();
    for e in &batch {
        expected.push(("first", e.clone()));
        expected.push(("second", e.clone()));
    }
    assert_eq!(
        seen, expected,
        "per event: subscribers in subscription order; events in publish order"
    );
}

#[test]
fn nfr_08_membus_is_synchronous_handlers_ran_before_publish_returns() {
    let bus = MemBus::new();
    let log: Log = Arc::default();
    recorder(&bus, "only", &log);
    bus.publish(&events(2)).expect("publish");
    assert_eq!(log.lock().expect("lock").len(), events(2).len());
}

#[test]
fn nfr_08_membus_handler_error_aborts_publish_and_is_returned() {
    let bus = MemBus::new();
    let log: Log = Arc::default();
    bus.subscribe(Box::new(|_e: &Event| Err(PortError::Unavailable)));
    recorder(&bus, "after", &log);
    assert_eq!(bus.publish(&events(1)), Err(PortError::Unavailable));
    assert!(
        log.lock().expect("lock").is_empty(),
        "a later subscriber does not see an event an earlier one failed on"
    );
}

#[test]
fn nfr_08_membus_failed_event_stops_later_events_of_the_batch() {
    let bus = MemBus::new();
    let log: Log = Arc::default();
    let batch = events(1);
    assert!(batch.len() >= 2, "fixture has two events");
    let failing_id = *batch[0].id();
    bus.subscribe(Box::new(move |e: &Event| {
        if *e.id() == failing_id {
            Err(PortError::Unavailable)
        } else {
            Ok(())
        }
    }));
    recorder(&bus, "tail", &log);
    assert_eq!(bus.publish(&batch), Err(PortError::Unavailable));
    assert!(
        log.lock().expect("lock").is_empty(),
        "publish stops at the first failing event; the rest of the batch is not delivered"
    );
}

#[test]
fn nfr_08_membus_clones_share_subscribers() {
    let bus = MemBus::new();
    let clone = bus.clone();
    let log: Log = Arc::default();
    recorder(&clone, "via-clone", &log);
    bus.publish(&events(3)).expect("publish");
    assert_eq!(log.lock().expect("lock").len(), events(3).len());
}

#[test]
fn nfr_08_membus_is_send_and_sync() {
    fn assert_traits<T: Send + Sync + Clone + 'static>() {}
    assert_traits::<MemBus>();
}
