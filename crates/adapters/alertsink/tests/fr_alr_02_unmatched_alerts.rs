//! FR-ALR-02, FR-ALR-03, I7 (D-55): the unmatched-purchase alerts through the sinks and the alert log. The writer
//! sink names the body variant (`unmatched_purchase` for the factor's alert, `unmatched_supplier` for the
//! supplier's notice: PROVISIONAL D-s4-l4unmatched-2) under the shared alert type `unmatched_purchase`, and never
//! prints a purchase ID.

use factorcheck_alertsink::{dispatch, InMemoryAlertLog, RecordingSink, WriterSink};
use factorcheck_domain::reconciliation::{Alert, AlertContent, AlertKind, DeliveryStatus};
use factorcheck_domain::shared::{AlertId, Instant, ParticipantId, ProgramId, PurchaseId};
use factorcheck_ports::{AlertLog, AlertSink};
use std::sync::{Arc, Mutex};

fn who(n: u8) -> ParticipantId {
    ParticipantId::from_bytes([n; 16])
}

fn at(ms: i64) -> Instant {
    Instant::from_millis(1_800_000_000_000 + ms)
}

fn raise(id: u8, to: u8, content: AlertContent) -> Alert {
    Alert::raise(
        AlertId::from_bytes([id; 16]),
        ProgramId::from_bytes([3; 32]),
        who(to),
        content,
        None,
        at(10),
    )
}

fn factor_alert() -> AlertContent {
    AlertContent::UnmatchedPurchase {
        purchase_ids: vec![
            PurchaseId::from_bytes([0x5a; 16]),
            PurchaseId::from_bytes([0x5b; 16]),
        ],
    }
}

#[derive(Clone, Default)]
struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for SharedBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("lock").extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn lines_of(sink: WriterSink<SharedBuffer>) -> Vec<String> {
    let bytes = sink.into_inner().0.lock().expect("lock").clone();
    String::from_utf8(bytes)
        .expect("utf-8")
        .lines()
        .map(str::to_string)
        .collect()
}

#[test]
fn fr_alr_02_the_writer_sink_names_the_two_unmatched_bodies_under_one_alert_type() {
    let sink = WriterSink::new(SharedBuffer::default());
    sink.deliver(who(1), &raise(0xa1, 1, factor_alert()))
        .expect("deliver");
    sink.deliver(who(9), &raise(0xa2, 9, AlertContent::UnmatchedSupplier))
        .expect("deliver");
    let lines = lines_of(sink);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].contains("kind=unmatched_purchase"), "{}", lines[0]);
    assert!(
        lines[0].contains("content=unmatched_purchase"),
        "{}",
        lines[0]
    );
    assert!(lines[1].contains("kind=unmatched_purchase"), "{}", lines[1]);
    assert!(
        lines[1].contains("content=unmatched_supplier"),
        "{}",
        lines[1]
    );
}

#[test]
fn i7_the_writer_sink_never_prints_a_purchase_id() {
    let sink = WriterSink::new(SharedBuffer::default());
    sink.deliver(who(1), &raise(0xa1, 1, factor_alert()))
        .expect("deliver");
    let lines = lines_of(sink);
    assert!(!lines[0].contains(&"5a".repeat(16)), "{}", lines[0]);
    assert!(!lines[0].contains(&"5b".repeat(16)), "{}", lines[0]);
}

#[test]
fn fr_alr_02_both_unmatched_contents_are_one_alert_type() {
    assert_eq!(factor_alert().kind(), AlertKind::UnmatchedPurchase);
    assert_eq!(
        AlertContent::UnmatchedSupplier.kind(),
        AlertKind::UnmatchedPurchase
    );
}

#[test]
fn fr_alr_03_unmatched_alerts_dispatch_record_and_load_back() {
    let mut log = InMemoryAlertLog::new();
    let sink = RecordingSink::new();
    let factor = raise(0xb1, 1, factor_alert());
    let supplier = raise(0xb2, 9, AlertContent::UnmatchedSupplier);
    log.append(&factor).expect("append");
    log.append(&supplier).expect("append");
    for (to, alert) in [(who(1), &factor), (who(9), &supplier)] {
        let status = dispatch(&sink, &mut log, &to, alert, at(20)).expect("dispatch");
        assert_eq!(status, DeliveryStatus::Delivered);
    }
    let delivered = sink.delivered();
    assert_eq!(delivered.len(), 2);
    assert_eq!(delivered[0].1.content(), &factor_alert());
    assert_eq!(delivered[1].1.content(), &AlertContent::UnmatchedSupplier);
    assert_eq!(
        log.delivery_history(factor.id()).last().map(|h| h.0),
        Some(DeliveryStatus::Delivered)
    );
}
