//! FR-ALR-03 (D-14, D-10): the recording and writer sinks, the append-only alert log with delivery-status
//! history, and `dispatch` which records `Delivered` or `Failed` so the next tick can retry.

use factorcheck_alertsink::{dispatch, InMemoryAlertLog, RecordingSink, WriterSink};
use factorcheck_domain::reconciliation::{Alert, AlertContent, DeliveryStatus};
use factorcheck_domain::shared::{
    AlertId, Instant, KeyEpoch, LeafIndex, ParticipantId, ProgramId, Tag,
};
use factorcheck_ports::{AlertLog, AlertSink, PortError};
use std::sync::{Arc, Mutex};

fn alert_id(n: u8) -> AlertId {
    AlertId::from_bytes([n; 16])
}

fn who(n: u8) -> ParticipantId {
    ParticipantId::from_bytes([n; 16])
}

fn at(ms: i64) -> Instant {
    Instant::from_millis(1_800_000_000_000 + ms)
}

fn raised(id: u8, to: u8) -> Alert {
    Alert::raise(
        alert_id(id),
        ProgramId::from_bytes([3; 32]),
        who(to),
        AlertContent::DuplicateWinner {
            tag: Tag::new([id; 32], KeyEpoch::new(1)),
            leaf_index: LeafIndex::new(u64::from(id)),
            attempted_at: at(5),
        },
        None,
        at(10),
    )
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

#[test]
fn fr_alr_03_the_recording_sink_keeps_deliveries_in_order() {
    let sink = RecordingSink::new();
    sink.deliver(who(1), &raised(1, 1)).expect("first");
    sink.deliver(who(2), &raised(2, 2)).expect("second");
    let delivered = sink.delivered();
    assert_eq!(delivered.len(), 2);
    assert_eq!(delivered[0].0, who(1));
    assert_eq!(delivered[0].1, raised(1, 1));
    assert_eq!(delivered[1].0, who(2));
    assert_eq!(delivered[1].1.id(), &alert_id(2));
}

#[test]
fn fr_alr_03_clones_of_the_recording_sink_share_one_record() {
    let sink = RecordingSink::new();
    let other = sink.clone();
    other.deliver(who(1), &raised(1, 1)).expect("deliver");
    assert_eq!(sink.delivered().len(), 1);
}

#[test]
fn fr_alr_03_a_failing_sink_returns_its_error_and_records_nothing() {
    let sink = RecordingSink::failing(PortError::Unavailable);
    assert_eq!(
        sink.deliver(who(1), &raised(1, 1)),
        Err(PortError::Unavailable)
    );
    assert!(sink.delivered().is_empty());
}

#[test]
fn fr_alr_03_failure_injection_can_be_switched_off_for_all_clones() {
    let sink = RecordingSink::new();
    let other = sink.clone();
    sink.set_failure(Some(PortError::Timeout));
    assert_eq!(
        other.deliver(who(1), &raised(1, 1)),
        Err(PortError::Timeout)
    );
    sink.set_failure(None);
    other.deliver(who(1), &raised(1, 1)).expect("recovered");
    assert_eq!(sink.delivered().len(), 1);
}

#[test]
fn fr_alr_03_the_writer_sink_writes_one_line_per_alert_naming_recipient_alert_and_kind() {
    let buffer = SharedBuffer::default();
    let sink = WriterSink::new(buffer.clone());
    sink.deliver(who(0xab), &raised(0xcd, 0xab))
        .expect("deliver");
    sink.deliver(who(0xab), &raised(0xce, 0xab))
        .expect("deliver");
    let text = String::from_utf8(sink.into_inner().0.lock().expect("lock").clone()).expect("utf-8");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text:?}");
    assert!(text.ends_with('\n'));
    assert!(
        lines[0].contains(&"ab".repeat(16)),
        "recipient hex: {}",
        lines[0]
    );
    assert!(
        lines[0].contains(&"cd".repeat(16)),
        "alert id hex: {}",
        lines[0]
    );
    assert!(lines[0].contains("duplicate_winner"), "kind: {}", lines[0]);
    assert!(lines[1].contains(&"ce".repeat(16)));
}

#[test]
fn fr_alr_03_the_writer_sink_never_prints_the_tag_value() {
    let buffer = SharedBuffer::default();
    let sink = WriterSink::new(buffer);
    sink.deliver(who(1), &raised(0x77, 1)).expect("deliver");
    let text = String::from_utf8(sink.into_inner().0.lock().expect("lock").clone()).expect("utf-8");
    assert!(
        !text.contains(&"77".repeat(32)),
        "tags are not for stdout: {text}"
    );
}

#[test]
fn fr_alr_03_appended_alerts_start_pending_and_load_back() {
    let mut log = InMemoryAlertLog::new();
    let alert = raised(1, 1);
    log.append(&alert).expect("append");
    assert_eq!(log.load(&alert_id(1)).expect("load"), Some(alert));
    assert_eq!(
        log.delivery_status(&alert_id(1)).expect("status"),
        Some(DeliveryStatus::Pending)
    );
    assert_eq!(log.delivery_history(&alert_id(1)).len(), 1);
    assert_eq!(
        log.delivery_history(&alert_id(1))[0].0,
        DeliveryStatus::Pending
    );
}

#[test]
fn fr_alr_03_the_log_is_append_only_a_duplicate_id_conflicts() {
    let mut log = InMemoryAlertLog::new();
    log.append(&raised(1, 1)).expect("append");
    assert_eq!(log.append(&raised(1, 2)), Err(PortError::Conflict));
    assert_eq!(log.for_recipient(&who(2)).expect("list").len(), 0);
}

#[test]
fn fr_alr_03_unknown_alerts_are_not_found_or_absent() {
    let mut log = InMemoryAlertLog::new();
    assert_eq!(log.load(&alert_id(9)).expect("load"), None);
    assert_eq!(log.delivery_status(&alert_id(9)).expect("status"), None);
    assert_eq!(
        log.record_delivery(&alert_id(9), DeliveryStatus::Delivered, at(1)),
        Err(PortError::NotFound)
    );
    assert_eq!(
        log.record_consent(&alert_id(9), &who(1)),
        Err(PortError::NotFound)
    );
    assert!(log.delivery_history(&alert_id(9)).is_empty());
}

#[test]
fn fr_alr_03_delivery_history_is_kept_and_the_latest_status_wins() {
    let mut log = InMemoryAlertLog::new();
    log.append(&raised(1, 1)).expect("append");
    log.record_delivery(&alert_id(1), DeliveryStatus::Failed, at(20))
        .expect("failed");
    log.record_delivery(&alert_id(1), DeliveryStatus::Delivered, at(30))
        .expect("delivered");
    assert_eq!(
        log.delivery_status(&alert_id(1)).expect("status"),
        Some(DeliveryStatus::Delivered)
    );
    let history = log.delivery_history(&alert_id(1));
    let statuses: Vec<DeliveryStatus> = history.iter().map(|(s, _)| *s).collect();
    assert_eq!(
        statuses,
        vec![
            DeliveryStatus::Pending,
            DeliveryStatus::Failed,
            DeliveryStatus::Delivered
        ]
    );
    assert_eq!(history[1].1, at(20));
    assert_eq!(history[2].1, at(30));
}

#[test]
fn fr_alr_03_alerts_for_a_recipient_come_back_in_raise_order() {
    let mut log = InMemoryAlertLog::new();
    for (id, to) in [(3u8, 1u8), (1, 2), (2, 1)] {
        log.append(&raised(id, to)).expect("append");
    }
    let ids: Vec<AlertId> = log
        .for_recipient(&who(1))
        .expect("list")
        .iter()
        .map(|a| *a.id())
        .collect();
    assert_eq!(
        ids,
        vec![alert_id(3), alert_id(2)],
        "append order, not id order"
    );
    assert!(log.for_recipient(&who(7)).expect("list").is_empty());
}

#[test]
fn fr_alr_03_consent_goes_through_the_entity_rules() {
    let mut log = InMemoryAlertLog::new();
    log.append(&raised(1, 1)).expect("append");
    log.record_consent(&alert_id(1), &who(1))
        .expect("the recipient may consent");
    let loaded = log.load(&alert_id(1)).expect("load").expect("present");
    assert_eq!(loaded.consented(), &[who(1)]);
    // a participant that is not the recipient may not consent, and the log is unchanged
    assert!(log.record_consent(&alert_id(1), &who(2)).is_err());
    let again = log.load(&alert_id(1)).expect("load").expect("present");
    assert_eq!(again.consented(), &[who(1)]);
}

#[test]
fn fr_alr_03_dispatch_delivers_and_records_delivered() {
    let sink = RecordingSink::new();
    let mut log = InMemoryAlertLog::new();
    let alert = raised(1, 1);
    log.append(&alert).expect("append");
    let status = dispatch(&sink, &mut log, &who(1), &alert, at(40)).expect("dispatch");
    assert_eq!(status, DeliveryStatus::Delivered);
    assert_eq!(sink.delivered(), vec![(who(1), alert)]);
    assert_eq!(
        log.delivery_status(&alert_id(1)).expect("status"),
        Some(DeliveryStatus::Delivered)
    );
    assert_eq!(
        log.delivery_history(&alert_id(1)).last().map(|h| h.1),
        Some(at(40))
    );
}

#[test]
fn fr_alr_03_dispatch_records_failed_when_the_sink_fails_and_a_later_tick_can_retry() {
    let sink = RecordingSink::failing(PortError::Unavailable);
    let mut log = InMemoryAlertLog::new();
    let alert = raised(1, 1);
    log.append(&alert).expect("append");
    let status = dispatch(&sink, &mut log, &who(1), &alert, at(40))
        .expect("a sink failure is recorded, not returned");
    assert_eq!(status, DeliveryStatus::Failed);
    assert_eq!(
        log.delivery_status(&alert_id(1)).expect("status"),
        Some(DeliveryStatus::Failed)
    );
    sink.set_failure(None);
    let retry = dispatch(&sink, &mut log, &who(1), &alert, at(50)).expect("retry");
    assert_eq!(retry, DeliveryStatus::Delivered);
    let statuses: Vec<DeliveryStatus> = log
        .delivery_history(&alert_id(1))
        .iter()
        .map(|(s, _)| *s)
        .collect();
    assert_eq!(
        statuses,
        vec![
            DeliveryStatus::Pending,
            DeliveryStatus::Failed,
            DeliveryStatus::Delivered
        ]
    );
}

#[test]
fn fr_alr_03_dispatch_returns_the_logs_own_error() {
    let sink = RecordingSink::new();
    let mut log = InMemoryAlertLog::new();
    // the alert was never appended: the log cannot record the status
    let result = dispatch(&sink, &mut log, &who(1), &raised(1, 1), at(1));
    assert_eq!(result, Err(PortError::NotFound));
}
