//! FR-REC-07 (D-11, D-47): `InvoiceStatus::payment_state`. Paid and PartiallyPaid give Paid, Unknown gives
//! Unknown, everything else NotPaid; a source that does not report payment (`paid_status_reported` false)
//! turns a would-be NotPaid into Unknown and leaves Paid and Unknown unchanged.

use factorcheck_domain::shared::{InvoiceStatus, PaymentState};

#[test]
fn fr_rec_07_payment_state_table_when_payment_is_reported() {
    let table = [
        (InvoiceStatus::Unknown, PaymentState::Unknown),
        (InvoiceStatus::Received, PaymentState::NotPaid),
        (InvoiceStatus::Approved, PaymentState::NotPaid),
        (InvoiceStatus::Scheduled, PaymentState::NotPaid),
        (InvoiceStatus::PartiallyPaid, PaymentState::Paid),
        (InvoiceStatus::Paid, PaymentState::Paid),
        (InvoiceStatus::Rejected, PaymentState::NotPaid),
        (InvoiceStatus::Credited, PaymentState::NotPaid),
    ];
    assert_eq!(table.len(), InvoiceStatus::ALL.len());
    for (status, expected) in table {
        assert_eq!(status.payment_state(true), expected, "{status:?}");
    }
}

#[test]
fn fr_rec_07_unreported_payment_turns_not_paid_into_unknown() {
    let table = [
        (InvoiceStatus::Unknown, PaymentState::Unknown),
        (InvoiceStatus::Received, PaymentState::Unknown),
        (InvoiceStatus::Approved, PaymentState::Unknown),
        (InvoiceStatus::Scheduled, PaymentState::Unknown),
        (InvoiceStatus::PartiallyPaid, PaymentState::Paid),
        (InvoiceStatus::Paid, PaymentState::Paid),
        (InvoiceStatus::Rejected, PaymentState::Unknown),
        (InvoiceStatus::Credited, PaymentState::Unknown),
    ];
    assert_eq!(table.len(), InvoiceStatus::ALL.len());
    for (status, expected) in table {
        assert_eq!(status.payment_state(false), expected, "{status:?}");
    }
}
