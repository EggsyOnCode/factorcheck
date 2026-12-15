//! String enums shared across contexts (SRS 3.3, 5; D-02, D-03, D-05, D-06, D-11).
//!
//! The strings are the stable wire and storage forms.

string_enum! {
    /// Currency of a `Money` value; USD only in the MVP (SRS 3.3).
    #[derive(PartialOrd, Ord)]
    pub enum Currency {
        /// US dollars, minor unit cents.
        Usd => "USD",
    }
}

string_enum! {
    /// Kind of a `CustomerId` (SRS 3.3, D-01): both are 9 digits.
    #[derive(PartialOrd, Ord)]
    pub enum CustomerKind {
        /// US employer identification number.
        Ein => "ein",
        /// D-U-N-S number.
        Duns => "duns",
    }
}

impl CustomerKind {
    /// ASCII kind byte used in the invoice-key preimage: `E` or `D` (FR-INV-03, D-02).
    pub fn key_byte(self) -> u8 {
        match self {
            CustomerKind::Ein => b'E',
            CustomerKind::Duns => b'D',
        }
    }
}

string_enum! {
    /// Evidence grade with total order A > B > C (SRS 3.3). Declaration order is C, B, A so the derived
    /// `Ord` gives that order.
    #[derive(PartialOrd, Ord)]
    pub enum EvidenceGrade {
        /// Supplier self-reported (FR-SRC-02).
        C => "C",
        /// Customer-side record with weak provenance (FR-SRC-02).
        B => "B",
        /// Customer-side record with proven provenance (FR-SRC-02).
        A => "A",
    }
}

string_enum! {
    /// How an invoice fact is known (SRS 3.3, FR-SRC-02).
    pub enum EvidenceMethod {
        /// TLSNotary presentation (FR-ZK-02).
        ZkTlsPresentation => "zk_tls_presentation",
        /// Fetch by an enclave connector (FR-SRC-06).
        EnclaveConnector => "enclave_connector",
        /// Structured message with a verified signature (FR-SRC-02).
        SignedMessage => "signed_message",
        /// Structured message without provenance (FR-SRC-02, D-05).
        Unverified => "unverified",
    }
}

string_enum! {
    /// Where a record came from (FR-SRC-02, D-05).
    pub enum SourceType {
        /// Customer's portal, reached over zkTLS or a connector.
        CustomerPortal => "customer_portal",
        /// Customer-side e-invoicing network (cXML, UBL).
        CustomerNetwork => "customer_network",
        /// Supplier's own system.
        SupplierSystem => "supplier_system",
        /// Collection bank (FR-SRC-08).
        Bank => "bank",
        /// Factor-book export (FR-SRC-09).
        FactorBook => "factor_book",
    }
}

string_enum! {
    /// Customer-side invoice status (SRS 3.3, D-02). The D-02 order is given by [`InvoiceStatus::rank`]:
    /// `Unknown < Received < Approved < Scheduled < PartiallyPaid < Paid`; `Rejected` and `Credited` are
    /// outside the order and reachable from any status. Declaration order is NOT the D-02 order.
    pub enum InvoiceStatus {
        /// No status known (D-02, FR-SRC-04).
        Unknown => "unknown",
        /// Received by the customer.
        Received => "received",
        /// Approved for payment.
        Approved => "approved",
        /// Payment scheduled.
        Scheduled => "scheduled",
        /// Partly paid.
        PartiallyPaid => "partially_paid",
        /// Fully paid.
        Paid => "paid",
        /// Rejected; terminal (D-02).
        Rejected => "rejected",
        /// Credited (credit note, FR-INV-05).
        Credited => "credited",
    }
}

impl InvoiceStatus {
    /// Position in the D-02 order (`Unknown` 0 to `Paid` 5); `None` for `Rejected` and `Credited`.
    pub fn rank(self) -> Option<u8> {
        match self {
            InvoiceStatus::Unknown => Some(0),
            InvoiceStatus::Received => Some(1),
            InvoiceStatus::Approved => Some(2),
            InvoiceStatus::Scheduled => Some(3),
            InvoiceStatus::PartiallyPaid => Some(4),
            InvoiceStatus::Paid => Some(5),
            InvoiceStatus::Rejected | InvoiceStatus::Credited => None,
        }
    }

    /// Payment state derived from status (D-11, FR-REC-07): Paid and PartiallyPaid give
    /// [`PaymentState::Paid`], Unknown gives [`PaymentState::Unknown`], everything else `NotPaid`.
    /// D-47: when the source does not report payment (`paid_status_reported` is false, for example cXML,
    /// FR-SRC-04) a status that would give `NotPaid` gives `Unknown` instead.
    pub fn payment_state(self, paid_status_reported: bool) -> PaymentState {
        match self {
            InvoiceStatus::Paid | InvoiceStatus::PartiallyPaid => PaymentState::Paid,
            InvoiceStatus::Unknown => PaymentState::Unknown,
            _ if paid_status_reported => PaymentState::NotPaid,
            _ => PaymentState::Unknown,
        }
    }
}

string_enum! {
    /// Customer-side payment state for remittance checks (D-11, I9, FR-REC-07).
    pub enum PaymentState {
        /// Status Paid or PartiallyPaid: payment known.
        Paid => "paid",
        /// A known status that is neither paid state.
        NotPaid => "not_paid",
        /// Status Unknown: report Unknown, never a break (FR-REC-07, FR-SRC-04).
        Unknown => "unknown",
    }
}

string_enum! {
    /// Leaf type of the tag log (FR-REG-07). The wire byte values are D-37 (docs/wire/leaf.md).
    pub enum LeafType {
        /// A registration (FR-REG-07).
        Register => "register",
        /// A release of an earlier registration (FR-REG-07, SRS 3.2 Release).
        Release => "release",
    }
}

string_enum! {
    /// Role of a participant (SRS 1.3, 3.1 Participants).
    pub enum ParticipantRole {
        /// Seller of goods.
        Supplier => "supplier",
        /// Account debtor.
        Customer => "customer",
        /// Invoice buyer.
        Factor => "factor",
        /// VOPRF key-share holder (FR-REG-01).
        Operator => "operator",
    }
}

string_enum! {
    /// Rounding direction for integer proportional maths (D-01).
    pub enum Rounding {
        /// Floor; used on customer-side amounts and FR-FIN-05.
        Down => "down",
        /// Ceiling; used on factor-side amounts, bucket ratios and attributable amounts.
        Up => "up",
    }
}

string_enum! {
    /// Stored reason code of a Rejected purchase (D-06, D-03, FR-FIN-02, FR-FIN-03, FR-SCN-03).
    pub enum RejectReason {
        /// An attached evidence item failed verification (FR-FIN-02).
        EvidenceFailed => "evidence_failed",
        /// Attached evidence was stale at offer time (SRS 5.1 Offered to Rejected).
        EvidenceStale => "evidence_stale",
        /// Evidence grade below the program minimum (I2, scenario 3).
        GradeBelowMinimum => "grade_below_minimum",
        /// Face amount above the customer approved amount (FR-FIN-03 ErrAmountMismatch).
        AmountMismatch => "amount_mismatch",
        /// Status outside the program's eligible set (FR-FIN-03 ErrIneligibleStatus).
        IneligibleStatus => "ineligible_status",
        /// The tag already had an active registration (FR-REG-04, D-04).
        DuplicateTag => "duplicate_tag",
    }
}

string_enum! {
    /// How a purchase reached a terminal state; payload of `PurchaseClosed` (FR-FIN-08, D-03).
    pub enum PurchaseOutcome {
        /// Rejected (offer, verification or duplicate); has no registration to release when none exists.
        Rejected => "rejected",
        /// Withdrawn from Registered (D-03).
        Withdrawn => "withdrawn",
        /// Bought back (D-06).
        Repurchased => "repurchased",
        /// Declared defaulted (D-06).
        Defaulted => "defaulted",
        /// Customer paid and the factor was remitted (FR-FIN-07).
        Settled => "settled",
    }
}

string_enum! {
    /// Why an EvidenceRecord was rejected (FR-ZK-03, FR-SRC-02, D-05); mirrors `VerifyError`.
    pub enum EvidenceRejection {
        /// Notary signature invalid (FR-ZK-03).
        NotarySignatureInvalid => "notary_signature_invalid",
        /// Signed-message signature invalid; never downgraded to B (D-05).
        SignatureInvalid => "signature_invalid",
        /// Server name differs from the adapter's expected host (FR-ZK-03).
        ServerNameMismatch => "server_name_mismatch",
        /// Session older than the freshness limit (FR-ZK-03).
        SessionStale => "session_stale",
        /// Disclosed fields differ from the field map (FR-ZK-03).
        FieldsMismatch => "fields_mismatch",
        /// TLS 1.3-only endpoint (FR-ZK-04).
        UnsupportedTls => "unsupported_tls",
        /// Proof could not be parsed.
        MalformedProof => "malformed_proof",
    }
}
