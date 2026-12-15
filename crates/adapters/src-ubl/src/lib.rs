//! UBL 2.1 and Peppol source adapter (SRS 4.2; FR-SRC-05; D-26, D-47). Skeleton only: implemented in lane L1C.

use factorcheck_domain::shared::{CustomerId, Instant, SourceId};
use factorcheck_ports::error::SourceError;
use factorcheck_ports::source::{FetchScope, SourceAdapter, SourceRecord};

/// Adapter configuration. `captured_at` is supplied by the caller; the adapter reads no clock (NFR-03).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UblConfig {
    /// Configured source identifier, copied into every `EvidenceDraft`.
    pub source_id: SourceId,
    /// Customer all documents of this source belong to.
    pub customer: CustomerId,
    /// Capture time stamped on every `EvidenceDraft`.
    pub captured_at: Instant,
}

/// UBL adapter over a set of UBL documents (raw bytes: Invoice, CreditNote or ApplicationResponse).
#[derive(Debug, Clone)]
pub struct UblAdapter {
    _config: UblConfig,
    _documents: Vec<Vec<u8>>,
}

impl UblAdapter {
    /// Builds the adapter; parsing happens in `fetch`.
    pub fn new(config: UblConfig, documents: Vec<Vec<u8>>) -> UblAdapter {
        UblAdapter {
            _config: config,
            _documents: documents,
        }
    }
}

impl SourceAdapter for UblAdapter {
    fn fetch(&self, _scope: &FetchScope) -> Result<Vec<SourceRecord>, SourceError> {
        todo!("L1c: FR-SRC-05")
    }

    fn paid_status_reported(&self) -> bool {
        todo!("L1c: FR-SRC-05 (D-47)")
    }
}
