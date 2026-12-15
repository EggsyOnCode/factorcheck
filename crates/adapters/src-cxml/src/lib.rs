//! cXML source adapter (SRS 4.2; FR-SRC-03, FR-SRC-04; D-26, D-47). Skeleton only: implemented in lane L1C.

use factorcheck_domain::shared::{CustomerId, Instant, SourceId};
use factorcheck_ports::error::SourceError;
use factorcheck_ports::source::{FetchScope, SourceAdapter, SourceRecord};

/// Adapter configuration. `captured_at` is supplied by the caller; the adapter reads no clock (NFR-03).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CxmlConfig {
    /// Configured source identifier, copied into every `EvidenceDraft`.
    pub source_id: SourceId,
    /// Customer all documents of this source belong to.
    pub customer: CustomerId,
    /// Capture time stamped on every `EvidenceDraft`.
    pub captured_at: Instant,
}

/// cXML adapter over a set of cXML documents (raw bytes, each one a full `<cXML>` payload).
#[derive(Debug, Clone)]
pub struct CxmlAdapter {
    _config: CxmlConfig,
    _documents: Vec<Vec<u8>>,
}

impl CxmlAdapter {
    /// Builds the adapter; parsing happens in `fetch`.
    pub fn new(config: CxmlConfig, documents: Vec<Vec<u8>>) -> CxmlAdapter {
        CxmlAdapter {
            _config: config,
            _documents: documents,
        }
    }
}

impl SourceAdapter for CxmlAdapter {
    fn fetch(&self, _scope: &FetchScope) -> Result<Vec<SourceRecord>, SourceError> {
        todo!("L1c: FR-SRC-03, FR-SRC-04")
    }

    fn paid_status_reported(&self) -> bool {
        todo!("L1c: FR-SRC-04 (D-47)")
    }
}
