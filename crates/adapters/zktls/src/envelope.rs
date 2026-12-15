//! The presentation bytes FactorCheck stores (FR-ZK-05): a TLSNotary presentation plus the position of every
//! disclosed field. Nothing in the envelope selects or adds a trust root (D-s3-l3b-9): it carries no certificate
//! of its own beyond the server chain that the TLSNotary presentation opens, and the verifier validates that chain
//! only against the roots of its own configuration.

use bincode::Options as _;
use serde::{Deserialize, Serialize};

const MAGIC: [u8; 8] = *b"FCZKTLS1";
/// Largest presentation the verifier decodes.
pub(crate) const MAX_PRESENTATION_BYTES: u64 = 8 * 1024 * 1024;

/// Position of one disclosed field in the received transcript.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FieldSpan {
    /// Schema field name.
    pub name: String,
    /// Revealed span: member key through the value including its closing quote.
    pub reveal_start: u32,
    pub reveal_end: u32,
    /// The value text inside the revealed span.
    pub value_start: u32,
    pub value_end: u32,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Envelope {
    magic: [u8; 8],
    pub fields: Vec<FieldSpan>,
    pub presentation: Vec<u8>,
}

fn options() -> impl bincode::Options {
    bincode::options()
        .with_fixint_encoding()
        .with_limit(MAX_PRESENTATION_BYTES)
        .reject_trailing_bytes()
}

impl Envelope {
    pub(crate) fn new(fields: Vec<FieldSpan>, presentation: Vec<u8>) -> Envelope {
        Envelope {
            magic: MAGIC,
            fields,
            presentation,
        }
    }

    pub(crate) fn encode(&self) -> Option<Vec<u8>> {
        options().serialize(self).ok()
    }

    pub(crate) fn decode(bytes: &[u8]) -> Option<Envelope> {
        let envelope: Envelope = options().deserialize(bytes).ok()?;
        (envelope.magic == MAGIC).then_some(envelope)
    }
}

/// Strict decode of a serialized TLSNotary structure (the tlsn wire format is bincode with fixed integers).
pub(crate) fn decode_inner<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Option<T> {
    options().deserialize(bytes).ok()
}

/// Encode for the TLSNotary wire format.
pub(crate) fn encode_inner<T: Serialize>(value: &T) -> Option<Vec<u8>> {
    bincode::serialize(value).ok()
}
