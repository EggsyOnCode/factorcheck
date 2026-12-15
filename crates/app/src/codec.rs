//! Stored command responses and request hashes (NFR-07, FR-API-03; D-s4-l4a-11).
//!
//! The idempotency store keeps the response "serialized by the caller" (`IdempotencyRecord::response`). The
//! application may not depend on a serialization crate (archtest allowlist), so every replayable result type
//! implements [`Reply`], a small explicit byte format: a status byte (0 success, 1 failure) followed by the
//! payload. Only outcomes that were committed with state changes are stored as failures: the duplicate
//! rejection (D-30), offer rejections and failed evidence verification; [`encode_error`] and [`decode_error`]
//! are the closed table of those.

use crate::hashing::sha256;
use factorcheck_domain::evidence::EvidenceError;
use factorcheck_domain::financing::FinancingError;
use factorcheck_domain::registry::RegistryError;
use factorcheck_domain::shared::{
    AlertId, Ed25519Signature, EvidenceId, FactorPseudonym, Instant, KeyEpoch, LeafIndex,
    MerkleRoot, Nonce, ParticipantId, ProgramId, PurchaseId, RegistrationReceipt, RunId, Tag,
    TreeSize,
};
use factorcheck_ports::{AppError, IntentToken, VerifyError};
use std::fmt::Debug;

const OK: u8 = 0;
const FAILED: u8 = 1;

/// A command result that can be stored and replayed.
pub(crate) trait Reply: Sized {
    /// Appends the payload bytes.
    fn encode(&self, out: &mut Vec<u8>);
    /// Parses the payload bytes; `None` if malformed.
    fn decode(bytes: &[u8]) -> Option<Self>;
}

fn array<const N: usize>(bytes: &[u8]) -> Option<[u8; N]> {
    bytes.get(..N)?.try_into().ok()
}

macro_rules! fixed_reply {
    ($($ty:ty => $len:literal),+ $(,)?) => {$(
        impl Reply for $ty {
            fn encode(&self, out: &mut Vec<u8>) {
                out.extend_from_slice(self.as_bytes());
            }
            fn decode(bytes: &[u8]) -> Option<Self> {
                if bytes.len() != $len {
                    return None;
                }
                Some(<$ty>::from_bytes(array::<$len>(bytes)?))
            }
        }
    )+};
}

fixed_reply!(ProgramId => 32, ParticipantId => 16, PurchaseId => 16, RunId => 16, AlertId => 16);

impl Reply for () {
    fn encode(&self, _out: &mut Vec<u8>) {}
    fn decode(bytes: &[u8]) -> Option<Self> {
        bytes.is_empty().then_some(())
    }
}

impl Reply for Vec<EvidenceId> {
    fn encode(&self, out: &mut Vec<u8>) {
        for id in self {
            out.extend_from_slice(id.as_bytes());
        }
    }
    fn decode(bytes: &[u8]) -> Option<Self> {
        bytes
            .chunks(EvidenceId::LEN)
            .map(|chunk| EvidenceId::try_from_slice(chunk).ok())
            .collect()
    }
}

impl Reply for RegistrationReceipt {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.tag().value());
        out.extend_from_slice(&self.tag().epoch().get().to_be_bytes());
        out.extend_from_slice(&self.leaf_index().get().to_be_bytes());
        out.extend_from_slice(&self.tree_size().get().to_be_bytes());
        out.extend_from_slice(self.root().as_bytes());
    }
    fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 32 + 4 + 8 + 8 + 32 {
            return None;
        }
        let tag = Tag::new(
            array::<32>(bytes)?,
            KeyEpoch::new(u32::from_be_bytes(array::<4>(&bytes[32..])?)),
        );
        let index = LeafIndex::new(u64::from_be_bytes(array::<8>(&bytes[36..])?));
        let size = TreeSize::new(u64::from_be_bytes(array::<8>(&bytes[44..])?));
        let root = MerkleRoot::from_bytes(array::<32>(&bytes[52..])?);
        Some(RegistrationReceipt::from_verified(tag, index, size, root))
    }
}

impl Reply for IntentToken {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.factor.as_bytes());
        out.extend_from_slice(self.purchase_id.as_bytes());
        out.extend_from_slice(&self.expiry.millis().to_be_bytes());
        out.extend_from_slice(self.nonce.as_bytes());
        out.extend_from_slice(self.signature.as_bytes());
    }
    fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != 16 + 16 + 8 + 16 + 64 {
            return None;
        }
        Some(IntentToken {
            factor: FactorPseudonym::from_bytes(array::<16>(bytes)?),
            purchase_id: PurchaseId::from_bytes(array::<16>(&bytes[16..])?),
            expiry: Instant::from_millis(i64::from_be_bytes(array::<8>(&bytes[32..])?)),
            nonce: Nonce::from_bytes(array::<16>(&bytes[40..])?),
            signature: Ed25519Signature::from_bytes(array::<64>(&bytes[56..])?),
        })
    }
}

const FINANCING: [FinancingError; 9] = [
    FinancingError::AmountMismatch,
    FinancingError::IneligibleStatus,
    FinancingError::StaleEvidence,
    FinancingError::GradeBelowMinimum,
    FinancingError::AdvanceExceedsRate,
    FinancingError::ConcentrationExceeded,
    FinancingError::RegistrationMismatch,
    FinancingError::InvalidTransition,
    FinancingError::NotSettleable,
];

const VERIFY: [VerifyError; 12] = [
    VerifyError::MalformedProof,
    VerifyError::NotarySignatureInvalid,
    VerifyError::SignatureInvalid,
    VerifyError::ServerNameMismatch,
    VerifyError::SessionStale,
    VerifyError::FieldsMismatch,
    VerifyError::UnsupportedTls,
    VerifyError::AttestationChainInvalid,
    VerifyError::PcrMismatch,
    VerifyError::UserDataBindingMismatch,
    VerifyError::SimulatedNotAccepted,
    VerifyError::OutputSignatureInvalid,
];

const DUPLICATE: &str = "registry.duplicate_registration";

/// Stored form of a committed failure: its code, plus the numbers the duplicate rejection carries.
/// `None` for an error outside the closed table.
fn encode_error(error: &AppError) -> Option<Vec<u8>> {
    let code = error.code();
    let mut out = vec![FAILED, u8::try_from(code.len()).ok()?];
    out.extend_from_slice(code.as_bytes());
    match error {
        AppError::Registry(RegistryError::DuplicateRegistration {
            winning_leaf_index,
            tree_size,
        }) => {
            out.extend_from_slice(&winning_leaf_index.get().to_be_bytes());
            out.extend_from_slice(&tree_size.get().to_be_bytes());
        }
        AppError::Financing(_) | AppError::Verify(_) | AppError::Evidence(_) => {}
        _ => return None,
    }
    Some(out)
}

fn decode_error(bytes: &[u8]) -> Option<AppError> {
    let len = usize::from(*bytes.first()?);
    let code = std::str::from_utf8(bytes.get(1..1 + len)?).ok()?;
    let extra = &bytes[1 + len..];
    if code == DUPLICATE {
        return Some(AppError::Registry(RegistryError::DuplicateRegistration {
            winning_leaf_index: LeafIndex::new(u64::from_be_bytes(array::<8>(extra)?)),
            tree_size: TreeSize::new(u64::from_be_bytes(array::<8>(extra.get(8..)?)?)),
        }));
    }
    if code == EvidenceError::InvalidTransition.code() {
        return Some(AppError::Evidence(EvidenceError::InvalidTransition));
    }
    FINANCING
        .iter()
        .find(|e| e.code() == code)
        .map(|e| AppError::Financing(e.clone()))
        .or_else(|| {
            VERIFY
                .iter()
                .find(|e| e.code() == code)
                .map(|e| AppError::Verify(*e))
        })
}

/// Serializes a committed outcome; `None` when it is a failure outside the closed table.
pub(crate) fn encode_outcome<T: Reply>(outcome: &Result<T, AppError>) -> Option<Vec<u8>> {
    match outcome {
        Ok(value) => {
            let mut out = vec![OK];
            value.encode(&mut out);
            Some(out)
        }
        Err(error) => encode_error(error),
    }
}

/// Parses a stored outcome; `None` when the bytes are not a stored outcome.
pub(crate) fn decode_outcome<T: Reply>(bytes: &[u8]) -> Option<Result<T, AppError>> {
    match bytes.split_first()? {
        (&OK, payload) => T::decode(payload).map(Ok),
        (&FAILED, payload) => decode_error(payload).map(Err),
        _ => None,
    }
}

/// SHA-256 of the command kind and its canonical rendering. The rendering is the derived `Debug` text of the
/// command DTO, which is deterministic for one build (D-s4-l4a-11).
pub(crate) fn request_hash(kind: &str, command: &impl Debug) -> [u8; 32] {
    sha256(format!("{kind}|{command:?}").as_bytes())
}
