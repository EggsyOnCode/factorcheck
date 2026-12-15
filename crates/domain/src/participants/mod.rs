//! Participants context: Participant (SRS 3.1; D-07, D-09, D-12). Suppliers, customers, factors, operators
//! and their keys. Lane L2a implements.

use crate::shared::{DomainError, Ed25519PublicKey, ParticipantId, ParticipantRole};

/// Participants errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParticipantsError {
    /// An operator must have an anchor address and others must not.
    #[error("anchor address does not match role")]
    AnchorAddressRoleMismatch,
    /// A value-object rule failed.
    #[error(transparent)]
    Domain(#[from] DomainError),
}

impl ParticipantsError {
    /// Stable code, `participants.<variant>`; wrapped shared errors keep their `shared.*` codes.
    pub fn code(&self) -> &'static str {
        match self {
            ParticipantsError::AnchorAddressRoleMismatch => {
                "participants.anchor_address_role_mismatch"
            }
            ParticipantsError::Domain(e) => e.code(),
        }
    }
}

/// Participant aggregate: identity, role and keys (SRS 3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Participant {
    id: ParticipantId,
    role: ParticipantRole,
    label: String,
    signing_key: Ed25519PublicKey,
    anchor_address: Option<[u8; 20]>,
    version: u64,
}

impl Participant {
    /// Registers a participant. `signing_key` is the ed25519 key used for request signatures only; a factor's leaf and intent
    /// signatures use a separate per-program pseudonym key held in `Program` membership (D-49.17, D-07, D-12). `anchor_address` is the
    /// secp256k1 anchor-signing address of an operator (D-09).
    pub fn register(
        id: ParticipantId,
        role: ParticipantRole,
        label: &str,
        signing_key: Ed25519PublicKey,
        anchor_address: Option<[u8; 20]>,
    ) -> Result<Participant, ParticipantsError> {
        if (role == ParticipantRole::Operator) != anchor_address.is_some() {
            return Err(ParticipantsError::AnchorAddressRoleMismatch);
        }
        Ok(Participant {
            id,
            role,
            label: label.to_string(),
            signing_key,
            anchor_address,
            version: 0,
        })
    }

    /// Participant identifier.
    pub fn id(&self) -> &ParticipantId {
        &self.id
    }

    /// Role.
    pub fn role(&self) -> ParticipantRole {
        self.role
    }

    /// Display label (never an identity claim).
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Ed25519 public key.
    pub fn signing_key(&self) -> &Ed25519PublicKey {
        &self.signing_key
    }

    /// Operator anchor-signing address (D-09).
    pub fn anchor_address(&self) -> Option<&[u8; 20]> {
        self.anchor_address.as_ref()
    }

    /// Optimistic-concurrency version as loaded (NFR-06).
    pub fn version(&self) -> u64 {
        self.version
    }
}
