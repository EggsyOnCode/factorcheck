//! Program context: Program (SRS 3.1, 3.2; D-06, D-07, D-11). Terms, participant membership, normalization
//! profile versions and the current key epoch. Lane L2a implements.

use crate::shared::{
    CustomerId, DomainError, Ed25519PublicKey, FactorPseudonym, KeyEpoch, ParticipantId,
    ParticipantRole, ProgramId, ProgramTerms,
};
use std::collections::BTreeMap;

/// Program errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProgramError {
    /// The participant is already a member.
    #[error("participant already a member")]
    DuplicateMember,
    /// The participant is not a member.
    #[error("participant is not a member")]
    UnknownMember,
    /// A factor must have a program pseudonym and others must not.
    #[error("pseudonym does not match role")]
    PseudonymRoleMismatch,
    /// A value-object rule failed.
    #[error(transparent)]
    Domain(#[from] DomainError),
}

impl ProgramError {
    /// Stable code, `program.<variant>`; wrapped shared errors keep their `shared.*` codes.
    pub fn code(&self) -> &'static str {
        match self {
            ProgramError::DuplicateMember => "program.duplicate_member",
            ProgramError::UnknownMember => "program.unknown_member",
            ProgramError::PseudonymRoleMismatch => "program.pseudonym_role_mismatch",
            ProgramError::Domain(e) => e.code(),
        }
    }
}

/// A participant's membership in a program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Member {
    /// Role in the program.
    pub role: ParticipantRole,
    /// Opaque per-program pseudonym; present for factors only (SRS 3.3).
    pub pseudonym: Option<FactorPseudonym>,
    /// The factor's per-program pseudonym public key, the key leaf and intent signatures verify against
    /// (FR-REG-07 "program pseudonym key"). Distinct from the participant's request-signing key; present
    /// exactly when `pseudonym` is (D-49.17).
    pub pseudonym_key: Option<Ed25519PublicKey>,
}

/// Program aggregate: terms, participants, normalization profile versions, current key epoch (SRS 3.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Program {
    id: ProgramId,
    terms: ProgramTerms,
    key_epoch: KeyEpoch,
    members: BTreeMap<ParticipantId, Member>,
    profile_versions: BTreeMap<CustomerId, u32>,
    version: u64,
}

impl Program {
    /// Creates a program with the creating supplier as its first member.
    pub fn create(
        id: ProgramId,
        supplier: ParticipantId,
        terms: ProgramTerms,
        key_epoch: KeyEpoch,
    ) -> Program {
        let mut members = BTreeMap::new();
        members.insert(
            supplier,
            Member {
                role: ParticipantRole::Supplier,
                pseudonym: None,
                pseudonym_key: None,
            },
        );
        Program {
            id,
            terms,
            key_epoch,
            members,
            profile_versions: BTreeMap::new(),
            version: 0,
        }
    }

    /// Program identifier.
    pub fn id(&self) -> &ProgramId {
        &self.id
    }

    /// Program terms.
    pub fn terms(&self) -> &ProgramTerms {
        &self.terms
    }

    /// Current key epoch (the MVP has one, SRS 5.2).
    pub fn key_epoch(&self) -> KeyEpoch {
        self.key_epoch
    }

    /// Members by participant.
    pub fn members(&self) -> &BTreeMap<ParticipantId, Member> {
        &self.members
    }

    /// Pinned normalization profile version per customer (FR-INV-02).
    pub fn profile_versions(&self) -> &BTreeMap<CustomerId, u32> {
        &self.profile_versions
    }

    /// Optimistic-concurrency version as loaded (NFR-06).
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Adds a member; a factor carries its program pseudonym and the matching pseudonym public key
    /// (D-49.17).
    pub fn add_member(
        &mut self,
        participant: ParticipantId,
        role: ParticipantRole,
        pseudonym: Option<FactorPseudonym>,
        pseudonym_key: Option<Ed25519PublicKey>,
    ) -> Result<(), ProgramError> {
        let is_factor = role == ParticipantRole::Factor;
        if is_factor != (pseudonym.is_some() && pseudonym_key.is_some())
            || (!is_factor && (pseudonym.is_some() || pseudonym_key.is_some()))
        {
            return Err(ProgramError::PseudonymRoleMismatch);
        }
        if self.members.contains_key(&participant) {
            return Err(ProgramError::DuplicateMember);
        }
        self.members.insert(
            participant,
            Member {
                role,
                pseudonym,
                pseudonym_key,
            },
        );
        Ok(())
    }

    /// Pins a normalization profile version for a customer.
    pub fn pin_profile(&mut self, customer: CustomerId, version: u32) -> Result<(), ProgramError> {
        self.profile_versions.insert(customer, version);
        Ok(())
    }
}
