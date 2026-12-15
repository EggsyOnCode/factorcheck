//! Request authentication (NFR-09, D-12, D-31; `docs/api.md` section 2).

use crate::{request_signing_message, HttpRequest};
use ed25519_dalek::{Signature, VerifyingKey};
use factorcheck_domain::shared::{
    Ed25519PublicKey, Instant, Nonce, ParticipantId, ID_DERIVATION_DOMAIN,
};
use factorcheck_ports::{AppError, Clock, NonceCache, ParticipantKeys};
use sha2::{Digest, Sha256};

/// Accepted distance between the request timestamp and the server clock, in milliseconds (inclusive).
pub(crate) const WINDOW_MS: u64 = 300_000;

pub(crate) const H_PARTICIPANT: &str = "X-FactorCheck-Participant";
pub(crate) const H_TIMESTAMP: &str = "X-FactorCheck-Timestamp";
pub(crate) const H_NONCE: &str = "X-FactorCheck-Nonce";
pub(crate) const H_SIGNATURE: &str = "X-FactorCheck-Signature";

/// Lowercase hex of `bytes`.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Strict lowercase hex of exactly `N` bytes.
pub(crate) fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let raw = text.as_bytes();
    if raw.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (byte, pair) in out.iter_mut().zip(raw.chunks_exact(2)) {
        let digit = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        };
        *byte = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(out)
}

/// `ParticipantId` derived from a signing key (`docs/wire/encoding.md`, identifier derivation).
pub(crate) fn derive_participant(signing_key: &[u8; 32]) -> ParticipantId {
    let mut hasher = Sha256::new();
    hasher.update(ID_DERIVATION_DOMAIN.as_bytes());
    hasher.update(b"participant");
    hasher.update([0u8]);
    hasher.update(signing_key);
    let digest = hasher.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    ParticipantId::from_bytes(id)
}

/// Where the verifying key comes from.
pub(crate) enum KeySource<'a> {
    /// The participant registry (every ordinary route).
    Registry(&'a dyn ParticipantKeys),
    /// The key in the request body (`POST /v1/participants`, self-authenticated).
    Body(Ed25519PublicKey),
}

/// Verifies the `X-FactorCheck-*` headers and returns the authenticated participant.
///
/// Order: header syntax, key lookup, timestamp window, signature, then the nonce, so a request that fails the
/// signature does not burn its nonce.
pub(crate) fn authenticate(
    req: &HttpRequest,
    keys: KeySource<'_>,
    clock: &dyn Clock,
    nonces: &dyn NonceCache,
) -> Result<ParticipantId, AppError> {
    let header = |name: &str| req.header(name).ok_or(AppError::Unauthenticated);
    let participant_text = header(H_PARTICIPANT)?;
    let timestamp_text = header(H_TIMESTAMP)?;
    let nonce_text = header(H_NONCE)?;
    let signature_text = header(H_SIGNATURE)?;

    let participant = unhex::<16>(participant_text)
        .map(ParticipantId::from_bytes)
        .ok_or(AppError::Unauthenticated)?;
    let nonce = unhex::<16>(nonce_text)
        .map(Nonce::from_bytes)
        .ok_or(AppError::Unauthenticated)?;
    let signature_bytes = unhex::<64>(signature_text).ok_or(AppError::Unauthenticated)?;
    if timestamp_text.is_empty() || !timestamp_text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AppError::Unauthenticated);
    }
    let timestamp: i64 = timestamp_text
        .parse()
        .map_err(|_| AppError::Unauthenticated)?;

    let public = match keys {
        KeySource::Registry(registry) => registry
            .signing_key(&participant)?
            .ok_or(AppError::Unauthenticated)?,
        KeySource::Body(key) => {
            if derive_participant(key.as_bytes()) != participant {
                return Err(AppError::Unauthenticated);
            }
            key
        }
    };

    let now = clock.now();
    if timestamp.abs_diff(now.millis()) > WINDOW_MS {
        return Err(AppError::Unauthenticated);
    }

    let verifying =
        VerifyingKey::from_bytes(public.as_bytes()).map_err(|_| AppError::Unauthenticated)?;
    let message = request_signing_message(
        &req.method,
        &req.target,
        &req.body,
        timestamp_text,
        nonce_text,
        req.header("Idempotency-Key"),
    );
    verifying
        .verify_strict(&message, &Signature::from_bytes(&signature_bytes))
        .map_err(|_| AppError::Unauthenticated)?;

    let expires_at = Instant::from_millis(timestamp.saturating_add(WINDOW_MS as i64));
    if !nonces.insert_if_unseen(participant.as_bytes(), &nonce, expires_at, now)? {
        return Err(AppError::Unauthenticated);
    }
    Ok(participant)
}
