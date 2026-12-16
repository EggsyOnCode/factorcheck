//! HTTP surface of the operator (`docs/api.md` operator service, `docs/wire/intent.md`, `docs/wire/metrics.md`).
//! `handle` is the transport-free function behind the thin server in `main.rs`.

use crate::Operator;
use factorcheck_domain::shared::{
    Ed25519PublicKey, Ed25519Signature, FactorPseudonym, Instant, KeyEpoch, Nonce, ProgramId,
    PurchaseId, RunId,
};
use factorcheck_ports::{
    AttestationDoc, AttestationVerifier, BlindedElement, Clock, DleqProof, EnclaveIntentToken,
    EvaluatedElement, IntentToken, OprfOperator, ParticipantKeys, PortError,
};
use rand_core::{CryptoRng, RngCore};
use serde_json::{json, Value};

/// Status code and JSON (or Prometheus text) body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// HTTP status.
    pub status: u16,
    /// Response body.
    pub body: String,
}

fn ok(value: &Value) -> HttpResponse {
    HttpResponse {
        status: 200,
        body: value.to_string(),
    }
}

fn error(status: u16, error: PortError) -> HttpResponse {
    HttpResponse {
        status,
        body: json!({"error": {"code": error.code(), "message": error.to_string(), "details": {}}})
            .to_string(),
    }
}

fn status_of(error: PortError) -> u16 {
    match error {
        PortError::IntentRejected => 403,
        PortError::RateLimited => 429,
        PortError::UnknownEpoch => 422,
        PortError::InvalidArgument => 400,
        PortError::NotFound => 404,
        PortError::Unavailable => 503,
        PortError::Timeout => 504,
        PortError::Conflict => 409,
        PortError::Integrity | PortError::Internal => 500,
    }
}

fn failure(e: PortError) -> HttpResponse {
    error(status_of(e), e)
}

fn bad() -> HttpResponse {
    failure(PortError::InvalidArgument)
}

fn text<'a>(object: &'a Value, field: &str) -> Result<&'a str, PortError> {
    object
        .get(field)
        .and_then(Value::as_str)
        .ok_or(PortError::InvalidArgument)
}

fn int(object: &Value, field: &str) -> Result<i64, PortError> {
    object
        .get(field)
        .and_then(Value::as_i64)
        .ok_or(PortError::InvalidArgument)
}

fn bad_arg<T, E>(r: Result<T, E>) -> Result<T, PortError> {
    r.map_err(|_| PortError::InvalidArgument)
}

fn blinded_of(request: &Value) -> Result<BlindedElement, PortError> {
    let bytes = bad_arg(hex_array::<32>(text(request, "blinded")?))?;
    Ok(BlindedElement(bytes))
}

fn hex_array<const N: usize>(
    input: &str,
) -> Result<[u8; N], factorcheck_domain::shared::DomainError> {
    factorcheck_domain::shared::HexBytes::from_hex(input)?
        .as_slice()
        .try_into()
        .map_err(|_| factorcheck_domain::shared::DomainError::InvalidLength)
}

fn factor_intent(intent: &Value) -> Result<IntentToken, PortError> {
    Ok(IntentToken {
        factor: bad_arg(FactorPseudonym::from_hex(text(intent, "factor")?))?,
        purchase_id: bad_arg(PurchaseId::from_hex(text(intent, "purchase_id")?))?,
        expiry: Instant::from_millis(int(intent, "expiry")?),
        nonce: bad_arg(Nonce::from_hex(text(intent, "nonce")?))?,
        signature: bad_arg(Ed25519Signature::from_hex(text(intent, "signature")?))?,
    })
}

fn enclave_intent(intent: &Value) -> Result<EnclaveIntentToken, PortError> {
    let declared = int(intent, "declared_invoices")?;
    Ok(EnclaveIntentToken {
        run_id: bad_arg(RunId::from_hex(text(intent, "run_id")?))?,
        declared_invoices: bad_arg(u32::try_from(declared))?,
        expiry: Instant::from_millis(int(intent, "expiry")?),
        nonce: bad_arg(Nonce::from_hex(text(intent, "nonce")?))?,
        enclave_key: bad_arg(Ed25519PublicKey::from_hex(text(intent, "enclave_key")?))?,
        attestation: bad_arg(serde_json::from_value::<AttestationDoc>(
            intent.get("attestation").cloned().unwrap_or(Value::Null),
        ))?,
        signature: bad_arg(Ed25519Signature::from_hex(text(intent, "signature")?))?,
    })
}

fn hex(bytes: &[u8]) -> String {
    factorcheck_domain::shared::HexBytes::new(bytes.to_vec()).to_hex()
}

fn evaluation(result: Result<(EvaluatedElement, DleqProof), PortError>) -> HttpResponse {
    match result {
        Ok((evaluated, proof)) => {
            ok(&json!({"evaluated": hex(&evaluated.0), "proof": hex(&proof.0)}))
        }
        Err(e) => failure(e),
    }
}

fn unsigned(object: &Value, field: &str) -> Result<u64, PortError> {
    object
        .get(field)
        .and_then(Value::as_u64)
        .ok_or(PortError::InvalidArgument)
}

/// `POST /v1/operator/anchor-sign` (`docs/wire/anchor.md`): every refusal is 409 `port.integrity`.
fn anchor_sign<K, C, A, R>(operator: &Operator<K, C, A, R>, body: &[u8]) -> HttpResponse
where
    K: ParticipantKeys,
    C: Clock,
    A: AttestationVerifier,
    R: RngCore + CryptoRng,
{
    let parsed = serde_json::from_slice::<Value>(body)
        .map_err(|_| PortError::InvalidArgument)
        .and_then(|request| {
            Ok((
                ProgramId::from_bytes(bad_arg(hex_array::<32>(text(&request, "program_id")?))?),
                bad_arg(u32::try_from(unsigned(&request, "epoch")?))?,
                unsigned(&request, "size")?,
                bad_arg(hex_array::<32>(text(&request, "root")?))?,
                unsigned(&request, "nonce")?,
            ))
        });
    let (program, epoch, size, root, nonce) = match parsed {
        Ok(p) => p,
        Err(e) => return failure(e),
    };
    match operator.anchor_sign(&program, epoch, size, &root, nonce) {
        Ok(answer) => ok(&json!({
            "signer": hex(&answer.signer),
            "signature": hex(&answer.signature),
        })),
        Err(PortError::Integrity) => error(409, PortError::Integrity),
        Err(_) => error(503, PortError::Unavailable),
    }
}

/// Routes one request. Malformed bodies are 400; unknown routes 404.
pub fn handle<K, C, A, R>(
    operator: &Operator<K, C, A, R>,
    method: &str,
    path: &str,
    body: &[u8],
) -> HttpResponse
where
    K: ParticipantKeys,
    C: Clock,
    A: AttestationVerifier,
    R: RngCore + CryptoRng,
{
    match (method, path) {
        ("GET", "/v1/health") => ok(&json!({"status": "ok"})),
        ("GET", "/metrics") => HttpResponse {
            status: 200,
            body: operator.metrics_text(),
        },
        ("GET", p) if p.starts_with("/v1/operator/keys/") => {
            let Ok(epoch) = p["/v1/operator/keys/".len()..].parse::<u32>() else {
                return bad();
            };
            match operator.share_key(KeyEpoch::new(epoch)) {
                Ok(key) => ok(&json!({
                    "operator": key.operator.0,
                    "epoch": key.epoch.get(),
                    "key": hex(&key.key),
                })),
                Err(e) => failure(e),
            }
        }
        ("POST", "/v1/operator/evaluate") => {
            let parsed = serde_json::from_slice::<Value>(body)
                .map_err(|_| PortError::InvalidArgument)
                .and_then(|request| {
                    let intent = factor_intent(request.get("intent").unwrap_or(&Value::Null))?;
                    Ok((intent, blinded_of(&request)?))
                });
            match parsed {
                Ok((intent, blinded)) => evaluation(operator.evaluate(&intent, &blinded)),
                Err(e) => failure(e),
            }
        }
        ("POST", "/v1/operator/evaluate-run") => {
            let parsed = serde_json::from_slice::<Value>(body)
                .map_err(|_| PortError::InvalidArgument)
                .and_then(|request| {
                    let intent = enclave_intent(request.get("intent").unwrap_or(&Value::Null))?;
                    Ok((intent, blinded_of(&request)?))
                });
            match parsed {
                Ok((intent, blinded)) => evaluation(operator.evaluate_for_run(&intent, &blinded)),
                Err(e) => failure(e),
            }
        }
        ("POST", "/v1/operator/anchor-sign") => anchor_sign(operator, body),
        _ => error(404, PortError::NotFound),
    }
}
