//! HTTP client of one operator service (`docs/api.md` section 4, operator routes).

use crate::net::exchange;
use factorcheck_domain::shared::KeyEpoch;
use factorcheck_ports::{
    BlindedElement, DleqProof, EnclaveIntentToken, EvaluatedElement, IntentToken, OperatorIndex,
    OprfOperator, PortError, SharePublicKey,
};
use serde_json::{json, Value};
use std::net::SocketAddr;

/// An [`OprfOperator`] that talks to an operator service over loopback HTTP. A refused connection is
/// `PortError::Unavailable`; a 403, 429 or 422 answer maps back to `IntentRejected`, `RateLimited` or
/// `UnknownEpoch` by the error code in the body.
#[derive(Debug, Clone)]
pub struct HttpOperator {
    addr: SocketAddr,
}

impl HttpOperator {
    /// A client for the operator listening on `addr`.
    pub fn new(addr: SocketAddr) -> HttpOperator {
        HttpOperator { addr }
    }

    fn call(&self, method: &str, target: &str, body: Option<&Value>) -> Result<Value, PortError> {
        let bytes = body.map(Value::to_string).unwrap_or_default();
        let reply = exchange(self.addr, method, target, &[], bytes.as_bytes())
            .map_err(|_| PortError::Unavailable)?;
        let parsed: Value = serde_json::from_slice(&reply.body).map_err(|_| PortError::Internal)?;
        if reply.status == 200 {
            return Ok(parsed);
        }
        let code = parsed["error"]["code"].as_str().unwrap_or_default();
        Err(port_error_from_code(code))
    }
}

/// The `PortError` with this stable code; an unknown code is `Internal`.
pub(crate) fn port_error_from_code(code: &str) -> PortError {
    [
        PortError::NotFound,
        PortError::Conflict,
        PortError::Unavailable,
        PortError::Timeout,
        PortError::Integrity,
        PortError::RateLimited,
        PortError::IntentRejected,
        PortError::UnknownEpoch,
        PortError::InvalidArgument,
    ]
    .into_iter()
    .find(|e| e.code() == code)
    .unwrap_or(PortError::Internal)
}

fn bytes_of<const N: usize>(value: &Value, field: &str) -> Result<[u8; N], PortError> {
    let text = value[field].as_str().ok_or(PortError::Internal)?;
    factorcheck_domain::shared::HexBytes::from_hex(text)
        .ok()
        .and_then(|b| b.as_slice().try_into().ok())
        .ok_or(PortError::Integrity)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn evaluation(answer: &Value) -> Result<(EvaluatedElement, DleqProof), PortError> {
    Ok((
        EvaluatedElement(bytes_of(answer, "evaluated")?),
        DleqProof(bytes_of(answer, "proof")?),
    ))
}

impl OprfOperator for HttpOperator {
    fn share_key(&self, epoch: KeyEpoch) -> Result<SharePublicKey, PortError> {
        let answer = self.call("GET", &format!("/v1/operator/keys/{}", epoch.get()), None)?;
        let operator = answer["operator"]
            .as_u64()
            .and_then(|n| u8::try_from(n).ok())
            .ok_or(PortError::Integrity)?;
        Ok(SharePublicKey {
            operator: OperatorIndex(operator),
            epoch,
            key: bytes_of(&answer, "key")?,
        })
    }

    fn evaluate(
        &self,
        intent: &IntentToken,
        blinded: &BlindedElement,
    ) -> Result<(EvaluatedElement, DleqProof), PortError> {
        let request = json!({
            "intent": {
                "factor": intent.factor.to_hex(),
                "purchase_id": intent.purchase_id.to_hex(),
                "expiry": intent.expiry.millis(),
                "nonce": intent.nonce.to_hex(),
                "signature": intent.signature.to_hex(),
            },
            "blinded": hex(&blinded.0),
        });
        evaluation(&self.call("POST", "/v1/operator/evaluate", Some(&request))?)
    }

    fn evaluate_for_run(
        &self,
        intent: &EnclaveIntentToken,
        blinded: &BlindedElement,
    ) -> Result<(EvaluatedElement, DleqProof), PortError> {
        let attestation =
            serde_json::to_value(&intent.attestation).map_err(|_| PortError::Internal)?;
        let request = json!({
            "intent": {
                "run_id": intent.run_id.to_hex(),
                "declared_invoices": intent.declared_invoices,
                "expiry": intent.expiry.millis(),
                "nonce": intent.nonce.to_hex(),
                "enclave_key": intent.enclave_key.to_hex(),
                "attestation": attestation,
                "signature": intent.signature.to_hex(),
            },
            "blinded": hex(&blinded.0),
        });
        evaluation(&self.call("POST", "/v1/operator/evaluate-run", Some(&request))?)
    }
}
