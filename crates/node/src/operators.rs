//! HTTP client of one operator service (`docs/api.md` section 4, operator routes).

use factorcheck_domain::shared::KeyEpoch;
use factorcheck_ports::{
    BlindedElement, DleqProof, EnclaveIntentToken, EvaluatedElement, IntentToken, OprfOperator,
    PortError, SharePublicKey,
};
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
}

impl OprfOperator for HttpOperator {
    fn share_key(&self, epoch: KeyEpoch) -> Result<SharePublicKey, PortError> {
        let _ = (self.addr, epoch);
        todo!("L4node: GET /v1/operator/keys/{{epoch}}")
    }

    fn evaluate(
        &self,
        intent: &IntentToken,
        blinded: &BlindedElement,
    ) -> Result<(EvaluatedElement, DleqProof), PortError> {
        let _ = (intent, blinded);
        todo!("L4node: POST /v1/operator/evaluate")
    }

    fn evaluate_for_run(
        &self,
        intent: &EnclaveIntentToken,
        blinded: &BlindedElement,
    ) -> Result<(EvaluatedElement, DleqProof), PortError> {
        let _ = (intent, blinded);
        todo!("L4node: POST /v1/operator/evaluate-run")
    }
}
