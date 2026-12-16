//! Lane L5b red tests of the operator's anchor co-signing (FR-REG-09, FR-REG-08, I6; D-09, D-49.6).
//! Lane L5c (D-s5-l5c-1) adds `fr_reg_09_cosign_recovery` and `i6_cosign_recovery_properties`; the `chain` argument
//! of `AnchorSigner::open` is new. Separate test binary from `suite` so a missing co-signing API fails only these tests.
//!
//! Expected API (new, owned by lane L5b, in `factorcheck_operator`):
//! `AnchorKey::from_hex(&str) -> Result<AnchorKey, PortError>` (zeroized, `Debug` redacted) with
//! `address(&self) -> [u8; 20]`; `AnchorSigner::open(chain_id: u64, contract: [u8; 20], key: AnchorKey,
//! log: Arc<dyn TagLogStore + Send + Sync>, state_path: &Path) -> Result<AnchorSigner, PortError>` and
//! `Operator::with_anchor_signer(self, AnchorSigner) -> Self`; route `POST /v1/operator/anchor-sign` in
//! `http::handle`.

mod common;
mod fr_reg_08_cosign_proof;
mod fr_reg_09_cosign;
mod fr_reg_09_cosign_recovery;
mod fr_reg_09_cosign_state;
mod i6_cosign_properties;
mod i6_cosign_recovery_properties;
