//! Lane L5b red tests of the operator co-signer client (FR-REG-09; D-09): `AnchorCoSigner` over the operator
//! HTTP route `POST /v1/operator/anchor-sign`. A fake operator on a loopback socket stands in for the
//! HTTP peer only; the real operator is exercised by `services/operator` and `crates/node` tests.
//!
//! Expected API (new, in `factorcheck_voprf_client`): `HttpCoSigner::new(addr: SocketAddr, signer: [u8; 20],
//! timeout: Duration) -> HttpCoSigner` implementing `factorcheck_ports::AnchorCoSigner`.

mod fr_reg_09_cosigner_client;
