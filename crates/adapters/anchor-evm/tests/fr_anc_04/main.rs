//! FR-ANC-04 (D-09, D-17, D-49.6): the anchor-evm adapter against a real Anvil chain.
//!
//! Every test that needs a chain starts its own `anvil` on a free port with the fixed mnemonic and kills it on
//! drop; a missing `anvil` or `forge` makes the test FAIL, never skip. The docker container on 8545 is not used.
//!
//! PROVISIONAL API (decision D-s5-l5a-1, scaffold in `src/lib.rs`):
//! `EvmAnchor::connect(AnchorEvmConfig) -> Result<EvmAnchor, PortError>` checks chain id and contract code;
//! `impl Anchor for EvmAnchor`; `anchor_digest(chain_id, &contract, &AnchorProposal) -> [u8; 32]`;
//! `SenderKey::{from_hex, from_env, from_file}`; `Deployment::load(&Path)`.
//! Error mapping (D-s5-l5a-2): wrong chain id `InvalidArgument`, no contract code at the address `NotFound`,
//! RPC unreachable `Unavailable`, receipt wait exceeded `Timeout`, `BadNonce` `Conflict`, `SizeNotIncreasing`
//! `InvalidArgument`, any signature or signer rejection `Integrity`.

mod abi;
mod common;
mod deployments;
mod digest;
mod publish;
mod rejections;
mod sender_key;
mod timeout;
