//! Chain access: connect checks, publish, latest, error mapping (D-s5-l5a-2, D-s5-l5a-3).

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use alloy::consensus::Transaction as _;
use alloy::primitives::{Address, Bytes, Signature, B256};
use alloy::providers::{DynProvider, Provider, ProviderBuilder};

use alloy::rpc::types::{Filter, Log, TransactionRequest};
use alloy::sol;
use alloy::sol_types::{SolCall, SolEvent};
use alloy::transports::{RpcError, TransportErrorKind};
use factorcheck_domain::shared::{KeyEpoch, MerkleRoot, ProgramId, TreeSize};
use factorcheck_ports::{AnchorProposal, AnchorSignature, PortError, SignedAnchor, TxRef};

use crate::AnchorEvmConfig;

sol!(LogAnchor, "abi/LogAnchor.json");

/// Identity of an anchor for in-flight tracking: program, epoch, size, root, nonce.
pub(crate) type AnchorKey = ([u8; 32], u32, u64, [u8; 32], u64);

type InFlight = Mutex<BTreeMap<AnchorKey, [u8; 32]>>;

/// Upper bound for plain RPC calls (reads, connect checks).
const RPC_TIMEOUT: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(50);

pub(crate) struct Chain {
    provider: DynProvider,
    chain_id: u64,
    contract: Address,
    receipt_timeout: Duration,
    /// Serialises the estimate-and-send step so concurrent publishes do not pick the same nonce.
    send_lock: tokio::sync::Mutex<()>,
}

fn map_transport(e: RpcError<TransportErrorKind>) -> PortError {
    if let Some(payload) = e.as_error_resp() {
        if let Some(err) = payload.as_decoded_interface_error::<LogAnchor::LogAnchorErrors>() {
            return map_revert(&err);
        }
    }
    PortError::Unavailable
}

fn map_revert(e: &LogAnchor::LogAnchorErrors) -> PortError {
    use LogAnchor::LogAnchorErrors as E;
    match e {
        E::BadNonce(_) => PortError::Conflict,
        E::SizeNotIncreasing(_) => PortError::InvalidArgument,
        E::TooFewSignatures(_)
        | E::UnknownSigner(_)
        | E::SignersNotAscending(_)
        | E::BadSignature(_) => PortError::Integrity,
    }
}

async fn bounded<T>(
    f: impl std::future::IntoFuture<Output = Result<T, RpcError<TransportErrorKind>>>,
) -> Result<T, PortError> {
    match tokio::time::timeout(RPC_TIMEOUT, f.into_future()).await {
        Ok(r) => r.map_err(map_transport),
        Err(_) => Err(PortError::Timeout),
    }
}

fn txref(hash: B256) -> TxRef {
    TxRef(format!(
        "0x{}",
        alloy::primitives::hex::encode(hash.as_slice())
    ))
}

fn key_of(a: &SignedAnchor) -> AnchorKey {
    (
        *a.program_id.as_bytes(),
        a.epoch.get(),
        a.size.get(),
        *a.root.as_bytes(),
        a.nonce,
    )
}

impl Chain {
    pub(crate) async fn connect(cfg: AnchorEvmConfig) -> Result<Chain, PortError> {
        let url = cfg
            .rpc_url
            .parse()
            .map_err(|_| PortError::InvalidArgument)?;
        // Simple nonce management reads the pending count on every send; the caching manager would burn a nonce
        // whenever estimation reverts and then strand later transactions.
        let provider = ProviderBuilder::default()
            .with_simple_nonce_management()
            .with_gas_estimation()
            .fetch_chain_id()
            .wallet(cfg.sender.signer())
            .connect_http(url)
            .erased();
        let contract = Address::from(cfg.contract);
        let id = bounded(provider.get_chain_id()).await?;
        if id != cfg.chain_id {
            return Err(PortError::InvalidArgument);
        }
        let code = bounded(provider.get_code_at(contract)).await?;
        if code.is_empty() {
            return Err(PortError::NotFound);
        }
        Ok(Chain {
            provider,
            chain_id: cfg.chain_id,
            contract,
            receipt_timeout: cfg.receipt_timeout,
            send_lock: tokio::sync::Mutex::new(()),
        })
    }

    async fn record(&self, program: B256) -> Result<ILogAnchor::AnchorRecord, PortError> {
        let req = TransactionRequest::default().to(self.contract).input(
            LogAnchor::latestCall { programId: program }
                .abi_encode()
                .into(),
        );
        let out = bounded(self.provider.call(req)).await?;
        LogAnchor::latestCall::abi_decode_returns(&out).map_err(|_| PortError::Integrity)
    }

    /// The `AnchorPublished` log of `program` with `nonce`.
    async fn log_of(&self, program: B256, nonce: u64) -> Result<Log, PortError> {
        let filter = Filter::new()
            .address(self.contract)
            .event_signature(LogAnchor::AnchorPublished::SIGNATURE_HASH)
            .topic1(program)
            .from_block(0u64);
        let logs = bounded(self.provider.get_logs(&filter)).await?;
        logs.into_iter()
            .rev()
            .find(|l| {
                l.log_decode::<LogAnchor::AnchorPublished>()
                    .is_ok_and(|d| d.inner.data.nonce == nonce)
            })
            .ok_or(PortError::Integrity)
    }

    /// Waits for the receipt; `Ok(true)` when mined with status 1, `Ok(false)` when mined and reverted.
    async fn wait_receipt(&self, hash: B256) -> Result<bool, PortError> {
        let deadline = tokio::time::Instant::now() + self.receipt_timeout;
        loop {
            if let Some(r) = bounded(self.provider.get_transaction_receipt(hash)).await? {
                return Ok(r.status());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(PortError::Timeout);
            }
            tokio::time::sleep(POLL).await;
        }
    }

    pub(crate) async fn publish(
        &self,
        in_flight: &InFlight,
        a: &SignedAnchor,
    ) -> Result<TxRef, PortError> {
        let key = key_of(a);
        let program = B256::from(key.0);
        let pending = in_flight
            .lock()
            .map_err(|_| PortError::Internal)?
            .get(&key)
            .copied();
        if let Some(h) = pending {
            let hash = B256::from(h);
            if self.wait_receipt(hash).await? {
                forget(in_flight, &key)?;
                return Ok(txref(hash));
            }
            forget(in_flight, &key)?;
        }

        let rec = self.record(program).await?;
        if rec.nonce == a.nonce
            && rec.epoch == a.epoch.get()
            && rec.size == a.size.get()
            && rec.root.0 == key.3
        {
            let log = self.log_of(program, a.nonce).await?;
            let hash = log.transaction_hash.ok_or(PortError::Integrity)?;
            return Ok(txref(hash));
        }

        let sigs: Vec<Bytes> = a
            .signatures
            .iter()
            .map(|s| Bytes::copy_from_slice(&s.signature))
            .collect();
        let call = LogAnchor::publishCall {
            programId: program,
            epoch: a.epoch.get(),
            size: a.size.get(),
            root: B256::from(key.3),
            nonce: a.nonce,
            signatures: sigs,
        };
        let req = TransactionRequest::default()
            .to(self.contract)
            .input(call.abi_encode().into());
        let hash = {
            let _guard = self.send_lock.lock().await;
            *bounded(self.provider.send_transaction(req))
                .await?
                .tx_hash()
        };
        in_flight
            .lock()
            .map_err(|_| PortError::Internal)?
            .insert(key, hash.0);
        let ok = self.wait_receipt(hash).await?;
        forget(in_flight, &key)?;
        if ok {
            Ok(txref(hash))
        } else {
            // Mined but reverted: the chain moved between estimation and inclusion (another publisher won).
            Err(PortError::Conflict)
        }
    }

    pub(crate) async fn latest(
        &self,
        program: &ProgramId,
    ) -> Result<Option<SignedAnchor>, PortError> {
        let pid = B256::from(*program.as_bytes());
        let rec = self.record(pid).await?;
        if rec.nonce == 0 {
            return Ok(None);
        }
        let log = self.log_of(pid, rec.nonce).await?;
        let hash = log.transaction_hash.ok_or(PortError::Integrity)?;
        let tx = bounded(self.provider.get_transaction_by_hash(hash))
            .await?
            .ok_or(PortError::Integrity)?;
        if tx.to() != Some(self.contract) {
            return Err(PortError::Integrity);
        }
        let call =
            LogAnchor::publishCall::abi_decode(tx.input()).map_err(|_| PortError::Integrity)?;
        if call.programId != pid
            || call.epoch != rec.epoch
            || call.size != rec.size
            || call.root != rec.root
            || call.nonce != rec.nonce
        {
            return Err(PortError::Integrity);
        }
        let proposal = AnchorProposal {
            program_id: *program,
            epoch: KeyEpoch::new(rec.epoch),
            size: TreeSize::new(rec.size),
            root: MerkleRoot::from_bytes(rec.root.0),
            nonce: rec.nonce,
        };
        let digest = B256::from(crate::anchor_digest(
            self.chain_id,
            &self.contract.0 .0,
            &proposal,
        ));
        let mut signatures = Vec::with_capacity(call.signatures.len());
        for raw in &call.signatures {
            let sig = Signature::from_raw(raw).map_err(|_| PortError::Integrity)?;
            let signer = sig
                .recover_address_from_prehash(&digest)
                .map_err(|_| PortError::Integrity)?;
            let signature: [u8; 65] = raw.as_ref().try_into().map_err(|_| PortError::Integrity)?;
            signatures.push(AnchorSignature {
                signer: signer.0 .0,
                signature,
            });
        }
        Ok(Some(SignedAnchor {
            program_id: proposal.program_id,
            epoch: proposal.epoch,
            size: proposal.size,
            root: proposal.root,
            nonce: proposal.nonce,
            signatures,
        }))
    }
}

fn forget(in_flight: &InFlight, key: &AnchorKey) -> Result<(), PortError> {
    in_flight
        .lock()
        .map_err(|_| PortError::Internal)?
        .remove(key);
    Ok(())
}
