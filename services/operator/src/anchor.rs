//! Anchor co-signing of one operator (FR-REG-09, FR-REG-08, I6, D-09, D-s5-l5c-1).
//!
//! The operator signs the EIP-712 `Anchor` digest of `docs/wire/anchor.md` with its own secp256k1 anchor key
//! (separate from its VOPRF share). It signs only a root it recomputes from its own copy of the log, that
//! extends what it signed before (RFC 9162 consistency proof taken from its own log and verified against the
//! root in its own persistent state, never against a root the proposer supplies), and that extends the latest
//! anchor the chain holds, with the chain's next nonce (D-s5-l5c-1).

use factorcheck_domain::registry::verify_consistency;
use factorcheck_domain::shared::{MerkleRoot, ProgramId, TreeSize};
use factorcheck_ports::{Anchor, AnchorSignature, PortError, TagLogStore};
use k256::ecdsa::{RecoveryId, SigningKey};
use sha3::{Digest, Keccak256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"FCANCHR1";
const RECORD: usize = 32 + 4 + 8 + 32 + 8;
const HEADER: usize = 8 + 8 + 20 + 4;

/// The operator's secp256k1 anchor key. Zeroized on drop; `Debug` is redacted.
pub struct AnchorKey {
    key: SigningKey,
}

impl std::fmt::Debug for AnchorKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AnchorKey(<redacted>)")
    }
}

fn keccak(data: &[u8]) -> [u8; 32] {
    Keccak256::digest(data).into()
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

impl AnchorKey {
    /// Parses 32 bytes of hexadecimal, with an optional `0x` prefix and surrounding whitespace.
    /// `InvalidArgument` for any other input (wrong length, non-hex, zero or out of range).
    pub fn from_hex(text: &str) -> Result<AnchorKey, PortError> {
        let trimmed = text.trim();
        let digits = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed)
            .as_bytes();
        if digits.len() != 64 {
            return Err(PortError::InvalidArgument);
        }
        let mut bytes = Zeroizing::new([0u8; 32]);
        for (byte, pair) in bytes.iter_mut().zip(digits.chunks_exact(2)) {
            match (nibble(pair[0]), nibble(pair[1])) {
                (Some(hi), Some(lo)) => *byte = hi << 4 | lo,
                _ => return Err(PortError::InvalidArgument),
            }
        }
        let key =
            SigningKey::from_slice(bytes.as_slice()).map_err(|_| PortError::InvalidArgument)?;
        Ok(AnchorKey { key })
    }

    /// Ethereum address of the key.
    pub fn address(&self) -> [u8; 20] {
        let point = self.key.verifying_key().to_encoded_point(false);
        let hash = keccak(&point.as_bytes()[1..]);
        let mut address = [0u8; 20];
        address.copy_from_slice(&hash[12..]);
        address
    }
}

fn word(v: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

/// EIP-712 digest of `Anchor(programId, epoch, size, root, nonce)` for one chain and contract.
pub fn anchor_digest(
    chain_id: u64,
    contract: &[u8; 20],
    program: &ProgramId,
    epoch: u32,
    size: u64,
    root: &[u8; 32],
    nonce: u64,
) -> [u8; 32] {
    let mut domain = Vec::with_capacity(5 * 32);
    domain.extend_from_slice(&keccak(
        b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
    ));
    domain.extend_from_slice(&keccak(b"FactorCheck LogAnchor"));
    domain.extend_from_slice(&keccak(b"1"));
    domain.extend_from_slice(&word(chain_id));
    let mut address = [0u8; 32];
    address[12..].copy_from_slice(contract);
    domain.extend_from_slice(&address);
    let mut body = Vec::with_capacity(6 * 32);
    body.extend_from_slice(&keccak(
        b"Anchor(bytes32 programId,uint32 epoch,uint64 size,bytes32 root,uint64 nonce)",
    ));
    body.extend_from_slice(program.as_bytes());
    body.extend_from_slice(&word(u64::from(epoch)));
    body.extend_from_slice(&word(size));
    body.extend_from_slice(root);
    body.extend_from_slice(&word(nonce));
    let mut message = vec![0x19, 0x01];
    message.extend_from_slice(&keccak(&domain));
    message.extend_from_slice(&keccak(&body));
    keccak(&message)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Signed {
    program: [u8; 32],
    epoch: u32,
    size: u64,
    root: [u8; 32],
    nonce: u64,
}

/// The signing side of an operator: key, own log copy and persistent state of what it signed.
pub struct AnchorSigner {
    chain_id: u64,
    contract: [u8; 20],
    key: AnchorKey,
    log: Arc<dyn TagLogStore + Send + Sync>,
    chain: Arc<dyn Anchor + Send + Sync>,
    path: PathBuf,
    last: Mutex<BTreeMap<[u8; 32], Signed>>,
}

impl std::fmt::Debug for AnchorSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AnchorSigner")
            .field("chain_id", &self.chain_id)
            .finish_non_exhaustive()
    }
}

fn encode(chain_id: u64, contract: &[u8; 20], last: &BTreeMap<[u8; 32], Signed>) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER + RECORD * last.len() + 32);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&chain_id.to_be_bytes());
    out.extend_from_slice(contract);
    out.extend_from_slice(&u32::try_from(last.len()).unwrap_or(u32::MAX).to_be_bytes());
    for s in last.values() {
        out.extend_from_slice(&s.program);
        out.extend_from_slice(&s.epoch.to_be_bytes());
        out.extend_from_slice(&s.size.to_be_bytes());
        out.extend_from_slice(&s.root);
        out.extend_from_slice(&s.nonce.to_be_bytes());
    }
    let sum = keccak(&out);
    out.extend_from_slice(&sum);
    out
}

fn array<const N: usize>(bytes: &[u8]) -> Result<[u8; N], PortError> {
    bytes.try_into().map_err(|_| PortError::Integrity)
}

fn decode(
    bytes: &[u8],
    chain_id: u64,
    contract: &[u8; 20],
) -> Result<BTreeMap<[u8; 32], Signed>, PortError> {
    if bytes.len() < HEADER + 32 || &bytes[..8] != MAGIC {
        return Err(PortError::Integrity);
    }
    let (body, sum) = bytes.split_at(bytes.len() - 32);
    if keccak(body) != sum {
        return Err(PortError::Integrity);
    }
    if u64::from_be_bytes(array(&body[8..16])?) != chain_id || body[16..36] != contract[..] {
        return Err(PortError::Integrity);
    }
    let count = usize::try_from(u32::from_be_bytes(array(&body[36..40])?))
        .map_err(|_| PortError::Integrity)?;
    if count.checked_mul(RECORD) != Some(body.len() - HEADER) {
        return Err(PortError::Integrity);
    }
    let mut out = BTreeMap::new();
    for r in body[HEADER..].chunks_exact(RECORD) {
        let signed = Signed {
            program: array(&r[..32])?,
            epoch: u32::from_be_bytes(array(&r[32..36])?),
            size: u64::from_be_bytes(array(&r[36..44])?),
            root: array(&r[44..76])?,
            nonce: u64::from_be_bytes(array(&r[76..84])?),
        };
        if out.insert(signed.program, signed).is_some() {
            return Err(PortError::Integrity);
        }
    }
    Ok(out)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A log failure the operator cannot judge is retryable; any other answer means the log does not support the proposal.
fn log_error(e: PortError) -> PortError {
    match e {
        PortError::Unavailable | PortError::Timeout | PortError::Internal => PortError::Unavailable,
        _ => PortError::Integrity,
    }
}

impl AnchorSigner {
    /// Opens the signer for `chain_id` and `contract`. A missing `state_path` is a first run; an unreadable,
    /// truncated or foreign state (other chain or contract) is `PortError::Integrity` (fail closed).
    pub fn open(
        chain_id: u64,
        contract: [u8; 20],
        key: AnchorKey,
        log: Arc<dyn TagLogStore + Send + Sync>,
        chain: Arc<dyn Anchor + Send + Sync>,
        state_path: &Path,
    ) -> Result<AnchorSigner, PortError> {
        let last = match std::fs::read(state_path) {
            Ok(bytes) => decode(&bytes, chain_id, &contract)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(_) => return Err(PortError::Integrity),
        };
        Ok(AnchorSigner {
            chain_id,
            contract,
            key,
            log,
            chain,
            path: state_path.to_path_buf(),
            last: Mutex::new(last),
        })
    }

    /// Ethereum address of this operator's anchor key.
    pub fn address(&self) -> [u8; 20] {
        self.key.address()
    }

    fn persist(&self, last: &BTreeMap<[u8; 32], Signed>) -> Result<(), PortError> {
        use std::io::Write;
        let bytes = encode(self.chain_id, &self.contract, last);
        let temp = self.path.with_extension("tmp");
        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|_| PortError::Unavailable)?;
        }
        let mut file = std::fs::File::create(&temp).map_err(|_| PortError::Unavailable)?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|_| PortError::Unavailable)?;
        std::fs::rename(&temp, &self.path).map_err(|_| PortError::Unavailable)
    }

    fn signature(&self, s: &Signed) -> Result<AnchorSignature, PortError> {
        let digest = anchor_digest(
            self.chain_id,
            &self.contract,
            &ProgramId::from_bytes(s.program),
            s.epoch,
            s.size,
            &s.root,
            s.nonce,
        );
        let (mut sig, mut recovery) = self
            .key
            .key
            .sign_prehash_recoverable(&digest)
            .map_err(|_| PortError::Internal)?;
        if let Some(low) = sig.normalize_s() {
            sig = low;
            recovery = RecoveryId::new(!recovery.is_y_odd(), recovery.is_x_reduced());
        }
        let mut out = [0u8; 65];
        out[..64].copy_from_slice(&sig.to_bytes());
        out[64] = 27 + recovery.to_byte();
        Ok(AnchorSignature {
            signer: self.address(),
            signature: out,
        })
    }

    /// Signs `(program, epoch, size, root, nonce)` if every rule of D-s5-l5c-1 holds; `Integrity` for a
    /// refusal, `Unavailable` when the log or the state file cannot answer. Serialized: one request at a time.
    pub fn sign(
        &self,
        program: &ProgramId,
        epoch: u32,
        size: u64,
        root: &[u8; 32],
        nonce: u64,
    ) -> Result<AnchorSignature, PortError> {
        let mut guard = lock(&self.last);
        let request = Signed {
            program: *program.as_bytes(),
            epoch,
            size,
            root: *root,
            nonce,
        };
        if size == 0 {
            return Err(PortError::Integrity);
        }
        let (head, _) = self.log.head(program).map_err(log_error)?;
        if size > head.get() {
            return Err(PortError::Integrity);
        }
        let own = self
            .log
            .root_at(program, TreeSize::new(size))
            .map_err(log_error)?;
        if own.as_bytes() != root {
            return Err(PortError::Integrity);
        }
        self.check_chain(program, epoch, size, root, nonce)?;
        let Some(previous) = guard.get(program.as_bytes()).copied() else {
            return self.record(&mut guard, request);
        };
        if previous.epoch != epoch || size < previous.size {
            return Err(PortError::Integrity);
        }
        if size == previous.size {
            if previous.root != *root {
                return Err(PortError::Integrity);
            }
            // The same (size, root) again, for a nonce the chain has not used: the same answer.
            return self.signature(&request);
        }
        self.verify_extension(program, previous.size, &previous.root, size, root)?;
        self.record(&mut guard, request)
    }

    /// Rule 2 of D-s5-l5c-1: the proposal continues exactly what the chain holds (FR-REG-09 "previous anchored
    /// root"). A chain that cannot answer is `Unavailable`.
    fn check_chain(
        &self,
        program: &ProgramId,
        epoch: u32,
        size: u64,
        root: &[u8; 32],
        nonce: u64,
    ) -> Result<(), PortError> {
        let latest = self
            .chain
            .latest(program)
            .map_err(|_| PortError::Unavailable)?;
        let Some(anchored) = latest else {
            return if nonce == 1 {
                Ok(())
            } else {
                Err(PortError::Integrity)
            };
        };
        let anchored_size = anchored.size.get();
        if nonce != anchored.nonce.checked_add(1).ok_or(PortError::Integrity)?
            || size <= anchored_size
            || epoch != anchored.epoch.get()
        {
            return Err(PortError::Integrity);
        }
        let own = self
            .log
            .root_at(program, TreeSize::new(anchored_size))
            .map_err(log_error)?;
        if own.as_bytes() != anchored.root.as_bytes() {
            return Err(PortError::Integrity);
        }
        self.verify_extension(program, anchored_size, anchored.root.as_bytes(), size, root)
    }

    /// An RFC 9162 consistency proof taken from the operator's own log, verified against `(old, old_root)` it
    /// already trusts and the recomputed `(new, new_root)`.
    fn verify_extension(
        &self,
        program: &ProgramId,
        old: u64,
        old_root: &[u8; 32],
        new: u64,
        new_root: &[u8; 32],
    ) -> Result<(), PortError> {
        let proof = self
            .log
            .consistency(program, TreeSize::new(old), TreeSize::new(new))
            .map_err(log_error)?;
        if proof.old_size.get() != old || proof.new_size.get() != new {
            return Err(PortError::Integrity);
        }
        verify_consistency(
            &proof,
            &MerkleRoot::from_bytes(*old_root),
            &MerkleRoot::from_bytes(*new_root),
        )
        .map_err(|_| PortError::Integrity)
    }

    /// Persists `request` as the last signed anchor, then answers with its signature.
    fn record(
        &self,
        guard: &mut MutexGuard<'_, BTreeMap<[u8; 32], Signed>>,
        request: Signed,
    ) -> Result<AnchorSignature, PortError> {
        let answer = self.signature(&request)?;
        let mut state = guard.clone();
        state.insert(request.program, request);
        self.persist(&state)?;
        **guard = state;
        Ok(answer)
    }
}
