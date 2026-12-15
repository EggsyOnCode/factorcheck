# LogAnchor ABI and EIP-712 anchor type (frozen)

Spec: FR-REG-09, FR-ANC-01 to FR-ANC-04, I6; D-09, D-17. Solidity: `contracts/src/ILogAnchor.sol` (solc 0.8.28,
pinned in `contracts/foundry.toml`). Rust: `SignedAnchor` in `crates/ports/src/log.rs`.

## Call

```text
publish(bytes32 programId, uint32 epoch, uint64 size, bytes32 root, uint64 nonce, bytes[] signatures)
```

Operator addresses (three) are constructor arguments and immutable; threshold 2 (FR-ANC-01). `size` must be
strictly greater than the latest anchored size (FR-ANC-02, D-09). `nonce` must equal the latest nonce plus one
per program, first nonce 1 (FR-ANC-03, D-09). The contract stores `(epoch, size, root, nonce, timestamp)` per
program and emits `AnchorPublished`.

## EIP-712

```text
EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)
  name = "FactorCheck LogAnchor", version = "1"
Anchor(bytes32 programId,uint32 epoch,uint64 size,bytes32 root,uint64 nonce)
digest = keccak256(0x1901 || domainSeparator || keccak256(ANCHOR_TYPEHASH || programId || epoch || size || root || nonce))
```

Each field in `hashStruct` is encoded as a 32-byte word (`uint32`, `uint64` big-endian right-aligned).
`ANCHOR_TYPEHASH = keccak256("Anchor(bytes32 programId,uint32 epoch,uint64 size,bytes32 root,uint64 nonce)")`
(`ANCHOR_EIP712_TYPE`). `programId` is the 32-byte Rust `ProgramId`; `root` is the RFC 9162 root.

## Signatures

Each operator has a separate secp256k1 anchor key (D-09). A signature is 65 bytes `r || s || v` (`v` 27 or 28,
low-`s` enforced). The `signatures` array is ordered by strictly ascending recovered signer address
(PROVISIONAL D-S0b-9), which rejects duplicate signers without a set lookup; fewer than 2 valid signatures from
the three operator addresses reverts. `SignedAnchor.signatures` carries the same order.

## Chains (D-17)

Anvil chain id 31337 (automated). Base Sepolia chain id 84532, address pending a user-run broadcast. Deploy
scripts pin the chain id; addresses go in `contracts/deployments/*.json` (lane L5a).
