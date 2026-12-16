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
(D-49.6), which rejects duplicate signers without a set lookup; fewer than 2 valid signatures from
the three operator addresses reverts. `SignedAnchor.signatures` carries the same order.

## Chains (D-17)

Anvil chain id 31337 (automated). Base Sepolia chain id 84532, address pending a user-run broadcast. Deploy
scripts pin the chain id; addresses go in `contracts/deployments/*.json` (lane L5a).

## Operator co-sign endpoint (FR-REG-09, lane L5b)

`POST /v1/operator/anchor-sign`, `Content-Type: application/json`, no participant signature (D-s5-l5b-4).

```text
request  {"program_id": hex32, "epoch": u32, "size": u64, "root": hex32, "nonce": u64}
200      {"signer": hex20, "signature": hex65}      r || s || v, v 27 or 28, low-s, over the digest above
409      {"error": {"code": "port.integrity", ...}}  every refusal
400      {"error": {"code": "port.invalid_argument", ...}}  malformed body
503      {"error": {"code": "port.unavailable", ...}}  no anchor signer configured, or the log cannot answer
```

The operator signs only if (1) epoch (and, for a standalone operator, program) are its own; (2) `root` equals the
root its own copy of the log has at `size`; (3) it reads the chain's latest anchor for the program first, on every
request, and `nonce` is that anchor's nonce plus one (1 when there is none), `size` exceeds the anchor's size, the
epoch equals the anchor's, the anchor's root equals its own log's root at the anchor's size, and the RFC 9162
consistency proof, taken from its own log, verifies from the anchored (size, root) to `(size, root)` (FR-REG-09's
previous anchored root); (4) from its own state: `size` is at least the last size it signed for the program, with the
same root when equal, and the consistency proof from its own last signed (size, root) verifies when greater. The new
state is stored before the answer; the stored size never decreases. A chain that cannot answer gives 503 and no
signature. An identical repeat of its last signed request is answered again with the same signature while the chain
has not used the nonce; once it has, the request is refused. (D-s5-l5c-1, amending D-s5-l5b-1 and D-s5-l5b-2.) The client is `HttpCoSigner` in `crates/adapters/voprf-client`.
