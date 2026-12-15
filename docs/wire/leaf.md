# Tag-log leaf encoding and leaf hash (frozen shape, Stage 0)

Spec: FR-REG-07, FR-REG-08, I4, I6; D-04, D-07, D-31. Rust: `Leaf` in `crates/domain/src/shared/log.rs`.

> PENDING D-37 (owner decision, labelled by the orchestrator; `docs/decisions.md` already uses D-36 for an S0a
> entry, so numbers will be reassigned at merge): byte order and type values. Proposed and written below as
> big-endian, `0x01` register, `0x02` release. Until the user confirms, the S0c vectors and lane L2b must treat
> these two choices as provisional; everything else in this file is settled by D-07.

## Wire form (109 bytes)

| Offset | Size | Field | Encoding |
| --- | --- | --- | --- |
| 0 | 32 | `tag` | VOPRF output bytes |
| 32 | 4 | `epoch` | `u32`, big-endian (PENDING D-37) |
| 36 | 1 | `type` | `0x01` register, `0x02` release (PENDING D-37) |
| 37 | 8 | `ref_index` | `u64`, big-endian (PENDING D-37); 0 for a register leaf (D-07); for a release, the leaf index of the register leaf it releases |
| 45 | 64 | `sig` | ed25519 signature |

No amounts, dates or identities appear in a leaf (FR-REG-07).

## Signature (D-07, D-31)

`sig` is ed25519, by the registering factor's program pseudonym key (registered through `register_participant`),
over the bytes

```text
"factorcheck/leaf/v1" (19 ASCII bytes, `LEAF_SIGNATURE_DOMAIN`) || tag || epoch || type || ref_index
```

that is the domain string followed by the first 45 bytes of the wire form. No length prefix, no terminator.
The original text used `"assay/leaf/v1"`; D-31 renamed it.

## Leaf hash and tree (RFC 9162)

- Leaf hash `= SHA-256(0x00 || leaf wire bytes (109))` (D-07, `MERKLE_LEAF_PREFIX`).
- Interior node `= SHA-256(0x01 || left || right)` (`MERKLE_NODE_PREFIX`).
- Tree hash, inclusion proofs and consistency proofs follow RFC 9162 sections 2.1.1 to 2.1.4 exactly; the root of
  an empty tree is `SHA-256("")`.
- Proof wire form (HTTP): `{"leaf_index", "tree_size", "path": [hex32, ...]}` and
  `{"old_size", "new_size", "path": [hex32, ...]}`, with `path` in RFC 9162 order.

## Rules (D-04, D-30)

- At most one active registration per tag at every size (I4). A register leaf whose tag is already active is
  never written; the rejection is `registry.duplicate_registration` and the tree size and root are unchanged.
- A release leaf carries the tag of the register leaf it references; it is appended when the owning purchase
  reaches a terminal state (FR-FIN-08). A released tag may be registered again by a new register leaf (SRS 5.2).
- Leaves are never modified or removed (SRS 3.2).

## Vectors

Provided by lane S0c under `testdata/vectors/` (leaf signature vectors with `factorcheck/leaf/v1`, RFC 9162
tree vectors). They must be regenerated if D-37 is answered differently from the proposal.
