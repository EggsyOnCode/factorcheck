# Invoice-key derivation (frozen shape, layout PENDING)

Spec: FR-INV-03, FR-INV-04, I1; D-02, D-31. Rust: `derive_invoice_key` in
`crates/domain/src/receivables/mod.rs`.

> PENDING D-36 (owner decision, labelled by the orchestrator; `docs/decisions.md` already has a D-36 entry from
> lane S0a, so numbers will be reassigned at merge): the exact preimage layout. Proposed and written below as
> the SRS-literal layout. The S0c key-derivation vectors depend on it.

## Proposed layout (SRS-literal)

```text
invoice_key = SHA-256( "factorcheck/v1"
                       || customer_id
                       || 0x1f
                       || norm(po_no)
                       || 0x1f
                       || norm(customer_invoice_ref) )
```

- `"factorcheck/v1"` is `INVOICE_KEY_DOMAIN`, 14 ASCII bytes, no terminator, no length prefix (original
  `"assay/v1"`, D-31).
- `customer_id` is 10 ASCII bytes: the kind byte `E` (EIN) or `D` (DUNS) followed by the 9 digits (D-02).
- `0x1f` is `KEY_FIELD_SEPARATOR`.
- `norm(x)` is the UTF-8 bytes of the reference after the customer's normalization profile
  (`docs/wire/normalization-profile.md`). The profile used is the version pinned in the program for that
  customer (`Program::profile_versions`).
- The supplier's own invoice number is never an input (FR-INV-04).
- The function is pure (FR-INV-03): same inputs, same 32 bytes.

## Open point for the owner (part of D-36)

The layout has no length prefixes, so two different field pairs can collide if a normalized field may contain
`0x1f`. Proposal: `CustomerInvoiceRef::new` and `PoNumber::new` reject any string containing a control
character below `0x20` (including `0x1f`), which makes the layout injective. If the owner prefers length
prefixes instead, the layout changes and the vectors with it. Until answered, lane L1a implements the proposal
above including the control-character rejection.

## Use

The key travels in clear from supplier to the addressed factor only; never in the public log, to other
factors, or in logs (D-06, NFR-05). `Debug` prints only the first 4 bytes. The VOPRF input is the 32-byte key.
