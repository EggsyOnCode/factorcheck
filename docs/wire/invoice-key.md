# Invoice-key derivation (frozen shape, layout D-36)

Spec: FR-INV-03, FR-INV-04, I1; D-02, D-31. Rust: `derive_invoice_key` in
`crates/domain/src/receivables/mod.rs`.

> Confirmed by the user as D-36 (SRS-literal layout; no length prefixes) and D-48 (control characters rejected,
> so the layout is injective). The S0c vectors depend on it.

## Layout (D-36)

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

## Injectivity (D-48)

The layout has no length prefixes, so `CustomerInvoiceRef::new` and `PoNumber::new` reject any string containing a
control character below `0x20` (including `0x1f`). Normalization is ASCII-only (D-48): `trim` and `uppercase`
affect ASCII bytes only.

## Use

The key travels in clear from supplier to the addressed factor only; never in the public log, to other
factors, or in logs (D-06, NFR-05). `Debug` prints only the first 4 bytes. The VOPRF input is the 32-byte key.
