# Test vector manifest (lane S0c)

Regenerate everything with `scripts/vectors/regen.sh` (python3 -I; tested on Python 3.14.3; set RFC9497_TXT=<path> to skip the download). Output is deterministic (two runs verified byte-identical). Hex is lowercase. The RFC text is never committed; the run prints its SHA-256 (expected 95160517617374655fe23af2c6cec311eae326deb7689239f97641fd5a560432 for the copy used).

| File | Source | SHA-256 |
| --- | --- | --- |
| voprf_ristretto255_sha512.json | RFC 9497 Appendix A.1.2 (VOPRF mode 0x01, ristretto255-SHA512), transcribed by scripts/vectors/voprf_extract.py (fetched from rfc-editor.org). Vectors A.1.2.1, A.1.2.2 (batch 1), A.1.2.3 (batch 2). Fields: seed, key_info, sk_sm, pk_sm, inputs, blinds, blinded_elements, evaluation_elements, proof, proof_random_scalar, outputs. | 854c7ff3188c119943770c99fd58620dd1307d264ed94205310c67180a040cd9 |
| merkle_rfc9162.json | scripts/vectors/merkle_gen.py, independent reference from RFC 9162 section 2.1 (RFC 9162 has no official vectors). Leaves 0..16 (leaf 0 is empty), roots for sizes 0..17, inclusion paths for every (index, size), consistency proofs for every 1 <= old <= new <= 17 (includes size 1, powers of two, old == new with empty proof). old_size 0 is undefined by RFC 9162 and listed under "invalid". Cross-checks: empty root = SHA-256(""), hand-derived roots and proofs for sizes 1 to 4, and an independent RFC 9162 verification implementation (2.1.3.2, 2.1.4.2) accepts every proof. | eb4ad06ce46c9c76902b7f84ad67a433f419b656102849fa765216caf490ba1b |
| invoice_key.json | scripts/vectors/key_leaf_gen.py; FR-INV-03 per D-02, D-36 (layout: prefix, customer_id, 0x1f, po, 0x1f, ref; no separator after the prefix). Cases: EIN, DUNS, leading zeros, 64-byte ref, 64-byte PO, uppercased-from-mixed-case, non-ASCII passthrough (D-48), empty fields. | b21739bf536741b207dcb2e744cde227e938dd593502556f8501c305ad40bb24 |
| leaf_signature.json | scripts/vectors/key_leaf_gen.py; FR-REG-07 per D-07, D-37 (epoch u32 and ref_index u64 big-endian; type 01 register, 02 release; 109-byte leaf). Ed25519 from Python cryptography 46.0.6 with fixed seeds, checked first against RFC 8032 section 7.1 tests 1 to 3 (values also confirmed present in the rfc-editor.org RFC 8032 text); each signature is verified after signing. | 895b48f36c3adbd2acf75100345adabe84a5fa9f3719fe63ce036b243a374122 |

## Notes

- Key-derivation vectors take already-normalized inputs (D-48: ASCII-only trim and uppercase; other bytes pass through). The key function applies no normalization. `invoice_key.json` also lists `must_reject_before_derivation`: a PO or ref containing a control character below 0x20 must be rejected before derivation.
- Python 3.14.3; the generator needs the `cryptography` package for ed25519.
