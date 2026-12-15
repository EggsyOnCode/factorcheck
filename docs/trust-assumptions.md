# Trust assumptions

Stub (D-24, M0). The market and design rationale live in the companion document "Assay: project specification
(now FactorCheck)". This file will list, per component, who is trusted for what. Placeholders to fill in as the
components land:

- Registry operators (threshold VOPRF, D-08): any one operator alone learns nothing and cannot forge a tag.
- Enclave (simulated until M9b, D-19): the host and operators are outside the trust boundary for sealed inputs.
- Anchor contract (LogAnchor, D-09): the chain is trusted for ordering and availability of signed roots only.
- Evidence sources (cXML, UBL, zkTLS portals, bank feeds): graded A to C by provenance (D-05).

## zkTLS presentations (D-s3-l3b-9)

- Trust roots come only from the verifier's own configuration (required input, no default). Nothing in a presentation can select or add a root.
- The TLSNotary notary validates the portal certificate chain against the root store its operator configured (required by `VerifierConfig`). It attests that chain validation succeeded under that store, not under the FactorCheck verifier's roots. A permissive notary store is outside our control. The FactorCheck notary (`services/notary`) is configured with an empty root store and attests no chain at all, because the prover discloses no handshake to it (D-s3-l3b-11); chain trust rests on the verifier alone.
- The FactorCheck verifier re-validates the chain and server name against its own roots and checks the notary signature against its configured notary key; a presentation against a portal under a different CA is rejected.

## zkTLS chain failures and the notary root store (D-s3-l3b-10, D-s4-l4tidy-2)

- Mapping: `PresentationVerifier::verify` maps a failed certificate-chain validation (the TLSNotary identity proof, checked against the verifier's own roots) to `VerifyError::ServerNameMismatch`. The library reports chain and server-name failures with the same "identity" error, so the two share one variant. A caller sees `ServerNameMismatch` for both a wrong host and an untrusted CA; the chain-only cause is shown by verifying the same bytes with a verifier whose roots include that CA.
- Proof the chain check is guarded: making the verifier take roots from anywhere but its own constructor argument (for example a process-wide list that `Prover::new` appends its trusted roots to and `PresentationVerifier::new` reads) fails `fr_zk_03_presentation_against_portal_under_a_different_ca_is_rejected`, `fr_zk_03_wrong_ca_rejection_is_caused_by_the_chain_alone`, `fr_zk_03_a_verifier_never_trusts_roots_it_was_not_given`, `fr_zk_03_trust_comes_only_from_the_verifier_roots_not_from_the_prover` and `fr_zk_03_empty_trusted_roots_rejects_all`.
- Notary root store: `services/notary` is configured with an empty root store. It attests no certificate chain, because the prover discloses no handshake to it (D-s3-l3b-11). Chain trust therefore rests on the FactorCheck verifier alone; a compromised or permissive notary cannot make an untrusted portal CA acceptable.

## Tag origin and unmatched purchases (D-55)

- The registry accepts the tag a factor submits. It cannot tell whether the tag was derived from the invoice the factor really bought.
- A factor that deliberately registers a false tag therefore avoids the duplicate check: a second factor can buy and register the same invoice, and no DuplicateDetected alert is raised.
- Reconciliation reports the false tag as UnmatchedPurchase to the factor that registered it and, without factor identities, to the supplier. Other factors are not told.
- The same alert is raised when the supplier omits a sold invoice or has no usable proof for it. The alert does not say which case applies.
