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
