# Trust assumptions

Stub (D-24, M0). The market and design rationale live in the companion document "Assay: project specification
(now FactorCheck)". This file will list, per component, who is trusted for what. Placeholders to fill in as the
components land:

- Registry operators (threshold VOPRF, D-08): any one operator alone learns nothing and cannot forge a tag.
- Enclave (simulated until M9b, D-19): the host and operators are outside the trust boundary for sealed inputs.
- Anchor contract (LogAnchor, D-09): the chain is trusted for ordering and availability of signed roots only.
- Evidence sources (cXML, UBL, zkTLS portals, bank feeds): graded A to C by provenance (D-05).
