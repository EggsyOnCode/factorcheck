//! Registry of run-twice, byte-for-byte determinism comparisons (NFR-02).
//!
//! Stage 0 has nothing to compare, so the registry is empty and the gate test asserts that explicitly.
//! The first comparison is registered with the reconciliation engine (Stage 3).

/// Names of the registered comparisons, in registration order.
pub fn registered_comparisons() -> Vec<&'static str> {
    Vec::new()
}
