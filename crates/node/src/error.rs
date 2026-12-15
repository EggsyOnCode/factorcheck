//! Node errors. Messages never contain keys, shares, credentials or invoice data (NFR-05).

use std::fmt;

/// Why a node could not start or a node-side operation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeError {
    /// Syntax, unknown key, missing required key or invalid value; the message names the key
    /// (for example `zktls.trusted_roots_pem_file`).
    Config(String),
    /// A referenced file or address could not be read or bound (message names the path or address, no content).
    Io(String),
    /// The operator key shares come from the test-only dealer but `features.dev_dealer` is not set (D-08).
    DevDealerNotEnabled,
    /// The enclave is simulated but `features.accept_simulated_enclave` is not set (FR-REC-09, I11).
    SimulatedEnclaveNotAccepted,
    /// Fewer than `required` operators produced a verified evaluation (FR-REG-01, FR-REG-02, I5).
    InsufficientOperators {
        /// Operators that produced a verified evaluation.
        available: usize,
        /// Evaluations needed (2).
        required: usize,
    },
    /// The invoice key could not be blinded or the evaluations could not be combined.
    TagDerivation,
    /// A source adapter or the portal prover failed to start.
    Source(String),
}

impl NodeError {
    /// Stable machine code printed by `factorcheck serve` on failure.
    pub fn code(&self) -> &'static str {
        match self {
            NodeError::Config(_) => "node.config_invalid",
            NodeError::Io(_) => "node.io",
            NodeError::DevDealerNotEnabled => "node.dev_dealer_not_enabled",
            NodeError::SimulatedEnclaveNotAccepted => "node.simulated_enclave_not_accepted",
            NodeError::InsufficientOperators { .. } => "node.insufficient_operators",
            NodeError::TagDerivation => "node.tag_derivation",
            NodeError::Source(_) => "node.source",
        }
    }
}

impl fmt::Display for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NodeError::Config(m) => write!(f, "invalid node configuration: {m}"),
            NodeError::Io(m) => write!(f, "node i/o error: {m}"),
            NodeError::DevDealerNotEnabled => write!(
                f,
                "dealer-generated key shares are test-only; set features.dev_dealer to use them"
            ),
            NodeError::SimulatedEnclaveNotAccepted => write!(
                f,
                "the enclave is simulated; set features.accept_simulated_enclave to run it"
            ),
            NodeError::InsufficientOperators {
                available,
                required,
            } => write!(
                f,
                "only {available} of the operators answered with a verified evaluation; {required} are required"
            ),
            NodeError::TagDerivation => write!(f, "the tag could not be derived"),
            NodeError::Source(m) => write!(f, "source adapter error: {m}"),
        }
    }
}

impl std::error::Error for NodeError {}
