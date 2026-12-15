// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @title ILogAnchor
/// @notice Interface freeze (Stage 0, lane S0b) of the LogAnchor contract: public, signature-gated record of
///         tag-log roots (SRS FR-ANC-01, FR-ANC-02, FR-ANC-03, FR-REG-09; decision D-09). Implemented by lane
///         L2d in `LogAnchor.sol`; the Rust adapter (lane L5a, FR-ANC-04) generates alloy bindings from this
///         ABI. solc is pinned to 0.8.28 to match `foundry.toml` (D-15, NFR-14).
///
/// @dev EIP-712 typed data signed by each operator's secp256k1 anchor key (D-09):
///        domain  = EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)
///                  with name "FactorCheck LogAnchor", version "1"
///        type    = Anchor(bytes32 programId,uint32 epoch,uint64 size,bytes32 root,uint64 nonce)
///        digest  = keccak256("\x19\x01" || domainSeparator || hashStruct(Anchor))
///      `programId` is the 32-byte `ProgramId` of the Rust domain. `nonce` is the latest nonce plus one per
///      program (first nonce is 1). `size` must be strictly greater than the latest anchored size; an equal
///      size is rejected (FR-ANC-02 as amended by D-09). Operator addresses are constructor arguments and
///      immutable (FR-ANC-01, D-09). Wire details: `docs/wire/anchor.md`.
interface ILogAnchor {
    /// @notice Latest anchor stored for a program (FR-ANC-01: epoch, tree size, root, timestamp).
    struct AnchorRecord {
        uint32 epoch;
        uint64 size;
        bytes32 root;
        uint64 nonce;
        /// @dev block.timestamp at publication.
        uint64 timestamp;
    }

    /// @notice Emitted once per accepted anchor (audit trail, SRS 3.4 AnchorPublished).
    event AnchorPublished(
        bytes32 indexed programId,
        uint32 epoch,
        uint64 size,
        bytes32 root,
        uint64 nonce,
        uint64 timestamp
    );

    /// @notice `size` is not strictly greater than the latest anchored size (FR-ANC-02, D-09).
    error SizeNotIncreasing(uint64 latestSize, uint64 size);

    /// @notice `nonce` is not the latest nonce plus one (replay protection, FR-ANC-03, D-09).
    error BadNonce(uint64 expected, uint64 given);

    /// @notice Fewer than `threshold()` distinct valid operator signatures (FR-ANC-01).
    error TooFewSignatures(uint256 valid, uint256 required);

    /// @notice A signature does not recover to one of the registered operator addresses.
    error UnknownSigner(address signer);

    /// @notice Signers must be strictly ascending by address, which rejects duplicates
    ///         (PROVISIONAL D-S0b-9).
    error SignersNotAscending();

    /// @notice A signature is not exactly 65 bytes (`r || s || v`) or has an invalid `v` or `s`.
    error BadSignature(uint256 index);

    /// @notice Records a signed anchor (FR-ANC-01, FR-REG-09). Anyone may call; the signatures authorize.
    /// @param programId Program (the Rust `ProgramId`).
    /// @param epoch VOPRF key epoch of the anchored tags.
    /// @param size Tree size; strictly greater than the latest (FR-ANC-02).
    /// @param root RFC 9162 Merkle root at `size`.
    /// @param nonce Latest nonce plus one.
    /// @param signatures 65-byte `r || s || v` signatures over the EIP-712 digest, at least `threshold()`,
    ///        ordered by strictly ascending recovered signer address.
    function publish(
        bytes32 programId,
        uint32 epoch,
        uint64 size,
        bytes32 root,
        uint64 nonce,
        bytes[] calldata signatures
    ) external;

    /// @notice Latest anchor of a program; all fields zero before the first anchor.
    function latest(bytes32 programId) external view returns (AnchorRecord memory);

    /// @notice The nonce the next anchor of a program must carry (latest nonce plus one).
    function nextNonce(bytes32 programId) external view returns (uint64);

    /// @notice The three registered operator anchor addresses (immutable, D-09).
    function operators() external view returns (address[3] memory);

    /// @notice Number of distinct operator signatures required: 2 (FR-ANC-01).
    function threshold() external view returns (uint8);

    /// @notice EIP-712 digest operators sign for the given anchor fields (D-09).
    function anchorDigest(
        bytes32 programId,
        uint32 epoch,
        uint64 size,
        bytes32 root,
        uint64 nonce
    ) external view returns (bytes32);

    /// @notice EIP-712 domain separator (name "FactorCheck LogAnchor", version "1", this chain, this address).
    function domainSeparator() external view returns (bytes32);

    /// @notice keccak256 of the Anchor type string.
    function ANCHOR_TYPEHASH() external view returns (bytes32);
}
