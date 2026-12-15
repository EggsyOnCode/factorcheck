// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {ILogAnchor} from "./ILogAnchor.sol";

/// @title LogAnchor
/// @notice Public record of tag-log roots gated by 2-of-3 operator EIP-712 signatures
///         (FR-ANC-01, FR-ANC-02, FR-ANC-03, D-09). Operators are immutable constructor arguments.
contract LogAnchor is ILogAnchor {
    bytes32 public constant ANCHOR_TYPEHASH =
        keccak256("Anchor(bytes32 programId,uint32 epoch,uint64 size,bytes32 root,uint64 nonce)");
    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    /// @dev Half the secp256k1 group order; s above this is malleable and rejected.
    uint256 private constant HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    address private immutable OP0;
    address private immutable OP1;
    address private immutable OP2;

    mapping(bytes32 => AnchorRecord) private _latest;

    constructor(address[3] memory operators_) {
        OP0 = operators_[0];
        OP1 = operators_[1];
        OP2 = operators_[2];
    }

    function publish(
        bytes32 programId,
        uint32 epoch,
        uint64 size,
        bytes32 root,
        uint64 nonce,
        bytes[] calldata signatures
    ) external {
        AnchorRecord storage cur = _latest[programId];
        uint64 expected = cur.nonce + 1;
        if (nonce != expected) revert BadNonce(expected, nonce);
        if (size <= cur.size) revert SizeNotIncreasing(cur.size, size);
        if (signatures.length < 2) revert TooFewSignatures(signatures.length, 2);

        bytes32 digest = anchorDigest(programId, epoch, size, root, nonce);
        address prev = address(0);
        for (uint256 i = 0; i < signatures.length; i++) {
            address signer = _recover(digest, signatures[i], i);
            if (signer <= prev) revert SignersNotAscending();
            if (signer != OP0 && signer != OP1 && signer != OP2) revert UnknownSigner(signer);
            prev = signer;
        }

        uint64 ts = uint64(block.timestamp);
        _latest[programId] = AnchorRecord(epoch, size, root, nonce, ts);
        emit AnchorPublished(programId, epoch, size, root, nonce, ts);
    }

    function latest(bytes32 programId) external view returns (AnchorRecord memory) {
        return _latest[programId];
    }

    function nextNonce(bytes32 programId) external view returns (uint64) {
        return _latest[programId].nonce + 1;
    }

    function operators() external view returns (address[3] memory) {
        return [OP0, OP1, OP2];
    }

    function threshold() external pure returns (uint8) {
        return 2;
    }

    function anchorDigest(bytes32 programId, uint32 epoch, uint64 size, bytes32 root, uint64 nonce)
        public
        view
        returns (bytes32)
    {
        bytes32 structHash = keccak256(abi.encode(ANCHOR_TYPEHASH, programId, epoch, size, root, nonce));
        return keccak256(abi.encodePacked(hex"1901", domainSeparator(), structHash));
    }

    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(DOMAIN_TYPEHASH, keccak256("FactorCheck LogAnchor"), keccak256("1"), block.chainid, address(this))
        );
    }

    function _recover(bytes32 digest, bytes calldata sig, uint256 index) private pure returns (address) {
        if (sig.length != 65) revert BadSignature(index);
        bytes32 r = bytes32(sig[0:32]);
        bytes32 s = bytes32(sig[32:64]);
        uint8 v = uint8(sig[64]);
        if ((v != 27 && v != 28) || uint256(s) > HALF_N) revert BadSignature(index);
        address signer = ecrecover(digest, v, r, s);
        if (signer == address(0)) revert BadSignature(index);
        return signer;
    }
}
