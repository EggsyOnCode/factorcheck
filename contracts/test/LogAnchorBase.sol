// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ILogAnchor} from "../src/ILogAnchor.sol";

/// @dev Shared fixture for the L2d red tests. The implementation `LogAnchor` is deployed by artifact name so the
///      tests compile against the frozen `ILogAnchor` only. PROVISIONAL D-s2-l2d-1: the constructor is
///      `constructor(address[3] memory operators_)` (ABI-identical to three address arguments).
///      The EIP-712 digest is recomputed here independently of the contract (docs/wire/anchor.md).
abstract contract LogAnchorBase is Test {
    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 internal constant ANCHOR_TYPEHASH =
        keccak256("Anchor(bytes32 programId,uint32 epoch,uint64 size,bytes32 root,uint64 nonce)");

    bytes32 internal constant PROGRAM = keccak256("program-a");
    bytes32 internal constant PROGRAM_B = keccak256("program-b");
    bytes32 internal constant ROOT = keccak256("root");

    ILogAnchor internal anchor;
    address[3] internal ops; // constructor order (not sorted)
    uint256[3] internal pks; // pks[i] belongs to ops[i]
    // Operators sorted by strictly ascending address.
    uint256[3] internal sortedPks;
    address[3] internal sortedOps;
    uint256 internal outsiderPk = 0xBAD0BAD0;

    function setUp() public virtual {
        pks = [uint256(0xA11CE), uint256(0xB0B), uint256(0xCA401)];
        for (uint256 i = 0; i < 3; i++) {
            ops[i] = vm.addr(pks[i]);
            sortedOps[i] = ops[i];
            sortedPks[i] = pks[i];
        }
        // Bubble sort by address.
        for (uint256 i = 0; i < 3; i++) {
            for (uint256 j = 0; j + 1 < 3 - i; j++) {
                if (sortedOps[j] > sortedOps[j + 1]) {
                    (sortedOps[j], sortedOps[j + 1]) = (sortedOps[j + 1], sortedOps[j]);
                    (sortedPks[j], sortedPks[j + 1]) = (sortedPks[j + 1], sortedPks[j]);
                }
            }
        }
        anchor = ILogAnchor(deployCode("LogAnchor.sol:LogAnchor", abi.encode(ops)));
    }

    function domainSep(address verifying, uint256 chainId) internal pure returns (bytes32) {
        return keccak256(
            abi.encode(DOMAIN_TYPEHASH, keccak256("FactorCheck LogAnchor"), keccak256("1"), chainId, verifying)
        );
    }

    function digestFor(bytes32 programId, uint32 epoch, uint64 size, bytes32 root, uint64 nonce)
        internal
        view
        returns (bytes32)
    {
        return digestOn(address(anchor), block.chainid, programId, epoch, size, root, nonce);
    }

    function digestOn(
        address verifying,
        uint256 chainId,
        bytes32 programId,
        uint32 epoch,
        uint64 size,
        bytes32 root,
        uint64 nonce
    ) internal pure returns (bytes32) {
        bytes32 structHash = keccak256(abi.encode(ANCHOR_TYPEHASH, programId, epoch, size, root, nonce));
        return keccak256(abi.encodePacked(hex"1901", domainSep(verifying, chainId), structHash));
    }

    function sig(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    /// @dev Signatures from the operators selected by `mask` (bit i = sortedPks[i]), in ascending address order.
    function sigsByMask(uint8 mask, bytes32 digest) internal view returns (bytes[] memory out) {
        uint256 n;
        for (uint256 i = 0; i < 3; i++) {
            if (mask & (1 << i) != 0) n++;
        }
        out = new bytes[](n);
        uint256 k;
        for (uint256 i = 0; i < 3; i++) {
            if (mask & (1 << i) != 0) out[k++] = sig(sortedPks[i], digest);
        }
    }

    /// @dev Two-of-three (operators sorted[0] and sorted[1]) signatures for the given fields.
    function goodSigs(bytes32 programId, uint32 epoch, uint64 size, bytes32 root, uint64 nonce)
        internal
        view
        returns (bytes[] memory)
    {
        return sigsByMask(3, digestFor(programId, epoch, size, root, nonce));
    }

    function publishOk(bytes32 programId, uint32 epoch, uint64 size, bytes32 root, uint64 nonce) internal {
        anchor.publish(programId, epoch, size, root, nonce, goodSigs(programId, epoch, size, root, nonce));
    }
}
