// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {LogAnchorBase} from "./LogAnchorBase.sol";
import {ILogAnchor} from "../src/ILogAnchor.sol";

/// FR-ANC-02 (D-09): the size must be strictly greater than the latest anchored size; equal is rejected.
contract FrAnc02Test is LogAnchorBase {
    function test_fr_anc_02_equal_size_rejected() public {
        publishOk(PROGRAM, 1, 10, ROOT, 1);
        bytes[] memory sigs = goodSigs(PROGRAM, 1, 10, ROOT, 2);
        vm.expectRevert(abi.encodeWithSelector(ILogAnchor.SizeNotIncreasing.selector, 10, 10));
        anchor.publish(PROGRAM, 1, 10, ROOT, 2, sigs);
    }

    function test_fr_anc_02_smaller_size_rejected() public {
        publishOk(PROGRAM, 1, 10, ROOT, 1);
        bytes[] memory sigs = goodSigs(PROGRAM, 1, 9, ROOT, 2);
        vm.expectRevert(abi.encodeWithSelector(ILogAnchor.SizeNotIncreasing.selector, 10, 9));
        anchor.publish(PROGRAM, 1, 9, ROOT, 2, sigs);
    }

    function test_fr_anc_02_size_plus_one_accepted() public {
        publishOk(PROGRAM, 1, 10, ROOT, 1);
        publishOk(PROGRAM, 1, 11, keccak256("r2"), 2);
        assertEq(anchor.latest(PROGRAM).size, 11);
    }

    function test_fr_anc_02_first_anchor_size_zero_rejected() public {
        bytes[] memory sigs = goodSigs(PROGRAM, 1, 0, ROOT, 1);
        vm.expectRevert(abi.encodeWithSelector(ILogAnchor.SizeNotIncreasing.selector, 0, 0));
        anchor.publish(PROGRAM, 1, 0, ROOT, 1, sigs);
    }

    function test_fr_anc_02_size_is_tracked_per_program() public {
        publishOk(PROGRAM, 1, 100, ROOT, 1);
        // A smaller size for a different program is fine.
        publishOk(PROGRAM_B, 1, 5, ROOT, 1);
        assertEq(anchor.latest(PROGRAM_B).size, 5);
    }

    function test_fr_anc_02_rejected_size_leaves_record_unchanged() public {
        publishOk(PROGRAM, 4, 10, ROOT, 1);
        bytes[] memory sigs = goodSigs(PROGRAM, 5, 10, keccak256("x"), 2);
        vm.expectRevert();
        anchor.publish(PROGRAM, 5, 10, keccak256("x"), 2, sigs);
        ILogAnchor.AnchorRecord memory r = anchor.latest(PROGRAM);
        assertEq(r.epoch, 4);
        assertEq(r.root, ROOT);
        assertEq(r.nonce, 1);
    }

    function test_fr_anc_02_max_size_then_nothing_larger() public {
        publishOk(PROGRAM, 1, type(uint64).max, ROOT, 1);
        bytes[] memory sigs = goodSigs(PROGRAM, 1, type(uint64).max, ROOT, 2);
        vm.expectRevert(abi.encodeWithSelector(ILogAnchor.SizeNotIncreasing.selector, type(uint64).max, type(uint64).max));
        anchor.publish(PROGRAM, 1, type(uint64).max, ROOT, 2, sigs);
    }

    /// Fuzz: a second anchor is accepted iff its size is strictly greater than the first.
    function testFuzz_fr_anc_02_strictly_increasing_size(uint64 first, uint64 second) public {
        first = uint64(bound(first, 1, type(uint64).max));
        publishOk(PROGRAM, 1, first, ROOT, 1);
        bytes[] memory sigs = goodSigs(PROGRAM, 1, second, ROOT, 2);
        if (second > first) {
            anchor.publish(PROGRAM, 1, second, ROOT, 2, sigs);
            assertEq(anchor.latest(PROGRAM).size, second);
        } else {
            vm.expectRevert(abi.encodeWithSelector(ILogAnchor.SizeNotIncreasing.selector, first, second));
            anchor.publish(PROGRAM, 1, second, ROOT, 2, sigs);
            assertEq(anchor.latest(PROGRAM).size, first);
        }
    }

    /// Fuzz: after any accepted sequence the stored size equals the running maximum and is strictly increasing.
    function testFuzz_fr_anc_02_sequence_is_monotonic(uint64[6] memory sizes) public {
        uint64 current = 0;
        uint64 nonce = 1;
        for (uint256 i = 0; i < 6; i++) {
            uint64 s = sizes[i];
            bytes[] memory sigs = goodSigs(PROGRAM, 1, s, ROOT, nonce);
            if (s > current) {
                anchor.publish(PROGRAM, 1, s, ROOT, nonce, sigs);
                current = s;
                nonce++;
            } else {
                vm.expectRevert(abi.encodeWithSelector(ILogAnchor.SizeNotIncreasing.selector, current, s));
                anchor.publish(PROGRAM, 1, s, ROOT, nonce, sigs);
            }
            assertEq(anchor.latest(PROGRAM).size, current);
        }
    }
}
