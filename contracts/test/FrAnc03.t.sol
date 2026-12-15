// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {LogAnchorBase} from "./LogAnchorBase.sol";
import {ILogAnchor} from "../src/ILogAnchor.sol";

/// FR-ANC-03: replay protection by per-program nonce (latest + 1, first nonce 1), plus the fuzz obligations for
/// threshold (see FrAnc01Test) and monotonic size (see FrAnc02Test).
contract FrAnc03Test is LogAnchorBase {
    function test_fr_anc_03_first_nonce_is_one() public {
        assertEq(anchor.nextNonce(PROGRAM), 1);
        publishOk(PROGRAM, 1, 10, ROOT, 1);
        assertEq(anchor.latest(PROGRAM).nonce, 1);
        assertEq(anchor.nextNonce(PROGRAM), 2);
    }

    function test_fr_anc_03_nonce_zero_rejected() public {
        bytes[] memory sigs = goodSigs(PROGRAM, 1, 10, ROOT, 0);
        vm.expectRevert(abi.encodeWithSelector(ILogAnchor.BadNonce.selector, 1, 0));
        anchor.publish(PROGRAM, 1, 10, ROOT, 0, sigs);
    }

    function test_fr_anc_03_skipped_nonce_rejected() public {
        publishOk(PROGRAM, 1, 10, ROOT, 1);
        bytes[] memory sigs = goodSigs(PROGRAM, 1, 20, ROOT, 3);
        vm.expectRevert(abi.encodeWithSelector(ILogAnchor.BadNonce.selector, 2, 3));
        anchor.publish(PROGRAM, 1, 20, ROOT, 3, sigs);
    }

    function test_fr_anc_03_reused_nonce_with_larger_size_rejected() public {
        publishOk(PROGRAM, 1, 10, ROOT, 1);
        bytes[] memory sigs = goodSigs(PROGRAM, 1, 20, ROOT, 1);
        vm.expectRevert(abi.encodeWithSelector(ILogAnchor.BadNonce.selector, 2, 1));
        anchor.publish(PROGRAM, 1, 20, ROOT, 1, sigs);
    }

    function test_fr_anc_03_replay_of_accepted_publish_reverts() public {
        bytes[] memory sigs = goodSigs(PROGRAM, 1, 10, ROOT, 1);
        anchor.publish(PROGRAM, 1, 10, ROOT, 1, sigs);
        vm.expectRevert();
        anchor.publish(PROGRAM, 1, 10, ROOT, 1, sigs);
        assertEq(anchor.nextNonce(PROGRAM), 2);
    }

    function test_fr_anc_03_nonce_is_per_program() public {
        publishOk(PROGRAM, 1, 10, ROOT, 1);
        publishOk(PROGRAM, 1, 11, ROOT, 2);
        // Program B starts at its own nonce 1.
        assertEq(anchor.nextNonce(PROGRAM_B), 1);
        publishOk(PROGRAM_B, 1, 1, ROOT, 1);
        assertEq(anchor.nextNonce(PROGRAM), 3);
        assertEq(anchor.nextNonce(PROGRAM_B), 2);
    }

    function test_fr_anc_03_signature_for_one_program_cannot_replay_on_another() public {
        bytes[] memory sigs = goodSigs(PROGRAM, 1, 10, ROOT, 1);
        vm.expectPartialRevert(ILogAnchor.UnknownSigner.selector);
        anchor.publish(PROGRAM_B, 1, 10, ROOT, 1, sigs);
    }

    function test_fr_anc_03_failed_publish_does_not_consume_nonce() public {
        bytes[] memory bad = sigsByMask(1, digestFor(PROGRAM, 1, 10, ROOT, 1));
        vm.expectRevert();
        anchor.publish(PROGRAM, 1, 10, ROOT, 1, bad);
        assertEq(anchor.nextNonce(PROGRAM), 1);
        publishOk(PROGRAM, 1, 10, ROOT, 1);
    }

    /// Fuzz: a publish succeeds iff its nonce is exactly the next nonce.
    function testFuzz_fr_anc_03_nonce_must_be_next(uint64 given, uint8 priorCount) public {
        uint256 prior = bound(priorCount, 0, 4);
        for (uint256 i = 0; i < prior; i++) {
            publishOk(PROGRAM, 1, uint64(i + 1), ROOT, uint64(i + 1));
        }
        uint64 expected = uint64(prior + 1);
        uint64 size = uint64(prior + 1);
        bytes[] memory sigs = goodSigs(PROGRAM, 1, size, ROOT, given);
        if (given == expected) {
            anchor.publish(PROGRAM, 1, size, ROOT, given, sigs);
            assertEq(anchor.nextNonce(PROGRAM), expected + 1);
        } else {
            vm.expectRevert(abi.encodeWithSelector(ILogAnchor.BadNonce.selector, expected, given));
            anchor.publish(PROGRAM, 1, size, ROOT, given, sigs);
            assertEq(anchor.nextNonce(PROGRAM), expected);
        }
    }

    /// Fuzz: replaying any previously accepted publish never succeeds and never changes the latest record.
    function testFuzz_fr_anc_03_replay_protection(uint8 count, uint8 which) public {
        uint256 n = bound(count, 1, 5);
        uint256 w = bound(which, 0, n - 1);
        for (uint256 i = 0; i < n; i++) {
            publishOk(PROGRAM, 1, uint64(10 + i), ROOT, uint64(i + 1));
        }
        ILogAnchor.AnchorRecord memory before_ = anchor.latest(PROGRAM);
        bytes[] memory sigs = goodSigs(PROGRAM, 1, uint64(10 + w), ROOT, uint64(w + 1));
        vm.expectRevert();
        anchor.publish(PROGRAM, 1, uint64(10 + w), ROOT, uint64(w + 1), sigs);
        ILogAnchor.AnchorRecord memory after_ = anchor.latest(PROGRAM);
        assertEq(after_.nonce, before_.nonce);
        assertEq(after_.size, before_.size);
    }

    /// Fuzz: nonces are independent per program.
    function testFuzz_fr_anc_03_nonce_independent_per_program(bytes32 a, bytes32 b) public {
        vm.assume(a != b);
        publishOk(a, 1, 5, ROOT, 1);
        publishOk(a, 1, 6, ROOT, 2);
        assertEq(anchor.nextNonce(a), 3);
        assertEq(anchor.nextNonce(b), 1);
        publishOk(b, 1, 1, ROOT, 1);
        assertEq(anchor.nextNonce(a), 3);
    }
}
