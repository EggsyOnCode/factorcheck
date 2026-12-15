// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {LogAnchorBase} from "./LogAnchorBase.sol";
import {ILogAnchor} from "../src/ILogAnchor.sol";

/// FR-ANC-01: store (epoch, size, root, timestamp) per program, written only with valid secp256k1 signatures from
/// at least 2 of the 3 immutable constructor operator addresses over the EIP-712 Anchor digest.
contract FrAnc01Test is LogAnchorBase {
    function test_fr_anc_01_operators_and_threshold() public view {
        address[3] memory got = anchor.operators();
        for (uint256 i = 0; i < 3; i++) {
            assertEq(got[i], ops[i]);
        }
        assertEq(anchor.threshold(), 2);
    }

    function test_fr_anc_01_eip712_constants_and_digest() public view {
        assertEq(anchor.ANCHOR_TYPEHASH(), ANCHOR_TYPEHASH);
        assertEq(anchor.domainSeparator(), domainSep(address(anchor), block.chainid));
        assertEq(anchor.anchorDigest(PROGRAM, 7, 42, ROOT, 1), digestFor(PROGRAM, 7, 42, ROOT, 1));
    }

    function test_fr_anc_01_latest_is_zero_before_first_anchor() public view {
        ILogAnchor.AnchorRecord memory r = anchor.latest(PROGRAM);
        assertEq(r.epoch, 0);
        assertEq(r.size, 0);
        assertEq(r.root, bytes32(0));
        assertEq(r.nonce, 0);
        assertEq(r.timestamp, 0);
        assertEq(anchor.nextNonce(PROGRAM), 1);
    }

    function test_fr_anc_01_publish_two_of_three_stores_record() public {
        vm.warp(1_700_000_000);
        publishOk(PROGRAM, 7, 42, ROOT, 1);
        ILogAnchor.AnchorRecord memory r = anchor.latest(PROGRAM);
        assertEq(r.epoch, 7);
        assertEq(r.size, 42);
        assertEq(r.root, ROOT);
        assertEq(r.nonce, 1);
        assertEq(r.timestamp, 1_700_000_000);
        assertEq(anchor.nextNonce(PROGRAM), 2);
    }

    function test_fr_anc_01_every_pair_of_operators_is_accepted() public {
        uint8[3] memory masks = [uint8(3), 5, 6];
        for (uint256 i = 0; i < 3; i++) {
            bytes32 prog = keccak256(abi.encode("pair", i));
            bytes[] memory sigs = sigsByMask(masks[i], digestFor(prog, 1, 10, ROOT, 1));
            anchor.publish(prog, 1, 10, ROOT, 1, sigs);
            assertEq(anchor.latest(prog).size, 10);
        }
    }

    function test_fr_anc_01_publish_three_of_three_accepted() public {
        bytes[] memory sigs = sigsByMask(7, digestFor(PROGRAM, 1, 10, ROOT, 1));
        anchor.publish(PROGRAM, 1, 10, ROOT, 1, sigs);
        assertEq(anchor.latest(PROGRAM).size, 10);
    }

    function test_fr_anc_01_publish_emits_anchor_published() public {
        vm.warp(1_800_000_000);
        bytes[] memory sigs = goodSigs(PROGRAM, 3, 9, ROOT, 1);
        vm.expectEmit(true, false, false, true, address(anchor));
        emit ILogAnchor.AnchorPublished(PROGRAM, 3, 9, ROOT, 1, 1_800_000_000);
        anchor.publish(PROGRAM, 3, 9, ROOT, 1, sigs);
    }

    function test_fr_anc_01_anyone_may_submit() public {
        bytes[] memory sigs = goodSigs(PROGRAM, 1, 10, ROOT, 1);
        vm.prank(address(0xDEAD));
        anchor.publish(PROGRAM, 1, 10, ROOT, 1, sigs);
        assertEq(anchor.latest(PROGRAM).size, 10);
    }

    function test_fr_anc_01_programs_are_independent() public {
        publishOk(PROGRAM, 1, 10, ROOT, 1);
        publishOk(PROGRAM_B, 2, 3, keccak256("other"), 1);
        assertEq(anchor.latest(PROGRAM).size, 10);
        assertEq(anchor.latest(PROGRAM_B).size, 3);
        assertEq(anchor.latest(PROGRAM_B).epoch, 2);
        assertEq(anchor.nextNonce(PROGRAM), 2);
        assertEq(anchor.nextNonce(PROGRAM_B), 2);
    }

    function test_fr_anc_01_one_signature_reverts_too_few() public {
        bytes[] memory sigs = sigsByMask(1, digestFor(PROGRAM, 1, 10, ROOT, 1));
        vm.expectRevert(abi.encodeWithSelector(ILogAnchor.TooFewSignatures.selector, 1, 2));
        anchor.publish(PROGRAM, 1, 10, ROOT, 1, sigs);
    }

    function test_fr_anc_01_zero_signatures_reverts_too_few() public {
        bytes[] memory sigs = new bytes[](0);
        vm.expectRevert(abi.encodeWithSelector(ILogAnchor.TooFewSignatures.selector, 0, 2));
        anchor.publish(PROGRAM, 1, 10, ROOT, 1, sigs);
    }

    function test_fr_anc_01_unknown_signer_reverts() public {
        bytes32 d = digestFor(PROGRAM, 1, 10, ROOT, 1);
        bytes[] memory sigs = new bytes[](2);
        address outsider = vm.addr(outsiderPk);
        // Order the two signatures ascending so only the registry membership is at issue.
        if (outsider < sortedOps[0]) {
            sigs[0] = sig(outsiderPk, d);
            sigs[1] = sig(sortedPks[0], d);
        } else {
            sigs[0] = sig(sortedPks[0], d);
            sigs[1] = sig(outsiderPk, d);
        }
        vm.expectRevert(abi.encodeWithSelector(ILogAnchor.UnknownSigner.selector, outsider));
        anchor.publish(PROGRAM, 1, 10, ROOT, 1, sigs);
    }

    function test_fr_anc_01_outsider_cannot_pad_to_threshold() public {
        // One operator plus an outsider is not 2 of 3.
        bytes32 d = digestFor(PROGRAM, 1, 10, ROOT, 1);
        bytes[] memory sigs = new bytes[](2);
        address outsider = vm.addr(outsiderPk);
        if (outsider < sortedOps[2]) {
            sigs[0] = sig(outsiderPk, d);
            sigs[1] = sig(sortedPks[2], d);
        } else {
            sigs[0] = sig(sortedPks[2], d);
            sigs[1] = sig(outsiderPk, d);
        }
        vm.expectRevert();
        anchor.publish(PROGRAM, 1, 10, ROOT, 1, sigs);
    }

    function test_fr_anc_01_duplicate_signer_reverts_not_ascending() public {
        bytes32 d = digestFor(PROGRAM, 1, 10, ROOT, 1);
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = sig(sortedPks[0], d);
        sigs[1] = sig(sortedPks[0], d);
        vm.expectRevert(ILogAnchor.SignersNotAscending.selector);
        anchor.publish(PROGRAM, 1, 10, ROOT, 1, sigs);
    }

    function test_fr_anc_01_descending_signers_revert_not_ascending() public {
        bytes32 d = digestFor(PROGRAM, 1, 10, ROOT, 1);
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = sig(sortedPks[1], d);
        sigs[1] = sig(sortedPks[0], d);
        vm.expectRevert(ILogAnchor.SignersNotAscending.selector);
        anchor.publish(PROGRAM, 1, 10, ROOT, 1, sigs);
    }

    function test_fr_anc_01_signature_over_other_fields_rejected() public {
        // Signed root differs from the submitted root: recovers to a non-operator address.
        bytes[] memory sigs = goodSigs(PROGRAM, 1, 10, keccak256("tampered"), 1);
        vm.expectPartialRevert(ILogAnchor.UnknownSigner.selector);
        anchor.publish(PROGRAM, 1, 10, ROOT, 1, sigs);
    }

    function test_fr_anc_01_signature_for_other_program_rejected() public {
        bytes[] memory sigs = goodSigs(PROGRAM_B, 1, 10, ROOT, 1);
        vm.expectPartialRevert(ILogAnchor.UnknownSigner.selector);
        anchor.publish(PROGRAM, 1, 10, ROOT, 1, sigs);
    }

    function test_fr_anc_01_signature_for_other_epoch_rejected() public {
        bytes[] memory sigs = goodSigs(PROGRAM, 2, 10, ROOT, 1);
        vm.expectPartialRevert(ILogAnchor.UnknownSigner.selector);
        anchor.publish(PROGRAM, 1, 10, ROOT, 1, sigs);
    }

    function test_fr_anc_01_signature_for_other_chain_rejected() public {
        bytes32 foreign = digestOn(address(anchor), block.chainid + 1, PROGRAM, 1, 10, ROOT, 1);
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = sig(sortedPks[0], foreign);
        sigs[1] = sig(sortedPks[1], foreign);
        vm.expectPartialRevert(ILogAnchor.UnknownSigner.selector);
        anchor.publish(PROGRAM, 1, 10, ROOT, 1, sigs);
    }

    function test_fr_anc_01_signature_for_other_contract_rejected() public {
        bytes32 foreign = digestOn(address(0xC0FFEE), block.chainid, PROGRAM, 1, 10, ROOT, 1);
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = sig(sortedPks[0], foreign);
        sigs[1] = sig(sortedPks[1], foreign);
        vm.expectPartialRevert(ILogAnchor.UnknownSigner.selector);
        anchor.publish(PROGRAM, 1, 10, ROOT, 1, sigs);
    }

    function test_fr_anc_01_short_signature_reverts_bad_signature() public {
        bytes[] memory sigs = goodSigs(PROGRAM, 1, 10, ROOT, 1);
        bytes memory shortSig = new bytes(64);
        sigs[1] = shortSig;
        vm.expectRevert(abi.encodeWithSelector(ILogAnchor.BadSignature.selector, 1));
        anchor.publish(PROGRAM, 1, 10, ROOT, 1, sigs);
    }

    function test_fr_anc_01_long_signature_reverts_bad_signature() public {
        bytes[] memory sigs = goodSigs(PROGRAM, 1, 10, ROOT, 1);
        sigs[0] = abi.encodePacked(sigs[0], uint8(0));
        vm.expectRevert(abi.encodeWithSelector(ILogAnchor.BadSignature.selector, 0));
        anchor.publish(PROGRAM, 1, 10, ROOT, 1, sigs);
    }

    function test_fr_anc_01_invalid_v_reverts_bad_signature() public {
        bytes32 d = digestFor(PROGRAM, 1, 10, ROOT, 1);
        (, bytes32 r, bytes32 s) = vm.sign(sortedPks[0], d);
        bytes[] memory sigs = goodSigs(PROGRAM, 1, 10, ROOT, 1);
        sigs[0] = abi.encodePacked(r, s, uint8(29));
        vm.expectRevert(abi.encodeWithSelector(ILogAnchor.BadSignature.selector, 0));
        anchor.publish(PROGRAM, 1, 10, ROOT, 1, sigs);
    }

    function test_fr_anc_01_high_s_reverts_bad_signature() public {
        bytes32 d = digestFor(PROGRAM, 1, 10, ROOT, 1);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(sortedPks[0], d);
        uint256 n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        bytes32 highS = bytes32(n - uint256(s));
        uint8 flippedV = v == 27 ? 28 : 27;
        bytes[] memory sigs = goodSigs(PROGRAM, 1, 10, ROOT, 1);
        sigs[0] = abi.encodePacked(r, highS, flippedV);
        vm.expectRevert(abi.encodeWithSelector(ILogAnchor.BadSignature.selector, 0));
        anchor.publish(PROGRAM, 1, 10, ROOT, 1, sigs);
    }

    function test_fr_anc_01_failed_publish_leaves_state_unchanged() public {
        publishOk(PROGRAM, 1, 10, ROOT, 1);
        bytes[] memory sigs = sigsByMask(1, digestFor(PROGRAM, 1, 20, ROOT, 2));
        vm.expectRevert();
        anchor.publish(PROGRAM, 1, 20, ROOT, 2, sigs);
        assertEq(anchor.latest(PROGRAM).size, 10);
        assertEq(anchor.nextNonce(PROGRAM), 2);
    }

    /// Fuzz: any subset of the three operators (ascending order) is accepted iff it has at least 2 members.
    function testFuzz_fr_anc_01_threshold_two_of_three(uint8 maskSeed, uint32 epoch, uint64 size, bytes32 root)
        public
    {
        uint8 mask = maskSeed & 7;
        size = uint64(bound(size, 1, type(uint64).max));
        bytes[] memory sigs = sigsByMask(mask, digestFor(PROGRAM, epoch, size, root, 1));
        uint256 count = (mask & 1) + ((mask >> 1) & 1) + ((mask >> 2) & 1);
        if (count >= 2) {
            anchor.publish(PROGRAM, epoch, size, root, 1, sigs);
            ILogAnchor.AnchorRecord memory r = anchor.latest(PROGRAM);
            assertEq(r.epoch, epoch);
            assertEq(r.size, size);
            assertEq(r.root, root);
        } else {
            vm.expectRevert(abi.encodeWithSelector(ILogAnchor.TooFewSignatures.selector, count, 2));
            anchor.publish(PROGRAM, epoch, size, root, 1, sigs);
        }
    }

    /// Fuzz: signers outside the registry never reach the threshold, whatever the key.
    function testFuzz_fr_anc_01_non_operator_keys_rejected(uint256 pkA, uint256 pkB) public {
        pkA = bound(pkA, 1, 1 << 200);
        pkB = bound(pkB, 1, 1 << 200);
        address a = vm.addr(pkA);
        address b = vm.addr(pkB);
        vm.assume(a != ops[0] && a != ops[1] && a != ops[2]);
        vm.assume(b != ops[0] && b != ops[1] && b != ops[2]);
        vm.assume(a < b);
        bytes32 d = digestFor(PROGRAM, 1, 10, ROOT, 1);
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = sig(pkA, d);
        sigs[1] = sig(pkB, d);
        vm.expectRevert();
        anchor.publish(PROGRAM, 1, 10, ROOT, 1, sigs);
    }

    /// Fuzz: the contract digest equals the independently computed EIP-712 digest for any fields.
    function testFuzz_fr_anc_01_digest_matches_eip712(
        bytes32 programId,
        uint32 epoch,
        uint64 size,
        bytes32 root,
        uint64 nonce
    ) public view {
        assertEq(anchor.anchorDigest(programId, epoch, size, root, nonce), digestFor(programId, epoch, size, root, nonce));
    }
}
