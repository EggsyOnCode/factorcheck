// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ILogAnchor} from "../src/ILogAnchor.sol";

/// FR-ANC-04 (deploy script half, within lane L2d's exit gate, D-17): the deploy script pins the chain id.
/// PROVISIONAL D-s2-l2d-2: `contracts/script/DeployLogAnchor.s.sol` defines contract `DeployLogAnchor is Script`
/// with `function deployTo(address[3] calldata operators) external returns (address)`, which reverts unless
/// `block.chainid` is 31337 (Anvil) or 84532 (Base Sepolia) and otherwise returns the new LogAnchor (no broadcast);
/// `run()` wraps it in vm.startBroadcast. Tests only exercise `deployTo`; nothing is broadcast.
contract DeployScriptTest is Test {
    address[3] internal ops = [address(0x1001), address(0x1002), address(0x1003)];

    function _deploy() internal returns (bool ok, bytes memory ret) {
        address script = deployCode("DeployLogAnchor.s.sol:DeployLogAnchor");
        (ok, ret) = script.call(abi.encodeWithSignature("deployTo(address[3])", ops));
    }

    function test_fr_anc_04_deploy_script_accepts_anvil_chain() public {
        vm.chainId(31337);
        (bool ok, bytes memory ret) = _deploy();
        assertTrue(ok);
        ILogAnchor deployed = ILogAnchor(abi.decode(ret, (address)));
        assertEq(deployed.operators()[0], ops[0]);
        assertEq(deployed.operators()[2], ops[2]);
        assertEq(deployed.threshold(), 2);
    }

    function test_fr_anc_04_deploy_script_accepts_base_sepolia_chain() public {
        vm.chainId(84532);
        (bool ok,) = _deploy();
        assertTrue(ok);
    }

    function test_fr_anc_04_deploy_script_rejects_other_chains() public {
        uint256[3] memory others = [uint256(1), 8453, 11155111];
        for (uint256 i = 0; i < 3; i++) {
            vm.chainId(others[i]);
            (bool ok,) = _deploy();
            assertFalse(ok);
        }
    }
}
