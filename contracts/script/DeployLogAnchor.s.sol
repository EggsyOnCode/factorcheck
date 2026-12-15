// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Script} from "forge-std/Script.sol";
import {LogAnchor} from "../src/LogAnchor.sol";

/// @notice Deploys LogAnchor, pinned to Anvil (31337) or Base Sepolia (84532) (D-17). Operators are
///         constructor arguments (D-09). `deployTo` never broadcasts; `run()` wraps it.
contract DeployLogAnchor is Script {
    error WrongChain(uint256 chainId);

    function deployTo(address[3] calldata operators) external returns (address) {
        if (block.chainid != 31337 && block.chainid != 84532) revert WrongChain(block.chainid);
        return address(new LogAnchor(operators));
    }

    function run() external returns (address deployed) {
        address[3] memory ops = [vm.envAddress("OPERATOR_0"), vm.envAddress("OPERATOR_1"), vm.envAddress("OPERATOR_2")];
        if (block.chainid != 31337 && block.chainid != 84532) revert WrongChain(block.chainid);
        vm.startBroadcast();
        deployed = address(new LogAnchor(ops));
        vm.stopBroadcast();
    }
}
