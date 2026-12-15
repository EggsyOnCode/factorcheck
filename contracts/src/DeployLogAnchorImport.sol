// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// `forge test` skips `*.s.sol` files from compilation unless a non-script file imports them. The FR-ANC-04
// deploy-script tests load the script by artifact name (`DeployLogAnchor.s.sol:DeployLogAnchor`), so this
// import keeps its artifact in the test build (D-s2-l2d-3). It declares nothing.
import {DeployLogAnchor} from "../script/DeployLogAnchor.s.sol";
