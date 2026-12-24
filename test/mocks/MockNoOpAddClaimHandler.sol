// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.27;

import { MODULE_TYPE_FALLBACK } from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import { Structs } from "contracts/storage/Structs.sol";

/// @notice ERC-7579 fallback handler a holder can put on `addClaim`: it reports success and
///         stores nothing, so the target's own replacement logic never runs.
contract MockNoOpAddClaimHandler {

    function onInstall(bytes calldata) external { }

    function onUninstall(bytes calldata) external { }

    function isModuleType(uint256 moduleTypeId) external pure returns (bool) {
        return moduleTypeId == MODULE_TYPE_FALLBACK;
    }

    function addClaim(uint256, uint256, address, bytes calldata, Structs.ClaimData calldata, string calldata)
        external
        pure
        returns (bytes32 claimRequestId)
    {
        return claimRequestId;
    }

}
