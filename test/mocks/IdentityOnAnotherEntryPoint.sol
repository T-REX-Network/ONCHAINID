// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.27;

import { IEntryPoint } from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import { Identity } from "contracts/Identity.sol";

/// @notice A real implementation moved to another EntryPoint. It passes every other beacon check.
contract IdentityOnAnotherEntryPoint is Identity {

    address public constant OTHER_ENTRY_POINT = address(0xE47);

    constructor(address registryModule_, address identityFactory_) Identity(registryModule_, identityFactory_) { }

    function entryPoint() public pure override returns (IEntryPoint) {
        return IEntryPoint(OTHER_ENTRY_POINT);
    }

}
