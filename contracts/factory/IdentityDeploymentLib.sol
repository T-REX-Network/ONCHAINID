// SPDX-License-Identifier: GPL-3.0
//
// ONCHAINID Smart Contracts
// Digital identities for the T-REX ecosystem.
//
// Copyright (C) 2026 Digital Asset Operational Services ISAC Ltd. ("T-REX Network")
//
// This file is part of the ONCHAINID smart contract suite.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

pragma solidity ^0.8.27;

import { ERC4337Utils } from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import { BeaconProxy } from "@openzeppelin/contracts/proxy/beacon/BeaconProxy.sol";
import { UpgradeableBeacon } from "@openzeppelin/contracts/proxy/beacon/UpgradeableBeacon.sol";
import { Create3 } from "@openzeppelin/contracts/utils/Create3.sol";
import { ERC165Checker } from "@openzeppelin/contracts/utils/introspection/ERC165Checker.sol";

import { Identity } from "../Identity.sol";
import { Errors } from "../libraries/Errors.sol";
import { Structs } from "../storage/Structs.sol";

/// @title IdentityDeploymentLib
/// @dev The factory's contract creation, deployed once and linked.
///
///      The beacon and identity proxy creation code, and the shape check an implementation passes
///      before it sits behind the beacon, are bytecode that pushed the factory toward EIP-170. They
///      live here and the factory reaches them by DELEGATECALL, so `address(this)` is the factory
///      proxy: CREATE3 derives every beacon and identity address from it exactly as before, and the
///      beacon is owned by the factory. Nothing here reads or writes the factory's storage, checks a
///      caller or emits an event: the factory's entry points do that around each call.
library IdentityDeploymentLib {

    /// @dev Deploys the UpgradeableBeacon at the CREATE3 slot of `beaconSalt`, pointing at
    ///      `implementation` and owned by the factory. Returns where it landed, which the factory
    ///      compares with the address it committed to.
    function deployBeacon(bytes32 beaconSalt, address implementation) external returns (address) {
        bytes memory bytecode =
            abi.encodePacked(type(UpgradeableBeacon).creationCode, abi.encode(implementation, address(this)));
        return Create3.deploy(0, beaconSalt, bytecode);
    }

    /// @dev CREATE3 deploy of a fresh BeaconProxy. The address depends only on the factory
    ///      address and the deploySalt, so the same salt gives the same identity address
    ///      on every canonical EVM chain where this factory shares the same address. The
    ///      proxy's constructor calls beacon.implementation() and forwards this calldata
    ///      via delegatecall, so Identity.initialize runs inside the new proxy's storage
    ///      and applies keys and modules in the same frame.
    function deployIdentity(
        address identityBeacon,
        bytes32 deploySalt,
        uint256 identityType,
        Structs.KeyParam[] memory keys,
        Structs.ModuleInstall[] memory modules
    ) external returns (address) {
        bytes memory initData = abi.encodeCall(Identity.initialize, (identityType, keys, modules));
        bytes memory bytecode = abi.encodePacked(type(BeaconProxy).creationCode, abi.encode(identityBeacon, initData));
        return Create3.deploy(0, deploySalt, bytecode);
    }

    /// @dev Shape check for an implementation about to sit behind the beacon. An identity's
    ///      trust anchors are implementation immutables, not proxy storage, so swapping the
    ///      implementation silently re-points every deployed identity at whatever registry the
    ///      new one names. Require the candidate to answer for this factory, to keep the
    ///      outgoing registry when there is one, and to have its own initializers locked.
    ///      `current` is the zero address on the initial deploy, where there is nothing to
    ///      stay continuous with.
    /// @dev The registry must also support every function the candidate calls on it. The
    ///      registry is kept across upgrades, but a new implementation may be built against a
    ///      newer registry interface. Behind the beacon, every key write would then revert. The
    ///      candidate names the {IKeyRegistry} interface id it was built with, and the registry
    ///      must answer it through ERC-165. A registry older than this check has no
    ///      `supportsInterface`, so it fails too.
    function checkImplementation(address implementation, address current) external view {
        require(implementation.code.length != 0, Errors.ImplementationNotAContract(implementation));
        require(
            Identity(payable(implementation)).identityFactory() == address(this),
            Errors.ImplementationFactoryMismatch(implementation)
        );
        require(
            Identity(payable(implementation)).initializedVersion() == type(uint64).max,
            Errors.ImplementationInitializersNotDisabled(implementation)
        );

        if (current != address(0)) {
            address expected = Identity(payable(current)).registryModule();
            address actual = Identity(payable(implementation)).registryModule();
            require(actual == expected, Errors.ImplementationRegistryMismatch(expected, actual));
        }

        address registry = Identity(payable(implementation)).registryModule();
        bytes4 requiredInterface = Identity(payable(implementation)).requiredRegistryInterface();
        require(
            ERC165Checker.supportsInterface(registry, requiredInterface),
            Errors.RegistryInterfaceNotSupported(registry, requiredInterface)
        );

        // The registry outlives the implementation and keeps ACTION keys off the EntryPoint by
        // its fixed address, so an implementation on another EntryPoint would escape that guard.
        address entryPoint = address(Identity(payable(implementation)).entryPoint());
        require(
            entryPoint == address(ERC4337Utils.ENTRYPOINT_V09),
            Errors.ImplementationEntryPointMismatch(implementation, entryPoint)
        );
    }

}
