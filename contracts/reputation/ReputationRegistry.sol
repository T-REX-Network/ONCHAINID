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

import {
    AccessManagedUpgradeable
} from "@openzeppelin/contracts-upgradeable/access/manager/AccessManagedUpgradeable.sol";
import { UUPSUpgradeable } from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";

import { IIdentityFactory } from "../factory/IIdentityFactory.sol";
import { Errors } from "../libraries/Errors.sol";
import { IReputationRegistry } from "./IReputationRegistry.sol";

/// @title ReputationRegistry
/// @notice Per-identity reputation scores, plus per-type defaults.
///
///         Two writers, both gated by REPUTATION_MANAGER via the AccessManager:
///         * {setReputation} overwrites an identity's explicit entry.
///         * {setDefault} overwrites the default score for a given identity type.
///
///         One canonical read, {reputationOf}:
///         * Explicit entry (`setAt != 0`) returns its score, including `0`
///           (manager-revoked trust). This path bypasses the factory check
///           because the manager may want to score externally-deployed
///           identities by hand.
///         * No explicit entry returns `defaultFor[type]`, with the type read
///           from the factory's record (via the {IIdentityFactory} set at
///           initialization), never from the identity. Any address the factory did
///           not deploy has a zero record and reads `0`. This stops a random
///           contract from inheriting the CLAIM_ISSUER default just by
///           self-declaring a type; only the factory can mint that trust signal.
///
///         Deployed behind an ERC-1967 proxy and upgraded through UUPS, gated by the
///         AccessManager. All state is namespaced under ERC-7201.
contract ReputationRegistry is IReputationRegistry, AccessManagedUpgradeable, UUPSUpgradeable {

    /// @dev EIP-7201 namespaced storage, so an upgrade never collides with inherited slots.
    /// @custom:storage-location erc7201:onchainid.ReputationRegistry
    struct ReputationRegistryStorage {
        /// @dev Per-identity explicit entry. `setAt == 0` means no entry exists,
        ///      and the lookup falls back to `defaultFor[type]`.
        mapping(address identity => Entry entry) reputation;
        /// @dev Per-type default. Applied lazily on read. Tunable by
        ///      REPUTATION_MANAGER. Stored `uint128` to match `Entry.score`.
        mapping(uint256 identityType => uint128 score) defaultFor;
        /// @dev Global threshold consumers compare against {reputationOf} when
        ///      deciding whether a claim-add auto-approves. Tunable by
        ///      REPUTATION_MANAGER.
        uint128 claimAddThreshold;
        /// @dev The factory whose type record gates the default-tier fallback. Written once
        ///      at initialization; no setter, so the trust anchor stays pinned.
        IIdentityFactory factory;
    }

    // keccak256(abi.encode(uint256(keccak256("onchainid.ReputationRegistry")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant _REPUTATION_REGISTRY_STORAGE_SLOT =
        0xf14f9ea5236057e326d1c26ab089d99ae0165f5465c8413baa51d790a28f1500;

    function _storage() private pure returns (ReputationRegistryStorage storage $) {
        bytes32 slot = _REPUTATION_REGISTRY_STORAGE_SLOT;
        assembly ("memory-safe") {
            $.slot := slot
        }
    }

    constructor() {
        _disableInitializers();
    }

    /// @param initialAuthority AccessManager that backs every `restricted` write and upgrade.
    /// @param identityFactory The IdentityFactory whose `identityTypeOf` record picks the
    ///                        default-tier fallback; no type reads as a zero score.
    ///                        Reverts on zero.
    function initialize(address initialAuthority, address identityFactory) external initializer {
        // An address has no code while its constructor runs, so this only passes while the
        // proxy is being deployed with the init call.
        require(address(this).code.length == 0, Errors.ProxyInitializedOutsideDeploy());
        require(initialAuthority != address(0), Errors.ZeroAddress());
        require(identityFactory != address(0), Errors.ZeroAddress());
        __AccessManaged_init(initialAuthority);
        _storage().factory = IIdentityFactory(identityFactory);
    }

    /// @notice The factory whose type record gates the default-tier fallback.
    function factory() external view returns (IIdentityFactory) {
        return _storage().factory;
    }

    /// @inheritdoc IReputationRegistry
    function setReputation(address identity, uint128 newScore) external restricted {
        require(identity != address(0), Errors.ZeroAddress());
        Entry storage entry = _storage().reputation[identity];
        uint128 previousScore = entry.score;
        entry.score = newScore;
        // block.timestamp fits comfortably in uint64; uint128 is overkill but
        // keeps the (score, setAt) pair packed in one slot.
        // forge-lint: disable-next-line(unsafe-typecast)
        entry.setAt = uint128(block.timestamp);
        emit ReputationSet(identity, previousScore, newScore, msg.sender);
    }

    /// @inheritdoc IReputationRegistry
    function setDefault(uint256 identityType, uint128 newDefault) external restricted {
        uint128 previousDefault = _storage().defaultFor[identityType];
        _storage().defaultFor[identityType] = newDefault;
        emit DefaultSet(identityType, previousDefault, newDefault, msg.sender);
    }

    /// @inheritdoc IReputationRegistry
    function setClaimAddThreshold(uint128 newThreshold) external restricted {
        require(newThreshold != 0, Errors.ZeroClaimAddThreshold());
        uint128 previousThreshold = _storage().claimAddThreshold;
        _storage().claimAddThreshold = newThreshold;
        emit ClaimAddThresholdSet(previousThreshold, newThreshold, msg.sender);
    }

    /// @inheritdoc IReputationRegistry
    function reputationOf(address identity) external view returns (uint128) {
        Entry storage entry = _storage().reputation[identity];
        if (entry.setAt != 0) {
            return entry.score;
        }
        // Lazy fallback: the type comes from the factory's record, never from the
        // identity, so an arbitrary contract that self-declares its type cannot
        // inherit a default. A zero record means not factory-deployed. Manager-set
        // entries above bypass this gate by design.
        uint256 identityType = _storage().factory.identityTypeOf(identity);
        if (identityType == 0) {
            return 0;
        }
        return _storage().defaultFor[identityType];
    }

    /// @inheritdoc IReputationRegistry
    function entryOf(address identity) external view returns (uint128 score, uint128 setAt) {
        Entry storage entry = _storage().reputation[identity];
        return (entry.score, entry.setAt);
    }

    /// @inheritdoc IReputationRegistry
    function defaultFor(uint256 identityType) external view returns (uint128) {
        return _storage().defaultFor[identityType];
    }

    /// @inheritdoc IReputationRegistry
    function claimAddThreshold() external view returns (uint128) {
        return _storage().claimAddThreshold;
    }

    /// @dev Upgrades go through `upgradeToAndCall`, gated by the authority. `restricted` on an
    ///      internal function is deliberate: `upgradeToAndCall` is its only entry point.
    function _authorizeUpgrade(address) internal override restricted { }

}
