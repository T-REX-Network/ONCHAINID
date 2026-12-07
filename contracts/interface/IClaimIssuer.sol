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

import { Structs } from "../storage/Structs.sol";
import { IIdentity } from "./IIdentity.sol";

interface IClaimIssuer is IIdentity {

    /**
     * @dev Reasons a claim can fail verification, in addition to `Valid`.
     */
    enum ClaimStatus {
        Valid,
        BadSignature,
        NotIssued,
        Revoked,
        NotYetValid,
        Expired
    }

    /**
     * @dev Emitted when a claim is marked spent by the issuer (revoked).
     *      The same claim may also be marked spent by `removeClaim` on the
     *      holder side; that path emits `ClaimRemoved` (see IERC735) instead.
     */
    event ClaimRevoked(
        bytes32 indexed claimStructHash, address indexed issuer, address indexed subject, uint256 topic, address caller
    );

    /**
     * @dev Emitted when a claim is successfully added to an identity contract by this claim issuer.
     */
    event ClaimAddedTo(
        address indexed identity, uint256 topic, bytes signature, Structs.ClaimData data, address caller
    );

    /**
     * @dev Emitted when this claim issuer removes its claim on `topic` from an identity contract.
     */
    event ClaimRemovedFrom(address indexed identity, uint256 topic, address caller);

    /**
     * @dev Emitted when {revokeSigningKey} revokes a key of issuer `account`: from now on, the
     *      claims that key signed are valid only when dated strictly before `revokedAt`.
     */
    event SigningKeyRevoked(address indexed account, bytes32 indexed keyHash, uint64 revokedAt, address caller);

    /**
     * @dev Mark a claim from this issuer as spent. The claim does not need to be signed or added
     *      yet. Canonical revocation entry point. The claim's EIP-712 struct hash, which revocations
     *      are keyed on, is computed from the claim itself, so a caller cannot pass the digest by
     *      mistake and revoke nothing.
     * @param _subject the identity the claim is about.
     * @param _topic the claim topic.
     * @param _data the claim's data, as signed.
     */
    function revokeClaim(address _subject, uint256 _topic, Structs.ClaimData calldata _data) external;

    /**
     * @dev Retire a claim signing key of this issuer but keep the claims it signed that are dated
     *      strictly before `_revokedAt`. Needs a MANAGEMENT key on this issuer. A claim's date is
     *      written by its signer, so pass 0 for a key that may have leaked: it keeps no claim.
     * @param _keyHash the key to retire. It must hold CLAIM_SIGNER and not MANAGEMENT.
     * @param _revokedAt the time the issuer stopped signing with the key, not in the future.
     */
    function revokeSigningKey(bytes32 _keyHash, uint64 _revokedAt) external;

    /**
     * @dev Returns true if the claim has been marked spent (revoked or removed). Like {revokeClaim},
     *      it takes the claim itself, so a caller cannot check the digest by mistake and read false.
     * @param _subject the identity the claim is about.
     * @param _topic the claim topic.
     * @param _data the claim's data, as signed.
     */
    function isClaimRevoked(address _subject, uint256 _topic, Structs.ClaimData calldata _data)
        external
        view
        returns (bool);

    /**
     * @dev Add a claim to a target identity contract. Validates that the signature is
     *      from a CLAIM_SIGNER on this issuer, that the claim is not spent, and that
     *      the time bounds in `_data` are honored before forwarding to the target.
     *      The claim this issuer last pushed to the target under the same topic is revoked,
     *      whatever handler the target runs, so it cannot be added back.
     */
    function addClaimTo(
        uint256 _topic,
        uint256 _scheme,
        bytes calldata _signature,
        Structs.ClaimData calldata _data,
        string calldata _uri,
        IIdentity _identity
    ) external;

    /**
     * @dev Remove this issuer's claim on `_topic` from a target identity contract. Needs a
     *      MANAGEMENT key on this issuer.
     */
    function removeClaimFrom(uint256 _topic, IIdentity _identity) external;

    /**
     * @dev Checks if a claim is valid.
     * @param _identity the identity contract related to the claim
     * @param claimTopic the claim topic of the claim
     * @param sig the signature of the claim
     * @param data the structured claim data
     * @return claimValid true if the claim is valid, false otherwise
     */
    function isClaimValid(IIdentity _identity, uint256 claimTopic, bytes calldata sig, Structs.ClaimData calldata data)
        external
        view
        returns (bool);

    /**
     * @dev Detailed status for a claim. Distinguishes "spent" from "expired" from
     *      "bad signature", which off-chain consumers need to surface to users.
     * @return status the detailed status (see ClaimStatus).
     */
    function getClaimStatus(
        IIdentity _identity,
        uint256 claimTopic,
        bytes calldata sig,
        Structs.ClaimData calldata data
    ) external view returns (ClaimStatus status);

}
