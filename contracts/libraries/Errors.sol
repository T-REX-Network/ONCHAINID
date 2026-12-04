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

/// @title Errors
/// @notice Library containing all custom errors the protocol may revert with
library Errors {

    /* ----- Generic ----- */

    /// @notice Reverts if the address is zero
    error ZeroAddress();

    /* ----- IdentityFactory ----- */

    /// @notice Reverts if the list of keys is empty
    error EmptyListOfKeys();

    /// @notice Reverts if the string is empty
    error EmptyString();

    /// @notice Reverts when a caller tries to deploy an identity of a type whose
    ///         configured AM role they do not hold.
    /// @param caller the address that attempted the deployment.
    /// @param identityType the identity type that was requested.
    /// @param requiredRole the AM role id required for that type.
    error NotAuthorizedForIdentityType(address caller, uint256 identityType, uint64 requiredRole);

    /// @notice Reverts when the caller holds the type role but with a non-zero AM
    ///         execution delay. The factory has no scheduling flow, so instead of
    ///         silently ignoring the delay the call is rejected — grant per-type
    ///         roles with a zero execution delay.
    /// @param caller the address that attempted the deployment.
    /// @param requiredRole the AM role id required for that type.
    /// @param executionDelay the delay the caller's membership carries.
    error DelayedRoleNotSupported(address caller, uint64 requiredRole, uint32 executionDelay);

    /// @notice Reverts when a deploy is attempted for a type the admin has not registered.
    ///         Admin enables a type by calling `setIdentityTypePolicy`. Use the AM's
    ///         `PUBLIC_ROLE` for open types.
    error UnknownIdentityType(uint256 identityType);

    /// @notice Reverts when {setIdentityTypePolicy} is called with type 0. In the
    ///         factory's type record a 0 means "not deployed by this factory", so 0
    ///         can never be a real type.
    error ZeroIdentityType();

    /// @notice Reverts when {createIdentity} is called for a type whose policy has
    ///         `selfDeployable = false`. Self-deploy is gated per type because some
    ///         types (e.g. ASSET, SMART_CONTRACT) represent contracts, not EOAs, so
    ///         the `msg.sender = first wallet` binding does not apply to them. Admin
    ///         opts a type in via {setIdentityTypePolicy}.
    error IdentityTypeNotSelfDeployable(uint256 identityType);

    /// @notice Reverts if no key with MANAGEMENT purpose is provided
    error NoManagementKeyInKeys();

    /// @notice Reverts when a signing-type deploy ({createIdentity} or {createIdentityFor})
    ///         leaves `account`, the wallet being bound, as anything but the only wallet
    ///         with MANAGEMENT on the new identity. That wallet has to manage it alone, or
    ///         another key holder could strip it later while the binding stays. The type's
    ///         registered modules may hold MANAGEMENT alongside it.
    error AccountNotSoleManagementKey(address account);

    /// @notice Reverts when {createIdentityFor} deploys for a signing type and the caller
    ///         supplies a key that is not `_account`'s own key hash. The caller may only
    ///         grant purposes to the account the identity is created for; the account adds
    ///         any other keys itself once it is in control. `keyHash` is the hash derived
    ///         from the key's `signerData`, which is the value the registry stores under.
    error KeyNotForAccount(bytes32 keyHash);

    /// @notice Reverts when a deploy caller supplies a key typed MODULE. That type is
    ///         reserved for keys the module install registers: MODULE keys stay out of the
    ///         MANAGEMENT index, so a wallet key wearing it would escape the management
    ///         counts while keeping key authority.
    error CallerKeyCannotBeModule(bytes32 keyHash);

    /// @notice Reverts when {setIdentityTypePolicy} would open a single-binding type to the
    ///         AM's PUBLIC_ROLE. Single binding types skip the sole management check, so
    ///         their role gate must stay restricted.
    error SingleBindingTypeCannotBePublic(uint256 identityType);

    /// @notice Reverts when an identity is initialized with no validator and no executor
    ///         module. Without either, the account cannot verify signatures or dispatch
    ///         outbound calls.
    error IdentityNoValidatorOrExecutor();

    /// @notice Reverts when `initialize` runs outside the constructor of an identity proxy, for
    ///         example on an EOA that delegates to the implementation through EIP-7702.
    error IdentityInitializedOutsideDeploy();

    /// @notice Reverts when the factory, the key registry or the reputation registry is
    ///         initialized outside the constructor of its proxy. A proxy deployed without init
    ///         data would otherwise go to whoever calls `initialize` first.
    error ProxyInitializedOutsideDeploy();

    /// @notice Reverts when a wallet is already linked to a different identity than the one
    ///         currently trying to claim it. Sticky binding: a wallet can be re-linked only to
    ///         its original identity, never to another.
    error WalletBoundToAnotherIdentity(bytes wallet, address boundIdentity);

    /// @notice Reverts when a wallet that was previously revoked is presented to {linkAccount}.
    ///         Revocation is terminal. A wallet cannot be re-linked after being revoked.
    error WalletAlreadyRevoked(bytes wallet);

    /// @notice Reverts when an operation requires the wallet to be in the `Active` lifecycle
    ///         state (e.g. {revokeAccount}) but it is not.
    error WalletNotActive(bytes wallet);

    /// @notice Reverts when {linkAccount} is called by a contract that was not deployed by
    ///         this factory. Only factory-deployed identities can pull wallets in.
    error NotFactoryIdentity(address caller);

    /// @notice Reverts when an EIP-712 link signature is presented after its `expiry`, or
    ///         when `expiry == 0` (callers must set freshness explicitly).
    error ExpiredSignature(uint256 expiry);

    /// @notice Reverts when {linkAccount} is called on an asset identity. An asset
    ///         identity represents one specific token contract. Adding more wallets to
    ///         it would break the 1:1 token↔identity mapping.
    error CannotLinkToAssetIdentity(address identity);

    /// @notice Reverts when a factory-deployed identity is presented as an account to link
    ///         to another identity. A factory identity always resolves to itself, so binding
    ///         it as an account would make identity resolution ambiguous. This holds for its
    ///         address on any EVM chain, since CREATE3 gives it the same address everywhere.
    error CannotLinkFactoryIdentity(address identity);

    /// @notice Reverts when {revokeAccount} is called on a non-signing-entity identity
    ///         (ASSET or SMART_CONTRACT). The bound contract cannot sign a fresh
    ///         {linkAccount} digest, so revoking would orphan the factory's discovery
    ///         entry permanently with no recovery path.
    error CannotRevokeFromNonSigningIdentity(address identity);

    /// @notice Reverts when a wallet is already actively linked to the calling identity.
    error WalletAlreadyLinkedToIdentity(bytes wallet);

    /// @notice Reverts when an operation references a wallet that has never been linked, or
    ///         is not currently part of the calling identity's active set.
    error WalletNotLinkedToIdentity(bytes wallet);

    /// @notice Reverts when the caller of {settlePendingCrossChainLink} does not match the
    ///         identity recorded in the pending proposal. `recorded` is `address(0)`
    ///         if no proposal exists for the wallet.
    error PendingCrossChainLinkIdentityMismatch(bytes wallet, address caller, address recorded);

    /// @notice Reverts when an inbound cross-chain proposal targets a wallet that
    ///         already has a registry entry (active or revoked). Sticky binding
    ///         applies to the cross-chain path the same way it does to the EVM path.
    error WalletAlreadyHasEntry(bytes wallet);

    /// @notice Reverts when the ERC-7786 source-chain sender does not match the
    ///         wallet envelope carried in the payload. The wallet must originate
    ///         the bridge call itself, so `sender` and `wallet` must be the same
    ///         interoperable address.
    error CrossChainSenderWalletMismatch(bytes sender, bytes wallet);

    /// @notice Reverts when a cross-chain link proposal is delivered or confirmed
    ///         past its `expiry`.
    error PendingCrossChainLinkExpired(uint256 expiry);

    /// @notice Reverts when a cross-chain proposal names a wallet on this chain.
    ///         Local wallets link through {linkAccount} with a signature.
    error CrossChainLinkForLocalWallet(bytes wallet);

    /// @notice Reverts when a gateway delivers a cross-chain proposal with ether attached. The
    ///         factory has no use for it and no way to send it back out. The value is part of
    ///         the message, so it can never be delivered; the wallet sends a new proposal
    ///         without value.
    error CrossChainMessageWithValue(uint256 value);

    /// @notice Reverts when {linkAccount} gets an envelope whose chain type is not
    ///         eip-155. The signature path can only verify EVM signers; foreign
    ///         wallets go through the ERC-7786 cross-chain path.
    error NonEvmAccount(bytes account);

    /// @notice Reverts when {linkAccount} gets an eip-155 envelope whose chain
    ///         reference is not this chain's id in minimal big-endian form. The
    ///         signature path can only prove control on the local chain; wallets on
    ///         other EVM chains go through the ERC-7786 cross-chain path.
    error AccountNotOnLocalChain(bytes account);

    /// @notice Reverts when an ERC-7913 signer names a verifier that admin has not
    ///         approved via {setTrustedVerifier}. Without the list, a caller could
    ///         ship a verifier that accepts anything and self-certify the link.
    error UntrustedVerifier(address verifier);

    /// @notice Reverts when a wallet envelope encodes its eip-155 chain reference
    ///         with leading zero padding. The same chainid has one minimal
    ///         encoding and the registry only accepts that one.
    error NonCanonicalAccount(bytes account);

    /* ----- ClaimIssuer ----- */

    /// @notice The claim already exists.
    error ClaimAlreadyRevoked();

    /* ----- ERC734Validator trusted-issuer path ----- */

    /// @notice Reverts when the resolved issuer identity is not of type
    ///         {IdentityTypes.CLAIM_ISSUER}. The trusted-issuer path is reserved for
    ///         identities deployed under the role-gated CLAIM_ISSUER type so a high
    ///         reputation score on another type cannot grant claim-write capability.
    error IdentityNotClaimIssuerType(address identity);

    /// @notice Reverts when the resolved CLAIM_ISSUER identity's reputation score is
    ///         below the consumer's claim-add threshold.
    error ReputationBelowClaimAddThreshold(address identity, uint256 score, uint256 threshold);

    /// @notice Reverts when the claim-add threshold is zero: every score passes `>= 0`, so
    ///         the reputation gate could never block an issuer. The setter refuses the
    ///         value and the validator refuses a registry that still reports it.
    error ZeroClaimAddThreshold();

    /* ----- ERC734Validator field caps (see {Structs}) ----- */

    /// @notice Reverts when a key's clientData exceeds {Structs.MAX_CLIENT_DATA_LENGTH}.
    error ClientDataTooLong();

    /// @notice Reverts when a claim's signature exceeds {Structs.MAX_CLAIM_SIGNATURE_LENGTH}.
    error ClaimSignatureTooLong();

    /// @notice Reverts when a claim's payload exceeds {Structs.MAX_CLAIM_PAYLOAD_LENGTH}.
    error ClaimPayloadTooLong();

    /// @notice Reverts when a claim's uri exceeds {Structs.MAX_CLAIM_URI_LENGTH}.
    error ClaimUriTooLong();

    /* ----- Identity ----- */

    /// @notice {IdentityFactory.initializeBeacon} was called but the beacon is already deployed.
    error BeaconAlreadyInitialized();

    /// @notice Identity deployment was attempted before {IdentityFactory.initializeBeacon}
    ///         deployed the beacon at its predetermined slot.
    error BeaconNotInitialized();

    /// @notice CREATE3 deployed the beacon somewhere other than the address the factory computes
    ///         from its own address and the beacon salt. Only possible on chains whose CREATE2
    ///         derivation deviates from the canonical EVM formula (e.g. zkSync Era).
    error BeaconAddressMismatch(address expected, address actual);

    /// @notice The candidate beacon implementation has no code.
    error ImplementationNotAContract(address implementation);

    /// @notice The candidate beacon implementation does not name this factory as its
    ///         enshrined {IdentityFactory}.
    error ImplementationFactoryMismatch(address implementation);

    /// @notice The candidate beacon implementation still has its initializers open, so it
    ///         could be initialized directly instead of only behind a proxy.
    error ImplementationInitializersNotDisabled(address implementation);

    /// @notice The candidate beacon implementation names a different registry module than
    ///         the one every deployed identity already holds its keys in.
    error ImplementationRegistryMismatch(address expected, address actual);

    /// @notice The candidate beacon implementation calls registry functions that its registry
    ///         module does not have: the registry does not answer `interfaceId` through ERC-165.
    error RegistryInterfaceNotSupported(address registry, bytes4 interfaceId);

    /// @notice The candidate beacon implementation uses another EntryPoint than the one the
    ///         registry module guards by its fixed address.
    error ImplementationEntryPointMismatch(address implementation, address entryPoint);

    /// @notice The candidate beacon implementation reports a different version than the one
    ///         the upgrader committed to in {IdentityFactory.upgradeBeacon}.
    error ImplementationVersionMismatch(string expected, string actual);

    /// @notice The sender does not have the management key.
    error SenderDoesNotHaveManagementKey();

    /// @notice The sender does not have the claim signer key.
    error SenderDoesNotHaveClaimSignerKey();

    /// @notice The sender does not have the action key.
    error SenderDoesNotHaveActionKey();

    /// @notice The caller holds no key on the target identity that authorizes proposing an
    ///         execution. PROPOSER, ACTION, CLAIM_SIGNER, CLAIM_ADDER, or MANAGEMENT works.
    error SenderCannotPropose(address sender);

    /// @notice The key does not have the purpose.
    error KeyDoesNotHavePurpose(bytes32 key, uint256 purpose);

    /// @notice The claim is not registered.
    error ClaimNotRegistered(bytes32 claimId);

    /// @notice The request is not valid.
    error InvalidRequestId();

    /// @notice The request is already executed.
    error RequestAlreadyExecuted();

    /// @notice The key that queued the request no longer authorizes proposing on the identity.
    error ProposerNoLongerAuthorized(address proposer);

    /// @notice The request was queued before the module was last uninstalled and is void.
    error RequestInvalidated();

    /// @notice The claim is invalid.
    error InvalidClaim();

    /// @notice Topic 0 is the "no claim" sentinel and cannot be used for a stored claim.
    error InvalidClaimTopic();

    /// @notice The submitted scheme and uri do not match the metadataHash signed in the claim data.
    error ClaimMetadataMismatch(uint256 scheme, string uri);

    /* ----- SmartAccount ----- */

    /// @notice The signature is invalid.
    error InvalidSignature();

    /// @notice The signer data is invalid or too short.
    error InvalidSignerData();

    /// @notice The execution mode requested is not supported by the account's purpose check.
    error UnsupportedExecutionMode(bytes32 mode);

    /// @notice A dispatched call targeted an ERC-7579 module: one installed on the account, or any
    ///         contract that reports a module type through `isModuleType`. Modules read a call
    ///         from the account as the account configuring itself, so only the account itself
    ///         (a MANAGEMENT-authorized self-call) may make it.
    error ModuleTargetBlocked(address target);

    /// @notice An installed executor or fallback handler tried to dispatch a call whose target
    ///         is not authorized by the purpose registered for that module at install time.
    ///         Also raised at install time if the module's initData does not begin with a
    ///         non-zero `uint256 purpose`.
    error ExecutorPurposeNotAuthorized();

    /// @notice ETH push from `KeyApprovalModule` back to the identity failed.
    error ReturnToAccountFailed();

    /* ----- RecoveryModule ----- */

    /// @notice The recovery was scheduled under a previous installation of the module on this
    ///         account. It can be canceled by the account but never executed.
    error RecoveryScheduledUnderPreviousInstall(bytes32 operationId);

    /// @notice A recovery call targets the account's own `execute`, which could swallow the
    ///         failure of the real recovery call.
    error RecoveryCallsAccountExecute();

    /* ----- EASClaimIssuer ----- */

    /// @notice Reverts when a caller invokes an `IClaimIssuer` or `IIdentity` method that has
    ///         no meaning on a stateless adapter (key management, claim storage, execution).
    ///         The adapter is a live view over EAS and holds no keys or claims.
    error EASNotSupported();

}
