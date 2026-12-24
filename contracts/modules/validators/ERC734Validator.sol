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

pragma solidity ^0.8.28;

import {
    AccessManagedUpgradeable
} from "@openzeppelin/contracts-upgradeable/access/manager/AccessManagedUpgradeable.sol";
import { ERC4337Utils } from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import { CallType, ERC7579Utils, Mode } from "@openzeppelin/contracts/account/utils/draft-ERC7579Utils.sol";
import { IERC1271 } from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import { PackedUserOperation } from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import { IERC5267 } from "@openzeppelin/contracts/interfaces/IERC5267.sol";
import { IERC7913SignatureVerifier } from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {
    Execution,
    IERC7579Execution,
    MODULE_TYPE_EXECUTOR,
    MODULE_TYPE_FALLBACK
} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import { UUPSUpgradeable } from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import { Bytes } from "@openzeppelin/contracts/utils/Bytes.sol";
import { ECDSA } from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import { MessageHashUtils } from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import { SignatureChecker } from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import { ERC165Checker } from "@openzeppelin/contracts/utils/introspection/ERC165Checker.sol";
import { IERC165 } from "@openzeppelin/contracts/utils/introspection/IERC165.sol";
import { EnumerableSet } from "@openzeppelin/contracts/utils/structs/EnumerableSet.sol";

import { IIdentityFactory } from "../../factory/IIdentityFactory.sol";
import { IClaimIssuer } from "../../interface/IClaimIssuer.sol";
import { IERC734 } from "../../interface/IERC734.sol";
import { IERC735 } from "../../interface/IERC735.sol";
import { IIdentity } from "../../interface/IIdentity.sol";
import { IKeyRegistry } from "../../interface/IKeyRegistry.sol";
import { Errors } from "../../libraries/Errors.sol";
import { hashAddress } from "../../libraries/Hashing.sol";
import { IdentityTypes } from "../../libraries/IdentityTypes.sol";
import { KeyPurposes } from "../../libraries/KeyPurposes.sol";
import { KeyTypes } from "../../libraries/KeyTypes.sol";
import { IReputationRegistry } from "../../reputation/IReputationRegistry.sol";
import { Structs } from "../../storage/Structs.sol";
import { ERC7579Validator } from "./ERC7579Validator.sol";

/// @title ERC734Validator
/// @notice One module holding both the ERC-734 key registry (keys + purposes) and the ERC-735
///         claim registry. It is installed as a validator (userOp signature verification), and as
///         a fallback handler for the ERC-734 getters and the ERC-735 claim selectors, so the key
///         registry and the claims share one contract and one storage area.
///
///         The account calls `validateUserOp`; this module verifies the signature, checks the
///         signer is a registered key, and enforces the purpose the userOp needs.
///
///         Constraint: the scoping rule guards this module's own address, the factory and the
///         EntryPoint and the gateways the factory knows, but it does not know about other
///         modules. A userOp from an ACTION signer that calls `execute(someModule, ...)` reads as
///         an external target here, so it validates. The account then refuses to dispatch it
///         ({SmartAccount-_authorizeCall} blocks every call to an ERC-7579 module that is not a
///         self-call), so the module is never reached.
///
/// @dev userOp signature wire format: `abi.encode(bytes signer, bytes signature)`, where
///      `signer` is ERC-7913 (20 bytes = EOA/1271, longer = `verifier(20) || key`). Storage is
///      ERC-7201 namespaced.
/// @dev Deployed behind an ERC-1967 proxy and upgraded through UUPS, gated by the AccessManager.
///      Identities enshrine the proxy address, so an upgrade reaches every identity at once.
/// @dev ERC-7562: this module is a singleton, and the slots it reads during validation are
///      derived from the key hash, not from the account. Bundlers that enforce ERC-7562 therefore
///      accept an identity's user ops only if the identity is staked with the EntryPoint. See the
///      README, "Sending user operations (ERC-4337)".
contract ERC734Validator is
    ERC7579Validator,
    IERC735,
    IKeyRegistry,
    IERC165,
    AccessManagedUpgradeable,
    UUPSUpgradeable
{

    using EnumerableSet for EnumerableSet.UintSet;
    using EnumerableSet for EnumerableSet.Bytes32Set;

    /// @dev Same shape as `Structs.Key`. `signerData` is the ERC-7913 verification material
    ///      (for WebAuthn, `verifier(20) || pubkey`), committed by `keyHash == keccak256(signerData)`.
    ///      `clientData` is non-cryptographic metadata (e.g. WebAuthn credentialId) kept per key.
    ///      `keyType` is ECDSA / RSA / WEBAUTHN / MODULE.
    struct Key {
        EnumerableSet.UintSet purposes;
        uint256 keyType;
        bytes signerData;
        bytes clientData;
    }

    /// @dev ERC-734 key registry plus ERC-735 claim state, scoped to one account. `allKeys` is
    ///      the membership index backing `keyHasPurpose` and the getters. `byPurpose` enumerates
    ///      keys per purpose, with one exception: MODULE keys are kept out of the MANAGEMENT set
    ///      (see {_addKey}), so that set holds signer keys only. Module keys still appear under
    ///      every other purpose. `claims` / `claimsByTopic` / `revokedClaims` hold the claim
    ///      registry (see the claims section below). `claimTopics` lists every topic with at
    ///      least one claim. `lastClaimAddedTo` is the claim this account, as an issuer, last
    ///      pushed through {addClaimTo} per subject and topic. `signingKeyRevokedAt` is, per revoked
    ///      claim signing key, the date its claims must be strictly before to stay valid; 0 keeps
    ///      none (see {revokeSigningKey}). New fields are appended last so the fields before them
    ///      keep their slots.
    struct AccountRegistry {
        mapping(bytes32 keyHash => Key) keys;
        mapping(uint256 purpose => EnumerableSet.Bytes32Set) byPurpose;
        EnumerableSet.Bytes32Set allKeys;
        mapping(bytes32 claimId => Structs.Claim) claims;
        mapping(uint256 topic => EnumerableSet.Bytes32Set) claimsByTopic;
        mapping(bytes32 claimStructHash => bool) revokedClaims;
        EnumerableSet.UintSet claimTopics;
        mapping(address subject => mapping(uint256 topic => bytes32 claimStructHash)) lastClaimAddedTo;
        mapping(bytes32 keyHash => uint64 revokedAt) signingKeyRevokedAt;
    }

    /// @dev One registry per account. Singleton deployment shared across all installers.
    /// @custom:storage-location erc7201:onchainid.validators.erc734-validator
    struct ModuleStorage {
        mapping(address account => AccountRegistry) registries;
        /// @dev Factory whose type record identifies trusted claim issuer identities. Written
        ///      once at initialization, no setter.
        IIdentityFactory factory;
        /// @dev Registry consulted by the trusted-issuer gate for the global claim-add threshold.
        ///      Written once at initialization, no setter.
        IReputationRegistry reputationRegistry;
    }

    /// @dev keccak256(abi.encode(uint256(keccak256("onchainid.validators.erc734-validator")) - 1)) & ~bytes32(uint256(0xff))
    bytes32 private constant _MODULE_STORAGE_SLOT = keccak256(
        abi.encode(uint256(keccak256(bytes("onchainid.validators.erc734-validator"))) - 1)
    ) & ~bytes32(uint256(0xff));

    error KeyAlreadyRegistered(bytes32 keyHash);
    error KeyNotRegistered(bytes32 keyHash);
    error InvalidSignerLength();
    /// @dev The verifier of an ERC-7913 signer has no code (an EOA or a precompile).
    error VerifierHasNoCode(address verifier);
    error CannotRemoveLastManagementKey();
    /// @dev A registered key's `keyType` differs from the one supplied on re-purpose.
    error KeyTypeMismatch(bytes32 keyHash);
    /// @dev The purpose is outside the ERC-734 range 1..6.
    error InvalidPurpose(uint256 purpose);
    /// @dev The grantee is this module itself. See the guard in {_addKey}.
    error ModuleCannotBeKey();
    /// @dev A revocation in the future would let the revoked key sign claims dated up to it.
    error SigningKeyRevokedInTheFuture(bytes32 keyHash, uint64 revokedAt);
    /// @dev A MANAGEMENT key counts as a claim signer whatever its other purposes, so revoking it
    ///      would not stop its claims. Remove its MANAGEMENT purpose first.
    error SigningKeyHoldsManagement(bytes32 keyHash);

    /// @dev `caller` on KeyAdded and KeyRemoved is whoever called the account, so it depends on
    ///      the path. A MANAGEMENT key calling the account directly: that key. A user op or an
    ///      approved KeyApprovalModule execution: the account itself, because it calls itself;
    ///      the signing key is in KeyUsed or the module's Executed event of the same transaction.
    ///      At factory deploy: the one-off CREATE3 helper that creates the proxy; the deployer is
    ///      in the factory's IdentityDeployed event of the same transaction.
    event KeyAdded(
        address indexed account,
        bytes32 indexed keyHash,
        uint256 indexed purpose,
        uint256 keyType,
        bytes signerData,
        bytes clientData,
        address caller
    );
    event KeyRemoved(address indexed account, bytes32 indexed keyHash, uint256 indexed purpose, address caller);

    /// @dev Emitted when `account` validates one of its user operations against key `keyHash`.
    ///      Only the account's own validation call emits it, so a direct call to this module
    ///      with a signature taken from elsewhere cannot forge a record.
    event KeyUsed(address indexed account, bytes32 indexed keyHash, bytes32 userOpHash);

    /// @dev EIP-712 typehash for `Claim`. The nested `ClaimData` type is appended per the EIP-712
    ///      rule for nested struct types.
    bytes32 internal constant _CLAIM_TYPEHASH = keccak256(
        "Claim(uint256 topic,address subject,ClaimData data)"
        "ClaimData(uint256 issuedAt,uint256 validUntil,Metadata metadata,bytes payload)"
        "Metadata(uint256 scheme,string uri)"
    );

    /// @dev EIP-712 typehash for the nested `ClaimData` envelope.
    bytes32 internal constant _CLAIM_DATA_TYPEHASH = keccak256(
        "ClaimData(uint256 issuedAt,uint256 validUntil,Metadata metadata,bytes payload)"
        "Metadata(uint256 scheme,string uri)"
    );

    /// @dev EIP-712 typehash for the nested `Metadata` struct. Signers see the actual scheme and
    ///      uri in their wallet instead of an opaque hash.
    bytes32 internal constant _METADATA_TYPEHASH = keccak256("Metadata(uint256 scheme,string uri)");

    /// @notice Emitted when a claim is marked revoked by the issuer. Holder-side removals
    ///         emit `ClaimRemoved` (from IERC735) instead.
    event ClaimRevoked(
        bytes32 indexed claimStructHash, address indexed issuer, address indexed subject, uint256 topic, address caller
    );

    /// @notice Emitted when `addClaimTo` successfully writes a claim to another identity.
    event ClaimAddedTo(
        address indexed identity, uint256 topic, bytes signature, Structs.ClaimData data, address caller
    );

    /// @notice Emitted when `removeClaimFrom` removes this issuer's claim from another identity.
    event ClaimRemovedFrom(address indexed identity, uint256 topic, address caller);

    /// @notice Emitted when `revokeSigningKey` revokes a key of issuer `account`: from now on, the
    ///         claims that key signed are valid only when dated strictly before `revokedAt`.
    event SigningKeyRevoked(address indexed account, bytes32 indexed keyHash, uint64 revokedAt, address caller);

    constructor() {
        _disableInitializers();
    }

    /// @param initialAuthority AccessManager that gates upgrades of this module. Reverts on zero.
    /// @param identityFactory Factory whose type record gates trusted issuers. Reverts on zero.
    /// @param registry Reputation registry for the claim-add threshold. Reverts on zero.
    function initialize(address initialAuthority, address identityFactory, address registry) external initializer {
        require(initialAuthority != address(0), Errors.ZeroAddress());
        require(identityFactory != address(0), Errors.ZeroAddress());
        require(registry != address(0), Errors.ZeroAddress());
        // An address has no code while its constructor runs, so this only passes while the
        // proxy is being deployed with the init call.
        require(address(this).code.length == 0, Errors.ProxyInitializedOutsideDeploy());
        __AccessManaged_init(initialAuthority);
        _store().factory = IIdentityFactory(identityFactory);
        _store().reputationRegistry = IReputationRegistry(registry);
    }

    /// @dev Upgrades go through `upgradeToAndCall`, gated by the authority. `restricted` on an
    ///      internal function is deliberate: `upgradeToAndCall` is its only entry point.
    /// @dev Live identities keep calling the functions their implementation was built against,
    ///      so a new registry must still answer {IKeyRegistry}. The factory checks the other
    ///      direction, a new identity implementation against this registry.
    /// @dev The id checked is the one compiled into the running registry, not the one the current
    ///      identity implementation needs. When an upgrade changes {IKeyRegistry}, follow the
    ///      order in the README, "Upgrading the factory, the key registry and the reputation registry".
    function _authorizeUpgrade(address newImplementation) internal override restricted {
        bytes4 requiredInterface = type(IKeyRegistry).interfaceId;
        require(
            ERC165Checker.supportsInterface(newImplementation, requiredInterface),
            Errors.RegistryInterfaceNotSupported(newImplementation, requiredInterface)
        );
    }

    /// @notice Factory whose type record identifies trusted claim issuer identities.
    function factory() public view returns (IIdentityFactory) {
        return _store().factory;
    }

    /// @notice Registry consulted by the trusted-issuer gate for the global
    ///         claim-add threshold.
    function reputationRegistry() public view returns (IReputationRegistry) {
        return _store().reputationRegistry;
    }

    // --- installation ----------------------------------------------------

    /// @dev Seeds the registry with a single MANAGEMENT key from `data` (an ERC-7913 signer
    ///      blob). keyType is inferred by length; clientData is empty at install.
    ///
    ///      The registry is durable on purpose. It is enshrined in the account implementation,
    ///      and {KeyManager} keeps reading it whether or not this module is installed, so an
    ///      install never wipes prior state: a reinstall resumes the existing registry (keys,
    ///      claims and revoked digests included), and stale keys are removed individually via
    ///      {removeKey}. The seed is idempotent so a reinstall may reuse the same signer.
    function onInstall(bytes calldata data) public virtual {
        // Empty data is an executor or fallback install (claims and the ERC-734 getters). There is
        // no key to seed, so it is a no-op; the registry is seeded by the validator install below.
        if (data.length == 0) return;

        // Reinstall with a signer that already holds MANAGEMENT: nothing to seed.
        if (_keyHasPurpose(msg.sender, keccak256(data), KeyPurposes.MANAGEMENT)) return;

        // keyType is stored metadata only; _verify dispatches on the signer length, not on this.
        // A 20-byte signer is an EOA (ECDSA=1). A longer one is a generic ERC-7913 verifier+key
        // blob; we can't tell WebAuthn from RSA by length, so we label the common case, WEBAUTHN=3.
        _addKey(msg.sender, data, "", KeyPurposes.MANAGEMENT, data.length == 20 ? 1 : 3, msg.sender);
    }

    /// @dev Works as a validator (userOp signatures), an executor (issuer claim flows), and a
    ///      fallback handler (the ERC-734 getters and ERC-735 claim selectors).
    function isModuleType(uint256 moduleTypeId) public pure virtual override returns (bool) {
        return super.isModuleType(moduleTypeId) || moduleTypeId == MODULE_TYPE_EXECUTOR
            || moduleTypeId == MODULE_TYPE_FALLBACK;
    }

    /// @dev No-op by design: the registry is durable (see {onInstall}), so nothing may depend on
    ///      this hook running. Uninstalling leaves the keys in place, which is intended: the
    ///      enshrined registry keeps serving the account's ERC-734 reads whether or not this
    ///      module is installed.
    function onUninstall(
        bytes calldata /* data */
    )
        public
        virtual { }

    /// @notice ERC-165. Answers for {IKeyRegistry}, the functions an identity calls on this
    ///         registry. The factory checks it before it puts an implementation behind the beacon.
    function supportsInterface(bytes4 interfaceId) public pure returns (bool) {
        return interfaceId == type(IKeyRegistry).interfaceId || interfaceId == type(IERC165).interfaceId;
    }

    // --- registry (called by the account on itself) ----------------------

    /// @notice Register a key for the caller. Equivalent to `KeyManager.addKeyWithData`:
    ///         `keyHash` is `keccak256(signerData)`, and signerData/clientData are stored.
    /// @param signerData ERC-7913 signer bytes.
    /// @param clientData Non-cryptographic per-key metadata (e.g. WebAuthn credentialId).
    /// @param purpose Purpose to grant.
    /// @param keyType ECDSA / RSA / WEBAUTHN / MODULE.
    function addKey(
        bytes calldata signerData,
        bytes calldata clientData,
        uint256 purpose,
        uint256 keyType,
        address caller
    ) external {
        _addKey(msg.sender, signerData, clientData, purpose, keyType, caller);
    }

    /// @notice Remove a purpose from a key for the caller. The last MANAGEMENT key that can
    ///         sign cannot be removed. Deletes the record once its last purpose is gone.
    /// @dev The MANAGEMENT index only holds signer keys (see {_addKey}), so its length is the
    ///      manager count. The guard is skipped for MODULE keys: they hold no signing
    ///      authority, so removing them can never strand the identity.
    function removeKey(bytes32 keyHash, uint256 purpose, address caller) external {
        _removeKeyPurpose(msg.sender, keyHash, purpose, caller);
    }

    /// @dev Shared by {removeKey} and {_revokeSigningKey}, which removes the CLAIM_SIGNER purpose.
    function _removeKeyPurpose(address account, bytes32 keyHash, uint256 purpose, address caller) private {
        AccountRegistry storage registry = _store().registries[account];
        require(registry.allKeys.contains(keyHash), KeyNotRegistered(keyHash));
        Key storage key = registry.keys[keyHash];

        if (purpose == KeyPurposes.MANAGEMENT && key.keyType != KeyTypes.MODULE) {
            require(registry.byPurpose[KeyPurposes.MANAGEMENT].length() > 1, CannotRemoveLastManagementKey());
        }
        // Revert if the key doesn't have this purpose.
        require(key.purposes.remove(purpose), Errors.KeyDoesNotHavePurpose(keyHash, purpose));
        registry.byPurpose[purpose].remove(keyHash);
        if (key.purposes.length() == 0) {
            delete registry.keys[keyHash];
            registry.allKeys.remove(keyHash);
        }

        emit KeyRemoved(account, keyHash, purpose, caller);
    }

    /// @notice `IERC734.keyHasPurpose`, scoped to `account`. MANAGEMENT satisfies any purpose.
    function keyHasPurpose(address account, bytes32 keyHash, uint256 purpose) public view returns (bool) {
        return _keyHasPurpose(account, keyHash, purpose);
    }

    /// @dev Shared implementation for both `keyHasPurpose` overloads. MANAGEMENT satisfies any purpose.
    function _keyHasPurpose(address account, bytes32 keyHash, uint256 purpose) internal view returns (bool) {
        AccountRegistry storage registry = _store().registries[account];
        return registry.allKeys.contains(keyHash)
            && (registry.keys[keyHash].purposes.contains(purpose)
                || registry.keys[keyHash].purposes.contains(KeyPurposes.MANAGEMENT));
    }

    /// @notice Purposes held by `keyHash` on `account`. Returns the full set. Use the
    ///         `(account, keyHash, start, end)` overload for large sets.
    function getKeyPurposes(address account, bytes32 keyHash) public view returns (uint256[] memory) {
        return _getKeyPurposes(account, keyHash, 0, type(uint64).max);
    }

    /// @notice Paginated variant of {getKeyPurposes}. Returns purposes in the index range
    ///         `[start, end)`. `end` past the set size returns the available tail.
    function getKeyPurposes(address account, bytes32 keyHash, uint256 start, uint256 end)
        public
        view
        returns (uint256[] memory)
    {
        return _getKeyPurposes(account, keyHash, start, end);
    }

    /// @dev Shared implementation for every `getKeyPurposes` overload.
    function _getKeyPurposes(address account, bytes32 keyHash, uint256 start, uint256 end)
        internal
        view
        returns (uint256[] memory)
    {
        return _store().registries[account].keys[keyHash].purposes.values(start, end);
    }

    /// @notice Every key hash registered on `account`, whatever its purposes, MODULE keys
    ///         included. Returns the full set. Use the `(account, start, end)` overload for
    ///         large sets.
    function getKeys(address account) public view returns (bytes32[] memory) {
        return _store().registries[account].allKeys.values(0, type(uint64).max);
    }

    /// @notice Paginated variant of {getKeys}. Returns key hashes in the index range
    ///         `[start, end)`. `end` past the set size returns the available tail.
    function getKeys(address account, uint256 start, uint256 end) public view returns (bytes32[] memory) {
        return _store().registries[account].allKeys.values(start, end);
    }

    /// @notice Key hashes with `purpose` on `account`. Returns the full set. Use the
    ///         `(account, purpose, start, end)` overload for large sets. For MANAGEMENT the set
    ///         holds signer keys only; MODULE keys are left out (see {_addKey}). Use
    ///         {keyHasPurpose} to check a module key's authority.
    function getKeysByPurpose(address account, uint256 purpose) public view returns (bytes32[] memory) {
        return _getKeysByPurpose(account, purpose, 0, type(uint64).max);
    }

    /// @notice Paginated variant of {getKeysByPurpose}. Returns key hashes in the index range
    ///         `[start, end)`. `end` past the set size returns the available tail.
    function getKeysByPurpose(address account, uint256 purpose, uint256 start, uint256 end)
        public
        view
        returns (bytes32[] memory)
    {
        return _getKeysByPurpose(account, purpose, start, end);
    }

    /// @dev Shared implementation for every `getKeysByPurpose` overload.
    function _getKeysByPurpose(address account, uint256 purpose, uint256 start, uint256 end)
        internal
        view
        returns (bytes32[] memory)
    {
        return _store().registries[account].byPurpose[purpose].values(start, end);
    }

    /// @notice `KeyManager.getKeyData` for `account`: the signerData/clientData a key carries.
    function getKeyData(address account, bytes32 keyHash)
        external
        view
        returns (bytes memory signerData, bytes memory clientData)
    {
        Key storage key = _store().registries[account].keys[keyHash];
        return (key.signerData, key.clientData);
    }

    /// @notice `IERC734.getKey` for `account`.
    function getKey(address account, bytes32 keyHash)
        public
        view
        returns (uint256[] memory purposes, uint256 keyType, bytes32 key)
    {
        Key storage stored = _store().registries[account].keys[keyHash];
        return (stored.purposes.values(), stored.keyType, stored.signerData.length == 0 ? bytes32(0) : keyHash);
    }

    // --- ERC-734 getters, account taken from msg.sender ------------------
    // The standard ERC-734 read functions, without the account argument. When this module is a
    // fallback handler, msg.sender is the account, so each reuses the account-scoped version above.

    /// @notice ERC-734 keyHasPurpose for the calling account.
    function keyHasPurpose(bytes32 _key, uint256 _purpose) external view returns (bool) {
        return _keyHasPurpose(msg.sender, _key, _purpose);
    }

    /// @notice ERC-734 getKeyPurposes for the calling account. Returns the full set. Use the
    ///         `(_key, start, end)` overload for large sets.
    function getKeyPurposes(bytes32 _key) external view returns (uint256[] memory) {
        return _getKeyPurposes(msg.sender, _key, 0, type(uint64).max);
    }

    /// @notice Paginated variant of {getKeyPurposes} for the calling account.
    function getKeyPurposes(bytes32 _key, uint256 start, uint256 end) external view returns (uint256[] memory) {
        return _getKeyPurposes(msg.sender, _key, start, end);
    }

    /// @notice ERC-734 getKeysByPurpose for the calling account. Returns the full set. Use the
    ///         `(_purpose, start, end)` overload for large sets. For MANAGEMENT the set holds
    ///         signer keys only; MODULE keys are left out (see {_addKey}).
    function getKeysByPurpose(uint256 _purpose) external view returns (bytes32[] memory) {
        return _getKeysByPurpose(msg.sender, _purpose, 0, type(uint64).max);
    }

    /// @notice Paginated variant of {getKeysByPurpose} for the calling account.
    function getKeysByPurpose(uint256 _purpose, uint256 start, uint256 end) external view returns (bytes32[] memory) {
        return _getKeysByPurpose(msg.sender, _purpose, start, end);
    }

    /// @notice ERC-734 getKey for the calling account.
    function getKey(bytes32 _key) external view returns (uint256[] memory purposes, uint256 keyType, bytes32 key) {
        return getKey(msg.sender, _key);
    }

    // --- validation ------------------------------------------------------

    /// @dev Verifies the signer is a registered key on `account`, then that it signed `hash`.
    ///      Membership is checked first so an unknown key skips signature verification. The 1271
    ///      path stops here; userOps also run scoping in {_validateUserOp}.
    function _rawERC7579Validation(address account, bytes32 hash, bytes calldata moduleSignature)
        internal
        view
        virtual
        override
        returns (bool)
    {
        (bytes memory signer, bytes memory signature) = abi.decode(moduleSignature, (bytes, bytes));
        bytes32 keyHash = keccak256(signer);
        AccountRegistry storage registry = _store().registries[account];

        // The signer must be a registered key (a too-short signer can't be in `allKeys`), and it
        // must not be a MODULE key: those belong to installed modules (like KAM) and only gate what
        // a module can do, so they must never sign a user op or a 1271 signature. Then verify.
        return registry.allKeys.contains(keyHash) && registry.keys[keyHash].keyType != KeyTypes.MODULE
            && _verify(signer, hash, signature);
    }

    /// @dev ERC-1271. Only a key that can act for the account may sign as the account. We require
    ///      ACTION, which MANAGEMENT also satisfies. Claim, encryption and proposer keys are
    ///      registered but hold no signing authority, so they are rejected here. The crypto and
    ///      membership check itself is left to super via {_rawERC7579Validation}.
    /// @dev The key signs the app's hash as is, so a key shared with another account (a wallet that
    ///      is also a key here) signs for both. Identities are not meant to hold assets, and a key
    ///      must not sign for two owners of one multisig, where each signature is a vote; see the
    ///      README section "ERC-1271 signatures".
    function isValidSignatureWithSender(address sender, bytes32 hash, bytes calldata signature)
        public
        view
        virtual
        override
        returns (bytes4)
    {
        (bytes memory signer,) = abi.decode(signature, (bytes, bytes));
        if (!_keyHasPurpose(msg.sender, keccak256(signer), KeyPurposes.ACTION)) return bytes4(0xffffffff);
        return super.isValidSignatureWithSender(sender, hash, signature);
    }

    /// @dev Adds per-target scoping on top of crypto + membership. The account routes
    ///      `validateUserOp` here through the base contract.
    function _validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash)
        internal
        virtual
        override
        returns (uint256)
    {
        // Super does the crypto + membership check; we add the per-target scoping on top.
        // Keep super's return value: it may pack an aggregator or time bounds, not just success.
        uint256 validationData = super._validateUserOp(userOp, userOpHash);
        if (validationData == ERC4337Utils.SIG_VALIDATION_FAILED) {
            return ERC4337Utils.SIG_VALIDATION_FAILED;
        }

        (bytes memory signer,) = abi.decode(userOp.signature, (bytes, bytes));
        bytes32 keyHash = keccak256(signer);
        if (!_scopeAllows(userOp.sender, keyHash, userOp.callData)) {
            return ERC4337Utils.SIG_VALIDATION_FAILED;
        }

        // Anyone can call validateUserOp with any hash a key once signed (a 1271 permit, a claim,
        // an unsent user op). Only the account validating its own user op is a real use.
        if (msg.sender == userOp.sender) {
            emit KeyUsed(userOp.sender, keyHash, userOpHash);
        }
        return validationData;
    }

    // --- internal --------------------------------------------------------

    /// @dev Whether the signer may run this userOp. Decodes `execute(mode, executionCalldata)`,
    ///      then applies {_targetAllowed} to the single call or to every call in a batch. Only
    ///      the standard `execute(bytes32,bytes)` selector is accepted; unknown call types fail.
    function _scopeAllows(address account, bytes32 keyHash, bytes calldata callData) internal view returns (bool) {
        // MANAGEMENT passes everything.
        if (_keyHasPurpose(account, keyHash, KeyPurposes.MANAGEMENT)) return true;

        // Every other user op needs ACTION, whatever it contains. A user op is paid from the
        // account's funds and uses up one of its nonces, so a key without signing authority
        // (CLAIM_SIGNER, CLAIM_ADDER, ENCRYPTION, PROPOSER) must not be able to send one, not
        // even one that does nothing.
        if (!_keyHasPurpose(account, keyHash, KeyPurposes.ACTION)) return false;

        // Short calldata zero-pads and can't match the execute selector.
        if (bytes4(callData) != IERC7579Execution.execute.selector) return false;

        (Mode mode, bytes calldata executionCalldata) = _decodeExecute(callData);
        (CallType callType,,,) = ERC7579Utils.decodeMode(mode);

        if (callType == ERC7579Utils.CALLTYPE_SINGLE) {
            // A single execution is at least 52 bytes (20 target + 32 value).
            if (executionCalldata.length < 52) return false;
            (address target,,) = ERC7579Utils.decodeSingle(executionCalldata);
            return _targetAllowed(account, target);
        }

        if (callType == ERC7579Utils.CALLTYPE_BATCH) {
            // Every call in the batch must pass. Decode into memory so a bad offset can't point
            // past the batch and make us read a different target than the account runs.
            Execution[] memory batch = abi.decode(executionCalldata, (Execution[]));
            // An empty batch runs nothing, so it has no reason to be paid for.
            if (batch.length == 0) return false;
            for (uint256 i = 0; i < batch.length; i++) {
                if (!_targetAllowed(account, batch[i].target)) return false;
            }
            return true;
        }

        return false;
    }

    /// @dev Whether an ACTION signer may call `target`. MANAGEMENT already short-circuited in
    ///      {_scopeAllows}, and ACTION was already required there, so this only decides targets:
    ///        this module (the key registry)  -> no, MANAGEMENT only
    ///        the factory                     -> no, MANAGEMENT only
    ///        the EntryPoint                  -> no, MANAGEMENT only
    ///        a gateway the factory knows     -> no, MANAGEMENT only
    ///        the account itself              -> no, MANAGEMENT only
    ///        any other target                -> yes
    function _targetAllowed(address account, address target) private view returns (bool) {
        if (target == address(0)) target = account; // OZ aliases target 0 to self.

        // Self-guard: a call to this validator can rotate its own registry (addKey, etc.).
        // Only MANAGEMENT may do that, and MANAGEMENT already passed in _scopeAllows, so any
        // non-MANAGEMENT signer reaching here must be rejected. Without this, an ACTION signer
        // could execute(validator, addKey(attacker, MANAGEMENT)), an external target where ACTION
        // suffices, and escalate itself.
        if (target == address(this)) return false;

        // Factory-guard: the factory's wallet-binding calls (linkAccount, revokeAccount,
        // settlePendingCrossChainLink) change the identity's own bindings and are management-grade.
        // The factory is an external target, so without this an ACTION key could, for example,
        // terminally revoke one of the identity's wallets. MANAGEMENT already passed, so reject.
        if (target == address(_store().factory)) return false;

        // EntryPoint-guard: it keeps the account's gas deposit and stake per caller, which an
        // ACTION key could otherwise withdraw or lock. This does not protect pending user ops:
        // keys share nonce lanes, so an ACTION key can still use up a user op's nonce with its
        // own. Read as a constant to save a call per user op; the factory refuses an
        // implementation on another EntryPoint.
        if (target == address(ERC4337Utils.ENTRYPOINT_V09)) return false;

        // Gateway-guard: a message the account sends through a gateway carries the account as
        // its authenticated sender, and the factory on another chain takes that as the wallet's
        // consent to a link. So it is management-grade. This reads factory storage that is not
        // the account's, so, like the key reads above, it needs a staked identity or a bundler
        // that does not enforce ERC-7562 (see the README).
        if (_store().factory.isGateway(target)) return false;

        // An external target needs ACTION, which _scopeAllows already checked. A self-targeted
        // call (addKey, addClaim, etc.) needs MANAGEMENT, which already passed in _scopeAllows, so
        // a non-MANAGEMENT signer is rejected. Claims are not addable through a user op: the
        // account calls itself, so the ERC-2771 caller seen by addClaim is the account, which
        // holds no claim key. Claim keys add claims by calling the identity directly.
        return target != account;
    }

    /// @dev Splits `execute(bytes32 mode, bytes executionCalldata)` calldata into its two args,
    ///      keeping `executionCalldata` as a calldata slice.
    function _decodeExecute(bytes calldata callData)
        private
        pure
        returns (Mode mode, bytes calldata executionCalldata)
    {
        // Hand-rolled so `executionCalldata` stays a calldata slice (decodeSingle/decodeBatch below
        // need calldata); `abi.decode` would return memory. Reads the ABI head the same way the
        // decoder does: mode, then the offset/length of the bytes arg. Callers guard the length.
        mode = Mode.wrap(bytes32(callData[4:36]));
        uint256 dataOffset = uint256(bytes32(callData[36:68]));
        uint256 lenPos = 4 + dataOffset;
        uint256 dataLen = uint256(bytes32(callData[lenPos:lenPos + 32]));
        uint256 dataStart = lenPos + 32;
        executionCalldata = callData[dataStart:dataStart + dataLen];
    }

    /// @dev ERC-7913 dispatch: 20-byte signer = EOA/1271, longer = verifier+key. Uses the
    ///      ECDSA path directly instead of `SignatureChecker.isValidSignatureNow(bytes,...)` to
    ///      avoid its `signer.code.length` check, which violates ERC-7562 bundler validation rules.
    ///      That only helps the EOA fast path: a contract signer still falls through to the
    ///      ERC-1271 external call below, so ERC-1271 signers do incur an external call during
    ///      user-op validation.
    ///      Single definition of a valid signature for the whole module: the key path and the claim
    ///      path both go through here, so a signer that gains code (EIP-7702) can't be judged valid
    ///      by one and invalid by the other.
    function _verify(bytes memory signer, bytes32 hash, bytes memory signature) internal view returns (bool) {
        if (signer.length == 20) {
            address signerAddr = address(bytes20(signer));
            // Try ECDSA first: the common EOA case resolves with no external call at all.
            // A contract signer, whose sig isn't a valid ECDSA sig, falls through to 1271,
            // which does staticcall the signer — the no-external-call property is EOA-only.
            (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecover(hash, signature);
            if (err == ECDSA.RecoverError.NoError && recovered == signerAddr) return true;
            return SignatureChecker.isValidERC1271SignatureNow(signerAddr, hash, signature);
        }
        address verifier = address(bytes20(Bytes.slice(signer, 0, 20)));
        bytes memory key = Bytes.slice(signer, 20);
        // Raw staticcall on purpose. A high-level call would revert on a codeless verifier in
        // THIS frame (outside any try/catch), and guarding that with an explicit code check
        // would put an EXTCODESIZE in the 4337 validation path, which strict ERC-7562 bundler
        // rules frown on. Here an EOA verifier just returns no data and fails the length check.
        // Only registered signers reach this call: membership is checked first, so an
        // arbitrary user op cannot even execute it with an unregistered verifier.
        (bool success, bytes memory result) =
            verifier.staticcall(abi.encodeCall(IERC7913SignatureVerifier.verify, (key, hash, signature)));
        // Accept only an ABI-encoded `bytes4` magic value: exactly one 32-byte word. Nothing here
        // ABI-decodes the returndata, so the exact length is what rules out the wrong answers:
        //   - the 4 raw magic bytes (bytes-to-bytes32 pads on the right, so they would match);
        //   - a longer answer that starts with the magic value, such as the identity precompile
        //     at 0x04, which echoes its input, and the input starts with the `verify` selector.
        //     Registration also rejects verifiers without code, see {_addKey}.
        return success && result.length == 32 && bytes32(result) == bytes32(IERC7913SignatureVerifier.verify.selector);
    }

    function _addKey(
        address account,
        bytes memory signerData,
        bytes memory clientData,
        uint256 purpose,
        uint256 keyType,
        address caller
    ) internal {
        // An ERC-7913 signer is at least 20 bytes (a 20-byte EOA/1271 address, or verifier+key).
        // Checked here so every caller (onInstall, addKey) is covered by a single guard.
        require(signerData.length >= 20 && signerData.length <= Structs.MAX_SIGNER_DATA_LENGTH, InvalidSignerLength());
        require(clientData.length <= Structs.MAX_CLIENT_DATA_LENGTH, Errors.ClientDataTooLong());

        // A signer longer than 20 bytes is `verifier || key`, and {_verify} asks the verifier
        // contract to check every signature. An address without code cannot be a verifier: an EOA
        // answers nothing, and a precompile answers whatever it computes, which {_verify} must
        // never have to trust. So the verifier must be a deployed contract.
        if (signerData.length > 20) {
            address verifier = address(bytes20(signerData));
            require(verifier.code.length != 0, VerifierHasNoCode(verifier));
        }

        // The module owns every ERC-734 purpose (1..6). Reject anything out of range.
        require(_isValidPurpose(purpose), InvalidPurpose(purpose));

        // keyHash is derived from signerData, so the record always commits to its own bytes.
        bytes32 keyHash = keccak256(signerData);

        // This module is one shared singleton, and addClaim treats its own address as "the call
        // came from addClaimTo". A key granted to the module itself would act as a claim key for
        // every issuer at once, so reject it here instead of trusting admins to never grant one.
        // This also makes initialize revert if this module is installed with a non-zero purpose.
        require(keyHash != hashAddress(address(this)), ModuleCannotBeKey());
        AccountRegistry storage registry = _store().registries[account];
        Key storage key = registry.keys[keyHash];

        if (registry.allKeys.add(keyHash)) {
            key.signerData = signerData;
            key.clientData = clientData;
            key.keyType = keyType;
        } else {
            // Re-purposing an existing key: keep the stored type, reject a mismatch.
            require(key.keyType == keyType, KeyTypeMismatch(keyHash));
        }

        require(key.purposes.add(purpose), KeyAlreadyRegistered(keyHash));
        // Module keys never enter the MANAGEMENT index. They cannot sign (the validator
        // rejects MODULE keys), so they must not count as managers. The last-manager guard
        // in removeKey and the factory's post-deploy check both rely on this index.
        // keyHasPurpose reads the key's own purpose set, so module authority is unchanged.
        // MANAGEMENT is the only purpose treated this way: its enumeration gates last-key
        // removal. Module keys still index under every other purpose.
        if (purpose != KeyPurposes.MANAGEMENT || key.keyType != KeyTypes.MODULE) {
            registry.byPurpose[purpose].add(keyHash);
        }
        // CLAIM_SIGNER and MANAGEMENT both make the key a claim signer again, which ends its
        // revocation: a later removeKey then drops all its claims, like any removed key.
        bool purposeSignsClaims = purpose == KeyPurposes.CLAIM_SIGNER || purpose == KeyPurposes.MANAGEMENT;
        if (purposeSignsClaims) delete registry.signingKeyRevokedAt[keyHash];
        emit KeyAdded(account, keyHash, purpose, keyType, key.signerData, key.clientData, caller);
    }

    /// @dev The six ERC-734 purposes this module holds (1..6).
    function _isValidPurpose(uint256 purpose) private pure returns (bool) {
        return purpose >= KeyPurposes.MANAGEMENT && purpose <= KeyPurposes.PROPOSER;
    }

    // --- ERC-735 claims --------------------------------------------------
    // The claim registry, folded into this module so keys and claims share one contract. Claim
    // state lives per account in the same registry as the keys. Reached via the account's fallback,
    // so msg.sender is the identity and _claimCaller() is the off-chain caller (ERC-2771 tail).
    //
    // So the key holder has to call these directly. If the call arrives any other way, for example
    // relayed by the EntryPoint or dispatched by the account itself through an executor, nothing is
    // appended, the recovered caller holds no claim key, and the call is refused. These entry
    // points cannot be used through a meta-transaction.

    /// @inheritdoc IERC735
    function addClaim(
        uint256 _topic,
        uint256 _scheme,
        address _issuer,
        bytes memory _signature,
        Structs.ClaimData memory _data,
        string memory _uri
    ) public returns (bytes32 claimRequestId) {
        // CLAIM_SIGNER or CLAIM_ADDER can add a claim; so can a trusted issuer identity (see
        // below). Self-issued claims still need a real signature (checked by isClaimValid in
        // _addClaim), so CLAIM_ADDER cannot fake self-attestations.
        address caller = _claimCaller();
        // If the caller is this module itself, the call came from {addClaimTo}: the module made
        // the outbound call, so the target's fallback appended the module's own address as the
        // ERC-2771 caller. addClaimTo already checked that a MANAGEMENT key of `_issuer` started
        // the flow and that a CLAIM_SIGNER of `_issuer` signed the claim, so the claim-key check
        // below runs against `_issuer` instead.
        //
        // {addClaimTo} is the only path that can produce this caller. The other candidates are
        // closed: `execute(module, ...)` is blocked by the account's module-target guard
        // (Errors.ModuleTargetBlocked in SmartAccount), a direct call to the module with a
        // forged calldata tail only reaches the caller's own registry entry (msg.sender selects
        // the registry), and the module's other outbound calls never reach addClaim. As a last
        // line of defense, {_addKey} rejects the module's own address as a grantee. The other
        // state-changing outbound calls are {removeClaimFrom}, which calls removeClaim, and the
        // two an upgrade can make: `consumeScheduledOp` on the authority, and the delegatecall
        // to the new implementation. A new one added to this module must revisit this rebind.
        bool calledThroughAddClaimTo = caller == address(this);
        if (calledThroughAddClaimTo) {
            caller = _issuer;
        }
        // Either a claim key on the target, or the issuer's own addClaimTo and the issuer passes
        // the trusted-issuer gate. A key grant is the target's own authorization, so it is never
        // overridden by the global gate. A direct call from the issuer identity is not enough:
        // any of its ACTION keys can make one, and the target cannot tell which key did.
        if (!_hasClaimKey(msg.sender, caller, false)) {
            require(calledThroughAddClaimTo, Errors.SenderDoesNotHaveClaimSignerKey());
            _requireTrustedIssuer(_issuer);
        }
        return _addClaim(msg.sender, _topic, _scheme, _issuer, _signature, _data, _uri, caller);
    }

    /// @dev Shared write path for `addClaim` and `addClaimTo`. The issuer-side
    ///      `isClaimValid` is called unconditionally; the storage write and event match the
    ///      standard `addClaim` body. Claim id is (issuer, topic); re-adding overwrites.
    function _addClaim(
        address account,
        uint256 topic,
        uint256 scheme,
        address issuer,
        bytes memory signature,
        Structs.ClaimData memory data,
        string memory uri,
        address caller
    ) internal returns (bytes32 claimId) {
        // removeClaim reads a claim's topic and treats 0 as "no such claim". So a claim stored
        // under topic 0 could never be removed. Reject it up front.
        require(topic != 0, Errors.InvalidClaimTopic());
        require(signature.length <= Structs.MAX_CLAIM_SIGNATURE_LENGTH, Errors.ClaimSignatureTooLong());
        require(data.payload.length <= Structs.MAX_CLAIM_PAYLOAD_LENGTH, Errors.ClaimPayloadTooLong());
        require(bytes(uri).length <= Structs.MAX_CLAIM_URI_LENGTH, Errors.ClaimUriTooLong());

        // scheme and uri are signed through data.metadataHash, so a replayed signature
        // cannot repoint the claim.
        require(data.metadataHash == getMetadataHash(scheme, uri), Errors.ClaimMetadataMismatch(scheme, uri));

        require(IClaimIssuer(issuer).isClaimValid(IIdentity(account), topic, signature, data), Errors.InvalidClaim());

        AccountRegistry storage s = _store().registries[account];
        claimId = keccak256(abi.encode(issuer, topic));

        // The holder keeps one claim per issuer and topic, so a stored one is replaced. Revoke it,
        // as removeClaim does, or the holder could put it back while it is still signed.
        bool replacesAStoredClaim = s.claims[claimId].topic != 0;
        if (replacesAStoredClaim) {
            bytes32 storedClaimStructHash = _getClaimStructHash(account, topic, s.claims[claimId].data);
            bytes32 newClaimStructHash = _getClaimStructHash(account, topic, data);
            _revokeReplacedClaim(issuer, account, topic, storedClaimStructHash, newClaimStructHash, caller);
        }

        s.claims[claimId] =
            Structs.Claim({ topic: topic, scheme: scheme, issuer: issuer, signature: signature, data: data, uri: uri });

        if (s.claimsByTopic[topic].add(claimId)) {
            s.claimTopics.add(topic);
            emit ClaimAdded(account, claimId, topic, scheme, issuer, signature, data, uri, caller);
        } else {
            emit ClaimChanged(account, claimId, topic, scheme, issuer, signature, data, uri, caller);
        }
    }

    /// @dev Revokes `replacedClaimStructHash`, a claim on `subject` and `topic`, on the issuer's
    ///      set when a different claim replaces it.
    function _revokeReplacedClaim(
        address issuer,
        address subject,
        uint256 topic,
        bytes32 replacedClaimStructHash,
        bytes32 newClaimStructHash,
        address caller
    ) private {
        // No claim before, or the same claim again: nothing is replaced.
        if (replacedClaimStructHash == bytes32(0)) return;
        if (replacedClaimStructHash == newClaimStructHash) return;

        // Already revoked, for instance by the issuer or by the other replacement path.
        AccountRegistry storage issuerRegistry = _store().registries[issuer];
        if (issuerRegistry.revokedClaims[replacedClaimStructHash]) return;

        issuerRegistry.revokedClaims[replacedClaimStructHash] = true;
        emit ClaimRevoked(replacedClaimStructHash, issuer, subject, topic, caller);
    }

    /// @dev Trusted-issuer gate. The issuer must be recorded by the factory as type
    ///      CLAIM_ISSUER (the record is written once at deploy, so it also proves factory
    ///      membership) and its reputation must meet the global claim-add threshold.
    function _requireTrustedIssuer(address issuer) internal view {
        require(
            _store().factory.identityTypeOf(issuer) == IdentityTypes.CLAIM_ISSUER,
            Errors.IdentityNotClaimIssuerType(issuer)
        );
        IReputationRegistry registry = _store().reputationRegistry;
        uint128 score = registry.reputationOf(issuer);
        uint128 threshold = registry.claimAddThreshold();
        // A fresh registry reads 0 and 0 lets every score through. Refuse until it is set.
        require(threshold != 0, Errors.ZeroClaimAddThreshold());
        require(score >= threshold, Errors.ReputationBelowClaimAddThreshold(issuer, score, threshold));
    }

    /// @inheritdoc IERC735
    /// @dev Marks the removed claim revoked. Issuers backed by this module then refuse
    ///      the same (issuer, topic, ClaimData) and must sign a fresh claim to re-attest.
    function removeClaim(bytes32 _claimId) public returns (bool success) {
        address account = msg.sender;
        address caller = _claimCaller();

        AccountRegistry storage s = _store().registries[account];
        Structs.Claim storage c = s.claims[_claimId];
        uint256 topic = c.topic;
        require(topic != 0, Errors.ClaimNotRegistered(_claimId));

        // The issuer's {removeClaimFrom} reaches here with this module as the ERC-2771 caller,
        // the same way {addClaimTo} reaches addClaim. It builds the claim id from the issuer's
        // own address, so the stored issuer is the identity that sent it.
        bool calledThroughRemoveClaimFrom = caller == address(this);
        if (calledThroughRemoveClaimFrom) {
            caller = c.issuer;
        }
        // CLAIM_ADDER cannot remove; CLAIM_SIGNER can. Otherwise only the issuer's own
        // removeClaimFrom, and only while the issuer passes the trusted-issuer gate.
        if (!_hasClaimKey(account, caller, true)) {
            require(calledThroughRemoveClaimFrom, Errors.SenderDoesNotHaveClaimSignerKey());
            _requireTrustedIssuer(c.issuer);
        }

        // Revoke on the issuer's set, which is the one _getClaimStatus reads, so the same bytes
        // cannot be re-added. The key is the struct hash, not the digest: the issuer's set
        // already pins the issuer and the chain, so removal never calls the issuer, and no
        // issuer can make its claim unremovable or expensive to remove. Nothing is written to
        // the holder's set: the struct hash does not name the issuer, so a mark there would also
        // revoke a claim the holder issued about itself with the same topic and data.
        // Marking an already marked claim is fine: an outside issuer can accept the same claim
        // again, and that one still has to be removable. The topic check above already rejects a
        // double removal.
        bytes32 claimStructHash = _getClaimStructHash(account, topic, c.data);
        _store().registries[c.issuer].revokedClaims[claimStructHash] = true;

        s.claimsByTopic[topic].remove(_claimId);
        if (s.claimsByTopic[topic].length() == 0) {
            s.claimTopics.remove(topic);
        }
        emit ClaimRemoved(account, _claimId, topic, c.scheme, c.issuer, c.signature, c.data, c.uri, caller);
        delete s.claims[_claimId];

        return true;
    }

    /// @inheritdoc IERC735
    function getClaim(bytes32 _claimId)
        public
        view
        returns (
            uint256 topic,
            uint256 scheme,
            address issuer,
            bytes memory signature,
            Structs.ClaimData memory data,
            string memory uri
        )
    {
        Structs.Claim storage claim = _store().registries[msg.sender].claims[_claimId];
        return (claim.topic, claim.scheme, claim.issuer, claim.signature, claim.data, claim.uri);
    }

    /// @inheritdoc IERC735
    function getClaimIdsByTopic(uint256 _topic) external view returns (bytes32[] memory claimIds) {
        return _store().registries[msg.sender].claimsByTopic[_topic].values();
    }

    /// @notice The topics under which `account` holds at least one claim, in no particular order.
    ///         Returns the full set. Use the `(account, start, end)` overload for large sets.
    function getClaimTopics(address account) public view returns (uint256[] memory) {
        return _store().registries[account].claimTopics.values(0, type(uint64).max);
    }

    /// @notice Paginated variant of {getClaimTopics}. Returns topics in the index range
    ///         `[start, end)`. `end` past the set size returns the available tail.
    function getClaimTopics(address account, uint256 start, uint256 end) public view returns (uint256[] memory) {
        return _store().registries[account].claimTopics.values(start, end);
    }

    /// @notice Paginated claim ids of `account` under `topic`, in the index range `[start, end)`.
    ///         `end` past the set size returns the available tail.
    function getClaimIdsByTopic(address account, uint256 topic, uint256 start, uint256 end)
        public
        view
        returns (bytes32[] memory)
    {
        return _store().registries[account].claimsByTopic[topic].values(start, end);
    }

    /// @notice Mark a claim revoked. Issuer-side revocation entry point. Revocations are keyed
    ///         on the claim's EIP-712 struct hash ({getClaimStructHash}), not the digest, so a
    ///         revocation survives a change of the issuer's domain. The hash is computed here,
    ///         so a caller cannot pass the digest instead and revoke nothing.
    function revokeClaim(address _subject, uint256 _topic, Structs.ClaimData calldata _data) external {
        address account = msg.sender;
        address caller = _claimCaller();
        _requireManagement(account, caller);
        bytes32 claimStructHash = _getClaimStructHash(_subject, _topic, _data);
        require(!_store().registries[account].revokedClaims[claimStructHash], Errors.ClaimAlreadyRevoked());

        _store().registries[account].revokedClaims[claimStructHash] = true;
        emit ClaimRevoked(claimStructHash, account, _subject, _topic, caller);
    }

    /// @notice Retire a claim signing key but keep its claims dated before `revokedAt`: the time the
    ///         issuer stopped using it, or 0 for a leaked key, since a claim's date is written by its
    ///         signer. Adding the key back as CLAIM_SIGNER or MANAGEMENT ends the revocation.
    /// @dev The issuer calling itself is accepted, as for `removeKey`: a self-call only comes from a
    ///      MANAGEMENT-authorized user op or executor, so managers without a direct key can rotate.
    function revokeSigningKey(bytes32 keyHash, uint64 revokedAt) external {
        address account = msg.sender;
        address caller = _claimCaller();
        bool callerIsTheIssuerItself = caller == account;
        if (!callerIsTheIssuerItself) _requireManagement(account, caller);
        _revokeSigningKey(account, keyHash, revokedAt, caller);
    }

    /// @dev Records `revokedAt` for `keyHash` on `account`, removing its CLAIM_SIGNER purpose the
    ///      first time. The caller is already checked by {revokeSigningKey}.
    function _revokeSigningKey(address account, bytes32 keyHash, uint64 revokedAt, address caller) private {
        require(revokedAt <= block.timestamp, SigningKeyRevokedInTheFuture(keyHash, revokedAt));
        AccountRegistry storage registry = _store().registries[account];
        // A rotated key already lost CLAIM_SIGNER, so a later call only changes its date. A key
        // revoked with 0 keeps no claim, like a removed key, and does not count as rotated.
        bool keyWasRotatedBefore = registry.signingKeyRevokedAt[keyHash] != 0;

        if (!keyWasRotatedBefore) {
            bool keyHoldsManagement = registry.keys[keyHash].purposes.contains(KeyPurposes.MANAGEMENT);
            require(!keyHoldsManagement, SigningKeyHoldsManagement(keyHash));
            // Reverts unless the key holds CLAIM_SIGNER itself.
            _removeKeyPurpose(account, keyHash, KeyPurposes.CLAIM_SIGNER, caller);
        }

        registry.signingKeyRevokedAt[keyHash] = revokedAt;
        emit SigningKeyRevoked(account, keyHash, revokedAt, caller);
    }

    /// @notice True if the claim was revoked by the calling issuer (via revoke or removal).
    function isClaimRevoked(address _subject, uint256 _topic, Structs.ClaimData calldata _data)
        external
        view
        returns (bool)
    {
        bytes32 claimStructHash = _getClaimStructHash(_subject, _topic, _data);
        return _store().registries[msg.sender].revokedClaims[claimStructHash];
    }

    /// @notice Verify a claim against the calling identity (msg.sender is the issuer). Returns true
    ///         only when the status is Valid.
    function isClaimValid(IIdentity _identity, uint256 claimTopic, bytes calldata sig, Structs.ClaimData calldata data)
        external
        view
        returns (bool)
    {
        return _getClaimStatus(msg.sender, _identity, claimTopic, sig, data) == IClaimIssuer.ClaimStatus.Valid;
    }

    /// @notice Detailed status for a claim (Revoked / Expired / NotYetValid / NotIssued /
    ///         BadSignature / Valid), for off-chain consumers that need a reason.
    function getClaimStatus(
        IIdentity _identity,
        uint256 claimTopic,
        bytes calldata sig,
        Structs.ClaimData calldata data
    ) external view returns (IClaimIssuer.ClaimStatus) {
        return _getClaimStatus(msg.sender, _identity, claimTopic, sig, data);
    }

    /// @notice Off-chain helper: the EIP-712 hash a signer should sign for a claim against
    ///         `_identity` on the calling issuer's domain.
    function getClaimHash(address _identity, uint256 _topic, Structs.ClaimData memory _data)
        external
        view
        returns (bytes32)
    {
        return _getClaimDigest(msg.sender, _identity, _topic, _data);
    }

    /// @notice Verify a claim then write it to the target identity via its `addClaim`. The write
    ///         is accepted when the target granted the calling issuer identity a CLAIM_SIGNER or
    ///         CLAIM_ADDER key, or when the issuer passes the trusted-issuer gate (factory
    ///         CLAIM_ISSUER type record plus reputation threshold) — no per-target grant needed.
    /// @dev Only through the proxy. A direct call to an implementation would reach the target from
    ///      the implementation's address, which {_addKey} does not refuse as a key.
    function addClaimTo(
        uint256 _topic,
        uint256 _scheme,
        bytes calldata _signature,
        Structs.ClaimData calldata _data,
        string calldata _uri,
        IIdentity _identity
    ) external onlyProxy {
        address account = msg.sender;
        address caller = _claimCaller();
        _requireManagement(account, caller);

        require(
            _getClaimStatus(account, _identity, _topic, _signature, _data) == IClaimIssuer.ClaimStatus.Valid,
            Errors.InvalidClaim()
        );

        // The target's addClaim also revokes the claim it overwrites, but only if it routes
        // addClaim to this module, which the holder controls. So revoke here too, on this
        // issuer's own set, the claim it last pushed to the same subject and topic.
        AccountRegistry storage issuerRegistry = _store().registries[account];
        bytes32 lastClaimStructHash = issuerRegistry.lastClaimAddedTo[address(_identity)][_topic];
        bytes32 claimStructHash = _getClaimStructHash(address(_identity), _topic, _data);
        _revokeReplacedClaim(account, address(_identity), _topic, lastClaimStructHash, claimStructHash, caller);
        issuerRegistry.lastClaimAddedTo[address(_identity)][_topic] = claimStructHash;

        // This call lands back in {addClaim} on the target, with this module as the ERC-2771
        // caller. addClaim detects that and checks the target's claim keys against `account`,
        // passed here as the issuer. This and {removeClaimFrom} must stay the module's only
        // state-changing external calls outside an upgrade; the issuer rebinding in addClaim and
        // removeClaim depends on it. An upgrade can make two more: `consumeScheduledOp` on the
        // authority, and the delegatecall to the new implementation.
        _identity.addClaim(_topic, _scheme, account, _signature, _data, _uri);
        emit ClaimAddedTo(address(_identity), _topic, _signature, _data, caller);
    }

    /// @notice Remove this issuer's claim on `_topic` from the target identity via its
    ///         `removeClaim`. Accepted when the target granted the issuer identity a
    ///         CLAIM_SIGNER key, or when the issuer passes the trusted-issuer gate.
    /// @dev Only through the proxy, for the same reason as {addClaimTo}.
    function removeClaimFrom(uint256 _topic, IIdentity _identity) external onlyProxy {
        address account = msg.sender;
        address caller = _claimCaller();
        _requireManagement(account, caller);

        // The id is built from this issuer's address, so the target's removeClaim can only reach
        // this issuer's own claim. removeClaim relies on that when it rebinds the caller.
        bytes32 claimId = keccak256(abi.encode(account, _topic));
        _identity.removeClaim(claimId);
        emit ClaimRemovedFrom(address(_identity), _topic, caller);
    }

    /// @notice The `metadataHash` a claim's `ClaimData` must carry for `_scheme` and `_uri`:
    ///         the EIP-712 hash of `Metadata(uint256 scheme,string uri)`.
    function getMetadataHash(uint256 _scheme, string memory _uri) public pure returns (bytes32) {
        return keccak256(abi.encode(_METADATA_TYPEHASH, _scheme, keccak256(bytes(_uri))));
    }

    /// @notice The EIP-712 struct hash of a claim on `_subject`: the value {revokeClaim} and
    ///         {isClaimRevoked} compute. Unlike {getClaimHash} it has no domain in it, so it is
    ///         the same for every issuer.
    function getClaimStructHash(address _subject, uint256 _topic, Structs.ClaimData memory _data)
        public
        pure
        returns (bytes32)
    {
        return _getClaimStructHash(_subject, _topic, _data);
    }

    // --- claims internals ------------------------------------------------

    /// @dev Build the EIP-712 claim digest on the issuer identity's domain (read via IERC5267),
    ///      so signers sign against the issuer address, not this module. Only called with the
    ///      issuer as `msg.sender`, so the issuer reads its own domain. Returns zero for an
    ///      issuer with no domain; {_getClaimStatus} treats that as a bad signature.
    function _getClaimDigest(address account, address subject, uint256 topic, Structs.ClaimData memory data)
        internal
        view
        virtual
        returns (bytes32)
    {
        try IERC5267(account).eip712Domain() returns (
            bytes1 fields,
            string memory name,
            string memory version,
            uint256 chainId,
            address verifyingContract,
            bytes32 salt,
            uint256[] memory
        ) {
            bytes32 domainSeparator = MessageHashUtils.toDomainSeparator(
                fields, name, version, chainId, verifyingContract, salt
            );
            return MessageHashUtils.toTypedDataHash(domainSeparator, _getClaimStructHash(subject, topic, data));
        } catch {
            return bytes32(0);
        }
    }

    /// @dev The EIP-712 struct hash of a claim. Revocations are keyed on it.
    function _getClaimStructHash(address subject, uint256 topic, Structs.ClaimData memory data)
        internal
        pure
        returns (bytes32)
    {
        bytes32 dataHash = keccak256(
            abi.encode(_CLAIM_DATA_TYPEHASH, data.issuedAt, data.validUntil, data.metadataHash, keccak256(data.payload))
        );
        return keccak256(abi.encode(_CLAIM_TYPEHASH, topic, subject, dataHash));
    }

    /// @dev Detailed claim validity. Checks are ordered cheapest first: time bounds, revoked
    ///      claim, signature shape, CLAIM_SIGNER on the issuer or a claim issued before its key was
    ///      revoked, then cryptographic verification.
    function _getClaimStatus(
        address account,
        IIdentity _identity,
        uint256 topic,
        bytes memory sig,
        Structs.ClaimData memory data
    ) internal view virtual returns (IClaimIssuer.ClaimStatus) {
        if (data.issuedAt == 0) return IClaimIssuer.ClaimStatus.BadSignature;
        if (block.timestamp < data.issuedAt) return IClaimIssuer.ClaimStatus.NotYetValid;
        if (data.validUntil != 0 && block.timestamp > data.validUntil) return IClaimIssuer.ClaimStatus.Expired;

        bytes32 claimStructHash = _getClaimStructHash(address(_identity), topic, data);
        if (_store().registries[account].revokedClaims[claimStructHash]) return IClaimIssuer.ClaimStatus.Revoked;

        // A `(bytes signer, bytes rawSig)` blob needs 2 offset words + 2 length words = 128 bytes
        // minimum before any data, so a shorter blob can't decode.
        if (sig.length < 128) return IClaimIssuer.ClaimStatus.BadSignature;
        (bytes memory signer, bytes memory rawSig) = abi.decode(sig, (bytes, bytes));
        if (signer.length < 20) return IClaimIssuer.ClaimStatus.BadSignature;
        bytes32 signerKeyHash = keccak256(signer);
        bool signerIsClaimKey = keyHasPurpose(account, signerKeyHash, KeyPurposes.CLAIM_SIGNER);
        if (!signerIsClaimKey) {
            // A revoked key keeps the claims dated before `revokedAt`; a key never revoked or
            // revoked with 0 keeps none.
            uint64 revokedAt = _store().registries[account].signingKeyRevokedAt[signerKeyHash];
            bool claimIssuedBeforeRevocation = data.issuedAt < revokedAt;
            if (!claimIssuedBeforeRevocation) return IClaimIssuer.ClaimStatus.NotIssued;
        }
        bytes32 digest = _getClaimDigest(account, address(_identity), topic, data);
        if (digest == bytes32(0)) return IClaimIssuer.ClaimStatus.BadSignature;
        if (!_verify(signer, digest, rawSig)) {
            return IClaimIssuer.ClaimStatus.BadSignature;
        }
        return IClaimIssuer.ClaimStatus.Valid;
    }

    /// @dev Whether `caller` holds a claim key on `account`. CLAIM_SIGNER covers add and
    ///      remove; CLAIM_ADDER counts only when `onlyClaimSigner` is false (addClaim).
    function _hasClaimKey(address account, address caller, bool onlyClaimSigner) internal view returns (bool) {
        bytes32 keyHash = hashAddress(caller);

        if (keyHasPurpose(account, keyHash, KeyPurposes.CLAIM_SIGNER)) return true;
        return !onlyClaimSigner && keyHasPurpose(account, keyHash, KeyPurposes.CLAIM_ADDER);
    }

    /// @dev Require the off-chain caller to hold MANAGEMENT on `account`.
    function _requireManagement(address account, address caller) internal view {
        require(
            keyHasPurpose(account, hashAddress(caller), KeyPurposes.MANAGEMENT), Errors.SenderDoesNotHaveManagementKey()
        );
    }

    /// @dev When reached through the account's ERC-7579 fallback, msg.sender is the identity and
    ///      the real caller is the last 20 bytes of calldata (ERC-2771).
    /// @dev The length check only says a tail could fit, not that one was actually appended. On a
    ///      path that skips the fallback the last 20 bytes are just ABI arguments, so the caller
    ///      reads back as some address that holds no key and the call is refused. We ask for a
    ///      selector plus the tail, so a call too short to carry one uses `msg.sender` instead.
    /// @dev Named apart from Context's `_msgSender`, which the AccessManager check on upgrades
    ///      relies on: that check must read the real `msg.sender`, never a caller-supplied tail.
    function _claimCaller() internal view returns (address sender) {
        if (msg.data.length >= 24) {
            // solhint-disable-next-line no-inline-assembly
            assembly ("memory-safe") {
                sender := shr(96, calldataload(sub(calldatasize(), 20)))
            }
        } else {
            sender = msg.sender;
        }
    }

    function _store() private pure returns (ModuleStorage storage store) {
        bytes32 slot = _MODULE_STORAGE_SLOT;
        // solhint-disable-next-line no-inline-assembly
        assembly ("memory-safe") {
            store.slot := slot
        }
    }

}
