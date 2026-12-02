// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.27;

import { ClaimSignerHelper } from "../helpers/ClaimSignerHelper.sol";
import { IdentityHelper } from "../helpers/IdentityHelper.sol";
import { OnchainIDSetup } from "../helpers/OnchainIDSetup.sol";
import { IdentityNeedingNewerRegistry } from "../mocks/IdentityNeedingNewerRegistry.sol";
import { IdentityOnAnotherEntryPoint } from "../mocks/IdentityOnAnotherEntryPoint.sol";
import { MockERC1271Wallet } from "../mocks/MockERC1271Wallet.sol";
import { MockERC7786Gateway } from "../mocks/MockERC7786Gateway.sol";
import { MockERC7913PermissiveVerifier } from "../mocks/MockERC7913PermissiveVerifier.sol";
import { MockLyingERC734Getter } from "../mocks/MockLyingERC734Getter.sol";
import { Constants } from "../utils/Constants.sol";
import { AccessManager } from "@openzeppelin/contracts/access/manager/AccessManager.sol";
import { IAccessManaged } from "@openzeppelin/contracts/access/manager/IAccessManaged.sol";
import { ERC7786Recipient } from "@openzeppelin/contracts/crosschain/ERC7786Recipient.sol";
import {
    MODULE_TYPE_EXECUTOR,
    MODULE_TYPE_FALLBACK,
    MODULE_TYPE_VALIDATOR
} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import { ERC1967Proxy } from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import { UpgradeableBeacon } from "@openzeppelin/contracts/proxy/beacon/UpgradeableBeacon.sol";
import { Errors as OZErrors } from "@openzeppelin/contracts/utils/Errors.sol";
import { MessageHashUtils } from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import { InteroperableAddress } from "@openzeppelin/contracts/utils/draft-InteroperableAddress.sol";
import { Identity } from "contracts/Identity.sol";
import { IIdentityFactory } from "contracts/factory/IIdentityFactory.sol";
import { IdentityFactory } from "contracts/factory/IdentityFactory.sol";
import { IERC734 } from "contracts/interface/IERC734.sol";
import { IKeyExecutor } from "contracts/interface/IKeyExecutor.sol";
import { Errors } from "contracts/libraries/Errors.sol";
import { IdentityTypes } from "contracts/libraries/IdentityTypes.sol";
import { KeyPurposes } from "contracts/libraries/KeyPurposes.sol";
import { KeyTypes } from "contracts/libraries/KeyTypes.sol";
import { ERC734Validator } from "contracts/modules/validators/ERC734Validator.sol";
import { Structs } from "contracts/storage/Structs.sol";
import { Vm } from "forge-std/Vm.sol";
import { RevertingIdentity } from "test/mocks/RevertingIdentity.sol";
import { UnlockedIdentity } from "test/mocks/UnlockedIdentity.sol";

contract IdentityFactoryTest is OnchainIDSetup {

    bytes32 internal constant _LINK_ACCOUNT_TYPEHASH =
        keccak256("LinkAccount(bytes account,address identity,uint256 nonce,uint256 expiry)");

    // ---- generic helpers ----

    function _makeECDSAKey(address addr, uint256 purpose) internal pure returns (Structs.KeyParam memory) {
        return Structs.KeyParam({
            keyHash: keccak256(abi.encodePacked(addr)),
            purpose: purpose,
            keyType: KeyTypes.ECDSA,
            signerData: abi.encodePacked(addr),
            clientData: ""
        });
    }

    function _makeSingleMgmtKeys(address addr) internal pure returns (Structs.KeyParam[] memory keys) {
        keys = new Structs.KeyParam[](1);
        keys[0] = _makeECDSAKey(addr, KeyPurposes.MANAGEMENT);
    }

    /// @dev Minimal module bundle that satisfies Identity.initialize's "needs a validator
    ///      or an executor" invariant. The validator install carries empty initData: the
    ///      MANAGEMENT key is seeded from the caller-supplied `keys`, so seeding it again in
    ///      the validator's onInstall would collide (KeyAlreadyRegistered). No getter fallback
    ///      wiring is needed: the ERC-734 getters are plain functions on the account, and the
    ///      factory's post-deploy MANAGEMENT check reads the enshrined registry directly.
    function _defaultModules() internal view returns (Structs.ModuleInstall[] memory mods) {
        address validator = address(onchainidSetup.signatureValidator);
        mods = new Structs.ModuleInstall[](1);
        mods[0] =
            Structs.ModuleInstall({ moduleType: MODULE_TYPE_VALIDATOR, module: validator, initData: "", purpose: 0 });
    }

    function _domainSeparator(address verifyingContract) internal view returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes("IdentityFactory")),
                keccak256(bytes("1")),
                block.chainid,
                verifyingContract
            )
        );
    }

    function _linkDigest(
        address verifyingContract,
        bytes memory account,
        address identity,
        uint256 nonce,
        uint256 expiry
    ) internal view returns (bytes32) {
        bytes32 structHash = keccak256(abi.encode(_LINK_ACCOUNT_TYPEHASH, keccak256(account), identity, nonce, expiry));
        return MessageHashUtils.toTypedDataHash(_domainSeparator(verifyingContract), structHash);
    }

    function _signLink(uint256 signerPk, bytes memory account, address identity, uint256 nonce, uint256 expiry)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = _linkDigest(address(onchainidSetup.idFactory), account, identity, nonce, expiry);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerPk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _execLink(
        Identity identity,
        address mgmtKey,
        bytes memory account,
        bytes memory signature,
        uint256 nonce,
        uint256 expiry
    ) internal {
        bytes memory call = abi.encodeCall(IIdentityFactory.linkAccount, (account, signature, nonce, expiry));
        vm.prank(mgmtKey);
        IKeyExecutor(address(identity)).execute(address(onchainidSetup.idFactory), 0, call);
    }

    function _execRevoke(Identity identity, address mgmtKey, bytes memory account) internal {
        bytes memory call = abi.encodeCall(IIdentityFactory.revokeAccount, (account));
        vm.prank(mgmtKey);
        IKeyExecutor(address(identity)).execute(address(onchainidSetup.idFactory), 0, call);
    }

    // ============ initialize ============

    function test_revertBecauseAuthorityIsZeroAddress() public {
        IdentityFactory implementation = new IdentityFactory();
        bytes memory initCall = abi.encodeCall(IdentityFactory.initialize, (address(0)));
        vm.expectRevert(Errors.ZeroAddress.selector);
        new ERC1967Proxy(address(implementation), initCall);
    }

    // ============ initializeBeacon ============

    function test_initializeBeacon_deploysAtCommittedSlot() public view {
        // The setup factory's beacon lives at the address committed by the factory's address,
        // points at the Identity implementation and is owned by the factory itself.
        UpgradeableBeacon b = UpgradeableBeacon(onchainidSetup.idFactory.beacon());
        assertGt(address(b).code.length, 0, "beacon deployed at the committed slot");
        assertEq(b.implementation(), address(onchainidSetup.identityImplementation), "beacon points at the impl");
        assertEq(b.owner(), address(onchainidSetup.idFactory), "beacon owned by the factory");
    }

    /// @notice On a chain with the canonical CREATE2 derivation, the CREATE3 deploy lands exactly
    ///         on the address the factory commits to, so the BeaconAddressMismatch guard in
    ///         initializeBeacon never fires. On a divergent chain (zkSync Era et al.) it reverts
    ///         with that error instead of half-initializing; that branch cannot be reproduced on a
    ///         canonical EVM, which is what this suite runs on.
    function test_initializeBeacon_matchesCommittedAddressOnCanonicalChain() public {
        AccessManager am = new AccessManager(deployer);
        IdentityFactory freshFactory = IdentityHelper.deployIdentityFactory(address(am));

        address committed = freshFactory.beacon();
        assertEq(committed.code.length, 0, "committed slot starts empty");

        // The implementation must name this factory (L-18's continuity check), so the
        // fixture's one won't do; build one for the fresh factory.
        Identity freshImpl = new Identity(address(onchainidSetup.signatureValidator), address(freshFactory));

        vm.prank(deployer);
        vm.expectEmit(address(freshFactory));
        emit IIdentityFactory.BeaconInitialized(address(freshImpl), deployer);
        freshFactory.initializeBeacon(address(freshImpl));

        assertGt(committed.code.length, 0, "beacon landed exactly at the committed address");
    }

    // ============ upgradeBeacon ============

    function test_upgradeBeacon_byAuthorizedCaller() public {
        Identity newImpl = new Identity(address(onchainidSetup.signatureValidator), address(onchainidSetup.idFactory));
        vm.prank(deployer);
        vm.expectEmit(address(onchainidSetup.idFactory));
        emit IIdentityFactory.BeaconUpgraded(address(newImpl), "3.1.0", deployer);
        onchainidSetup.idFactory.upgradeBeacon(address(newImpl), "3.1.0");
        assertEq(
            UpgradeableBeacon(onchainidSetup.idFactory.beacon()).implementation(),
            address(newImpl),
            "beacon points at the new impl"
        );
    }

    function test_upgradeBeacon_revertForUnauthorizedCaller() public {
        Identity newImpl = new Identity(address(onchainidSetup.signatureValidator), address(onchainidSetup.idFactory));
        vm.prank(alice);
        vm.expectRevert();
        onchainidSetup.idFactory.upgradeBeacon(address(newImpl), "3.1.0");
    }

    function test_upgradeBeacon_revertForZeroImplementation() public {
        vm.prank(deployer);
        vm.expectRevert(Errors.ZeroAddress.selector);
        onchainidSetup.idFactory.upgradeBeacon(address(0), "3.1.0");
    }

    function test_upgradeBeacon_revertOnVersionMismatch() public {
        Identity newImpl = new Identity(address(onchainidSetup.signatureValidator), address(onchainidSetup.idFactory));
        vm.prank(deployer);
        vm.expectRevert(abi.encodeWithSelector(Errors.ImplementationVersionMismatch.selector, "4.0.0", "3.1.0"));
        onchainidSetup.idFactory.upgradeBeacon(address(newImpl), "4.0.0");
    }

    /// @notice An identity's registry module is an implementation immutable, not proxy storage,
    ///         so an upgrade to an implementation naming a different registry would silently
    ///         re-point every deployed identity at a registry holding none of their keys.
    function test_upgradeBeacon_revertForDifferentRegistryModule() public {
        ERC734Validator otherRegistry = IdentityHelper.deployERC734Validator(
            address(onchainidSetup.accessManager),
            address(onchainidSetup.idFactory),
            address(onchainidSetup.reputationRegistry)
        );
        Identity newImpl = new Identity(address(otherRegistry), address(onchainidSetup.idFactory));

        vm.prank(deployer);
        vm.expectRevert(
            abi.encodeWithSelector(
                Errors.ImplementationRegistryMismatch.selector,
                address(onchainidSetup.signatureValidator),
                address(otherRegistry)
            )
        );
        onchainidSetup.idFactory.upgradeBeacon(address(newImpl), "3.1.0");
    }

    /// @notice An implementation built against a registry interface the
    ///         registry does not have would make every key write revert once behind the beacon.
    ///         The factory refuses it, even though the registry address itself is unchanged.
    function test_upgradeBeacon_revertWhenRegistryLacksRequiredInterface() public {
        address registry = address(onchainidSetup.signatureValidator);
        IdentityNeedingNewerRegistry newImpl =
            new IdentityNeedingNewerRegistry(address(onchainidSetup.idFactory), registry);

        bytes4 newerInterface = newImpl.NEWER_REGISTRY_INTERFACE();

        vm.prank(deployer);
        vm.expectRevert(abi.encodeWithSelector(Errors.RegistryInterfaceNotSupported.selector, registry, newerInterface));
        onchainidSetup.idFactory.upgradeBeacon(address(newImpl), "3.1.0");
    }

    /// @notice The registry keeps ACTION keys off the EntryPoint by its fixed address, so the
    ///         factory refuses an implementation that moved to another EntryPoint.
    function test_upgradeBeacon_RevertWhen_TheImplementationUsesAnotherEntryPoint() public {
        IdentityOnAnotherEntryPoint newImpl = new IdentityOnAnotherEntryPoint(
            address(onchainidSetup.signatureValidator), address(onchainidSetup.idFactory)
        );
        address otherEntryPoint = newImpl.OTHER_ENTRY_POINT();

        vm.prank(deployer);
        vm.expectRevert(
            abi.encodeWithSelector(Errors.ImplementationEntryPointMismatch.selector, address(newImpl), otherEntryPoint)
        );
        onchainidSetup.idFactory.upgradeBeacon(address(newImpl), "3.1.0");
    }

    /// @notice The real-world shape: a registry from before this check, with no
    ///         `supportsInterface` at all, named by the implementation a new factory starts from.
    function test_initializeBeacon_revertWhenRegistryHasNoERC165() public {
        AccessManager am = new AccessManager(deployer);
        IdentityFactory freshFactory = IdentityHelper.deployIdentityFactory(address(am));
        address registryWithoutERC165 = address(new RegistryWithoutERC165());
        Identity freshImpl = new Identity(registryWithoutERC165, address(freshFactory));
        bytes4 required = freshImpl.requiredRegistryInterface();

        vm.prank(deployer);
        vm.expectRevert(
            abi.encodeWithSelector(Errors.RegistryInterfaceNotSupported.selector, registryWithoutERC165, required)
        );
        freshFactory.initializeBeacon(address(freshImpl));
    }

    /// @notice The current registry answers the interface the current implementation needs.
    function test_registry_supportsTheInterfaceTheImplementationNeeds() public view {
        bytes4 required = getIdentityImplementation().requiredRegistryInterface();
        assertTrue(onchainidSetup.signatureValidator.supportsInterface(required));
    }

    /// @notice The candidate has to name this factory, otherwise the account's factory-gated
    ///         calls (linkAccount, revokeAccount, confirmCrossChainLink) stop answering to it.
    function test_upgradeBeacon_revertForDifferentFactory() public {
        IdentityFactory otherFactory = IdentityHelper.deployIdentityFactory(address(onchainidSetup.accessManager));
        Identity newImpl = new Identity(address(onchainidSetup.signatureValidator), address(otherFactory));

        vm.prank(deployer);
        vm.expectRevert(abi.encodeWithSelector(Errors.ImplementationFactoryMismatch.selector, address(newImpl)));
        onchainidSetup.idFactory.upgradeBeacon(address(newImpl), "3.1.0");
    }

    function test_upgradeBeacon_revertForCodelessImplementation() public {
        address notAContract = makeAddr("notAContract");
        vm.prank(deployer);
        vm.expectRevert(abi.encodeWithSelector(Errors.ImplementationNotAContract.selector, notAContract));
        onchainidSetup.idFactory.upgradeBeacon(notAContract, "3.1.0");
    }

    /// @notice An implementation whose initializers are still open can be initialized directly,
    ///         so the factory refuses to put it behind the beacon.
    function test_upgradeBeacon_revertForUnlockedInitializers() public {
        UnlockedIdentity unlockedImpl =
            new UnlockedIdentity(address(onchainidSetup.signatureValidator), address(onchainidSetup.idFactory));
        vm.prank(deployer);
        vm.expectRevert(
            abi.encodeWithSelector(Errors.ImplementationInitializersNotDisabled.selector, address(unlockedImpl))
        );
        onchainidSetup.idFactory.upgradeBeacon(address(unlockedImpl), "3.1.0");
    }

    /// @notice Existing identities keep resolving their keys across a continuous upgrade.
    function test_upgradeBeacon_preservesKeysOnDeployedIdentities() public {
        address owner = makeAddr("upgradeContinuityOwner");
        vm.prank(owner);
        address identityAddr = onchainidSetup.idFactory
            .createIdentity(IdentityTypes.INDIVIDUAL, "upgradeContinuity", _makeSingleMgmtKeys(owner));

        bytes32 ownerKey = ClaimSignerHelper.addressToKey(owner);
        assertTrue(IERC734(identityAddr).keyHasPurpose(ownerKey, KeyPurposes.MANAGEMENT), "key set before upgrade");

        Identity newImpl = new Identity(address(onchainidSetup.signatureValidator), address(onchainidSetup.idFactory));
        vm.prank(deployer);
        onchainidSetup.idFactory.upgradeBeacon(address(newImpl), "3.1.0");

        assertTrue(IERC734(identityAddr).keyHasPurpose(ownerKey, KeyPurposes.MANAGEMENT), "key survives the upgrade");
    }

    /// @notice Upgrade rights follow the factory's current authority. After rotating the factory
    ///         to a new AccessManager, the deployer (admin of the OLD one only) can no longer
    ///         upgrade. The beacon owner (the factory) never moves, so nothing drifts out of sync.
    function test_upgradeBeacon_rotatedOutAuthorityCannotUpgrade() public {
        AccessManager oldAm = onchainidSetup.accessManager;
        AccessManager newAm = new AccessManager(makeAddr("newAdmin"));

        // Rotate the factory's authority. setAuthority must come from the current authority, so
        // the old AM admin drives it through the AM (this is the production rotation path).
        vm.prank(deployer);
        oldAm.execute(
            address(onchainidSetup.idFactory), abi.encodeCall(onchainidSetup.idFactory.setAuthority, (address(newAm)))
        );

        // The deployer no longer governs the factory, so it can't upgrade the beacon anymore.
        Identity newImpl = new Identity(address(onchainidSetup.signatureValidator), address(onchainidSetup.idFactory));
        vm.prank(deployer);
        vm.expectRevert();
        onchainidSetup.idFactory.upgradeBeacon(address(newImpl), "3.1.0");
    }

    function test_initializeBeacon_revertWhenAlreadyInitialized() public {
        vm.prank(deployer);
        vm.expectRevert(Errors.BeaconAlreadyInitialized.selector);
        onchainidSetup.idFactory.initializeBeacon(address(onchainidSetup.identityImplementation));
    }

    function test_initializeBeacon_revertForZeroImplementation() public {
        AccessManager am = new AccessManager(deployer);
        IdentityFactory freshFactory = IdentityHelper.deployIdentityFactory(address(am));

        vm.prank(deployer);
        vm.expectRevert(Errors.ZeroAddress.selector);
        freshFactory.initializeBeacon(address(0));
    }

    function test_initializeBeacon_revertForUnauthorizedCaller() public {
        AccessManager am = new AccessManager(deployer);
        IdentityFactory freshFactory = IdentityHelper.deployIdentityFactory(address(am));

        vm.prank(alice);
        vm.expectRevert();
        freshFactory.initializeBeacon(address(onchainidSetup.identityImplementation));
    }

    function test_createIdentity_revertWhenBeaconNotInitialized() public {
        AccessManager am = new AccessManager(deployer);
        IdentityFactory freshFactory = IdentityHelper.deployIdentityFactory(address(am));
        vm.prank(deployer);
        freshFactory.setIdentityTypePolicy(IdentityTypes.INDIVIDUAL, type(uint64).max, true, false);

        vm.prank(david);
        vm.expectRevert(Errors.BeaconNotInitialized.selector);
        freshFactory.createIdentity(IdentityTypes.INDIVIDUAL, "noBeaconSalt", _makeSingleMgmtKeys(david));
    }

    // ============ Per-identity-type gating ============

    /// @dev Configure a fresh AM role as the gate for an identity type. Keeps
    ///      `selfDeployable = true` so existing `createIdentityFor` tests aren't
    ///      affected by the self-deploy gate.
    function _restrictTypeToFreshRole(uint256 identityType) internal returns (uint64 role) {
        role = 999;
        vm.prank(deployer);
        onchainidSetup.idFactory.setIdentityTypePolicy(identityType, role, true, false);
    }

    function test_createIdentityFor_revertWhenCallerLacksTypeRole() public {
        _restrictTypeToFreshRole(IdentityTypes.CLAIM_ISSUER);

        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(
                Errors.NotAuthorizedForIdentityType.selector, alice, IdentityTypes.CLAIM_ISSUER, uint64(999)
            )
        );
        onchainidSetup.idFactory
            .createIdentityFor(david, IdentityTypes.CLAIM_ISSUER, "noRole", _makeSingleMgmtKeys(david));
    }

    function test_createIdentityFor_adminMustGrantSelfRoleToCall() public {
        uint64 role = _restrictTypeToFreshRole(IdentityTypes.CLAIM_ISSUER);

        // OZ AccessManager has no admin bypass on hasRole — admin sets the role graph
        // but must still hold the role to call.
        vm.prank(deployer);
        vm.expectRevert(
            abi.encodeWithSelector(
                Errors.NotAuthorizedForIdentityType.selector, deployer, IdentityTypes.CLAIM_ISSUER, role
            )
        );
        onchainidSetup.idFactory
            .createIdentityFor(david, IdentityTypes.CLAIM_ISSUER, "adminNoRole", _makeSingleMgmtKeys(david));

        // Once admin grants themselves the role, the call succeeds.
        vm.prank(deployer);
        onchainidSetup.accessManager.grantRole(role, deployer, 0);
        Structs.KeyParam[] memory keys = _makeSingleMgmtKeys(david);
        vm.prank(deployer);
        address identityAddr =
            onchainidSetup.idFactory.createIdentityFor(david, IdentityTypes.CLAIM_ISSUER, "adminWithRole", keys);
        assertTrue(identityAddr != address(0));
    }

    /// @notice A membership granted with a non-zero AM execution delay is rejected
    ///         instead of the delay being silently ignored (N-07).
    function test_createIdentityFor_revertWhenTypeRoleHasExecutionDelay() public {
        uint64 role = _restrictTypeToFreshRole(IdentityTypes.CLAIM_ISSUER);

        vm.prank(deployer);
        onchainidSetup.accessManager.grantRole(role, alice, 1 days);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(Errors.DelayedRoleNotSupported.selector, alice, role, uint32(1 days)));
        onchainidSetup.idFactory
            .createIdentityFor(david, IdentityTypes.CLAIM_ISSUER, "delayedRole", _makeSingleMgmtKeys(david));

        // Re-granting with a zero delay unblocks the caller (delay decrease settles
        // after the old delay elapses).
        vm.prank(deployer);
        onchainidSetup.accessManager.grantRole(role, alice, 0);
        vm.warp(block.timestamp + 1 days);
        vm.prank(alice);
        address identityAddr = onchainidSetup.idFactory
            .createIdentityFor(david, IdentityTypes.CLAIM_ISSUER, "delayCleared", _makeSingleMgmtKeys(david));
        assertTrue(identityAddr != address(0));
    }

    function test_createIdentityFor_nonAdminWithTypeRoleCanCall() public {
        uint64 role = _restrictTypeToFreshRole(IdentityTypes.CLAIM_ISSUER);

        vm.prank(deployer);
        onchainidSetup.accessManager.grantRole(role, alice, 0);

        Structs.KeyParam[] memory keys = _makeSingleMgmtKeys(david);
        vm.prank(alice);
        address identityAddr =
            onchainidSetup.idFactory.createIdentityFor(david, IdentityTypes.CLAIM_ISSUER, "aliceRole", keys);
        assertTrue(identityAddr != address(0));
    }

    function test_createIdentityFor_emitsIdentityDeployedWithCallerAsDeployer() public {
        uint64 role = _restrictTypeToFreshRole(IdentityTypes.CLAIM_ISSUER);

        vm.prank(deployer);
        onchainidSetup.accessManager.grantRole(role, alice, 0);

        Structs.KeyParam[] memory keys = _makeSingleMgmtKeys(david);
        bytes memory davidAccount = InteroperableAddress.formatEvmV1(block.chainid, david);

        vm.expectEmit(false, true, true, true, address(onchainidSetup.idFactory));
        emit IIdentityFactory.IdentityDeployed(address(0), davidAccount, IdentityTypes.CLAIM_ISSUER, alice);
        vm.prank(alice);
        onchainidSetup.idFactory.createIdentityFor(david, IdentityTypes.CLAIM_ISSUER, "deployedFor", keys);
    }

    function test_createIdentityFor_emitsIdentityDeployedWithContractDeployer() public {
        uint64 role = _restrictTypeToFreshRole(IdentityTypes.CLAIM_ISSUER);
        MockERC1271Wallet issuerContract = new MockERC1271Wallet(alice);

        vm.prank(deployer);
        onchainidSetup.accessManager.grantRole(role, address(issuerContract), 0);

        Structs.KeyParam[] memory keys = _makeSingleMgmtKeys(david);
        bytes memory davidAccount = InteroperableAddress.formatEvmV1(block.chainid, david);

        vm.expectEmit(false, true, true, true, address(onchainidSetup.idFactory));
        emit IIdentityFactory.IdentityDeployed(
            address(0), davidAccount, IdentityTypes.CLAIM_ISSUER, address(issuerContract)
        );
        vm.prank(address(issuerContract), bob);
        onchainidSetup.idFactory.createIdentityFor(david, IdentityTypes.CLAIM_ISSUER, "deployedByContract", keys);
    }

    /// @notice Types registered with PUBLIC_ROLE are deployable by anyone.
    function test_createIdentityFor_publicRoleTypeIsOpen() public {
        // The test helper registers INDIVIDUAL with PUBLIC_ROLE at setUp.
        Structs.KeyParam[] memory keys = _makeSingleMgmtKeys(david);
        vm.prank(alice);
        address identityAddr =
            onchainidSetup.idFactory.createIdentityFor(david, IdentityTypes.INDIVIDUAL, "openType", keys);
        assertTrue(identityAddr != address(0));
    }

    /// @notice Unregistered types revert. This closes the bypass where a caller could
    ///         pick a random uint and slip past the gating.
    function test_createIdentityFor_revertOnUnregisteredType() public {
        uint256 unknownType = 99999999;
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(Errors.UnknownIdentityType.selector, unknownType));
        onchainidSetup.idFactory.createIdentityFor(david, unknownType, "unknown", _makeSingleMgmtKeys(david));
    }

    /// @notice createIdentity reverts when the per-type policy has `selfDeployable = false`.
    ///         Closes the bypass where any EOA could self-mint a role-gated type and
    ///         sidestep the createIdentityFor role check.
    function test_createIdentity_revertsWhenNotSelfDeployable() public {
        vm.prank(deployer);
        onchainidSetup.idFactory.setIdentityTypePolicy(IdentityTypes.CLAIM_ISSUER, 999, false, false);

        address selfDeployer = makeAddr("selfIssuerEoa");
        vm.prank(selfDeployer);
        vm.expectRevert(
            abi.encodeWithSelector(Errors.IdentityTypeNotSelfDeployable.selector, IdentityTypes.CLAIM_ISSUER)
        );
        onchainidSetup.idFactory
            .createIdentity(IdentityTypes.CLAIM_ISSUER, "selfIssuer", _makeSingleMgmtKeys(selfDeployer));
    }

    function test_setIdentityTypePolicy_emitsEventAndUpdatesView() public {
        vm.prank(deployer);
        vm.expectEmit(true, true, false, true, address(onchainidSetup.idFactory));
        emit IIdentityFactory.IdentityTypePolicySet(IdentityTypes.CLAIM_ISSUER, 123, false, true, deployer);
        onchainidSetup.idFactory.setIdentityTypePolicy(IdentityTypes.CLAIM_ISSUER, 123, false, true);
        (uint64 roleId, bool selfDeployable, bool singleBinding, bool registered) =
            onchainidSetup.idFactory.getIdentityTypePolicy(IdentityTypes.CLAIM_ISSUER);
        assertEq(roleId, 123);
        assertEq(selfDeployable, false);
        assertEq(singleBinding, true);
        assertTrue(registered);
    }

    /// @notice Registration is tracked separately from the role, so the AM's ADMIN_ROLE
    ///         (id 0) can gate a type like any other role.
    function test_setIdentityTypePolicy_adminRoleUsableAsTypeRole() public {
        vm.prank(deployer);
        onchainidSetup.idFactory.setIdentityTypePolicy(IdentityTypes.CLAIM_ISSUER, 0, false, false);

        // deployer is the AM admin, so it holds role 0; anyone else is rejected.
        vm.prank(alice);
        vm.expectRevert(
            abi.encodeWithSelector(
                Errors.NotAuthorizedForIdentityType.selector, alice, IdentityTypes.CLAIM_ISSUER, uint64(0)
            )
        );
        onchainidSetup.idFactory
            .createIdentityFor(david, IdentityTypes.CLAIM_ISSUER, "adminGated", _makeSingleMgmtKeys(david));

        vm.prank(deployer);
        address identityAddr = onchainidSetup.idFactory
            .createIdentityFor(david, IdentityTypes.CLAIM_ISSUER, "adminGated", _makeSingleMgmtKeys(david));
        assertTrue(identityAddr != address(0));
    }

    function test_removeIdentityTypePolicy_unregistersType() public {
        vm.prank(deployer);
        vm.expectEmit(true, false, false, true, address(onchainidSetup.idFactory));
        emit IIdentityFactory.IdentityTypePolicyRemoved(IdentityTypes.INDIVIDUAL, deployer);
        onchainidSetup.idFactory.removeIdentityTypePolicy(IdentityTypes.INDIVIDUAL);

        (,,, bool registered) = onchainidSetup.idFactory.getIdentityTypePolicy(IdentityTypes.INDIVIDUAL);
        assertFalse(registered);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(Errors.UnknownIdentityType.selector, IdentityTypes.INDIVIDUAL));
        onchainidSetup.idFactory.createIdentity(IdentityTypes.INDIVIDUAL, "removed", _makeSingleMgmtKeys(alice));

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(Errors.UnknownIdentityType.selector, IdentityTypes.INDIVIDUAL));
        onchainidSetup.idFactory
            .createIdentityFor(david, IdentityTypes.INDIVIDUAL, "removed", _makeSingleMgmtKeys(david));
    }

    function test_removeIdentityTypePolicy_revertForNonAdmin() public {
        vm.prank(alice);
        vm.expectRevert(); // AccessManagerUnauthorizedAccount
        onchainidSetup.idFactory.removeIdentityTypePolicy(IdentityTypes.INDIVIDUAL);
    }

    function test_setIdentityTypePolicy_revertWhenSingleBindingTypeIsPublic() public {
        // A single-binding identity is bound to a contract that holds no key, so the role
        // gate is its only defense. Opening it to PUBLIC_ROLE would let anyone bind a
        // contract to keys they alone hold, so the factory refuses the config.
        uint64 publicRole = onchainidSetup.accessManager.PUBLIC_ROLE();
        vm.prank(deployer);
        vm.expectRevert(abi.encodeWithSelector(Errors.SingleBindingTypeCannotBePublic.selector, IdentityTypes.ASSET));
        onchainidSetup.idFactory.setIdentityTypePolicy(IdentityTypes.ASSET, publicRole, false, true);
    }

    function test_setIdentityTypePolicy_revertForNonAdmin() public {
        vm.prank(alice);
        vm.expectRevert(); // AccessManagerUnauthorizedAccount
        onchainidSetup.idFactory.setIdentityTypePolicy(IdentityTypes.CLAIM_ISSUER, 7, true, false);
    }

    /// @notice createIdentity rejects unregistered types up front (same as createIdentityFor).
    function test_createIdentity_revertOnUnregisteredType() public {
        uint256 unknownType = 99999999;
        address selfDeployer = makeAddr("selfDeployerUnknownType");
        vm.prank(selfDeployer);
        vm.expectRevert(abi.encodeWithSelector(Errors.UnknownIdentityType.selector, unknownType));
        onchainidSetup.idFactory.createIdentity(unknownType, "unknownSelf", _makeSingleMgmtKeys(selfDeployer));
    }

    /// @notice createIdentity succeeds when the policy explicitly opts the type into self-deploy.
    function test_createIdentity_succeedsWhenSelfDeployable() public {
        vm.prank(deployer);
        onchainidSetup.idFactory.setIdentityTypePolicy(IdentityTypes.CLAIM_ISSUER, 999, true, false);

        address selfDeployer = makeAddr("selfIssuerOptedIn");
        bytes memory selfAccount = InteroperableAddress.formatEvmV1(block.chainid, selfDeployer);

        vm.expectEmit(false, true, true, true, address(onchainidSetup.idFactory));
        emit IIdentityFactory.IdentityDeployed(address(0), selfAccount, IdentityTypes.CLAIM_ISSUER, selfDeployer);
        vm.prank(selfDeployer);
        address identityAddr = onchainidSetup.idFactory
            .createIdentity(IdentityTypes.CLAIM_ISSUER, "selfIssuerOk", _makeSingleMgmtKeys(selfDeployer));
        assertTrue(identityAddr != address(0));
        assertEq(
            onchainidSetup.idFactory.getIdentity(InteroperableAddress.formatEvmV1(block.chainid, selfDeployer)),
            identityAddr
        );
    }

    /// @notice The selfDeployable flag does not affect createIdentityFor. A type can be
    ///         open for admin-driven deploys while being closed to self-deploy.
    function test_createIdentityFor_unaffectedBySelfDeployable() public {
        uint64 publicRole = onchainidSetup.accessManager.PUBLIC_ROLE();
        vm.prank(deployer);
        onchainidSetup.idFactory.setIdentityTypePolicy(IdentityTypes.INDIVIDUAL, publicRole, false, false);

        Structs.KeyParam[] memory keys = _makeSingleMgmtKeys(david);
        vm.prank(alice);
        address identityAddr =
            onchainidSetup.idFactory.createIdentityFor(david, IdentityTypes.INDIVIDUAL, "selfDeployOffButForOk", keys);
        assertTrue(identityAddr != address(0));
    }

    /// @notice Regression guard: ASSET-typed self-deploy must revert. Closes the bug where
    ///         any EOA could mint an ASSET identity bound to themselves.
    function test_createIdentity_assetTypeRevertsForEoa() public {
        // Apply the production policy for ASSET (the production defaults):
        // gated role, no self-deploy, single binding.
        vm.prank(deployer);
        onchainidSetup.idFactory.setIdentityTypePolicy(IdentityTypes.ASSET, 1, false, true);

        address eoa = makeAddr("eoaTryingToMintAsset");
        vm.prank(eoa);
        vm.expectRevert(abi.encodeWithSelector(Errors.IdentityTypeNotSelfDeployable.selector, IdentityTypes.ASSET));
        onchainidSetup.idFactory.createIdentity(IdentityTypes.ASSET, "assetEoa", _makeSingleMgmtKeys(eoa));
    }

    // ============ createIdentityFor (validation) ============

    function test_revertBecauseAccountCannotBeZeroAddress() public {
        vm.prank(deployer);
        vm.expectRevert(Errors.ZeroAddress.selector);
        onchainidSetup.idFactory
            .createIdentityFor(address(0), IdentityTypes.INDIVIDUAL, "salt1", _makeSingleMgmtKeys(address(0)));
    }

    function test_revertBecauseSaltCannotBeEmpty() public {
        Structs.KeyParam[] memory keys = _makeSingleMgmtKeys(david);
        vm.prank(deployer);
        vm.expectRevert(Errors.EmptyString.selector);
        onchainidSetup.idFactory.createIdentityFor(david, IdentityTypes.INDIVIDUAL, "", keys);
    }

    function test_revertBecauseSaltAlreadyUsed() public {
        // Same account, salt and keys deploy to the same address, so the second call collides.
        Structs.KeyParam[] memory keys = _makeSingleMgmtKeys(carol);

        vm.prank(deployer);
        onchainidSetup.idFactory.createIdentityFor(carol, IdentityTypes.INDIVIDUAL, "saltUsed", keys);

        vm.prank(deployer);
        vm.expectRevert(OZErrors.FailedDeployment.selector);
        onchainidSetup.idFactory.createIdentityFor(carol, IdentityTypes.INDIVIDUAL, "saltUsed", keys);
    }

    /// @notice Same _salt string with different keys yields a different identity address.
    ///         Closes the cross-chain front-running surface where someone reuses an
    ///         expected salt with their own keys to land on the victim's address.
    function test_createIdentityFor_sameSaltDifferentKeysGivesDifferentAddress() public {
        Structs.KeyParam[] memory carolKeys = _makeSingleMgmtKeys(carol);
        vm.prank(deployer);
        address first =
            onchainidSetup.idFactory.createIdentityFor(carol, IdentityTypes.INDIVIDUAL, "saltShared", carolKeys);

        Structs.KeyParam[] memory davidKeys = _makeSingleMgmtKeys(david);
        vm.prank(deployer);
        address second =
            onchainidSetup.idFactory.createIdentityFor(david, IdentityTypes.INDIVIDUAL, "saltShared", davidKeys);

        assertTrue(first != address(0));
        assertTrue(second != address(0));
        assertTrue(first != second, "different bootstrap config must land at a different address");
    }

    /// @notice The auto-linked account is part of the deploy salt (L-11). With the type, the
    ///         salt string and the keys all held constant, changing only the account must move
    ///         the address: otherwise someone watching a pending creation could replay those
    ///         public arguments with an account of their own, land on the address the caller
    ///         was going to get, and have their wallet stickily bound to it.
    function test_createIdentityFor_sameKeysDifferentAccountGivesDifferentAddress() public {
        // ASSET is single-binding, so its keys are not bound to the account (the bound
        // contract holds none). That leaves the account as the only differing input.
        Structs.KeyParam[] memory keys = _makeSingleMgmtKeys(carol);
        address tokenA = makeAddr("tokenA");
        address tokenB = makeAddr("tokenB");

        vm.prank(deployer);
        address forA = onchainidSetup.idFactory.createIdentityFor(tokenA, IdentityTypes.ASSET, "sameSalt", keys);

        vm.prank(deployer);
        address forB = onchainidSetup.idFactory.createIdentityFor(tokenB, IdentityTypes.ASSET, "sameSalt", keys);

        assertTrue(forA != forB, "the auto-linked account must move the deploy address");
    }

    function test_createIdentityFor_revertWhenKeyHashDoesNotMatchSignerData() public {
        // The deploy salt commits to keyHash, so a tampered hash must fail the deploy
        // instead of landing the same key at a different address.
        Structs.KeyParam[] memory keys = _makeSingleMgmtKeys(david);
        keys[0].keyHash = keccak256(abi.encodePacked(carol));

        vm.prank(deployer);
        vm.expectRevert(Errors.InvalidSignerData.selector);
        onchainidSetup.idFactory.createIdentityFor(david, IdentityTypes.INDIVIDUAL, "tamperedHash", keys);
    }

    function test_createIdentity_revertWhenAccountAlreadyBoundElsewhere() public {
        bytes memory aliceAcc = InteroperableAddress.formatEvmV1(block.chainid, alice);
        Structs.KeyParam[] memory keys = _makeSingleMgmtKeys(alice);
        vm.prank(deployer);
        vm.expectRevert(
            abi.encodeWithSelector(Errors.WalletBoundToAnotherIdentity.selector, aliceAcc, address(aliceIdentity))
        );
        onchainidSetup.idFactory.createIdentityFor(alice, IdentityTypes.INDIVIDUAL, "newSalt", keys);
    }

    function test_revertBecauseEmptyKeys() public {
        Structs.KeyParam[] memory keys = new Structs.KeyParam[](0);
        vm.prank(deployer);
        vm.expectRevert(Errors.EmptyListOfKeys.selector);
        onchainidSetup.idFactory.createIdentityFor(david, IdentityTypes.INDIVIDUAL, "salt1", keys);
    }

    /// @dev NoManagementKeyInKeys fires inside _doCreateIdentity, before the sole-management
    ///      post-check. The registered modules hold MANAGEMENT keys of their own, but those
    ///      do not count as managers, so an ACTION-only key set still reverts.
    function test_revertBecauseNoManagementKey() public {
        Structs.KeyParam[] memory keys = new Structs.KeyParam[](1);
        keys[0] = _makeECDSAKey(david, KeyPurposes.ACTION);
        vm.prank(deployer);
        vm.expectRevert(Errors.NoManagementKeyInKeys.selector);
        onchainidSetup.idFactory.createIdentityFor(david, IdentityTypes.INDIVIDUAL, "salt1", keys);
    }

    // ============ per-type module configuration ============

    function test_setIdentityTypeModules_revertForNonAdmin() public {
        vm.prank(alice);
        vm.expectRevert(); // AccessManagerUnauthorizedAccount
        onchainidSetup.idFactory.setIdentityTypeModules(IdentityTypes.CLAIM_ISSUER, _defaultModules());
    }

    function test_setIdentityTypeModules_replacesList() public {
        // Register a short bundle, then a different one. The second call replaces the
        // first rather than appending to it.
        Structs.ModuleInstall[] memory first = _defaultModules();
        vm.prank(deployer);
        onchainidSetup.idFactory.setIdentityTypeModules(IdentityTypes.CLAIM_ISSUER, first);

        Structs.ModuleInstall[] memory stored =
            onchainidSetup.idFactory.getIdentityTypeModules(IdentityTypes.CLAIM_ISSUER);
        assertEq(stored.length, first.length);
        assertEq(stored[0].module, address(onchainidSetup.signatureValidator));

        Structs.ModuleInstall[] memory second = new Structs.ModuleInstall[](1);
        second[0] = Structs.ModuleInstall({
            moduleType: MODULE_TYPE_VALIDATOR,
            module: address(onchainidSetup.keyApprovalModule),
            initData: "",
            purpose: 0
        });
        vm.prank(deployer);
        onchainidSetup.idFactory.setIdentityTypeModules(IdentityTypes.CLAIM_ISSUER, second);

        stored = onchainidSetup.idFactory.getIdentityTypeModules(IdentityTypes.CLAIM_ISSUER);
        assertEq(stored.length, 1, "list replaced, not appended");
        assertEq(stored[0].module, address(onchainidSetup.keyApprovalModule));
    }

    /// @notice A type with no modules registered cannot deploy: Identity.initialize needs a
    ///         validator or an executor.
    function test_createIdentity_revertWhenTypeHasNoModules() public {
        vm.prank(deployer);
        onchainidSetup.idFactory.setIdentityTypeModules(IdentityTypes.CLAIM_ISSUER, new Structs.ModuleInstall[](0));

        address selfDeployer = makeAddr("noModulesEoa");
        vm.prank(selfDeployer);
        vm.expectRevert(Errors.IdentityNoValidatorOrExecutor.selector);
        onchainidSetup.idFactory
            .createIdentity(IdentityTypes.CLAIM_ISSUER, "noModules", _makeSingleMgmtKeys(selfDeployer));
    }

    function test_createIdentity_revertWhenOnlyAModuleWouldManage() public {
        // The registered bundle gives the KeyApprovalModule a MANAGEMENT key, so an
        // ACTION-only key set still leaves the identity with one manager. That manager is a
        // module, which only acts when someone drives it, so nobody could manage this
        // identity. The wallet-manager check has to catch it.
        Structs.KeyParam[] memory keys = new Structs.KeyParam[](1);
        keys[0] = _makeECDSAKey(carol, KeyPurposes.ACTION);
        vm.prank(carol);
        vm.expectRevert(Errors.NoManagementKeyInKeys.selector);
        onchainidSetup.idFactory.createIdentity(IdentityTypes.INDIVIDUAL, "moduleOnlyManager", keys);
    }

    /// @notice The standard bundle registers the KeyApprovalModule with `purpose: MANAGEMENT`.
    ///         MODULE keys stay out of the MANAGEMENT index, so the account is still the sole
    ///         indexed manager and the deploy passes; the module keeps its purpose through
    ///         keyHasPurpose.
    function test_createIdentityFor_allowsRegisteredModuleWithManagementPurpose() public {
        address fresh = makeAddr("freshOnboardee");
        vm.prank(david);
        address identity = onchainidSetup.idFactory
            .createIdentityFor(fresh, IdentityTypes.INDIVIDUAL, "moduleCarveOut", _makeSingleMgmtKeys(fresh));

        assertTrue(IERC734(identity).keyHasPurpose(keccak256(abi.encodePacked(fresh)), KeyPurposes.MANAGEMENT));
        // Only the account: the module's MODULE key never enters the index.
        assertEq(IERC734(identity).getKeysByPurpose(KeyPurposes.MANAGEMENT).length, 1);
        assertTrue(
            IERC734(identity)
                .keyHasPurpose(
                    keccak256(abi.encodePacked(address(onchainidSetup.keyApprovalModule))), KeyPurposes.MANAGEMENT
                ),
            "the registered module still holds the purpose"
        );
    }

    // ============ createIdentityFor proof of control ============
    //
    // createIdentityFor takes no signature: onboarding must be frictionless. The guarantee
    // instead is that the identity is governed by the wallet it is created for, alone. A
    // caller that names a victim's wallet as _account cannot make itself a manager, because
    // the deploy only succeeds if _account ends up as the only wallet holding MANAGEMENT.
    // carol is the victim, david is the caller trying to hijack her wallet.

    function test_createIdentityFor_revertWhenAccountNotManagement() public {
        // david deploys for carol's wallet but keys the identity to himself. Keys on a
        // third-party deploy may only target the account, so this fails before deploying.
        Structs.KeyParam[] memory keys = _makeSingleMgmtKeys(david);
        vm.prank(david);
        vm.expectRevert(abi.encodeWithSelector(Errors.KeyNotForAccount.selector, keccak256(abi.encodePacked(david))));
        onchainidSetup.idFactory.createIdentityFor(carol, IdentityTypes.INDIVIDUAL, "hijack", keys);
    }

    function test_createIdentityFor_revertWhenCallerAddsSecondManagementKey() public {
        // david keys carol honestly but slips himself in as a second MANAGEMENT key. He
        // could later strip carol and own an identity stuck to her wallet. His key is not
        // carol's, so the deploy reverts.
        Structs.KeyParam[] memory keys = new Structs.KeyParam[](2);
        keys[0] = _makeECDSAKey(carol, KeyPurposes.MANAGEMENT);
        keys[1] = _makeECDSAKey(david, KeyPurposes.MANAGEMENT);
        vm.prank(david);
        vm.expectRevert(abi.encodeWithSelector(Errors.KeyNotForAccount.selector, keccak256(abi.encodePacked(david))));
        onchainidSetup.idFactory.createIdentityFor(carol, IdentityTypes.INDIVIDUAL, "coGov", keys);
    }

    function test_createIdentityFor_revertWhenSecondManagementKeyPosesAsModule() public {
        // A key labeled MODULE stays out of the MANAGEMENT index and would hold hidden
        // management authority through the approval queue. The factory rejects MODULE
        // typed caller keys outright, even when the key is the account's own.
        Structs.KeyParam[] memory keys = new Structs.KeyParam[](2);
        keys[0] = _makeECDSAKey(carol, KeyPurposes.MANAGEMENT);
        keys[1] = Structs.KeyParam({
            keyHash: keccak256(abi.encodePacked(carol)),
            purpose: KeyPurposes.MANAGEMENT,
            keyType: KeyTypes.MODULE,
            signerData: abi.encodePacked(carol),
            clientData: ""
        });
        vm.prank(david);
        vm.expectRevert(
            abi.encodeWithSelector(Errors.CallerKeyCannotBeModule.selector, keccak256(abi.encodePacked(carol)))
        );
        onchainidSetup.idFactory.createIdentityFor(carol, IdentityTypes.INDIVIDUAL, "fakeMod", keys);
    }

    function test_createIdentity_revertWhenCallerKeyPosesAsModule() public {
        // Self-deploy rejects MODULE typed caller keys too: a wallet key wearing MODULE
        // would escape the MANAGEMENT index and the last-manager removal guard.
        Structs.KeyParam[] memory keys = new Structs.KeyParam[](2);
        keys[0] = _makeECDSAKey(carol, KeyPurposes.MANAGEMENT);
        keys[1] = Structs.KeyParam({
            keyHash: keccak256(abi.encodePacked(david)),
            purpose: KeyPurposes.MANAGEMENT,
            keyType: KeyTypes.MODULE,
            signerData: abi.encodePacked(david),
            clientData: ""
        });
        vm.prank(carol);
        vm.expectRevert(
            abi.encodeWithSelector(Errors.CallerKeyCannotBeModule.selector, keccak256(abi.encodePacked(david)))
        );
        onchainidSetup.idFactory.createIdentity(IdentityTypes.INDIVIDUAL, "selfFakeMod", keys);
    }

    function test_createIdentityFor_succeedsWhenAccountIsManagement() public {
        // Honest deploy: david onboards carol, keying the identity to carol. No signature
        // from carol is needed; she is the only manager, so the identity is hers.
        Structs.KeyParam[] memory keys = _makeSingleMgmtKeys(carol);
        vm.prank(david);
        address identity = onchainidSetup.idFactory.createIdentityFor(carol, IdentityTypes.INDIVIDUAL, "carolOwn", keys);

        assertTrue(identity != address(0));
        assertTrue(IERC734(identity).keyHasPurpose(keccak256(abi.encodePacked(carol)), KeyPurposes.MANAGEMENT));
    }

    function test_createIdentityFor_revertWhenCallerSeedsLesserKeys() public {
        // david keys carol as manager but gives himself an ACTION key. carol never asked
        // for the identity and may not know it exists to clean it up, so the caller may
        // not seed keys for anyone but the account.
        Structs.KeyParam[] memory keys = new Structs.KeyParam[](2);
        keys[0] = _makeECDSAKey(carol, KeyPurposes.MANAGEMENT);
        keys[1] = _makeECDSAKey(david, KeyPurposes.ACTION);
        vm.prank(david);
        vm.expectRevert(abi.encodeWithSelector(Errors.KeyNotForAccount.selector, keccak256(abi.encodePacked(david))));
        onchainidSetup.idFactory.createIdentityFor(carol, IdentityTypes.INDIVIDUAL, "carolPlus", keys);
    }

    function test_createIdentityFor_revertWhenCallerSpoofsKeyHash() public {
        // keyHash is caller supplied and the registry never reads it: keys are stored under
        // keccak256(signerData). david sets carol's hash on a key whose signerData is his
        // own address, so the honest shape check has to run on the derived hash instead.
        Structs.KeyParam[] memory keys = new Structs.KeyParam[](2);
        keys[0] = _makeECDSAKey(carol, KeyPurposes.MANAGEMENT);
        keys[1] = Structs.KeyParam({
            keyHash: keccak256(abi.encodePacked(carol)),
            purpose: KeyPurposes.CLAIM_SIGNER,
            keyType: KeyTypes.ECDSA,
            signerData: abi.encodePacked(david),
            clientData: ""
        });
        vm.prank(david);
        vm.expectRevert(abi.encodeWithSelector(Errors.KeyNotForAccount.selector, keccak256(abi.encodePacked(david))));
        onchainidSetup.idFactory.createIdentityFor(carol, IdentityTypes.INDIVIDUAL, "carolSpoof", keys);
    }

    function test_createIdentityFor_succeedsWithExtraKeysForTheAccount() public {
        // Extra purposes for the account itself are fine: every key is carol's.
        Structs.KeyParam[] memory keys = new Structs.KeyParam[](2);
        keys[0] = _makeECDSAKey(carol, KeyPurposes.MANAGEMENT);
        keys[1] = _makeECDSAKey(carol, KeyPurposes.ACTION);
        vm.prank(david);
        address identity =
            onchainidSetup.idFactory.createIdentityFor(carol, IdentityTypes.INDIVIDUAL, "carolPlus", keys);

        assertTrue(IERC734(identity).keyHasPurpose(keccak256(abi.encodePacked(carol)), KeyPurposes.MANAGEMENT));
        assertTrue(IERC734(identity).keyHasPurpose(keccak256(abi.encodePacked(carol)), KeyPurposes.ACTION));
    }

    function test_createIdentityFor_openRoleBindingIsSticky_documentedTradeoff() public {
        // The test harness keeps INDIVIDUAL on PUBLIC_ROLE, so david can bind carol's
        // wallet to an identity carol never asked for. carol manages it alone, but sticky
        // binding then blocks that wallet from joining any other identity. This is why the
        // production deploy script gates createIdentityFor for INDIVIDUAL behind
        // ROLE_ISSUER and leaves only self-deploy open.
        Structs.KeyParam[] memory keys = _makeSingleMgmtKeys(carol);
        vm.prank(david);
        address identity = onchainidSetup.idFactory.createIdentityFor(carol, IdentityTypes.INDIVIDUAL, "grief", keys);

        bytes memory carolAcc = InteroperableAddress.formatEvmV1(block.chainid, carol);
        assertEq(onchainidSetup.idFactory.getIdentity(carolAcc), identity);

        // Any later deploy for carol's wallet lands on the sticky binding and reverts.
        vm.prank(carol);
        vm.expectRevert(abi.encodeWithSelector(Errors.WalletBoundToAnotherIdentity.selector, carolAcc, identity));
        onchainidSetup.idFactory.createIdentity(IdentityTypes.INDIVIDUAL, "carolOwnChoice", keys);
    }

    function test_createIdentityFor_singleBindingTypeSkipsAccountCheck() public {
        // ASSET is single-binding: its bound contract can't hold a key, so the check is
        // skipped and the role gate (kept off PUBLIC_ROLE) is the only defense. deployer is
        // AM admin here, so it passes.
        Structs.KeyParam[] memory keys = _makeSingleMgmtKeys(tokenOwner);
        vm.prank(deployer);
        address identity = onchainidSetup.idFactory.createIdentityFor(carol, IdentityTypes.ASSET, "assetNoSig", keys);
        assertTrue(identity != address(0));
    }

    /// @notice A module install with a MANAGEMENT purpose mints a MODULE key that cannot sign.
    ///         It stays out of the MANAGEMENT index, so the factory sees zero managers and
    ///         rejects the deploy.
    function test_revertBecauseOnlyManagementKeyIsAModuleInstall() public {
        Structs.KeyParam[] memory keys = new Structs.KeyParam[](1);
        keys[0] = _makeECDSAKey(david, KeyPurposes.ACTION);

        // Re-register the type's bundle with the validator granted MANAGEMENT: the only
        // MANAGEMENT holder is now a MODULE key.
        Structs.ModuleInstall[] memory mods = onchainidSetup.idFactory.getIdentityTypeModules(IdentityTypes.INDIVIDUAL);
        mods[0].purpose = KeyPurposes.MANAGEMENT;
        vm.prank(deployer);
        onchainidSetup.idFactory.setIdentityTypeModules(IdentityTypes.INDIVIDUAL, mods);

        // mods[0] is the registry module itself, so the self-key guard rejects the grant before
        // the deploy ever reaches the management-key count. The non-registry module case is
        // covered by test_revertWhenOnlyManagementKeyIsAnInstalledModule.
        vm.prank(deployer);
        vm.expectRevert(ERC734Validator.ModuleCannotBeKey.selector);
        onchainidSetup.idFactory.createIdentityFor(david, IdentityTypes.INDIVIDUAL, "modMgmt", keys);
    }

    /// @notice A fallback handler registered for the `getKeysByPurpose(uint256)` selector
    ///         fabricates a MANAGEMENT key while the enshrined registry holds none. The
    ///         factory must not be fooled: its post-deploy check reads the registry directly,
    ///         so the installed handler is never consulted (M-04).
    function test_revertWhenManagementKeyOnlyFakedByFallbackHandler() public {
        MockLyingERC734Getter liar = new MockLyingERC734Getter();

        Structs.ModuleInstall[] memory mods = new Structs.ModuleInstall[](2);
        mods[0] = Structs.ModuleInstall({
            moduleType: MODULE_TYPE_VALIDATOR,
            module: address(onchainidSetup.signatureValidator),
            initData: "",
            purpose: 0
        });
        mods[1] = Structs.ModuleInstall({
            moduleType: MODULE_TYPE_FALLBACK,
            module: address(liar),
            initData: abi.encodePacked(IERC734.getKeysByPurpose.selector),
            purpose: 0
        });
        vm.prank(deployer);
        onchainidSetup.idFactory.setIdentityTypeModules(IdentityTypes.INDIVIDUAL, mods);

        // No MANAGEMENT key anywhere in the real registry.
        Structs.KeyParam[] memory keys = new Structs.KeyParam[](1);
        keys[0] = _makeECDSAKey(david, KeyPurposes.ACTION);

        vm.prank(deployer);
        vm.expectRevert(Errors.NoManagementKeyInKeys.selector);
        onchainidSetup.idFactory.createIdentityFor(david, IdentityTypes.INDIVIDUAL, "m04", keys);
    }

    /// @notice The MANAGEMENT holder is a module other than the registry, granted through the
    ///         install `purpose` field. That mints a MODULE key, which cannot sign and so never
    ///         enters the MANAGEMENT index (M-01). The factory reads that index straight off the
    ///         enshrined registry, sees no manager, and rejects the deploy.
    function test_revertWhenOnlyManagementKeyIsAnInstalledModule() public {
        Structs.ModuleInstall[] memory mods = new Structs.ModuleInstall[](2);
        mods[0] = Structs.ModuleInstall({
            moduleType: MODULE_TYPE_VALIDATOR,
            module: address(onchainidSetup.signatureValidator),
            initData: "",
            purpose: 0
        });
        // The executor, not the registry, carries MANAGEMENT: the only holder is a MODULE key.
        mods[1] = Structs.ModuleInstall({
            moduleType: MODULE_TYPE_EXECUTOR,
            module: address(onchainidSetup.keyApprovalModule),
            initData: "",
            purpose: KeyPurposes.MANAGEMENT
        });
        vm.prank(deployer);
        onchainidSetup.idFactory.setIdentityTypeModules(IdentityTypes.INDIVIDUAL, mods);

        // No signer holds MANAGEMENT: david's own key is ACTION only.
        Structs.KeyParam[] memory keys = new Structs.KeyParam[](1);
        keys[0] = _makeECDSAKey(david, KeyPurposes.ACTION);

        vm.prank(deployer);
        vm.expectRevert(Errors.NoManagementKeyInKeys.selector);
        onchainidSetup.idFactory.createIdentityFor(david, IdentityTypes.INDIVIDUAL, "modOnlyMgmt", keys);
    }

    // ============ createIdentityFor auto-link ============

    function test_createIdentity_autoLinksAccountAsActive() public {
        bytes memory davidAcc = InteroperableAddress.formatEvmV1(block.chainid, david);
        Structs.KeyParam[] memory keys = _makeSingleMgmtKeys(david);
        vm.prank(deployer);
        address identityAddr =
            onchainidSetup.idFactory.createIdentityFor(david, IdentityTypes.INDIVIDUAL, "davidSalt", keys);

        assertEq(onchainidSetup.idFactory.getIdentity(davidAcc), identityAddr);
        assertEq(
            uint256(onchainidSetup.idFactory.getAccountStatus(davidAcc)), uint256(IIdentityFactory.AccountStatus.Active)
        );
        assertEq(onchainidSetup.idFactory.getAccountsCount(identityAddr), 1);
        bytes[] memory accs = onchainidSetup.idFactory.getAccounts(identityAddr, 0, 1);
        assertEq(keccak256(accs[0]), keccak256(davidAcc));
    }

    function test_createIdentity_setsIsFactoryIdentity() public {
        Structs.KeyParam[] memory keys = _makeSingleMgmtKeys(david);
        vm.prank(deployer);
        address identityAddr =
            onchainidSetup.idFactory.createIdentityFor(david, IdentityTypes.INDIVIDUAL, "isFactorySalt", keys);
        assertTrue(onchainidSetup.idFactory.isFactoryIdentity(identityAddr));
    }

    // ============ identity type record ============

    function test_createIdentity_recordsTypeAndEmitsEvent() public {
        // The identity address isn't known before the call, so only the event data
        // (the type) is checked, not the indexed address.
        vm.expectEmit(false, false, false, true);
        emit IIdentityFactory.IdentityTypeRecorded(address(0), IdentityTypes.INDIVIDUAL);

        vm.prank(david);
        address identityAddr = onchainidSetup.idFactory
            .createIdentity(IdentityTypes.INDIVIDUAL, "typeRecordSelfSalt", _makeSingleMgmtKeys(david));

        assertEq(onchainidSetup.idFactory.identityTypeOf(identityAddr), IdentityTypes.INDIVIDUAL);
    }

    function test_createIdentityFor_recordsType() public {
        Structs.KeyParam[] memory keys = _makeSingleMgmtKeys(david);
        vm.prank(deployer);
        address identityAddr =
            onchainidSetup.idFactory.createIdentityFor(david, IdentityTypes.INDIVIDUAL, "typeRecordForSalt", keys);
        assertEq(onchainidSetup.idFactory.identityTypeOf(identityAddr), IdentityTypes.INDIVIDUAL);
    }

    function test_createIdentityFor_recordsTypeForSingleBindingType() public {
        address token = makeAddr("typeRecordToken");
        vm.prank(deployer);
        address identityAddr = onchainidSetup.idFactory
            .createIdentityFor(token, IdentityTypes.ASSET, "typeRecordAssetSalt", _makeSingleMgmtKeys(token));
        assertEq(onchainidSetup.idFactory.identityTypeOf(identityAddr), IdentityTypes.ASSET);
    }

    function test_identityTypeOf_zeroForNonFactoryContract() public {
        assertEq(onchainidSetup.idFactory.identityTypeOf(alice), 0);
        assertFalse(onchainidSetup.idFactory.isFactoryIdentity(alice));
    }

    function test_getIdentityWithType_returnsPairForLinkedWallet() public {
        Structs.KeyParam[] memory keys = _makeSingleMgmtKeys(david);
        vm.prank(deployer);
        address identityAddr =
            onchainidSetup.idFactory.createIdentityFor(david, IdentityTypes.INDIVIDUAL, "typePairSalt", keys);

        bytes memory davidAcc = InteroperableAddress.formatEvmV1(block.chainid, david);
        (address identity, uint256 identityType) = onchainidSetup.idFactory.getIdentityWithType(davidAcc);
        assertEq(identity, identityAddr);
        assertEq(identityType, IdentityTypes.INDIVIDUAL);
    }

    function test_getIdentityWithType_zeroForUnlinkedWallet() public view {
        bytes memory davidAcc = InteroperableAddress.formatEvmV1(block.chainid, david);
        (address identity, uint256 identityType) = onchainidSetup.idFactory.getIdentityWithType(davidAcc);
        assertEq(identity, address(0));
        assertEq(identityType, 0);
    }

    function test_getIdentityWithType_zeroForRevokedWallet() public {
        bytes memory davidAcc = InteroperableAddress.formatEvmV1(block.chainid, david);
        uint256 expiry = block.timestamp + 1 hours;
        uint256 nonce = onchainidSetup.idFactory.nonceForAccount(davidAcc);
        bytes memory sig = _signLink(davidPk, davidAcc, address(aliceIdentity), nonce, expiry);
        _execLink(aliceIdentity, alice, davidAcc, sig, nonce, expiry);
        _execRevoke(aliceIdentity, alice, davidAcc);

        (address identity, uint256 identityType) = onchainidSetup.idFactory.getIdentityWithType(davidAcc);
        assertEq(identity, address(0));
        assertEq(identityType, 0);
    }

    function test_setIdentityTypePolicy_revertForTypeZero() public {
        vm.prank(deployer);
        vm.expectRevert(Errors.ZeroIdentityType.selector);
        onchainidSetup.idFactory.setIdentityTypePolicy(0, type(uint64).max, true, false);
    }

    /// @dev Both creation routes must leave a nonzero record: a zero record would make
    ///      the identity indistinguishable from a contract the factory never deployed.
    function testFuzz_createIdentity_alwaysRecordsNonzeroType(bytes32 saltSeed, bool selfDeploy) public {
        Structs.KeyParam[] memory keys = _makeSingleMgmtKeys(david);
        string memory salt = vm.toString(saltSeed);

        address identityAddr;
        if (selfDeploy) {
            vm.prank(david);
            identityAddr = onchainidSetup.idFactory.createIdentity(IdentityTypes.INDIVIDUAL, salt, keys);
        } else {
            vm.prank(deployer);
            identityAddr = onchainidSetup.idFactory.createIdentityFor(david, IdentityTypes.INDIVIDUAL, salt, keys);
        }

        assertGt(onchainidSetup.idFactory.identityTypeOf(identityAddr), 0);
        assertTrue(onchainidSetup.idFactory.isFactoryIdentity(identityAddr));
    }

    // ============ linkAccount — EIP-712 EOA path ============

    function test_linkAccount_eoaSignerLinksThroughIdentity() public {
        bytes memory davidAcc = InteroperableAddress.formatEvmV1(block.chainid, david);
        uint256 expiry = block.timestamp + 1 hours;
        uint256 nonce = onchainidSetup.idFactory.nonceForAccount(davidAcc);
        bytes memory sig = _signLink(davidPk, davidAcc, address(aliceIdentity), nonce, expiry);

        _execLink(aliceIdentity, alice, davidAcc, sig, nonce, expiry);

        assertEq(onchainidSetup.idFactory.getIdentity(davidAcc), address(aliceIdentity));
        assertEq(onchainidSetup.idFactory.nonceForAccount(davidAcc), nonce + 1);
    }

    function test_linkAccount_revertExpiredSignature() public {
        bytes memory davidAcc = InteroperableAddress.formatEvmV1(block.chainid, david);
        uint256 expiry = block.timestamp - 1;
        bytes memory sig = _signLink(davidPk, davidAcc, address(aliceIdentity), 0, expiry);

        _execLink(aliceIdentity, alice, davidAcc, sig, 0, expiry);
        assertEq(
            uint256(onchainidSetup.idFactory.getAccountStatus(davidAcc)),
            uint256(IIdentityFactory.AccountStatus.None),
            "expired link must not register"
        );
    }

    function test_linkAccount_revertExpiryZero() public {
        bytes memory davidAcc = InteroperableAddress.formatEvmV1(block.chainid, david);
        bytes memory sig = _signLink(davidPk, davidAcc, address(aliceIdentity), 0, 0);

        vm.prank(address(aliceIdentity));
        vm.expectRevert(abi.encodeWithSelector(Errors.ExpiredSignature.selector, uint256(0)));
        onchainidSetup.idFactory.linkAccount(davidAcc, sig, 0, 0);
    }

    function test_linkAccount_revertWrongNonce() public {
        bytes memory davidAcc = InteroperableAddress.formatEvmV1(block.chainid, david);
        uint256 expiry = block.timestamp + 1 hours;
        bytes memory sig = _signLink(davidPk, davidAcc, address(aliceIdentity), 5, expiry);

        vm.prank(address(aliceIdentity));
        vm.expectRevert(); // OZ Nonces.InvalidAccountNonce
        onchainidSetup.idFactory.linkAccount(davidAcc, sig, 5, expiry);
    }

    function test_linkAccount_revertReplay() public {
        bytes memory davidAcc = InteroperableAddress.formatEvmV1(block.chainid, david);
        uint256 expiry = block.timestamp + 1 hours;
        uint256 nonce = onchainidSetup.idFactory.nonceForAccount(davidAcc);
        bytes memory sig = _signLink(davidPk, davidAcc, address(aliceIdentity), nonce, expiry);

        _execLink(aliceIdentity, alice, davidAcc, sig, nonce, expiry);

        vm.prank(address(aliceIdentity));
        vm.expectRevert();
        onchainidSetup.idFactory.linkAccount(davidAcc, sig, nonce, expiry);
    }

    function test_linkAccount_revertSignatureNamesWrongIdentity() public {
        bytes memory davidAcc = InteroperableAddress.formatEvmV1(block.chainid, david);
        uint256 expiry = block.timestamp + 1 hours;
        uint256 nonce = onchainidSetup.idFactory.nonceForAccount(davidAcc);
        bytes memory sig = _signLink(davidPk, davidAcc, address(bobIdentity), nonce, expiry);

        vm.prank(address(aliceIdentity));
        vm.expectRevert(Errors.InvalidSignature.selector);
        onchainidSetup.idFactory.linkAccount(davidAcc, sig, nonce, expiry);
    }

    // ============ linkAccount — ERC-1271 smart-wallet path ============

    function test_linkAccount_erc1271SmartWallet() public {
        MockERC1271Wallet sw = new MockERC1271Wallet(carol);
        bytes memory swAcc = InteroperableAddress.formatEvmV1(block.chainid, address(sw));
        uint256 expiry = block.timestamp + 1 hours;
        uint256 nonce = onchainidSetup.idFactory.nonceForAccount(swAcc);
        bytes memory sig = _signLink(carolPk, swAcc, address(aliceIdentity), nonce, expiry);

        _execLink(aliceIdentity, alice, swAcc, sig, nonce, expiry);

        assertEq(onchainidSetup.idFactory.getIdentity(swAcc), address(aliceIdentity));
    }

    // ============ _isFactoryIdentity gate ============

    function test_linkAccount_revertWhenCallerIsNotFactoryIdentity() public {
        bytes memory davidAcc = InteroperableAddress.formatEvmV1(block.chainid, david);
        uint256 expiry = block.timestamp + 1 hours;
        bytes memory sig = _signLink(davidPk, davidAcc, alice, 0, expiry);

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(Errors.NotFactoryIdentity.selector, alice));
        onchainidSetup.idFactory.linkAccount(davidAcc, sig, 0, expiry);
    }

    // ============ wallet / token collision (now via sticky binding) ============

    /// @notice Tokens and wallets share one keyspace. Re-using an address that's
    ///         already an ASSET identity's auto-linked wallet reverts via the
    ///         sticky-binding rule — no separate token-collision branch needed.
    /// @dev    Typed ASSET (single-binding) so the sole-management post-check is skipped:
    ///         TOKEN_ADDRESS is a fixed constant that holds no key. The call still reaches
    ///         the sticky-binding revert in _linkAccount, so the original coverage is preserved.
    function test_createIdentity_revertWhenAccountIsAlreadyToken() public {
        bytes memory tokenAcc = InteroperableAddress.formatEvmV1(block.chainid, Constants.TOKEN_ADDRESS);
        address existingTokenIdentity = onchainidSetup.idFactory.getIdentity(tokenAcc);
        vm.prank(deployer);
        vm.expectRevert(
            abi.encodeWithSelector(Errors.WalletBoundToAnotherIdentity.selector, tokenAcc, existingTokenIdentity)
        );
        onchainidSetup.idFactory
            .createIdentityFor(
                Constants.TOKEN_ADDRESS,
                IdentityTypes.ASSET,
                "tokenAsAccount",
                _makeSingleMgmtKeys(Constants.TOKEN_ADDRESS)
            );
    }

    // ============ Sticky binding & terminal revocation ============

    function test_revokeAccount_byIdentity_marksRevokedAndClearsActive() public {
        bytes memory davidAcc = InteroperableAddress.formatEvmV1(block.chainid, david);
        uint256 expiry = block.timestamp + 1 hours;
        uint256 nonce = onchainidSetup.idFactory.nonceForAccount(davidAcc);
        bytes memory sig = _signLink(davidPk, davidAcc, address(aliceIdentity), nonce, expiry);
        _execLink(aliceIdentity, alice, davidAcc, sig, nonce, expiry);

        _execRevoke(aliceIdentity, alice, davidAcc);

        assertEq(onchainidSetup.idFactory.getIdentity(davidAcc), address(0));
        (address bound, IIdentityFactory.AccountStatus status) =
            onchainidSetup.idFactory.getIdentityIncludingRevoked(davidAcc);
        assertEq(bound, address(aliceIdentity));
        assertEq(uint256(status), uint256(IIdentityFactory.AccountStatus.Revoked));

        assertEq(onchainidSetup.idFactory.getAccountsCount(address(aliceIdentity)), 1);
    }

    /// @notice Wallet-binding calls into the factory are management-grade. An ACTION key driving
    ///         the identity to revokeAccount through the KAM executor path is rejected; only a
    ///         MANAGEMENT key can. Otherwise an ACTION key could terminally revoke a wallet.
    function test_revokeAccount_actionKeyBlocked_managementAllowed() public {
        bytes memory davidAcc = InteroperableAddress.formatEvmV1(block.chainid, david);
        uint256 expiry = block.timestamp + 1 hours;
        uint256 nonce = onchainidSetup.idFactory.nonceForAccount(davidAcc);
        bytes memory sig = _signLink(davidPk, davidAcc, address(aliceIdentity), nonce, expiry);
        _execLink(aliceIdentity, alice, davidAcc, sig, nonce, expiry);

        // david is an ACTION key on aliceIdentity. Routing revokeAccount through execute queues
        // it but does NOT auto-run: the factory is management-grade, so KAM refuses to auto-approve
        // an ACTION call to it. The request stays pending and the wallet is untouched.
        bytes memory revokeCall = abi.encodeCall(IIdentityFactory.revokeAccount, (davidAcc));
        vm.prank(david);
        IKeyExecutor(address(aliceIdentity)).execute(address(onchainidSetup.idFactory), 0, revokeCall);

        // The wallet is still active; the ACTION key changed nothing.
        assertEq(onchainidSetup.idFactory.getIdentity(davidAcc), address(aliceIdentity), "still linked");

        // alice (MANAGEMENT) can revoke.
        _execRevoke(aliceIdentity, alice, davidAcc);
        assertEq(onchainidSetup.idFactory.getIdentity(davidAcc), address(0), "MANAGEMENT revoke works");
    }

    function test_revokeAccount_revertWhenCallerIsNotBoundIdentity() public {
        bytes memory davidAcc = InteroperableAddress.formatEvmV1(block.chainid, david);
        uint256 expiry = block.timestamp + 1 hours;
        uint256 nonce = onchainidSetup.idFactory.nonceForAccount(davidAcc);
        bytes memory sig = _signLink(davidPk, davidAcc, address(aliceIdentity), nonce, expiry);
        _execLink(aliceIdentity, alice, davidAcc, sig, nonce, expiry);

        vm.prank(address(bobIdentity));
        vm.expectRevert(abi.encodeWithSelector(Errors.WalletNotLinkedToIdentity.selector, davidAcc));
        onchainidSetup.idFactory.revokeAccount(davidAcc);
    }

    function test_linkAccount_revertWhenWalletAlreadyRevoked() public {
        bytes memory davidAcc = InteroperableAddress.formatEvmV1(block.chainid, david);
        uint256 expiry = block.timestamp + 1 hours;
        uint256 nonce = onchainidSetup.idFactory.nonceForAccount(davidAcc);
        bytes memory sig = _signLink(davidPk, davidAcc, address(aliceIdentity), nonce, expiry);
        _execLink(aliceIdentity, alice, davidAcc, sig, nonce, expiry);
        _execRevoke(aliceIdentity, alice, davidAcc);

        uint256 nonce2 = onchainidSetup.idFactory.nonceForAccount(davidAcc);
        uint256 expiry2 = block.timestamp + 1 hours;
        bytes memory sig2 = _signLink(davidPk, davidAcc, address(aliceIdentity), nonce2, expiry2);

        vm.prank(address(aliceIdentity));
        vm.expectRevert(abi.encodeWithSelector(Errors.WalletAlreadyRevoked.selector, davidAcc));
        onchainidSetup.idFactory.linkAccount(davidAcc, sig2, nonce2, expiry2);
    }

    function test_linkAccount_revertWhenWalletBoundToAnotherIdentity() public {
        bytes memory davidAcc = InteroperableAddress.formatEvmV1(block.chainid, david);
        uint256 expiry = block.timestamp + 1 hours;
        uint256 nonce = onchainidSetup.idFactory.nonceForAccount(davidAcc);
        bytes memory sig = _signLink(davidPk, davidAcc, address(aliceIdentity), nonce, expiry);
        _execLink(aliceIdentity, alice, davidAcc, sig, nonce, expiry);

        uint256 nonce2 = onchainidSetup.idFactory.nonceForAccount(davidAcc);
        uint256 expiry2 = block.timestamp + 1 hours;
        bytes memory sig2 = _signLink(davidPk, davidAcc, address(bobIdentity), nonce2, expiry2);

        vm.prank(address(bobIdentity));
        vm.expectRevert(
            abi.encodeWithSelector(Errors.WalletBoundToAnotherIdentity.selector, davidAcc, address(aliceIdentity))
        );
        onchainidSetup.idFactory.linkAccount(davidAcc, sig2, nonce2, expiry2);
    }

    function test_revokeAccount_revertWhenNotActive() public {
        bytes memory davidAcc = InteroperableAddress.formatEvmV1(block.chainid, david);
        vm.prank(address(aliceIdentity));
        vm.expectRevert(abi.encodeWithSelector(Errors.WalletNotLinkedToIdentity.selector, davidAcc));
        onchainidSetup.idFactory.revokeAccount(davidAcc);
    }

    // ============ getAccounts pagination ============

    function test_getAccounts_paginated() public {
        bytes memory davidAcc = InteroperableAddress.formatEvmV1(block.chainid, david);
        bytes memory carolAcc = InteroperableAddress.formatEvmV1(block.chainid, carol);
        uint256 ex = block.timestamp + 1 hours;
        uint256 nd = onchainidSetup.idFactory.nonceForAccount(davidAcc);
        _execLink(aliceIdentity, alice, davidAcc, _signLink(davidPk, davidAcc, address(aliceIdentity), nd, ex), nd, ex);
        uint256 nc = onchainidSetup.idFactory.nonceForAccount(carolAcc);
        _execLink(aliceIdentity, alice, carolAcc, _signLink(carolPk, carolAcc, address(aliceIdentity), nc, ex), nc, ex);

        uint256 count = onchainidSetup.idFactory.getAccountsCount(address(aliceIdentity));
        assertEq(count, 3);

        bytes[] memory all = onchainidSetup.idFactory.getAccounts(address(aliceIdentity), 0, count);
        assertEq(all.length, 3);

        bytes[] memory page = onchainidSetup.idFactory.getAccounts(address(aliceIdentity), 1, 3);
        assertEq(page.length, 2);

        // out-of-range bounds are clamped, not reverted
        bytes[] memory clamped = onchainidSetup.idFactory.getAccounts(address(aliceIdentity), 0, type(uint256).max);
        assertEq(clamped.length, 3);
    }

    // ============ unified token + wallet resolution ============

    /// @notice Tokens share the wallet keyspace — the same getIdentity(bytes) call works.
    function test_getIdentity_resolvesToken() public view {
        address identity = onchainidSetup.idFactory
            .getIdentity(InteroperableAddress.formatEvmV1(block.chainid, Constants.TOKEN_ADDRESS));
        assertTrue(identity != address(0));
    }

    function test_getIdentity_resolvesEvmWallet() public view {
        address identity = onchainidSetup.idFactory.getIdentity(InteroperableAddress.formatEvmV1(block.chainid, alice));
        assertEq(identity, address(aliceIdentity));
    }

    function test_getIdentity_unknownWalletReturnsZero() public {
        assertEq(
            onchainidSetup.idFactory.getIdentity(InteroperableAddress.formatEvmV1(block.chainid, makeAddr("unknown"))),
            address(0)
        );
    }

    function test_getIdentity_unknownTokenReturnsZero() public {
        assertEq(
            onchainidSetup.idFactory
                .getIdentity(InteroperableAddress.formatEvmV1(block.chainid, makeAddr("unknownToken"))),
            address(0)
        );
    }

    // ============ factory identity self-resolution ============

    /// @notice A factory identity is its own identity: identities are smart accounts and
    ///         act on the ecosystem directly, so resolving one must return itself, not
    ///         address(0). The resolution entry is seeded at deploy, so the getter stays
    ///         a single registry lookup.
    function test_getIdentity_factoryIdentityResolvesToItself() public view {
        bytes memory env = InteroperableAddress.formatEvmV1(block.chainid, address(aliceIdentity));
        assertEq(onchainidSetup.idFactory.getIdentity(env), address(aliceIdentity));
    }

    /// @notice Self-resolution also covers single-binding identities (ASSET), whose bound
    ///         contract is the token, not the identity itself.
    function test_getIdentity_assetIdentityResolvesToItself() public view {
        address assetIdentity = onchainidSetup.idFactory
            .getIdentity(InteroperableAddress.formatEvmV1(block.chainid, Constants.TOKEN_ADDRESS));
        bytes memory env = InteroperableAddress.formatEvmV1(block.chainid, assetIdentity);
        assertEq(onchainidSetup.idFactory.getIdentity(env), assetIdentity);
    }

    /// @notice Every resolution view agrees on an identity's own address: the status and
    ///         including-revoked views answer `(identity, Active)` like {getIdentity}, so
    ///         attribution readers that go through them (T-REX does) find the identity.
    ///         It is still not an account binding: the identity never shows up in its own
    ///         account enumeration and the linked-account count only reflects real wallets.
    function test_getIdentity_selfResolutionIsNotALinkedAccount() public view {
        bytes memory env = InteroperableAddress.formatEvmV1(block.chainid, address(aliceIdentity));

        assertEq(
            uint256(onchainidSetup.idFactory.getAccountStatus(env)),
            uint256(IIdentityFactory.AccountStatus.Active),
            "identity's own address is Active"
        );
        (address bound, IIdentityFactory.AccountStatus status) =
            onchainidSetup.idFactory.getIdentityIncludingRevoked(env);
        assertEq(bound, address(aliceIdentity), "self-resolves on the including-revoked view too");
        assertEq(uint256(status), uint256(IIdentityFactory.AccountStatus.Active));

        bytes32 selfKey = keccak256(env);
        bytes[] memory accounts = onchainidSetup.idFactory
            .getAccounts(address(aliceIdentity), 0, onchainidSetup.idFactory.getAccountsCount(address(aliceIdentity)));
        for (uint256 i = 0; i < accounts.length; i++) {
            assertTrue(keccak256(accounts[i]) != selfKey, "identity must not appear in its own account list");
        }
    }

    /// @notice Deploying an identity emits no AccountLinked for the identity itself:
    ///         only the auto-linked wallet produces a link event.
    function test_createIdentity_emitsNoAccountLinkedForIdentityItself() public {
        address selfDeployer = makeAddr("noSelfLinkEvent");
        vm.recordLogs();
        vm.prank(selfDeployer);
        address identity = onchainidSetup.idFactory
            .createIdentity(IdentityTypes.INDIVIDUAL, "noSelfLinkEvent", _makeSingleMgmtKeys(selfDeployer));

        bytes memory selfEnv = InteroperableAddress.formatEvmV1(block.chainid, identity);
        bytes32 linkedSig = keccak256("AccountLinked(bytes,address,address)");
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 linkEvents = 0;
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] != linkedSig) {
                continue;
            }
            linkEvents++;
            (bytes memory account,) = abi.decode(logs[i].data, (bytes, address));
            assertTrue(keccak256(account) != keccak256(selfEnv), "no AccountLinked for the identity itself");
        }
        assertEq(linkEvents, 1, "exactly one link event: the auto-linked wallet");
        assertEq(onchainidSetup.idFactory.getIdentity(selfEnv), identity);
    }

    /// @notice The self-resolution entry cannot be revoked: it is not in the identity's
    ///         account set, so {_revokeAccount}'s set removal fails. An identity can
    ///         never break its own resolution.
    function test_revokeAccount_cannotRevokeSelfResolutionEntry() public {
        bytes memory env = InteroperableAddress.formatEvmV1(block.chainid, address(aliceIdentity));

        vm.expectRevert(abi.encodeWithSelector(Errors.WalletNotLinkedToIdentity.selector, env));
        vm.prank(address(aliceIdentity));
        onchainidSetup.idFactory.revokeAccount(env);

        assertEq(onchainidSetup.idFactory.getIdentity(env), address(aliceIdentity), "resolution intact");
    }

    function test_getIdentityWithType_factoryIdentityResolvesToItselfWithType() public view {
        bytes memory env = InteroperableAddress.formatEvmV1(block.chainid, address(claimIssuer));
        (address identity, uint256 identityType) = onchainidSetup.idFactory.getIdentityWithType(env);
        assertEq(identity, address(claimIssuer));
        assertEq(identityType, IdentityTypes.CLAIM_ISSUER);
    }

    /// @notice An envelope naming the identity's address on another chain says nothing
    ///         about this chain's contract, so it does not self-resolve.
    function test_getIdentity_foreignChainEnvelopeOfIdentityReturnsZero() public view {
        bytes memory foreignEnv = InteroperableAddress.formatEvmV1(block.chainid + 1, address(aliceIdentity));
        assertEq(onchainidSetup.idFactory.getIdentity(foreignEnv), address(0));
    }

    /// @notice A factory identity can never become an account of another identity: the
    ///         binding would create a second, conflicting resolution for its address.
    ///         Here via the deploy auto-link of {createIdentityFor}.
    function test_createIdentityFor_factoryIdentityAsAccountReverts() public {
        vm.prank(deployer);
        vm.expectRevert(abi.encodeWithSelector(Errors.CannotLinkFactoryIdentity.selector, address(aliceIdentity)));
        onchainidSetup.idFactory
            .createIdentityFor(
                address(aliceIdentity),
                IdentityTypes.INDIVIDUAL,
                "identityAsAccount",
                _makeSingleMgmtKeys(address(aliceIdentity))
            );
    }

    /// @notice Same rule on the self-deploy path: an identity executing {createIdentity}
    ///         would auto-link itself as the new identity's wallet, so it is rejected.
    function test_createIdentity_calledByFactoryIdentityReverts() public {
        vm.prank(address(aliceIdentity));
        vm.expectRevert(abi.encodeWithSelector(Errors.CannotLinkFactoryIdentity.selector, address(aliceIdentity)));
        onchainidSetup.idFactory
            .createIdentity(IdentityTypes.INDIVIDUAL, "identitySelfDeploy", _makeSingleMgmtKeys(address(aliceIdentity)));
    }

    // ============ ERC-7930 — non-EVM interoperable address ============

    /// @dev A non-EVM ERC-7930 envelope. `chainType` is a non-EIP-155 tag (we use
    ///      a placeholder for a Solana-shaped chain), `chainReference` is the chain's
    ///      genesis-hash bytes, and the 32-byte signer mimics a Solana ed25519 pubkey.
    function _nonEvmEnvelope(address fakeSigner) internal pure returns (bytes memory) {
        bytes32 signer32 = bytes32(uint256(uint160(fakeSigner)));
        return InteroperableAddress.formatV1(
            bytes2(0x0001), // chainType placeholder — anything other than 0x0000 (eip-155)
            hex"01", // chainReference (1 byte placeholder)
            abi.encodePacked(signer32) // 32-byte signer (Solana-shaped)
        );
    }

    /// @notice The registry can hold a non-EVM envelope as a lookup key. A non-EVM
    ///         envelope that hasn't been linked yet resolves to address(0), just like
    ///         any other unknown wallet. This proves the registry treats arbitrary
    ///         interoperable addresses uniformly without special-casing EVM.
    function test_getIdentity_nonEvmEnvelopeResolves() public {
        bytes memory solanaEnv = _nonEvmEnvelope(makeAddr("solanaSigner"));
        assertEq(onchainidSetup.idFactory.getIdentity(solanaEnv), address(0));
    }

    /// @notice EVM and non-EVM envelopes for the same underlying 20-byte address are
    ///         distinct registry entries — they hash to different keys, so they can't
    ///         collide with each other or with bare 20-byte address lookups. This is
    ///         what makes the registry safe to expand cross-chain.
    function test_envelopes_evmAndNonEvmAreDistinct() public {
        address subject = makeAddr("crossChainSubject");
        bytes memory evmEnv = InteroperableAddress.formatEvmV1(block.chainid, subject);
        bytes memory nonEvmEnv = _nonEvmEnvelope(subject);

        assertTrue(keccak256(evmEnv) != keccak256(nonEvmEnv), "EVM and non-EVM envelopes must hash differently");
        assertEq(onchainidSetup.idFactory.getIdentity(evmEnv), address(0));
        assertEq(onchainidSetup.idFactory.getIdentity(nonEvmEnv), address(0));
    }

    /// @notice An envelope with trailing bytes decodes to the same signer, and the
    ///         registry resolves it to the same entry: the wallet key is the hash
    ///         of the canonical re-encoding, not of the raw bytes (M-05).
    function test_linkAccount_paddedEnvelopeResolvesToCanonicalWallet() public {
        bytes memory davidAcc = InteroperableAddress.formatEvmV1(block.chainid, david);
        bytes memory paddedAcc = bytes.concat(davidAcc, hex"0000");
        uint256 expiry = block.timestamp + 1 hours;
        // Both encodings share one nonce sequence.
        uint256 nonce = onchainidSetup.idFactory.nonceForAccount(paddedAcc);
        assertEq(nonce, onchainidSetup.idFactory.nonceForAccount(davidAcc), "nonce slot must be shared");
        bytes memory sig = _signLink(davidPk, paddedAcc, address(aliceIdentity), nonce, expiry);

        vm.prank(address(aliceIdentity));
        onchainidSetup.idFactory.linkAccount(paddedAcc, sig, nonce, expiry);

        assertEq(onchainidSetup.idFactory.getIdentity(davidAcc), address(aliceIdentity));
        assertEq(onchainidSetup.idFactory.getIdentity(paddedAcc), address(aliceIdentity));
    }

    /// @notice A revoked wallet cannot relink through a padded encoding of its
    ///         envelope: both encodings hit the same revoked entry.
    function test_linkAccount_paddedEnvelopeCannotBypassRevocation() public {
        bytes memory davidAcc = InteroperableAddress.formatEvmV1(block.chainid, david);
        uint256 expiry = block.timestamp + 1 hours;
        uint256 nonce = onchainidSetup.idFactory.nonceForAccount(davidAcc);
        bytes memory sig = _signLink(davidPk, davidAcc, address(aliceIdentity), nonce, expiry);
        _execLink(aliceIdentity, alice, davidAcc, sig, nonce, expiry);
        _execRevoke(aliceIdentity, alice, davidAcc);

        bytes memory paddedAcc = bytes.concat(davidAcc, hex"0000");
        uint256 nonce2 = onchainidSetup.idFactory.nonceForAccount(paddedAcc);
        bytes memory sig2 = _signLink(davidPk, paddedAcc, address(bobIdentity), nonce2, expiry);

        // The error carries the canonical bytes because the entry is canonical.
        vm.prank(address(bobIdentity));
        vm.expectRevert(abi.encodeWithSelector(Errors.WalletAlreadyRevoked.selector, davidAcc));
        onchainidSetup.idFactory.linkAccount(paddedAcc, sig2, nonce2, expiry);

        assertEq(
            uint256(onchainidSetup.idFactory.getAccountStatus(paddedAcc)),
            uint256(IIdentityFactory.AccountStatus.Revoked),
            "padded variant must resolve to the revoked entry"
        );
    }

    /// @notice A zero-padded eip-155 chain reference decodes to the same chainid
    ///         but hashes to a fresh registry key, so it is rejected outright.
    function test_linkAccount_zeroPaddedChainIdRejected() public {
        // Same wallet, but the chainid (31337 = 0x7a69) carries a leading zero byte.
        bytes memory zeroPaddedAcc = InteroperableAddress.formatV1(bytes2(0x0000), hex"007a69", abi.encodePacked(david));
        assertTrue(
            keccak256(zeroPaddedAcc) != keccak256(InteroperableAddress.formatEvmV1(block.chainid, david)),
            "encodings must differ as raw bytes"
        );
        uint256 expiry = block.timestamp + 1 hours;
        // david can produce a valid signature over the padded bytes, so only the
        // local-chain check blocks the link: a padded chainid is not this chain's
        // minimal encoding, so M-06's exact-match guard fires before the canonical one.
        bytes memory sig = _signLink(davidPk, zeroPaddedAcc, address(aliceIdentity), 0, expiry);

        vm.prank(address(aliceIdentity));
        vm.expectRevert(abi.encodeWithSelector(Errors.AccountNotOnLocalChain.selector, zeroPaddedAcc));
        onchainidSetup.idFactory.linkAccount(zeroPaddedAcc, sig, 0, expiry);
    }

    /// @notice A revoked wallet cannot relink through a zero-padded chain
    ///         reference either.
    function test_linkAccount_zeroPaddedChainIdCannotBypassRevocation() public {
        bytes memory davidAcc = InteroperableAddress.formatEvmV1(block.chainid, david);
        uint256 expiry = block.timestamp + 1 hours;
        uint256 nonce = onchainidSetup.idFactory.nonceForAccount(davidAcc);
        bytes memory sig = _signLink(davidPk, davidAcc, address(aliceIdentity), nonce, expiry);
        _execLink(aliceIdentity, alice, davidAcc, sig, nonce, expiry);
        _execRevoke(aliceIdentity, alice, davidAcc);

        // Same wallet, but the chainid (31337 = 0x7a69) carries a leading zero byte.
        bytes memory zeroPaddedAcc = InteroperableAddress.formatV1(bytes2(0x0000), hex"007a69", abi.encodePacked(david));
        bytes memory sig2 = _signLink(davidPk, zeroPaddedAcc, address(bobIdentity), nonce + 1, expiry);

        vm.prank(address(bobIdentity));
        vm.expectRevert(abi.encodeWithSelector(Errors.AccountNotOnLocalChain.selector, zeroPaddedAcc));
        onchainidSetup.idFactory.linkAccount(zeroPaddedAcc, sig2, nonce + 1, expiry);

        assertEq(
            uint256(onchainidSetup.idFactory.getAccountStatus(davidAcc)),
            uint256(IIdentityFactory.AccountStatus.Revoked),
            "canonical entry must stay revoked"
        );
    }

    /// @notice revokeAccount resolves a padded encoding to the canonical entry, so
    ///         a link established under the canonical envelope can be revoked
    ///         through either encoding.
    function test_revokeAccount_paddedEnvelopeRevokesCanonicalWallet() public {
        bytes memory davidAcc = InteroperableAddress.formatEvmV1(block.chainid, david);
        uint256 expiry = block.timestamp + 1 hours;
        uint256 nonce = onchainidSetup.idFactory.nonceForAccount(davidAcc);
        bytes memory sig = _signLink(davidPk, davidAcc, address(aliceIdentity), nonce, expiry);
        _execLink(aliceIdentity, alice, davidAcc, sig, nonce, expiry);

        bytes memory paddedAcc = bytes.concat(davidAcc, hex"0000");
        vm.prank(address(aliceIdentity));
        onchainidSetup.idFactory.revokeAccount(paddedAcc);

        assertEq(
            uint256(onchainidSetup.idFactory.getAccountStatus(davidAcc)),
            uint256(IIdentityFactory.AccountStatus.Revoked),
            "canonical entry must be revoked"
        );
    }

    /// @notice Linking a non-EVM envelope through the EVM signature path is rejected.
    ///         linkAccount happily parses the envelope (it's a valid ERC-7930), but the
    ///         signer bytes inside aren't an EVM address, so SignatureChecker has nothing
    ///         to verify against. Non-EVM wallets must use the ERC-7786 cross-chain path.
    /// @notice Linking a non-EVM envelope through the EVM signature path is rejected
    ///         up front on chain type, before any signature check. Non-EVM wallets
    ///         must use the ERC-7786 cross-chain path.
    function test_linkAccount_nonEvmEnvelopeRejected() public {
        bytes memory solanaEnv = _nonEvmEnvelope(makeAddr("solanaSigner"));
        uint256 expiry = block.timestamp + 1 hours;
        bytes memory sig = hex"";

        vm.prank(address(aliceIdentity));
        vm.expectRevert(abi.encodeWithSelector(Errors.NonEvmAccount.selector, solanaEnv));
        onchainidSetup.idFactory.linkAccount(solanaEnv, sig, 0, expiry);
    }

    /// @notice A non-EVM envelope whose 32-byte signer starts with a permissive
    ///         ERC-7913 verifier must not link through the signature path (M-06).
    ///         Without the chain-type check, SignatureChecker would dispatch to the
    ///         caller-chosen verifier and accept a dummy signature.
    function test_linkAccount_nonEvmEnvelopeWithPermissiveVerifierRejected() public {
        MockERC7913PermissiveVerifier permissiveVerifier = new MockERC7913PermissiveVerifier();
        // signer = verifier(20) || key(12): a valid ERC-7913 shape hiding in a foreign envelope
        bytes memory signer = abi.encodePacked(address(permissiveVerifier), bytes12(uint96(1)));
        bytes memory foreignEnv = InteroperableAddress.formatV1(bytes2(0x0001), hex"01", signer);
        uint256 expiry = block.timestamp + 1 hours;

        vm.prank(address(aliceIdentity));
        vm.expectRevert(abi.encodeWithSelector(Errors.NonEvmAccount.selector, foreignEnv));
        onchainidSetup.idFactory.linkAccount(foreignEnv, hex"", 0, expiry);

        assertEq(onchainidSetup.idFactory.getIdentity(foreignEnv), address(0));
    }

    /// @notice ERC-7913 signers keep working: an eip-155 envelope whose address field
    ///         is verifier(20) || key links once its verifier is on the trust list.
    function test_linkAccount_erc7913SignerWithTrustedVerifierLinks() public {
        MockERC7913PermissiveVerifier permissiveVerifier = new MockERC7913PermissiveVerifier();
        vm.prank(deployer);
        onchainidSetup.idFactory.setTrustedVerifier(address(permissiveVerifier), true);

        bytes memory signer = abi.encodePacked(address(permissiveVerifier), bytes32(uint256(0xBEEF)));
        // 0x7a69 = 31337, the default foundry chain id
        bytes memory env = InteroperableAddress.formatV1(bytes2(0x0000), hex"7a69", signer);
        uint256 expiry = block.timestamp + 1 hours;

        vm.prank(address(aliceIdentity));
        onchainidSetup.idFactory.linkAccount(env, hex"", 0, expiry);

        assertEq(onchainidSetup.idFactory.getIdentity(env), address(aliceIdentity));
    }

    /// @notice An ERC-7913 signer naming an unapproved verifier cannot link, even on
    ///         an eip-155 envelope (M-06). Without the trust list the caller's own
    ///         verifier would judge the proof.
    function test_linkAccount_erc7913SignerWithUntrustedVerifierRejected() public {
        MockERC7913PermissiveVerifier permissiveVerifier = new MockERC7913PermissiveVerifier();
        bytes memory signer = abi.encodePacked(address(permissiveVerifier), bytes32(uint256(0xBEEF)));
        bytes memory env = InteroperableAddress.formatV1(bytes2(0x0000), hex"7a69", signer);
        uint256 expiry = block.timestamp + 1 hours;

        vm.prank(address(aliceIdentity));
        vm.expectRevert(abi.encodeWithSelector(Errors.UntrustedVerifier.selector, address(permissiveVerifier)));
        onchainidSetup.idFactory.linkAccount(env, hex"", 0, expiry);

        assertEq(onchainidSetup.idFactory.getIdentity(env), address(0));
    }

    /// @notice An eip-155 envelope naming a foreign EVM chain must not link through
    ///         the local signature path (M-06 residual). The signature is valid for
    ///         the digest, but it only proves control on this chain — the wallet at
    ///         that address on chain 137 may be unrelated.
    function test_linkAccount_foreignEvmChainReferenceRejected() public {
        // chain reference hex"89" = 137 (Polygon), signer = david's real address
        bytes memory foreignEnv = InteroperableAddress.formatV1(bytes2(0x0000), hex"89", abi.encodePacked(david));
        uint256 expiry = block.timestamp + 1 hours;
        bytes memory sig = _signLink(davidPk, foreignEnv, address(aliceIdentity), 0, expiry);

        vm.prank(address(aliceIdentity));
        vm.expectRevert(abi.encodeWithSelector(Errors.AccountNotOnLocalChain.selector, foreignEnv));
        onchainidSetup.idFactory.linkAccount(foreignEnv, sig, 0, expiry);

        assertEq(onchainidSetup.idFactory.getIdentity(foreignEnv), address(0));
    }

    /// @notice A zero-padded alias of the local chain id is rejected too — otherwise
    ///         one key could occupy one registry entry per padding variant.
    function test_linkAccount_paddedChainReferenceRejected() public {
        // hex"007a69" is 31337 with a leading zero byte — same chain, different bytes
        bytes memory paddedEnv = InteroperableAddress.formatV1(bytes2(0x0000), hex"007a69", abi.encodePacked(david));
        uint256 expiry = block.timestamp + 1 hours;
        bytes memory sig = _signLink(davidPk, paddedEnv, address(aliceIdentity), 0, expiry);

        vm.prank(address(aliceIdentity));
        vm.expectRevert(abi.encodeWithSelector(Errors.AccountNotOnLocalChain.selector, paddedEnv));
        onchainidSetup.idFactory.linkAccount(paddedEnv, sig, 0, expiry);
    }

    // ============ setTrustedVerifier ============

    function test_setTrustedVerifier_emitsEventAndUpdatesView() public {
        address verifier = makeAddr("someVerifier");
        assertFalse(onchainidSetup.idFactory.isTrustedVerifier(verifier));

        vm.prank(deployer);
        vm.expectEmit(true, false, false, true);
        emit IIdentityFactory.TrustedVerifierSet(verifier, true, deployer);
        onchainidSetup.idFactory.setTrustedVerifier(verifier, true);
        assertTrue(onchainidSetup.idFactory.isTrustedVerifier(verifier));

        vm.prank(deployer);
        onchainidSetup.idFactory.setTrustedVerifier(verifier, false);
        assertFalse(onchainidSetup.idFactory.isTrustedVerifier(verifier));
    }

    function test_setTrustedVerifier_revertForNonAdmin() public {
        vm.prank(alice);
        vm.expectRevert(); // AccessManagerUnauthorizedAccount
        onchainidSetup.idFactory.setTrustedVerifier(makeAddr("someVerifier"), true);
    }

    function test_setTrustedVerifier_revertForZeroAddress() public {
        vm.prank(deployer);
        vm.expectRevert(Errors.ZeroAddress.selector);
        onchainidSetup.idFactory.setTrustedVerifier(address(0), true);
    }

    // ============ ERC-7786 — cross-chain wallet linking ============

    /// @dev Deploy a mock gateway and trust it for the origin chain used by
    ///      {_nonEvmEnvelope} (chainType 0x0001, chainReference 0x01).
    function _deployTrustedGateway() internal returns (MockERC7786Gateway) {
        MockERC7786Gateway gateway = new MockERC7786Gateway();
        vm.prank(deployer);
        onchainidSetup.idFactory.setTrustedGateway(address(gateway), bytes2(0x0001), hex"01", true);
        return gateway;
    }

    /// @dev An eip-155 chain id as the ERC-7930 chain reference the library emits.
    function _chainRef(uint256 chainId) internal pure returns (bytes memory chainReference) {
        (, chainReference,) = InteroperableAddress.parseV1(InteroperableAddress.formatEvmV1(chainId));
    }

    /// @dev Same, but trusted for the origin the test actually delivers from. Gateway trust is
    ///      scoped per origin chain (N-03), so a test whose envelope is not the Solana one above
    ///      has to name its own.
    function _deployTrustedGatewayFor(bytes2 chainType, bytes memory chainReference)
        internal
        returns (MockERC7786Gateway)
    {
        MockERC7786Gateway gateway = new MockERC7786Gateway();
        vm.prank(deployer);
        onchainidSetup.idFactory.setTrustedGateway(address(gateway), chainType, chainReference, true);
        return gateway;
    }

    /// @dev Build the ERC-7786 payload the factory expects: (walletEnvelope, identity,
    ///      expiry). The wallet envelope here is a non-EVM one — that's the whole point
    ///      of the cross-chain path.
    function _crossChainPayload(bytes memory walletEnv, address identity, uint256 expiry)
        internal
        pure
        returns (bytes memory)
    {
        return abi.encode(walletEnv, identity, expiry);
    }

    /// @notice Happy path: a non-EVM wallet authorizes a link on its native chain;
    ///         a trusted ERC-7786 gateway delivers the proposal; the named identity
    ///         confirms; the wallet is linked. Both halves of proof are present.
    function test_crossChain_happyPath() public {
        MockERC7786Gateway gateway = _deployTrustedGateway();
        bytes memory solanaEnv = _nonEvmEnvelope(makeAddr("solanaSignerHappy"));
        uint256 expiry = block.timestamp + 1 hours;

        bytes memory payload = _crossChainPayload(solanaEnv, address(aliceIdentity), expiry);
        vm.expectEmit(address(onchainidSetup.idFactory));
        emit IIdentityFactory.PendingCrossChainLinkProposed(
            solanaEnv, address(aliceIdentity), expiry, address(gateway), bytes32(uint256(1))
        );
        gateway.deliver(address(onchainidSetup.idFactory), bytes32(uint256(1)), solanaEnv, payload);

        // Proposal staged but link not yet active.
        (address pendingId, uint256 pendingExp) = onchainidSetup.idFactory.getPendingCrossChainLink(solanaEnv);
        assertEq(pendingId, address(aliceIdentity));
        assertEq(pendingExp, expiry);
        assertEq(onchainidSetup.idFactory.getIdentity(solanaEnv), address(0), "not active before confirm");

        // Identity confirms — wallet is now actively linked.
        vm.expectEmit(address(onchainidSetup.idFactory));
        emit IIdentityFactory.CrossChainLinkConfirmed(solanaEnv, address(aliceIdentity));
        vm.prank(address(aliceIdentity));
        onchainidSetup.idFactory.settlePendingCrossChainLink(solanaEnv, true);

        assertEq(onchainidSetup.idFactory.getIdentity(solanaEnv), address(aliceIdentity));
        // Pending entry cleared.
        (address postId, uint256 postExp) = onchainidSetup.idFactory.getPendingCrossChainLink(solanaEnv);
        assertEq(postId, address(0));
        assertEq(postExp, 0);
    }

    /// @notice An untrusted gateway cannot deliver inbound messages. The OZ base
    ///         contract reverts before our _processMessage ever runs.
    function test_crossChain_untrustedGatewayRejected() public {
        MockERC7786Gateway rogue = new MockERC7786Gateway();
        bytes memory solanaEnv = _nonEvmEnvelope(makeAddr("solanaSignerRogue"));
        uint256 expiry = block.timestamp + 1 hours;
        bytes memory payload = _crossChainPayload(solanaEnv, address(aliceIdentity), expiry);

        vm.expectRevert(); // OZ ERC7786RecipientUnauthorizedGateway
        rogue.deliver(address(onchainidSetup.idFactory), bytes32(uint256(2)), solanaEnv, payload);
    }

    /// @notice Gateway trust is scoped per origin chain. A trusted gateway cannot
    ///         deliver a sender from another origin, whether the chainType or the
    ///         chainReference differs.
    function test_crossChain_gatewayTrustIsPerOrigin() public {
        MockERC7786Gateway gateway = _deployTrustedGateway();
        bytes32 signer32 = bytes32(uint256(uint160(makeAddr("foreignOriginSigner"))));
        uint256 expiry = block.timestamp + 1 hours;

        assertTrue(onchainidSetup.idFactory.isTrustedGateway(address(gateway), bytes2(0x0001), hex"01"));
        assertFalse(onchainidSetup.idFactory.isTrustedGateway(address(gateway), bytes2(0x0002), hex"01"));

        // Same trusted gateway, sender from an origin it was never trusted for.
        bytes memory otherChainType = InteroperableAddress.formatV1(bytes2(0x0002), hex"01", abi.encodePacked(signer32));
        bytes memory payload = _crossChainPayload(otherChainType, address(aliceIdentity), expiry);
        vm.expectRevert(); // OZ ERC7786RecipientUnauthorizedGateway
        gateway.deliver(address(onchainidSetup.idFactory), bytes32(uint256(20)), otherChainType, payload);

        // Same chainType, different chainReference is a different origin too.
        bytes memory otherChainReference =
            InteroperableAddress.formatV1(bytes2(0x0001), hex"02", abi.encodePacked(signer32));
        payload = _crossChainPayload(otherChainReference, address(aliceIdentity), expiry);
        vm.expectRevert(); // OZ ERC7786RecipientUnauthorizedGateway
        gateway.deliver(address(onchainidSetup.idFactory), bytes32(uint256(21)), otherChainReference, payload);
    }

    /// @notice An expired proposal is rejected at delivery time. Saves the identity
    ///         owner from confirming a stale link, and stops dead proposals from
    ///         accumulating in storage.
    function test_crossChain_expiredProposalRejected() public {
        MockERC7786Gateway gateway = _deployTrustedGateway();
        bytes memory solanaEnv = _nonEvmEnvelope(makeAddr("solanaSignerStale"));
        uint256 expiredAt = block.timestamp - 1;
        bytes memory payload = _crossChainPayload(solanaEnv, address(aliceIdentity), expiredAt);

        vm.expectRevert(abi.encodeWithSelector(Errors.PendingCrossChainLinkExpired.selector, expiredAt));
        gateway.deliver(address(onchainidSetup.idFactory), bytes32(uint256(3)), solanaEnv, payload);
    }

    /// @notice A proposal delivered with ether attached is refused. The factory has no use for
    ///         the ether and no function that sends it back out, so it would be locked.
    function test_crossChain_RevertWhen_TheGatewayAttachesEther() public {
        MockERC7786Gateway gateway = _deployTrustedGateway();
        bytes memory solanaEnv = _nonEvmEnvelope(makeAddr("solanaSignerWithValue"));
        bytes memory payload = _crossChainPayload(solanaEnv, address(aliceIdentity), block.timestamp + 1 hours);
        uint256 attachedValue = 1 ether;
        vm.deal(address(this), attachedValue);

        vm.expectRevert(abi.encodeWithSelector(Errors.CrossChainMessageWithValue.selector, attachedValue));
        gateway.deliver{ value: attachedValue }(
            address(onchainidSetup.idFactory), bytes32(uint256(30)), solanaEnv, payload
        );
    }

    /// @notice Only the identity named in the proposal can finalize it. A different
    ///         identity calling settlePendingCrossChainLink is rejected — that's the
    ///         identity-ownership half of the proof.
    function test_crossChain_wrongIdentityConfirmRejected() public {
        MockERC7786Gateway gateway = _deployTrustedGateway();
        bytes memory solanaEnv = _nonEvmEnvelope(makeAddr("solanaSignerWrongConfirm"));
        uint256 expiry = block.timestamp + 1 hours;
        bytes memory payload = _crossChainPayload(solanaEnv, address(aliceIdentity), expiry);
        gateway.deliver(address(onchainidSetup.idFactory), bytes32(uint256(4)), solanaEnv, payload);

        // Bob's identity tries to confirm a proposal that named Alice's identity.
        vm.prank(address(bobIdentity));
        vm.expectRevert(
            abi.encodeWithSelector(
                Errors.PendingCrossChainLinkIdentityMismatch.selector,
                solanaEnv,
                address(bobIdentity),
                address(aliceIdentity)
            )
        );
        onchainidSetup.idFactory.settlePendingCrossChainLink(solanaEnv, true);
    }

    /// @notice Once the wallet is linked (or revoked), a fresh inbound proposal for
    ///         the same wallet is blocked at delivery. Sticky binding holds across
    ///         both the EVM and cross-chain paths.
    function test_crossChain_replayBlockedAfterLink() public {
        MockERC7786Gateway gateway = _deployTrustedGateway();
        bytes memory solanaEnv = _nonEvmEnvelope(makeAddr("solanaSignerReplay"));
        uint256 expiry = block.timestamp + 1 hours;
        bytes memory payload = _crossChainPayload(solanaEnv, address(aliceIdentity), expiry);

        gateway.deliver(address(onchainidSetup.idFactory), bytes32(uint256(5)), solanaEnv, payload);
        vm.prank(address(aliceIdentity));
        onchainidSetup.idFactory.settlePendingCrossChainLink(solanaEnv, true);

        // A second proposal for the same wallet (different receiveId) is now blocked
        // because the wallet entry status is Active, not None.
        vm.expectRevert(abi.encodeWithSelector(Errors.WalletAlreadyHasEntry.selector, solanaEnv));
        gateway.deliver(address(onchainidSetup.idFactory), bytes32(uint256(6)), solanaEnv, payload);
    }

    /// @notice The bridge `sender` must be the wallet envelope itself; a payload that
    ///         names wallet `V` but was originated by some other source-chain address
    ///         is rejected. This blocks the takeover where an attacker on the source
    ///         chain stages a proposal binding a victim's wallet to the attacker's
    ///         identity without the victim ever signing.
    function test_crossChain_senderMustEqualWallet() public {
        MockERC7786Gateway gateway = _deployTrustedGateway();
        bytes memory victimEnv = _nonEvmEnvelope(makeAddr("victimWallet"));
        bytes memory attackerEnv = _nonEvmEnvelope(makeAddr("attackerSourceContract"));
        uint256 expiry = block.timestamp + 1 hours;

        // Payload names the victim wallet, but the bridge sender is the attacker.
        bytes memory payload = _crossChainPayload(victimEnv, address(aliceIdentity), expiry);

        vm.expectRevert(abi.encodeWithSelector(Errors.CrossChainSenderWalletMismatch.selector, attackerEnv, victimEnv));
        gateway.deliver(address(onchainidSetup.idFactory), bytes32(uint256(7)), attackerEnv, payload);
    }

    /// @notice An inbound proposal that names an identity this factory never deployed
    ///         is rejected. Prevents a compromised gateway from staging proposals
    ///         against arbitrary contracts that happen to satisfy the confirm caller
    ///         check by other means.
    function test_crossChain_processMessageRejectsNonFactoryIdentity() public {
        MockERC7786Gateway gateway = _deployTrustedGateway();
        bytes memory solanaEnv = _nonEvmEnvelope(makeAddr("solanaSignerOrphan"));
        address stranger = makeAddr("nonFactoryIdentity");
        uint256 expiry = block.timestamp + 1 hours;
        bytes memory payload = _crossChainPayload(solanaEnv, stranger, expiry);

        vm.expectRevert(abi.encodeWithSelector(Errors.NotFactoryIdentity.selector, stranger));
        gateway.deliver(address(onchainidSetup.idFactory), bytes32(uint256(8)), solanaEnv, payload);
    }

    /// @notice A padded variant delivered over the cross-chain path resolves to
    ///         the same registry entry as the canonical envelope, so a linked
    ///         wallet cannot be re-proposed under a different encoding.
    function test_crossChain_paddedEnvelopeResolvesToCanonicalWallet() public {
        MockERC7786Gateway gateway = _deployTrustedGateway();
        bytes memory solanaEnv = _nonEvmEnvelope(makeAddr("solanaSignerPadded"));
        uint256 expiry = block.timestamp + 1 hours;
        bytes memory payload = _crossChainPayload(solanaEnv, address(aliceIdentity), expiry);

        gateway.deliver(address(onchainidSetup.idFactory), bytes32(uint256(10)), solanaEnv, payload);
        vm.prank(address(aliceIdentity));
        onchainidSetup.idFactory.settlePendingCrossChainLink(solanaEnv, true);

        // The sender must equal the envelope, so both carry the padding; the
        // canonical wallet key is what blocks the second proposal.
        bytes memory paddedEnv = bytes.concat(solanaEnv, hex"0000");
        bytes memory paddedPayload = _crossChainPayload(paddedEnv, address(bobIdentity), expiry);

        vm.expectRevert(abi.encodeWithSelector(Errors.WalletAlreadyHasEntry.selector, paddedEnv));
        gateway.deliver(address(onchainidSetup.idFactory), bytes32(uint256(11)), paddedEnv, paddedPayload);

        assertEq(onchainidSetup.idFactory.getIdentity(paddedEnv), address(aliceIdentity));
    }

    /// @notice A proposal delivered while fresh but confirmed after its expiry is
    ///         rejected. Distinct from the deliver-time expiry check — this covers
    ///         the identity sitting on a pending proposal too long.
    function test_crossChain_confirmAfterExpiryRejected() public {
        MockERC7786Gateway gateway = _deployTrustedGateway();
        bytes memory solanaEnv = _nonEvmEnvelope(makeAddr("solanaSignerLate"));
        uint256 expiry = block.timestamp + 1 hours;
        bytes memory payload = _crossChainPayload(solanaEnv, address(aliceIdentity), expiry);
        gateway.deliver(address(onchainidSetup.idFactory), bytes32(uint256(9)), solanaEnv, payload);

        // Skip past the proposal's expiry; the confirm-side check must trip.
        vm.warp(expiry + 1);

        vm.prank(address(aliceIdentity));
        vm.expectRevert(abi.encodeWithSelector(Errors.PendingCrossChainLinkExpired.selector, expiry));
        onchainidSetup.idFactory.settlePendingCrossChainLink(solanaEnv, true);
    }

    /// @notice A contract-bound (ASSET) identity cannot gain extra wallets through
    ///         the cross-chain path; confirm hits the same rule as linkAccount (M-08).
    function test_crossChain_confirmRejectsAssetIdentity() public {
        MockERC7786Gateway gateway = _deployTrustedGateway();
        address assetIdentity = onchainidSetup.idFactory
            .getIdentity(InteroperableAddress.formatEvmV1(block.chainid, Constants.TOKEN_ADDRESS));
        bytes memory solanaEnv = _nonEvmEnvelope(makeAddr("solanaSignerAsset"));
        uint256 expiry = block.timestamp + 1 hours;
        gateway.deliver(
            address(onchainidSetup.idFactory),
            bytes32(uint256(20)),
            solanaEnv,
            _crossChainPayload(solanaEnv, assetIdentity, expiry)
        );

        vm.prank(assetIdentity);
        vm.expectRevert(abi.encodeWithSelector(Errors.CannotLinkToAssetIdentity.selector, assetIdentity));
        onchainidSetup.idFactory.settlePendingCrossChainLink(solanaEnv, true);
    }

    /// @notice A byte string that is not a valid ERC-7930 envelope fails at delivery,
    ///         so it can never become an enumerable wallet record (M-08).
    function test_crossChain_malformedEnvelopeRejectedAtDelivery() public {
        MockERC7786Gateway gateway = _deployTrustedGatewayFor(bytes2(0x0000), _chainRef(block.chainid));
        bytes memory garbage = hex"deadbeef";
        bytes memory payload = _crossChainPayload(garbage, address(aliceIdentity), block.timestamp + 1 hours);

        // Gateway trust is keyed on the origin parsed out of `sender` (N-03), and a malformed
        // sender parses into no origin at all, so delivery stops at the gateway gate before the
        // envelope is ever read.
        vm.expectPartialRevert(ERC7786Recipient.ERC7786RecipientUnauthorizedGateway.selector);
        gateway.deliver(address(onchainidSetup.idFactory), bytes32(uint256(21)), garbage, payload);
    }

    /// @notice A proposal naming a wallet on this chain is rejected at delivery:
    ///         local wallets must sign through linkAccount (M-08).
    function test_crossChain_localEvmWalletRejectedAtDelivery() public {
        MockERC7786Gateway gateway = _deployTrustedGatewayFor(bytes2(0x0000), _chainRef(block.chainid));
        bytes memory davidAcc = InteroperableAddress.formatEvmV1(block.chainid, david);
        bytes memory payload = _crossChainPayload(davidAcc, address(aliceIdentity), block.timestamp + 1 hours);

        vm.expectRevert(abi.encodeWithSelector(Errors.CrossChainLinkForLocalWallet.selector, davidAcc));
        gateway.deliver(address(onchainidSetup.idFactory), bytes32(uint256(22)), davidAcc, payload);
    }

    /// @notice An EVM wallet on another chain still stages; only this chain is blocked.
    function test_crossChain_foreignEvmWalletStillStages() public {
        MockERC7786Gateway gateway = _deployTrustedGatewayFor(bytes2(0x0000), _chainRef(block.chainid + 1));
        bytes memory foreignAcc = InteroperableAddress.formatEvmV1(block.chainid + 1, david);
        bytes memory payload = _crossChainPayload(foreignAcc, address(aliceIdentity), block.timestamp + 1 hours);
        gateway.deliver(address(onchainidSetup.idFactory), bytes32(uint256(23)), foreignAcc, payload);

        (address pendingId,) = onchainidSetup.idFactory.getPendingCrossChainLink(foreignAcc);
        assertEq(pendingId, address(aliceIdentity));
    }

    /// @notice An identity's address on another chain cannot be linked to a different identity.
    ///         CREATE3 gives the identity the same address there, and an ACTION key on it could
    ///         make it send a proposal that names an identity the attacker controls. The proposal
    ///         is refused at delivery, so nothing is staged for a link that can never settle.
    function test_crossChain_RevertWhen_TheWalletIsAnotherIdentityOnAnotherChain() public {
        uint256 otherChainId = block.chainid + 1;
        MockERC7786Gateway gateway = _deployTrustedGatewayFor(bytes2(0x0000), _chainRef(otherChainId));
        bytes memory aliceIdentityOnOtherChain = InteroperableAddress.formatEvmV1(otherChainId, address(aliceIdentity));
        bytes memory payload =
            _crossChainPayload(aliceIdentityOnOtherChain, address(bobIdentity), block.timestamp + 1 hours);

        vm.expectRevert(abi.encodeWithSelector(Errors.CannotLinkFactoryIdentity.selector, address(aliceIdentity)));
        gateway.deliver(address(onchainidSetup.idFactory), bytes32(uint256(24)), aliceIdentityOnOtherChain, payload);
    }

    /// @notice An identity can link its own address on another chain to itself, so it can be an
    ///         eligible holder there. Settling still needs the identity's MANAGEMENT.
    function test_crossChain_identityLinksItsOwnAddressOnAnotherChain() public {
        uint256 otherChainId = block.chainid + 1;
        MockERC7786Gateway gateway = _deployTrustedGatewayFor(bytes2(0x0000), _chainRef(otherChainId));
        bytes memory aliceIdentityOnOtherChain = InteroperableAddress.formatEvmV1(otherChainId, address(aliceIdentity));
        bytes memory payload =
            _crossChainPayload(aliceIdentityOnOtherChain, address(aliceIdentity), block.timestamp + 1 hours);
        gateway.deliver(address(onchainidSetup.idFactory), bytes32(uint256(25)), aliceIdentityOnOtherChain, payload);

        vm.prank(address(aliceIdentity));
        onchainidSetup.idFactory.settlePendingCrossChainLink(aliceIdentityOnOtherChain, true);

        assertEq(onchainidSetup.idFactory.getIdentity(aliceIdentityOnOtherChain), address(aliceIdentity));
    }

    /// @notice {isGateway} turns true once the gateway is trusted and stays true after it is untrusted.
    function test_isGateway_staysTrueAfterTheGatewayIsUntrusted() public {
        address gateway = makeAddr("formerGateway");
        bytes memory chainReference = _chainRef(block.chainid + 1);
        assertFalse(onchainidSetup.idFactory.isGateway(gateway), "never trusted");

        vm.prank(deployer);
        onchainidSetup.idFactory.setTrustedGateway(gateway, bytes2(0x0000), chainReference, true);
        assertTrue(onchainidSetup.idFactory.isGateway(gateway), "trusted");

        vm.prank(deployer);
        onchainidSetup.idFactory.setTrustedGateway(gateway, bytes2(0x0000), chainReference, false);
        assertTrue(onchainidSetup.idFactory.isGateway(gateway), "untrusted, still a gateway");
    }

    /// @notice An outbound gateway is management-grade for identities, without opening
    ///         {receiveMessage} for any origin.
    function test_setOutboundGateway_makesTheGatewayManagementGradeWithoutTrustingIt() public {
        address sendSideGateway = makeAddr("sendSideGateway");
        bytes memory chainReference = _chainRef(block.chainid + 1);

        vm.expectEmit(address(onchainidSetup.idFactory));
        emit IIdentityFactory.OutboundGatewaySet(sendSideGateway, true, deployer);
        vm.prank(deployer);
        onchainidSetup.idFactory.setOutboundGateway(sendSideGateway, true);

        assertTrue(onchainidSetup.idFactory.isGateway(sendSideGateway), "outbound gateway");
        assertFalse(
            onchainidSetup.idFactory.isTrustedGateway(sendSideGateway, bytes2(0x0000), chainReference),
            "not trusted for receiving"
        );

        vm.prank(deployer);
        onchainidSetup.idFactory.setOutboundGateway(sendSideGateway, false);
        assertFalse(onchainidSetup.idFactory.isGateway(sendSideGateway), "removed");
    }

    function test_setOutboundGateway_RevertWhen_TheCallerIsNotTheAdmin() public {
        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IAccessManaged.AccessManagedUnauthorized.selector, alice));
        onchainidSetup.idFactory.setOutboundGateway(makeAddr("sendSideGateway"), true);
    }

    function test_setOutboundGateway_RevertWhen_TheGatewayIsZero() public {
        vm.prank(deployer);
        vm.expectRevert(Errors.ZeroAddress.selector);
        onchainidSetup.idFactory.setOutboundGateway(address(0), true);
    }

    /// @notice Invariant behind the single-binding link rule: every single-binding
    ///         identity leaves the factory with its one account already linked, so the
    ///         empty-set allowance in _linkAccount is spent by the deploy auto-link and
    ///         no fresh link remains for anyone else.
    function test_singleBinding_oneAccountLinkedAtDeploy() public {
        // The setUp asset identity already holds its token account.
        bytes memory tokenAcc = InteroperableAddress.formatEvmV1(block.chainid, Constants.TOKEN_ADDRESS);
        address assetIdentity = onchainidSetup.idFactory.getIdentity(tokenAcc);
        assertEq(onchainidSetup.idFactory.getAccountsCount(assetIdentity), 1, "asset holds its account");

        // Same for a fresh SMART_CONTRACT identity.
        address sc = makeAddr("scInvariant");
        vm.prank(deployer);
        address scIdentity = onchainidSetup.idFactory
            .createIdentityFor(sc, IdentityTypes.SMART_CONTRACT, "scInvariant", _makeSingleMgmtKeys(david));
        assertEq(onchainidSetup.idFactory.getAccountsCount(scIdentity), 1, "sc holds its account");

        // The one-shot is consumed: even a properly signed link is rejected.
        bytes memory davidAcc = InteroperableAddress.formatEvmV1(block.chainid, david);
        uint256 expiry = block.timestamp + 1 hours;
        uint256 nonce = onchainidSetup.idFactory.nonceForAccount(davidAcc);
        bytes memory sig = _signLink(davidPk, davidAcc, scIdentity, nonce, expiry);

        vm.prank(scIdentity);
        vm.expectRevert(abi.encodeWithSelector(Errors.CannotLinkToAssetIdentity.selector, scIdentity));
        onchainidSetup.idFactory.linkAccount(davidAcc, sig, nonce, expiry);
    }

    /// @notice Reading a pending link for a wallet that was never proposed returns the
    ///         zero record. Locks in the read shape for off-chain indexers.
    function test_getPendingCrossChainLink_unknownWalletReturnsZero() public {
        bytes memory unknownEnv = _nonEvmEnvelope(makeAddr("neverProposed"));
        (address id, uint256 exp) = onchainidSetup.idFactory.getPendingCrossChainLink(unknownEnv);
        assertEq(id, address(0));
        assertEq(exp, 0);
    }

    /// @notice The named identity can decline a proposal it does not want. The entry is
    ///         deleted, no binding is created, and the wallet stays free to be proposed
    ///         again later.
    function test_crossChain_settlePendingRejectClearsProposal() public {
        MockERC7786Gateway gateway = _deployTrustedGateway();
        bytes memory solanaEnv = _nonEvmEnvelope(makeAddr("solanaSignerDeclined"));
        uint256 expiry = block.timestamp + 1 hours;
        bytes memory payload = _crossChainPayload(solanaEnv, address(aliceIdentity), expiry);
        gateway.deliver(address(onchainidSetup.idFactory), bytes32(uint256(10)), solanaEnv, payload);

        vm.expectEmit(true, true, true, true);
        emit IIdentityFactory.CrossChainLinkRejected(solanaEnv, address(aliceIdentity), expiry);
        vm.prank(address(aliceIdentity));
        onchainidSetup.idFactory.settlePendingCrossChainLink(solanaEnv, false);

        (address id, uint256 exp) = onchainidSetup.idFactory.getPendingCrossChainLink(solanaEnv);
        assertEq(id, address(0));
        assertEq(exp, 0);
        assertEq(onchainidSetup.idFactory.getIdentity(solanaEnv), address(0), "decline creates no binding");

        // Entry status is still None, so a fresh proposal for the same wallet is accepted.
        gateway.deliver(
            address(onchainidSetup.idFactory),
            bytes32(uint256(11)),
            solanaEnv,
            _crossChainPayload(solanaEnv, address(aliceIdentity), block.timestamp + 1 hours)
        );
        (address reId,) = onchainidSetup.idFactory.getPendingCrossChainLink(solanaEnv);
        assertEq(reId, address(aliceIdentity), "wallet can be proposed again after a decline");
    }

    /// @notice Declining works after expiry too. That's the whole point: accepting is
    ///         barred once lapsed, so without this an abandoned proposal would have no
    ///         way out of storage.
    function test_crossChain_settlePendingRejectWorksAfterExpiry() public {
        MockERC7786Gateway gateway = _deployTrustedGateway();
        bytes memory solanaEnv = _nonEvmEnvelope(makeAddr("solanaSignerAbandoned"));
        uint256 expiry = block.timestamp + 1 hours;
        bytes memory payload = _crossChainPayload(solanaEnv, address(aliceIdentity), expiry);
        gateway.deliver(address(onchainidSetup.idFactory), bytes32(uint256(12)), solanaEnv, payload);

        vm.warp(expiry + 1);

        // Accepting is barred once expired...
        vm.prank(address(aliceIdentity));
        vm.expectRevert(abi.encodeWithSelector(Errors.PendingCrossChainLinkExpired.selector, expiry));
        onchainidSetup.idFactory.settlePendingCrossChainLink(solanaEnv, true);

        // ...but declining still clears the slot.
        vm.prank(address(aliceIdentity));
        onchainidSetup.idFactory.settlePendingCrossChainLink(solanaEnv, false);

        (address id, uint256 exp) = onchainidSetup.idFactory.getPendingCrossChainLink(solanaEnv);
        assertEq(id, address(0));
        assertEq(exp, 0);
    }

    /// @notice Declining is caller-gated the same way accepting is. A stranger cannot
    ///         wipe a proposal out from under the identity that is about to accept it.
    function test_crossChain_settlePendingRejectRejectsWrongCaller() public {
        MockERC7786Gateway gateway = _deployTrustedGateway();
        bytes memory solanaEnv = _nonEvmEnvelope(makeAddr("solanaSignerGriefTarget"));
        uint256 expiry = block.timestamp + 1 hours;
        bytes memory payload = _crossChainPayload(solanaEnv, address(aliceIdentity), expiry);
        gateway.deliver(address(onchainidSetup.idFactory), bytes32(uint256(13)), solanaEnv, payload);

        vm.prank(address(bobIdentity));
        vm.expectRevert(
            abi.encodeWithSelector(
                Errors.PendingCrossChainLinkIdentityMismatch.selector,
                solanaEnv,
                address(bobIdentity),
                address(aliceIdentity)
            )
        );
        onchainidSetup.idFactory.settlePendingCrossChainLink(solanaEnv, false);

        // Proposal survived and Alice can still accept it.
        vm.prank(address(aliceIdentity));
        onchainidSetup.idFactory.settlePendingCrossChainLink(solanaEnv, true);
        assertEq(onchainidSetup.idFactory.getIdentity(solanaEnv), address(aliceIdentity));
    }

    // ============ createIdentityFor with new identity types ============

    function test_createIdentity_smartContractType_shouldSetType() public {
        // SMART_CONTRACT is single-binding: the sole-management check is skipped.
        vm.prank(deployer);
        address identityAddr = onchainidSetup.idFactory
            .createIdentityFor(david, IdentityTypes.SMART_CONTRACT, "saltSmartContract", _makeSingleMgmtKeys(david));
        Identity identity = Identity(payable(identityAddr));
        assertEq(identity.getIdentityType(), IdentityTypes.SMART_CONTRACT);
    }

    function test_createIdentity_publicAuthorityType_shouldSetType() public {
        // PUBLIC_AUTHORITY is a normal signer type: david must end up its sole manager.
        Structs.KeyParam[] memory keys = _makeSingleMgmtKeys(david);
        vm.prank(deployer);
        address identityAddr =
            onchainidSetup.idFactory.createIdentityFor(david, IdentityTypes.PUBLIC_AUTHORITY, "saltPublicAuth", keys);
        Identity identity = Identity(payable(identityAddr));
        assertEq(identity.getIdentityType(), IdentityTypes.PUBLIC_AUTHORITY);
    }

    // ============ createIdentityFor with module installation ============

    function test_createIdentity_withModules_shouldInstallValidator() public {
        // Modules come from the type's registered bundle, so the validator is installed
        // without the caller passing anything.
        Structs.KeyParam[] memory keys = _makeSingleMgmtKeys(david);
        vm.prank(deployer);
        address identityAddr =
            onchainidSetup.idFactory.createIdentityFor(david, IdentityTypes.INDIVIDUAL, "saltWithModules", keys);

        Identity identity = Identity(payable(identityAddr));
        assertTrue(identity.isModuleInstalled(1, address(onchainidSetup.signatureValidator), ""));
    }

    // ============ Factory's own bootstrap key removed ============

    function test_createIdentity_factoryKeyRemoved() public {
        Structs.KeyParam[] memory keys = _makeSingleMgmtKeys(david);
        vm.prank(deployer);
        address identityAddr =
            onchainidSetup.idFactory.createIdentityFor(david, IdentityTypes.INDIVIDUAL, "saltFactoryKey", keys);
        Identity identity = Identity(payable(identityAddr));
        assertFalse(
            IERC734(address(identity))
                .keyHasPurpose(
                    ClaimSignerHelper.addressToKey(address(onchainidSetup.idFactory)), KeyPurposes.MANAGEMENT
                )
        );
    }

    // ============ CREATE3 failure ============

    function test_createIdentity_revertWhenCreate2Fails() public {
        AccessManager am = new AccessManager(deployer);
        IdentityFactory badFactory = IdentityHelper.deployIdentityFactory(address(am));
        RevertingIdentity revertingImpl =
            new RevertingIdentity(address(badFactory), address(onchainidSetup.signatureValidator));
        vm.prank(deployer);
        badFactory.initializeBeacon(address(revertingImpl));

        // deployer is AM admin — bypasses the `restricted` gate on createIdentityFor. INDIVIDUAL
        // is unregistered on this fresh factory, so it reverts at _checkTypeRole (category 1)
        // before the signature check; an empty sig is fine and the generic expectRevert holds.
        vm.prank(deployer);
        vm.expectRevert();
        badFactory.createIdentityFor(david, IdentityTypes.INDIVIDUAL, "salt1", _makeSingleMgmtKeys(david));
    }

    // ============ createIdentity (self-deploy) ============

    function test_createIdentity_selfDeployByEoa() public {
        address eoa = makeAddr("selfDeployEoa");
        vm.prank(eoa);
        address identityAddr = onchainidSetup.idFactory
        .createIdentity(IdentityTypes.INDIVIDUAL, "selfDeploySalt", _makeSingleMgmtKeys(eoa));
        assertTrue(identityAddr != address(0));
        assertEq(
            onchainidSetup.idFactory.getIdentity(InteroperableAddress.formatEvmV1(block.chainid, eoa)),
            identityAddr,
            "self-deployer auto-linked"
        );
    }

    /// @notice A front-runner who replays a pending self-deploy is not the wallet those
    ///         keys belong to, so the replay is rejected: the attacker would not be the
    ///         sole manager of the identity its wallet gets bound to. The victim's own
    ///         transaction still goes through and binds the victim's wallet.
    function test_createIdentity_frontRunnerCannotTakeVictimAddress() public {
        address victim = makeAddr("frontRunVictim");
        address attacker = makeAddr("frontRunAttacker");

        // The victim's pending call is public: type, salt and keys are all in the mempool.
        Structs.KeyParam[] memory keys = _makeSingleMgmtKeys(victim);

        vm.prank(attacker);
        vm.expectRevert(abi.encodeWithSelector(Errors.AccountNotSoleManagementKey.selector, attacker));
        onchainidSetup.idFactory.createIdentity(IdentityTypes.INDIVIDUAL, "frontRun", keys);

        vm.prank(victim);
        address victimIdentity = onchainidSetup.idFactory.createIdentity(IdentityTypes.INDIVIDUAL, "frontRun", keys);

        assertEq(
            onchainidSetup.idFactory.getIdentity(InteroperableAddress.formatEvmV1(block.chainid, victim)),
            victimIdentity,
            "victim keeps its own identity"
        );
        assertEq(
            onchainidSetup.idFactory.getIdentity(InteroperableAddress.formatEvmV1(block.chainid, attacker)),
            address(0),
            "attacker's wallet stays unbound"
        );
    }

    /// @notice The self-deployer cannot hand MANAGEMENT to another wallet at deploy. Its own
    ///         wallet is auto-linked and the binding is sticky, so an identity managed by
    ///         someone else would leave that wallet stuck.
    function test_createIdentity_revertsWhenCallerIsNotSoleManager() public {
        address wallet = makeAddr("selfDeployWallet");
        address other = makeAddr("otherManager");

        // Only the other wallet holds MANAGEMENT.
        vm.prank(wallet);
        vm.expectRevert(abi.encodeWithSelector(Errors.AccountNotSoleManagementKey.selector, wallet));
        onchainidSetup.idFactory.createIdentity(IdentityTypes.INDIVIDUAL, "foreignManager", _makeSingleMgmtKeys(other));

        // Both hold MANAGEMENT: still not sole.
        Structs.KeyParam[] memory keys = new Structs.KeyParam[](2);
        keys[0] = _makeECDSAKey(wallet, KeyPurposes.MANAGEMENT);
        keys[1] = _makeECDSAKey(other, KeyPurposes.MANAGEMENT);
        vm.prank(wallet);
        vm.expectRevert(abi.encodeWithSelector(Errors.AccountNotSoleManagementKey.selector, wallet));
        onchainidSetup.idFactory.createIdentity(IdentityTypes.INDIVIDUAL, "coManager", keys);
    }

    /// @notice Non-MANAGEMENT keys for other signers are still fine at self-deploy: the
    ///         caller stays the only manager and can remove them at any time.
    function test_createIdentity_allowsForeignNonManagementKeys() public {
        address wallet = makeAddr("selfDeployWallet");
        address device = makeAddr("secondDevice");

        Structs.KeyParam[] memory keys = new Structs.KeyParam[](2);
        keys[0] = _makeECDSAKey(wallet, KeyPurposes.MANAGEMENT);
        keys[1] = _makeECDSAKey(device, KeyPurposes.ACTION);
        vm.prank(wallet);
        address identityAddr = onchainidSetup.idFactory.createIdentity(IdentityTypes.INDIVIDUAL, "withDevice", keys);

        IERC734 registry = IERC734(identityAddr);
        assertTrue(registry.keyHasPurpose(keccak256(abi.encodePacked(wallet)), KeyPurposes.MANAGEMENT));
        assertTrue(registry.keyHasPurpose(keccak256(abi.encodePacked(device)), KeyPurposes.ACTION));
        assertFalse(registry.keyHasPurpose(keccak256(abi.encodePacked(device)), KeyPurposes.MANAGEMENT));
    }

    /// @notice A single-binding type skips the sole-manager check, as on createIdentityFor: its
    ///         identity represents a contract, which is managed by someone other than itself.
    function test_createIdentity_singleBindingTypeAllowsForeignManager() public {
        address wallet = makeAddr("selfDeployWallet");
        address manager = makeAddr("assetManager");

        // Gated role, self-deployable, single binding. Production never makes a single-binding
        // type self-deployable, so the case is set up here rather than taken from the helper.
        vm.prank(deployer);
        onchainidSetup.idFactory.setIdentityTypePolicy(IdentityTypes.ASSET, 1, true, true);

        vm.prank(wallet);
        address identityAddr = onchainidSetup.idFactory
            .createIdentity(IdentityTypes.ASSET, "foreignAssetManager", _makeSingleMgmtKeys(manager));

        assertEq(
            onchainidSetup.idFactory.getIdentity(InteroperableAddress.formatEvmV1(block.chainid, wallet)),
            identityAddr,
            "wallet is bound to the identity"
        );
        IERC734 registry = IERC734(identityAddr);
        assertTrue(registry.keyHasPurpose(keccak256(abi.encodePacked(manager)), KeyPurposes.MANAGEMENT));
        assertFalse(registry.keyHasPurpose(keccak256(abi.encodePacked(wallet)), KeyPurposes.MANAGEMENT));
    }

    // ============ IdentityInitialized event ============

    function test_createIdentity_emitsIdentityInitialized() public {
        address eoa = makeAddr("eventEoa");
        // Precompute the proxy address so we can scope vm.expectEmit to it.
        // Easier: emit-watch any address, then check after.
        vm.recordLogs();
        vm.prank(eoa);
        address identityAddr =
            onchainidSetup.idFactory.createIdentity(IdentityTypes.INDIVIDUAL, "evtSalt", _makeSingleMgmtKeys(eoa));

        Vm.Log[] memory logs = vm.getRecordedLogs();
        bytes32 expectedTopic0 = keccak256("IdentityInitialized(uint256)");
        bool found = false;
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter == identityAddr && logs[i].topics[0] == expectedTopic0) {
                assertEq(uint256(logs[i].topics[1]), IdentityTypes.INDIVIDUAL, "type topic should match");
                found = true;
                break;
            }
        }
        assertTrue(found, "IdentityInitialized event not emitted by the new identity");
    }

}

/// @dev Stands in for a registry deployed before the interface check: it has no `supportsInterface`.
contract RegistryWithoutERC165 { }
