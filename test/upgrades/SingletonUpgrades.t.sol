// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.27;

import { OnchainIDSetup } from "../helpers/OnchainIDSetup.sol";
import { IAccessManaged } from "@openzeppelin/contracts/access/manager/IAccessManaged.sol";
import { ERC1967Utils } from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import { Initializable } from "@openzeppelin/contracts/proxy/utils/Initializable.sol";
import { UUPSUpgradeable } from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import { InteroperableAddress } from "@openzeppelin/contracts/utils/draft-InteroperableAddress.sol";
import { IdentityFactory } from "contracts/factory/IdentityFactory.sol";
import { IERC734 } from "contracts/interface/IERC734.sol";
import { hashAddress } from "contracts/libraries/Hashing.sol";
import { IdentityTypes } from "contracts/libraries/IdentityTypes.sol";
import { KeyPurposes } from "contracts/libraries/KeyPurposes.sol";
import { KeyTypes } from "contracts/libraries/KeyTypes.sol";
import { ERC734Validator } from "contracts/modules/validators/ERC734Validator.sol";
import { ReputationRegistry } from "contracts/reputation/ReputationRegistry.sol";
import { Structs } from "contracts/storage/Structs.sol";

/// @notice The factory, the validator and the reputation registry sit behind ERC-1967 proxies.
///         These tests pin what an upgrade must keep: the addresses identities and wallets rely
///         on, the state, and the EIP-712 domain every wallet link signature is made against.
contract SingletonUpgradesTest is OnchainIDSetup {

    // ============ initialization ============

    function test_initialize_RevertWhen_CalledOnTheFactoryImplementation() public {
        IdentityFactory implementation = new IdentityFactory();

        vm.expectRevert(Initializable.InvalidInitialization.selector);
        implementation.initialize(address(onchainidSetup.accessManager));
    }

    function test_initialize_RevertWhen_CalledOnTheValidatorImplementation() public {
        ERC734Validator implementation = new ERC734Validator();

        vm.expectRevert(Initializable.InvalidInitialization.selector);
        implementation.initialize(
            address(onchainidSetup.accessManager),
            address(onchainidSetup.idFactory),
            address(onchainidSetup.reputationRegistry)
        );
    }

    function test_initialize_RevertWhen_CalledOnTheRegistryImplementation() public {
        ReputationRegistry implementation = new ReputationRegistry();

        vm.expectRevert(Initializable.InvalidInitialization.selector);
        implementation.initialize(address(onchainidSetup.accessManager), address(onchainidSetup.idFactory));
    }

    function test_initialize_RevertWhen_TheFactoryProxyIsInitializedTwice() public {
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        onchainidSetup.idFactory.initialize(alice);
    }

    function test_initialize_RevertWhen_TheValidatorProxyIsInitializedTwice() public {
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        onchainidSetup.signatureValidator.initialize(alice, alice, alice);
    }

    function test_initialize_RevertWhen_TheRegistryProxyIsInitializedTwice() public {
        vm.expectRevert(Initializable.InvalidInitialization.selector);
        onchainidSetup.reputationRegistry.initialize(alice, alice);
    }

    function test_initialize_TheValidatorStoresItsFactoryAndRegistry() public view {
        ERC734Validator validator = onchainidSetup.signatureValidator;
        assertEq(address(validator.factory()), address(onchainidSetup.idFactory));
        assertEq(address(validator.reputationRegistry()), address(onchainidSetup.reputationRegistry));
        assertEq(validator.authority(), address(onchainidSetup.accessManager));
    }

    // ============ authorization ============

    function test_upgradeToAndCall_RevertWhen_TheCallerHasNoRoleOnTheFactory() public {
        address newImplementation = address(new IdentityFactory());

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IAccessManaged.AccessManagedUnauthorized.selector, alice));
        onchainidSetup.idFactory.upgradeToAndCall(newImplementation, "");
    }

    function test_upgradeToAndCall_RevertWhen_TheCallerHasNoRoleOnTheRegistry() public {
        address newImplementation = address(new ReputationRegistry());

        vm.prank(alice);
        vm.expectRevert(abi.encodeWithSelector(IAccessManaged.AccessManagedUnauthorized.selector, alice));
        onchainidSetup.reputationRegistry.upgradeToAndCall(newImplementation, "");
    }

    /// @notice The claim entry points read their caller from the last 20 bytes of calldata. The
    ///         upgrade check must not: appending the admin's address must not pass for the admin.
    function test_upgradeToAndCall_RevertWhen_TheCallerAppendsTheAdminAddressToCalldata() public {
        address newImplementation = address(new ERC734Validator());
        bytes memory upgradeCall = abi.encodeCall(UUPSUpgradeable.upgradeToAndCall, (newImplementation, ""));
        bytes memory upgradeCallWithAdminTail = abi.encodePacked(upgradeCall, deployer);

        vm.prank(alice);
        (bool success, bytes memory revertData) =
            address(onchainidSetup.signatureValidator).call(upgradeCallWithAdminTail);

        assertFalse(success);
        assertEq(revertData, abi.encodeWithSelector(IAccessManaged.AccessManagedUnauthorized.selector, alice));
    }

    // ============ state across an upgrade ============

    function test_upgradeToAndCall_TheFactoryKeepsItsAddressesStateAndSigningDomain() public {
        IdentityFactory factory = onchainidSetup.idFactory;
        bytes memory aliceAccount = InteroperableAddress.formatEvmV1(block.chainid, alice);
        address beaconBefore = factory.beacon();
        uint256 nonceBefore = factory.nonceForAccount(aliceAccount);
        bytes32 domainBefore = _eip712DomainHash(factory);
        address newImplementation = address(new IdentityFactory());

        vm.prank(deployer);
        factory.upgradeToAndCall(newImplementation, "");

        assertEq(_implementationOf(address(factory)), newImplementation, "implementation swapped");
        assertEq(factory.beacon(), beaconBefore, "beacon address kept");
        assertEq(factory.getIdentity(aliceAccount), address(aliceIdentity), "wallet binding kept");
        assertEq(factory.identityTypeOf(address(aliceIdentity)), IdentityTypes.INDIVIDUAL, "type record kept");
        assertEq(factory.nonceForAccount(aliceAccount), nonceBefore, "link nonce kept");
        assertEq(_eip712DomainHash(factory), domainBefore, "signing domain kept");
        assertEq(factory.authority(), address(onchainidSetup.accessManager), "authority kept");
    }

    function test_upgradeToAndCall_TheFactoryStillDeploysIdentitiesAfterAnUpgrade() public {
        IdentityFactory factory = onchainidSetup.idFactory;
        address newImplementation = address(new IdentityFactory());
        vm.prank(deployer);
        factory.upgradeToAndCall(newImplementation, "");

        vm.prank(david);
        address davidIdentity =
            factory.createIdentity(IdentityTypes.INDIVIDUAL, "davidAfterUpgrade", _singleManagementKey(david));

        bytes memory davidAccount = InteroperableAddress.formatEvmV1(block.chainid, david);
        assertEq(factory.getIdentity(davidAccount), davidIdentity);
    }

    function test_upgradeToAndCall_TheValidatorKeepsEveryIdentityKey() public {
        ERC734Validator validator = onchainidSetup.signatureValidator;
        bytes32 aliceKeyHash = hashAddress(alice);
        address newImplementation = address(new ERC734Validator());

        vm.prank(deployer);
        validator.upgradeToAndCall(newImplementation, "");

        assertEq(_implementationOf(address(validator)), newImplementation, "implementation swapped");
        assertTrue(IERC734(address(aliceIdentity)).keyHasPurpose(aliceKeyHash, KeyPurposes.MANAGEMENT), "key kept");
        assertEq(address(validator.factory()), address(onchainidSetup.idFactory), "factory kept");
        assertEq(address(validator.reputationRegistry()), address(onchainidSetup.reputationRegistry), "registry kept");
    }

    function test_upgradeToAndCall_TheRegistryKeepsItsScoresAndFactory() public {
        ReputationRegistry registry = onchainidSetup.reputationRegistry;
        uint128 claimIssuerDefaultBefore = registry.defaultFor(IdentityTypes.CLAIM_ISSUER);
        uint128 thresholdBefore = registry.claimAddThreshold();
        address newImplementation = address(new ReputationRegistry());

        vm.prank(deployer);
        registry.upgradeToAndCall(newImplementation, "");

        assertEq(_implementationOf(address(registry)), newImplementation, "implementation swapped");
        assertEq(registry.defaultFor(IdentityTypes.CLAIM_ISSUER), claimIssuerDefaultBefore, "default kept");
        assertEq(registry.claimAddThreshold(), thresholdBefore, "threshold kept");
        assertEq(address(registry.factory()), address(onchainidSetup.idFactory), "factory kept");
    }

    // ============ helpers ============

    function _singleManagementKey(address wallet) internal pure returns (Structs.KeyParam[] memory keys) {
        keys = new Structs.KeyParam[](1);
        keys[0] = Structs.KeyParam({
            keyHash: keccak256(abi.encodePacked(wallet)),
            purpose: KeyPurposes.MANAGEMENT,
            keyType: KeyTypes.ECDSA,
            signerData: abi.encodePacked(wallet),
            clientData: ""
        });
    }

    function _implementationOf(address proxy) internal view returns (address) {
        return address(uint160(uint256(vm.load(proxy, ERC1967Utils.IMPLEMENTATION_SLOT))));
    }

    function _eip712DomainHash(IdentityFactory factory) internal view returns (bytes32) {
        (, string memory name, string memory version, uint256 chainId, address verifyingContract,,) =
            factory.eip712Domain();
        return keccak256(abi.encode(name, version, chainId, verifyingContract));
    }

}
