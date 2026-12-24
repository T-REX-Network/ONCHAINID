// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.27;

import { ClaimSignerHelper } from "../helpers/ClaimSignerHelper.sol";
import { OnchainIDSetup } from "../helpers/OnchainIDSetup.sol";
import { Constants } from "../utils/Constants.sol";
import { ERC1967Utils } from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Utils.sol";
import { UUPSUpgradeable } from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";
import { IClaimIssuer } from "contracts/interface/IClaimIssuer.sol";
import { IIdentity } from "contracts/interface/IIdentity.sol";
import { Errors } from "contracts/libraries/Errors.sol";
import { KeyPurposes } from "contracts/libraries/KeyPurposes.sol";
import { KeyTypes } from "contracts/libraries/KeyTypes.sol";
import { ERC734Validator } from "contracts/modules/validators/ERC734Validator.sol";
import { ReputationRegistry } from "contracts/reputation/ReputationRegistry.sol";
import { Structs } from "contracts/storage/Structs.sol";

/// @notice Coverage for `addClaimTo`. The target's claim-key policy must be evaluated against the
///         issuer identity (the `_issuer` the flow authenticated), never against the shared
///         ERC734Validator singleton that physically carries the call.
contract ClaimToTest is OnchainIDSetup {

    uint256 internal constant TOPIC = Constants.CLAIM_TOPIC_42;

    event ClaimAddedTo(
        address indexed identity, uint256 topic, bytes signature, Structs.ClaimData data, address caller
    );

    /// @dev Signs a claim about `subject` with the issuer's CLAIM_SIGNER over the issuer's domain.
    function _buildIssuerClaim(address subject)
        internal
        view
        returns (bytes memory signature, Structs.ClaimData memory data)
    {
        data = Structs.ClaimData({
            issuedAt: block.timestamp,
            validUntil: 0,
            metadataHash: ClaimSignerHelper.metadataHash(1, "uri"),
            payload: hex"1337"
        });
        signature = ClaimSignerHelper.signClaim(
            claimIssuerOwnerPk, claimIssuerOwner, address(claimIssuer), subject, TOPIC, data
        );
    }

    /// @dev Grants `purpose` for `grantee` on alice's identity, as alice.
    function _grantOnAlice(address grantee, uint256 purpose) internal {
        vm.prank(alice);
        aliceIdentity.addKeyWithData(
            ClaimSignerHelper.addressToKey(grantee), purpose, KeyTypes.ECDSA, abi.encodePacked(grantee), ""
        );
    }

    /// @notice The documented flow: the target grants CLAIM_SIGNER to the issuer identity, and the
    ///         issuer's manager pushes a claim through `addClaimTo`.
    function test_addClaimTo_writesClaim_whenTargetGrantsIssuerClaimSigner() public {
        _grantOnAlice(address(claimIssuer), KeyPurposes.CLAIM_SIGNER);
        (bytes memory signature, Structs.ClaimData memory data) = _buildIssuerClaim(address(aliceIdentity));

        vm.expectEmit(true, false, false, true);
        emit ClaimAddedTo(address(aliceIdentity), TOPIC, signature, data, claimIssuerOwner);
        vm.prank(claimIssuerOwner);
        IClaimIssuer(address(claimIssuer))
            .addClaimTo(TOPIC, 1, signature, data, "uri", IIdentity(address(aliceIdentity)));

        bytes32 claimId = ClaimSignerHelper.computeClaimId(address(claimIssuer), TOPIC);
        (uint256 topic,, address issuer,,,) = IIdentity(address(aliceIdentity)).getClaim(claimId);
        assertEq(topic, TOPIC);
        assertEq(issuer, address(claimIssuer));
    }

    /// @notice A CLAIM_ADDER grant for the issuer is also enough: `addClaim` accepts either
    ///         claim purpose for adds.
    function test_addClaimTo_writesClaim_whenTargetGrantsIssuerClaimAdder() public {
        _grantOnAlice(address(claimIssuer), KeyPurposes.CLAIM_ADDER);
        (bytes memory signature, Structs.ClaimData memory data) = _buildIssuerClaim(address(aliceIdentity));

        vm.prank(claimIssuerOwner);
        IClaimIssuer(address(claimIssuer))
            .addClaimTo(TOPIC, 1, signature, data, "uri", IIdentity(address(aliceIdentity)));

        bytes32 claimId = ClaimSignerHelper.computeClaimId(address(claimIssuer), TOPIC);
        (uint256 topic,,,,,) = IIdentity(address(aliceIdentity)).getClaim(claimId);
        assertEq(topic, TOPIC);
    }

    /// @notice A target that granted nothing still accepts the claim when the issuer passes the
    ///         trusted-issuer gate (factory CLAIM_ISSUER type + reputation threshold). No
    ///         per-target key grant is needed for a trusted issuer.
    function test_addClaimTo_writesClaim_whenIssuerIsTrusted_noGrantOnTarget() public {
        (bytes memory signature, Structs.ClaimData memory data) = _buildIssuerClaim(address(bobIdentity));

        vm.prank(claimIssuerOwner);
        IClaimIssuer(address(claimIssuer)).addClaimTo(TOPIC, 1, signature, data, "uri", IIdentity(address(bobIdentity)));

        bytes32 claimId = ClaimSignerHelper.computeClaimId(address(claimIssuer), TOPIC);
        (uint256 topic,, address issuer,,,) = IIdentity(address(bobIdentity)).getClaim(claimId);
        assertEq(topic, TOPIC);
        assertEq(issuer, address(claimIssuer));
    }

    /// @notice A target that granted nothing rejects an issuer that fails the trusted-issuer
    ///         gate: with the claim-add threshold above the issuer's score, the keyless path
    ///         is refused.
    function test_addClaimTo_reverts_whenTargetHasNoGrantAndIssuerNotTrusted() public {
        ReputationRegistry registry = onchainidSetup.reputationRegistry;
        address reputationManager = makeAddr("reputationManager");

        bytes4[] memory selectors = new bytes4[](1);
        selectors[0] = ReputationRegistry.setClaimAddThreshold.selector;
        vm.startPrank(deployer);
        onchainidSetup.accessManager.setTargetFunctionRole(address(registry), selectors, 1001);
        onchainidSetup.accessManager.grantRole(1001, reputationManager, 0);
        vm.stopPrank();
        uint128 score = registry.reputationOf(address(claimIssuer));
        uint128 threshold = score + 1;
        vm.prank(reputationManager);
        registry.setClaimAddThreshold(threshold);

        (bytes memory signature, Structs.ClaimData memory data) = _buildIssuerClaim(address(bobIdentity));

        vm.prank(claimIssuerOwner);
        vm.expectRevert(
            abi.encodeWithSelector(
                Errors.ReputationBelowClaimAddThreshold.selector, address(claimIssuer), score, threshold
            )
        );
        IClaimIssuer(address(claimIssuer)).addClaimTo(TOPIC, 1, signature, data, "uri", IIdentity(address(bobIdentity)));
    }

    /// @notice A registry that still reports a zero threshold (fresh, never configured) must
    ///         not open the keyless path: zero would let every score through.
    function test_addClaimTo_reverts_whenThresholdIsZero() public {
        ReputationRegistry registry = onchainidSetup.reputationRegistry;
        vm.mockCall(address(registry), abi.encodeCall(ReputationRegistry.claimAddThreshold, ()), abi.encode(uint128(0)));

        (bytes memory signature, Structs.ClaimData memory data) = _buildIssuerClaim(address(bobIdentity));

        vm.prank(claimIssuerOwner);
        vm.expectRevert(Errors.ZeroClaimAddThreshold.selector);
        IClaimIssuer(address(claimIssuer)).addClaimTo(TOPIC, 1, signature, data, "uri", IIdentity(address(bobIdentity)));
    }

    /// @notice Removal takes the same keyless path, so a zero threshold must block it too. The
    ///         claim is added while the threshold is set, then the registry reports 0.
    function test_removeClaimFrom_reverts_whenThresholdIsZero() public {
        (bytes memory signature, Structs.ClaimData memory data) = _buildIssuerClaim(address(bobIdentity));
        vm.prank(claimIssuerOwner);
        IClaimIssuer(address(claimIssuer)).addClaimTo(TOPIC, 1, signature, data, "uri", IIdentity(address(bobIdentity)));

        ReputationRegistry registry = onchainidSetup.reputationRegistry;
        vm.mockCall(address(registry), abi.encodeCall(ReputationRegistry.claimAddThreshold, ()), abi.encode(uint128(0)));

        vm.prank(claimIssuerOwner);
        vm.expectRevert(Errors.ZeroClaimAddThreshold.selector);
        IClaimIssuer(address(claimIssuer)).removeClaimFrom(TOPIC, IIdentity(address(bobIdentity)));
    }

    /// @notice M-02 regression: the shared module singleton must never hold a key on any identity.
    ///         Before the fix the singleton was the ERC-2771 caller seen by the target, so one such
    ///         grant admitted every issuer at once. The module now rejects the grant itself.
    function test_addKey_reverts_whenGranteeIsModuleSingleton() public {
        address module = address(onchainidSetup.signatureValidator);
        vm.prank(alice);
        vm.expectRevert(ERC734Validator.ModuleCannotBeKey.selector);
        aliceIdentity.addKeyWithData(
            ClaimSignerHelper.addressToKey(module),
            KeyPurposes.CLAIM_SIGNER,
            KeyTypes.ECDSA,
            abi.encodePacked(module),
            ""
        );
    }

    /// @notice Only a MANAGEMENT key of the issuer identity may trigger `addClaimTo`.
    function test_addClaimTo_reverts_whenCallerLacksManagementOnIssuer() public {
        _grantOnAlice(address(claimIssuer), KeyPurposes.CLAIM_SIGNER);
        (bytes memory signature, Structs.ClaimData memory data) = _buildIssuerClaim(address(aliceIdentity));

        vm.prank(bob);
        vm.expectRevert(Errors.SenderDoesNotHaveManagementKey.selector);
        IClaimIssuer(address(claimIssuer))
            .addClaimTo(TOPIC, 1, signature, data, "uri", IIdentity(address(aliceIdentity)));
    }

    /// @notice The module refuses its proxy address as a key, but not its implementation address.
    ///         If an identity grants that address a claim key by mistake, a direct call to the
    ///         implementation must still not write a claim.
    function test_addClaimTo_reverts_whenCalledOnTheImplementation() public {
        address implementation = _seedIssuerOnTheImplementation();
        _grantOnAlice(implementation, KeyPurposes.CLAIM_SIGNER);
        (bytes memory signature, Structs.ClaimData memory data) = _buildIssuerClaim(address(aliceIdentity));
        bytes memory addClaimToCall = abi.encodeCall(
            ERC734Validator.addClaimTo, (TOPIC, 1, signature, data, "uri", IIdentity(address(aliceIdentity)))
        );

        vm.prank(address(claimIssuer));
        (bool success, bytes memory revertData) =
            implementation.call(abi.encodePacked(addClaimToCall, claimIssuerOwner));

        assertFalse(success, "the implementation refuses the call");
        assertEq(revertData, abi.encodeWithSelector(UUPSUpgradeable.UUPSUnauthorizedCallContext.selector));
        bytes32 claimId = ClaimSignerHelper.computeClaimId(address(claimIssuer), TOPIC);
        (uint256 storedTopic,,,,,) = IIdentity(address(aliceIdentity)).getClaim(claimId);
        assertEq(storedTopic, 0, "no claim is written");
    }

    /// @notice Same as above for removals: alice's stored claim must survive a direct call.
    function test_removeClaimFrom_reverts_whenCalledOnTheImplementation() public {
        address implementation = _seedIssuerOnTheImplementation();
        _grantOnAlice(implementation, KeyPurposes.CLAIM_SIGNER);
        bytes memory removeClaimFromCall = abi.encodeCall(
            ERC734Validator.removeClaimFrom, (Constants.CLAIM_TOPIC_666, IIdentity(address(aliceIdentity)))
        );

        vm.prank(address(claimIssuer));
        (bool success, bytes memory revertData) =
            implementation.call(abi.encodePacked(removeClaimFromCall, claimIssuerOwner));

        assertFalse(success, "the implementation refuses the call");
        assertEq(revertData, abi.encodeWithSelector(UUPSUpgradeable.UUPSUnauthorizedCallContext.selector));
        bytes32 claimId = ClaimSignerHelper.computeClaimId(address(claimIssuer), Constants.CLAIM_TOPIC_666);
        (uint256 storedTopic,,,,,) = IIdentity(address(aliceIdentity)).getClaim(claimId);
        assertEq(storedTopic, Constants.CLAIM_TOPIC_666, "the claim is still stored");
    }

    /// @dev Any contract can register a MANAGEMENT key for itself in the implementation's own
    ///      storage. Done here for the issuer, so only the proxy check can stop the calls above.
    function _seedIssuerOnTheImplementation() internal returns (address implementation) {
        address validatorProxy = address(onchainidSetup.signatureValidator);
        implementation = address(uint160(uint256(vm.load(validatorProxy, ERC1967Utils.IMPLEMENTATION_SLOT))));

        vm.prank(address(claimIssuer));
        ERC734Validator(implementation).onInstall(abi.encodePacked(claimIssuerOwner));
    }

}
