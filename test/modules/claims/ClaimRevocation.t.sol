// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.27;

import { ClaimSignerHelper } from "../../helpers/ClaimSignerHelper.sol";
import { OnchainIDSetup } from "../../helpers/OnchainIDSetup.sol";
import {
    AccountERC7579Upgradeable
} from "@openzeppelin/contracts-upgradeable/account/extensions/draft-AccountERC7579Upgradeable.sol";
import { IClaimIssuer } from "contracts/interface/IClaimIssuer.sol";
import { IIdentity } from "contracts/interface/IIdentity.sol";
import { Errors } from "contracts/libraries/Errors.sol";
import { ERC734Validator } from "contracts/modules/validators/ERC734Validator.sol";

/// @notice Revocations are keyed on the claim's EIP-712 struct hash in the issuer's own set.
///
///         In the fixture, `claimIssuerOwner` holds MANAGEMENT and CLAIM_SIGNER on `claimIssuer`,
///         and `aliceClaim666` is a claim from `claimIssuer` on `aliceIdentity`.
contract ClaimRevocationTest is OnchainIDSetup {

    function test_removeClaim_revokesTheClaimOnTheIssuer() public {
        bytes32 claimStructHash =
            ClaimSignerHelper.claimStructHash(address(aliceIdentity), aliceClaim666.topic, aliceClaim666.data);

        vm.prank(alice);
        IIdentity(address(aliceIdentity)).removeClaim(aliceClaim666.id);

        vm.prank(claimIssuerOwner);
        assertTrue(
            IClaimIssuer(address(claimIssuer))
                .isClaimRevoked(address(aliceIdentity), aliceClaim666.topic, aliceClaim666.data),
            "issuer must see it revoked"
        );
        assertEq(uint256(_aliceClaim666Status()), uint256(IClaimIssuer.ClaimStatus.Revoked));
    }

    function test_removeClaim_RevertWhen_TheRemovedClaimIsAddedAgain() public {
        vm.startPrank(alice);
        IIdentity(address(aliceIdentity)).removeClaim(aliceClaim666.id);

        vm.expectRevert(Errors.InvalidClaim.selector);
        IIdentity(address(aliceIdentity))
            .addClaim(
                aliceClaim666.topic,
                aliceClaim666.scheme,
                aliceClaim666.issuer,
                aliceClaim666.signature,
                aliceClaim666.data,
                aliceClaim666.uri
            );
        vm.stopPrank();
    }

    function test_revokeClaim_revokesTheClaim() public {
        assertEq(uint256(_aliceClaim666Status()), uint256(IClaimIssuer.ClaimStatus.Valid));

        vm.prank(claimIssuerOwner);
        IClaimIssuer(address(claimIssuer)).revokeClaim(address(aliceIdentity), aliceClaim666.topic, aliceClaim666.data);

        assertEq(uint256(_aliceClaim666Status()), uint256(IClaimIssuer.ClaimStatus.Revoked));
    }

    /// @notice The revocation is recorded under the struct hash {getClaimStructHash} returns, the
    ///         value {isClaimRevoked} reads, and announced with it, the subject and the topic.
    function test_revokeClaim_marksTheStructHashRevoked() public {
        bytes32 claimStructHash = onchainidSetup.signatureValidator
            .getClaimStructHash(address(aliceIdentity), aliceClaim666.topic, aliceClaim666.data);
        assertEq(
            claimStructHash,
            ClaimSignerHelper.claimStructHash(address(aliceIdentity), aliceClaim666.topic, aliceClaim666.data)
        );

        vm.expectEmit(address(onchainidSetup.signatureValidator));
        emit ERC734Validator.ClaimRevoked(
            claimStructHash, address(claimIssuer), address(aliceIdentity), aliceClaim666.topic, claimIssuerOwner
        );
        vm.startPrank(claimIssuerOwner);
        IClaimIssuer(address(claimIssuer)).revokeClaim(address(aliceIdentity), aliceClaim666.topic, aliceClaim666.data);

        assertTrue(
            IClaimIssuer(address(claimIssuer))
                .isClaimRevoked(address(aliceIdentity), aliceClaim666.topic, aliceClaim666.data),
            "issuer must see it revoked"
        );
        vm.stopPrank();
    }

    function test_revokeClaim_RevertWhen_TheClaimIsAlreadyRevoked() public {
        vm.startPrank(claimIssuerOwner);
        IClaimIssuer(address(claimIssuer)).revokeClaim(address(aliceIdentity), aliceClaim666.topic, aliceClaim666.data);
        vm.expectRevert(Errors.ClaimAlreadyRevoked.selector);
        IClaimIssuer(address(claimIssuer)).revokeClaim(address(aliceIdentity), aliceClaim666.topic, aliceClaim666.data);
        vm.stopPrank();
    }

    /// @notice Only a MANAGEMENT key of the issuer may revoke.
    function test_revokeClaim_RevertWhen_TheCallerHasNoManagementKeyOnTheIssuer() public {
        vm.prank(makeAddr("stranger"));
        vm.expectRevert(Errors.SenderDoesNotHaveManagementKey.selector);
        IClaimIssuer(address(claimIssuer)).revokeClaim(address(aliceIdentity), aliceClaim666.topic, aliceClaim666.data);
    }

    /// @notice A caller written for 3.0 passes the digest from `getClaimHash` to the old
    ///         `revokeClaimByDigest`. That selector is gone, so the call reverts instead of
    ///         succeeding and revoking nothing.
    function test_revokeClaimByDigest_RevertWhen_ACallerStillUsesTheOldEntryPoint() public {
        bytes32 digest = IIdentity(address(claimIssuer))
            .getClaimHash(address(aliceIdentity), aliceClaim666.topic, aliceClaim666.data);

        bytes4 oldSelector = bytes4(keccak256("revokeClaimByDigest(bytes32)"));
        bytes memory missingHandlerError =
            abi.encodeWithSelector(AccountERC7579Upgradeable.ERC7579MissingFallbackHandler.selector, oldSelector);

        vm.prank(claimIssuerOwner);
        (bool success, bytes memory returnData) = address(claimIssuer).call(abi.encodeWithSelector(oldSelector, digest));

        assertFalse(success, "the old entry point must not succeed");
        assertEq(returnData, missingHandlerError, "no module handles the old selector");
        assertEq(uint256(_aliceClaim666Status()), uint256(IClaimIssuer.ClaimStatus.Valid));
    }

    /// @notice A claim alice issued about herself, with the same topic and data as a claim from
    ///         another issuer, stays valid when that other claim is removed: the struct hash does
    ///         not name the issuer, so removal must not mark alice's own set.
    function test_removeClaim_leavesTheHoldersSelfIssuedClaimWithTheSameTopicAndDataValid() public {
        bytes memory selfIssuedSignature = ClaimSignerHelper.signClaim(
            carolPk, carol, address(aliceIdentity), address(aliceIdentity), aliceClaim666.topic, aliceClaim666.data
        );
        assertEq(uint256(_selfIssuedStatus(selfIssuedSignature)), uint256(IClaimIssuer.ClaimStatus.Valid));

        vm.prank(alice);
        IIdentity(address(aliceIdentity)).removeClaim(aliceClaim666.id);

        assertEq(uint256(_selfIssuedStatus(selfIssuedSignature)), uint256(IClaimIssuer.ClaimStatus.Valid));
    }

    /// @dev Status of alice's self-issued copy of claim 666, read with alice's identity as issuer.
    function _selfIssuedStatus(bytes memory signature) internal returns (IClaimIssuer.ClaimStatus) {
        vm.prank(address(aliceIdentity));
        return onchainidSetup.signatureValidator
            .getClaimStatus(IIdentity(address(aliceIdentity)), aliceClaim666.topic, signature, aliceClaim666.data);
    }

    /// @dev The module reads the issuer from `msg.sender`, and identities have no fallback for
    ///      `getClaimStatus`, so call the singleton as the issuer identity.
    function _aliceClaim666Status() internal returns (IClaimIssuer.ClaimStatus) {
        vm.prank(address(claimIssuer));
        return onchainidSetup.signatureValidator
            .getClaimStatus(
                IIdentity(address(aliceIdentity)), aliceClaim666.topic, aliceClaim666.signature, aliceClaim666.data
            );
    }

}
