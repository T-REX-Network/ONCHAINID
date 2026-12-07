// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.27;

import { ClaimSignerHelper } from "../helpers/ClaimSignerHelper.sol";
import { OnchainIDSetup } from "../helpers/OnchainIDSetup.sol";
import { Constants } from "../utils/Constants.sol";
import {
    AccountERC7579Upgradeable
} from "@openzeppelin/contracts-upgradeable/account/extensions/draft-AccountERC7579Upgradeable.sol";
import { IERC7579Execution, MODULE_TYPE_FALLBACK } from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import { IClaimIssuer } from "contracts/interface/IClaimIssuer.sol";
import { IERC734 } from "contracts/interface/IERC734.sol";
import { IIdentity } from "contracts/interface/IIdentity.sol";
import { Errors } from "contracts/libraries/Errors.sol";
import { KeyPurposes } from "contracts/libraries/KeyPurposes.sol";
import { KeyTypes } from "contracts/libraries/KeyTypes.sol";
import { ERC734Validator } from "contracts/modules/validators/ERC734Validator.sol";
import { Structs } from "contracts/storage/Structs.sol";

/// @notice An issuer rotates its claim signing key by revoking it with the current time as the
///         revocation time: claims dated before it stay valid, stored on-chain or not. A leaked key is
///         revoked from the start (0), which kills every claim it signed.
contract SigningKeyRevocationTest is OnchainIDSetup {

    uint256 internal constant TOPIC = Constants.CLAIM_TOPIC_42;
    uint256 internal constant SCHEME = 1;
    string internal constant URI = "uri";
    uint64 internal constant START_TIME = 1_000_000;
    uint64 internal constant ONE_DAY = 1 days;
    uint64 internal constant ROTATION_TIME = START_TIME + ONE_DAY;
    uint64 internal constant DAY_AFTER_ROTATION = ROTATION_TIME + ONE_DAY;
    uint64 internal constant REVOKED_FROM_THE_START = 0;
    uint256 internal constant CLAIMS_SIGNED_BY_ONE_KEY = 10_000;
    /// @dev The canonical ERC-4337 v0.9 EntryPoint, the only caller `execute` accepts for a user op.
    address internal constant ENTRY_POINT = 0x433709009B8330FDa32311DF1C2AFA402eD8D009;

    event SigningKeyRevoked(address indexed account, bytes32 indexed keyHash, uint64 revokedAt, address caller);
    event KeyRemoved(address indexed account, bytes32 indexed keyHash, uint256 indexed purpose, address caller);

    address internal oldSigner;
    uint256 internal oldSignerPk;
    bytes32 internal oldSignerKeyHash;
    address internal newSigner;

    function setUp() public override {
        super.setUp();
        vm.warp(START_TIME);
        (oldSigner, oldSignerPk) = makeAddrAndKey("oldSigner");
        newSigner = makeAddr("newSigner");
        oldSignerKeyHash = ClaimSignerHelper.addressToKey(oldSigner);
        _addIssuerKey(oldSigner, KeyPurposes.CLAIM_SIGNER);

        // getClaimStatus is not in the test issuer's default bundle; the tests read it.
        _installIssuerFallback(IClaimIssuer.getClaimStatus.selector);
    }

    // --- helpers -----------------------------------------------------------

    function _installIssuerFallback(bytes4 selector) internal {
        address validator = address(onchainidSetup.signatureValidator);
        vm.prank(claimIssuerOwner);
        claimIssuer.installModule(MODULE_TYPE_FALLBACK, validator, abi.encodePacked(selector));
    }

    /// @dev Leaves the issuer as one created before its bundle routed `selector`.
    function _uninstallIssuerFallback(bytes4 selector) internal {
        address validator = address(onchainidSetup.signatureValidator);
        vm.prank(claimIssuerOwner);
        claimIssuer.uninstallModule(MODULE_TYPE_FALLBACK, validator, abi.encodePacked(selector));
    }

    function _addIssuerKey(address key, uint256 purpose) internal {
        vm.prank(claimIssuerOwner);
        claimIssuer.addKeyWithData(
            ClaimSignerHelper.addressToKey(key), purpose, KeyTypes.ECDSA, abi.encodePacked(key), ""
        );
    }

    function _revoke(bytes32 keyHash, uint64 revokedAt) internal {
        vm.prank(claimIssuerOwner);
        ERC734Validator(address(claimIssuer)).revokeSigningKey(keyHash, revokedAt);
    }

    /// @dev The planned rotation: a day after setup, the old key keeps what it signed until now.
    function _rotateOldSigner() internal {
        vm.warp(ROTATION_TIME);
        _addIssuerKey(newSigner, KeyPurposes.CLAIM_SIGNER);
        _revoke(oldSignerKeyHash, ROTATION_TIME);
    }

    function _claimData(uint256 issuedAt, uint256 validUntil, bytes memory payload)
        internal
        pure
        returns (Structs.ClaimData memory)
    {
        return Structs.ClaimData({
            issuedAt: issuedAt,
            validUntil: validUntil,
            metadataHash: ClaimSignerHelper.metadataHash(SCHEME, URI),
            payload: payload
        });
    }

    function _signWithOldSigner(address subject, Structs.ClaimData memory data) internal view returns (bytes memory) {
        return ClaimSignerHelper.signClaim(oldSignerPk, oldSigner, address(claimIssuer), subject, TOPIC, data);
    }

    function _push(address subject, bytes memory signature, Structs.ClaimData memory data) internal {
        vm.prank(claimIssuerOwner);
        IClaimIssuer(address(claimIssuer)).addClaimTo(TOPIC, SCHEME, signature, data, URI, IIdentity(subject));
    }

    function _isValid(address subject, bytes memory signature, Structs.ClaimData memory data)
        internal
        view
        returns (bool)
    {
        return IClaimIssuer(address(claimIssuer)).isClaimValid(IIdentity(subject), TOPIC, signature, data);
    }

    function _status(address subject, bytes memory signature, Structs.ClaimData memory data)
        internal
        view
        returns (uint256)
    {
        return uint256(IClaimIssuer(address(claimIssuer)).getClaimStatus(IIdentity(subject), TOPIC, signature, data));
    }

    // --- a rotation keeps the claims signed before it ------------------------

    function test_isClaimValid_ReturnsTrueWhen_TheSigningKeyIsActive() public view {
        Structs.ClaimData memory data = _claimData(START_TIME, 0, hex"01");
        bytes memory signature = _signWithOldSigner(address(bobIdentity), data);

        assertTrue(_isValid(address(bobIdentity), signature, data));
    }

    /// @notice The claim was handed to the holder off-chain and never added to any identity.
    function test_isClaimValid_ReturnsTrueWhen_AnOffChainClaimSignedBeforeTheRotationIsChecked() public {
        Structs.ClaimData memory data = _claimData(START_TIME, 0, hex"01");
        bytes memory signature = _signWithOldSigner(address(bobIdentity), data);

        _rotateOldSigner();

        assertTrue(_isValid(address(bobIdentity), signature, data));
    }

    function test_isClaimValid_ReturnsTrueWhen_AStoredClaimSignedBeforeTheRotationIsReadBack() public {
        Structs.ClaimData memory data = _claimData(START_TIME, 0, hex"01");
        _push(address(bobIdentity), _signWithOldSigner(address(bobIdentity), data), data);

        _rotateOldSigner();

        bytes32 claimId = ClaimSignerHelper.computeClaimId(address(claimIssuer), TOPIC);
        (,,, bytes memory storedSignature, Structs.ClaimData memory storedData,) =
            IIdentity(address(bobIdentity)).getClaim(claimId);
        assertTrue(_isValid(address(bobIdentity), storedSignature, storedData));
    }

    /// @notice A claim signed before the rotation can still be added to an identity after it.
    function test_addClaimTo_WritesTheClaimWhen_ItWasSignedBeforeTheRotation() public {
        Structs.ClaimData memory data = _claimData(START_TIME, 0, hex"01");
        bytes memory signature = _signWithOldSigner(address(bobIdentity), data);

        _rotateOldSigner();
        _push(address(bobIdentity), signature, data);

        bytes32 claimId = ClaimSignerHelper.computeClaimId(address(claimIssuer), TOPIC);
        (uint256 storedTopic,,,,,) = IIdentity(address(bobIdentity)).getClaim(claimId);
        assertEq(storedTopic, TOPIC);
    }

    /// @notice One revocation transaction keeps every earlier claim valid; nothing is signed again.
    function test_isClaimValid_ReturnsTrueForEveryClaimWhen_AKeyThatSignedTenThousandClaimsIsRotated() public {
        // Signing and checking ten thousand claims exceeds the per-test gas cap; only the
        // revocation transaction is the on-chain cost of a rotation.
        vm.pauseGasMetering();
        bytes[] memory signatures = new bytes[](CLAIMS_SIGNED_BY_ONE_KEY);
        Structs.ClaimData[] memory claims = new Structs.ClaimData[](CLAIMS_SIGNED_BY_ONE_KEY);
        for (uint256 i = 0; i < CLAIMS_SIGNED_BY_ONE_KEY; i++) {
            claims[i] = _claimData(START_TIME, 0, abi.encode(i));
            signatures[i] = _signWithOldSigner(address(bobIdentity), claims[i]);
        }

        _rotateOldSigner();

        for (uint256 i = 0; i < CLAIMS_SIGNED_BY_ONE_KEY; i++) {
            assertTrue(_isValid(address(bobIdentity), signatures[i], claims[i]));
        }
    }

    // --- the revoked key signs nothing new -----------------------------------

    function test_getClaimStatus_ReturnsNotIssuedWhen_TheRevokedKeySignsAClaimDatedAfterTheRevocation() public {
        _rotateOldSigner();
        vm.warp(DAY_AFTER_ROTATION);

        Structs.ClaimData memory data = _claimData(DAY_AFTER_ROTATION, 0, hex"01");
        bytes memory signature = _signWithOldSigner(address(bobIdentity), data);

        assertEq(_status(address(bobIdentity), signature, data), uint256(IClaimIssuer.ClaimStatus.NotIssued));
    }

    function test_getClaimStatus_ReturnsNotIssuedWhen_TheClaimIsDatedExactlyAtTheRevocation() public {
        _rotateOldSigner();

        Structs.ClaimData memory data = _claimData(ROTATION_TIME, 0, hex"01");
        bytes memory signature = _signWithOldSigner(address(bobIdentity), data);

        assertEq(_status(address(bobIdentity), signature, data), uint256(IClaimIssuer.ClaimStatus.NotIssued));
    }

    // --- a leaked key: the accepted risk and revoking from the start ----------

    /// @notice `issuedAt` is written by the signer, so a thief holding a rotated key can date a new
    ///         claim before the revocation. It passes until the issuer revokes the key from the start.
    function test_isClaimValid_AcceptsABackdatedClaimFromAStolenRotatedKey_UntilItIsRevokedFromTheStart() public {
        uint64 oneSecondBeforeTheRevocation = ROTATION_TIME - 1;
        _rotateOldSigner();
        vm.warp(DAY_AFTER_ROTATION);

        Structs.ClaimData memory backdatedData = _claimData(oneSecondBeforeTheRevocation, 0, hex"ff");
        bytes memory backdatedSignature = _signWithOldSigner(address(bobIdentity), backdatedData);
        assertTrue(_isValid(address(bobIdentity), backdatedSignature, backdatedData));

        _revoke(oldSignerKeyHash, REVOKED_FROM_THE_START);

        assertEq(
            _status(address(bobIdentity), backdatedSignature, backdatedData),
            uint256(IClaimIssuer.ClaimStatus.NotIssued)
        );
    }

    function test_getClaimStatus_ReturnsNotIssuedForStoredAndOffChainClaimsWhen_ALeakedKeyIsRevokedFromTheStart()
        public
    {
        Structs.ClaimData memory storedData = _claimData(START_TIME, 0, hex"01");
        bytes memory storedSignature = _signWithOldSigner(address(bobIdentity), storedData);
        _push(address(bobIdentity), storedSignature, storedData);
        Structs.ClaimData memory offChainData = _claimData(START_TIME, 0, hex"02");
        bytes memory offChainSignature = _signWithOldSigner(address(aliceIdentity), offChainData);

        vm.warp(ROTATION_TIME);
        _revoke(oldSignerKeyHash, REVOKED_FROM_THE_START);

        assertEq(
            _status(address(bobIdentity), storedSignature, storedData), uint256(IClaimIssuer.ClaimStatus.NotIssued)
        );
        assertEq(
            _status(address(aliceIdentity), offChainSignature, offChainData),
            uint256(IClaimIssuer.ClaimStatus.NotIssued)
        );
    }

    // --- the other reasons a claim fails still apply ----------------------------

    function test_getClaimStatus_ReturnsNotIssuedWhen_TheKeyIsRemovedWithoutBeingRevoked() public {
        Structs.ClaimData memory data = _claimData(START_TIME, 0, hex"01");
        bytes memory signature = _signWithOldSigner(address(bobIdentity), data);

        vm.warp(ROTATION_TIME);
        vm.prank(claimIssuerOwner);
        claimIssuer.removeKey(oldSignerKeyHash, KeyPurposes.CLAIM_SIGNER);

        assertEq(_status(address(bobIdentity), signature, data), uint256(IClaimIssuer.ClaimStatus.NotIssued));
    }

    function test_getClaimStatus_ReturnsRevokedWhen_TheIssuerRevokesAKeptClaimOfARotatedKey() public {
        Structs.ClaimData memory data = _claimData(START_TIME, 0, hex"01");
        bytes memory signature = _signWithOldSigner(address(bobIdentity), data);
        _rotateOldSigner();

        vm.prank(claimIssuerOwner);
        IClaimIssuer(address(claimIssuer)).revokeClaim(address(bobIdentity), TOPIC, data);

        assertEq(_status(address(bobIdentity), signature, data), uint256(IClaimIssuer.ClaimStatus.Revoked));
    }

    function test_getClaimStatus_ReturnsExpiredWhen_AKeptClaimOfARotatedKeyPassesItsValidUntil() public {
        uint256 validUntil = START_TIME + 2 * ONE_DAY;
        Structs.ClaimData memory data = _claimData(START_TIME, validUntil, hex"01");
        bytes memory signature = _signWithOldSigner(address(bobIdentity), data);
        _rotateOldSigner();

        vm.warp(validUntil + 1);

        assertEq(_status(address(bobIdentity), signature, data), uint256(IClaimIssuer.ClaimStatus.Expired));
    }

    // --- revokeSigningKey ---------------------------------------------------------

    function test_revokeSigningKey_RemovesClaimSignerAndEmitsWhen_AnActiveKeyIsRotated() public {
        vm.warp(ROTATION_TIME);
        address validator = address(onchainidSetup.signatureValidator);

        vm.expectEmit(true, true, true, true, validator);
        emit KeyRemoved(address(claimIssuer), oldSignerKeyHash, KeyPurposes.CLAIM_SIGNER, claimIssuerOwner);
        vm.expectEmit(true, true, false, true, validator);
        emit SigningKeyRevoked(address(claimIssuer), oldSignerKeyHash, ROTATION_TIME, claimIssuerOwner);
        _revoke(oldSignerKeyHash, ROTATION_TIME);

        assertFalse(claimIssuer.keyHasPurpose(oldSignerKeyHash, KeyPurposes.CLAIM_SIGNER));
    }

    function test_revokeSigningKey_MovesTheRevocationToTheStartWhen_ARotatedKeyIsFoundLeaked() public {
        _rotateOldSigner();

        vm.expectEmit(true, true, false, true, address(onchainidSetup.signatureValidator));
        emit SigningKeyRevoked(address(claimIssuer), oldSignerKeyHash, REVOKED_FROM_THE_START, claimIssuerOwner);
        _revoke(oldSignerKeyHash, REVOKED_FROM_THE_START);
    }

    function test_revokeSigningKey_RevertWhen_TheRevocationIsInTheFuture() public {
        uint64 oneSecondFromNow = START_TIME + 1;

        vm.prank(claimIssuerOwner);
        vm.expectRevert(
            abi.encodeWithSelector(
                ERC734Validator.SigningKeyRevokedInTheFuture.selector, oldSignerKeyHash, oneSecondFromNow
            )
        );
        ERC734Validator(address(claimIssuer)).revokeSigningKey(oldSignerKeyHash, oneSecondFromNow);
    }

    function test_revokeSigningKey_RevertWhen_TheKeyIsNotRegistered() public {
        bytes32 unknownKeyHash = ClaimSignerHelper.addressToKey(makeAddr("unknownKey"));

        vm.prank(claimIssuerOwner);
        vm.expectRevert(abi.encodeWithSelector(ERC734Validator.KeyNotRegistered.selector, unknownKeyHash));
        ERC734Validator(address(claimIssuer)).revokeSigningKey(unknownKeyHash, START_TIME);
    }

    function test_revokeSigningKey_RevertWhen_TheKeyHoldsNoClaimSignerPurpose() public {
        address actionKey = makeAddr("actionKey");
        bytes32 actionKeyHash = ClaimSignerHelper.addressToKey(actionKey);
        _addIssuerKey(actionKey, KeyPurposes.ACTION);

        vm.prank(claimIssuerOwner);
        vm.expectRevert(
            abi.encodeWithSelector(Errors.KeyDoesNotHavePurpose.selector, actionKeyHash, KeyPurposes.CLAIM_SIGNER)
        );
        ERC734Validator(address(claimIssuer)).revokeSigningKey(actionKeyHash, START_TIME);
    }

    /// @notice A MANAGEMENT key passes every purpose check, so revoking only its CLAIM_SIGNER
    ///         purpose would leave it signing valid claims.
    function test_revokeSigningKey_RevertWhen_TheKeyHoldsManagement() public {
        bytes32 ownerKeyHash = ClaimSignerHelper.addressToKey(claimIssuerOwner);

        vm.prank(claimIssuerOwner);
        vm.expectRevert(abi.encodeWithSelector(ERC734Validator.SigningKeyHoldsManagement.selector, ownerKeyHash));
        ERC734Validator(address(claimIssuer)).revokeSigningKey(ownerKeyHash, START_TIME);
    }

    function test_revokeSigningKey_RevertWhen_TheCallerHasNoManagementKey() public {
        vm.prank(oldSigner);
        vm.expectRevert(Errors.SenderDoesNotHaveManagementKey.selector);
        ERC734Validator(address(claimIssuer)).revokeSigningKey(oldSignerKeyHash, START_TIME);
    }

    // --- adding a revoked key back ------------------------------------------------

    /// @notice A key rotated by mistake comes back by adding it again; nothing else to undo.
    function test_addKeyWithData_ReactivatesARotatedKeyWhen_TheIssuerAddsItBackAsClaimSigner() public {
        _rotateOldSigner();
        Structs.ClaimData memory data = _claimData(ROTATION_TIME, 0, hex"01");
        bytes memory signature = _signWithOldSigner(address(bobIdentity), data);
        assertEq(_status(address(bobIdentity), signature, data), uint256(IClaimIssuer.ClaimStatus.NotIssued));

        _addIssuerKey(oldSigner, KeyPurposes.CLAIM_SIGNER);

        assertTrue(_isValid(address(bobIdentity), signature, data));
    }

    /// @notice Once active again, the key is revoked like a key never revoked.
    function test_revokeSigningKey_RemovesClaimSignerAgainWhen_AReactivatedKeyIsRotated() public {
        _rotateOldSigner();
        _addIssuerKey(oldSigner, KeyPurposes.CLAIM_SIGNER);
        uint64 secondRotationTime = DAY_AFTER_ROTATION;
        vm.warp(secondRotationTime);

        _revoke(oldSignerKeyHash, secondRotationTime);

        Structs.ClaimData memory keptData = _claimData(ROTATION_TIME, 0, hex"01");
        bytes memory keptSignature = _signWithOldSigner(address(bobIdentity), keptData);
        assertTrue(_isValid(address(bobIdentity), keptSignature, keptData));
        assertFalse(claimIssuer.keyHasPurpose(oldSignerKeyHash, KeyPurposes.CLAIM_SIGNER));
    }

    /// @notice A purpose that signs no claim leaves the leaked key revoked.
    function test_addKeyWithData_KeepsARevokedKeyRevokedWhen_TheIssuerAddsItBackForActions() public {
        Structs.ClaimData memory data = _claimData(START_TIME, 0, hex"01");
        bytes memory signature = _signWithOldSigner(address(bobIdentity), data);
        vm.warp(ROTATION_TIME);
        _revoke(oldSignerKeyHash, REVOKED_FROM_THE_START);

        _addIssuerKey(oldSigner, KeyPurposes.ACTION);

        assertTrue(claimIssuer.keyHasPurpose(oldSignerKeyHash, KeyPurposes.ACTION));
        assertEq(_status(address(bobIdentity), signature, data), uint256(IClaimIssuer.ClaimStatus.NotIssued));
    }

    /// @notice Removing the key's last purpose leaves its revocation in place.
    function test_removeKey_KeepsTheRevocationWhen_TheRevokedKeyLosesItsLastPurpose() public {
        Structs.ClaimData memory keptData = _claimData(START_TIME, 0, hex"01");
        bytes memory keptSignature = _signWithOldSigner(address(bobIdentity), keptData);
        _addIssuerKey(oldSigner, KeyPurposes.ACTION);
        _rotateOldSigner();

        vm.prank(claimIssuerOwner);
        claimIssuer.removeKey(oldSignerKeyHash, KeyPurposes.ACTION);

        assertTrue(_isValid(address(bobIdentity), keptSignature, keptData));
        Structs.ClaimData memory newData = _claimData(ROTATION_TIME, 0, hex"02");
        bytes memory newSignature = _signWithOldSigner(address(bobIdentity), newData);
        assertEq(_status(address(bobIdentity), newSignature, newData), uint256(IClaimIssuer.ClaimStatus.NotIssued));
    }

    /// @notice Re-adding a leaked key is the issuer's own decision, as with any removed key: it
    ///         becomes a signer again and its claims are valid again.
    function test_addKeyWithData_EndsTheRevocationWhen_ALeakedKeyIsAddedBackAsClaimSigner() public {
        Structs.ClaimData memory data = _claimData(START_TIME, 0, hex"01");
        bytes memory signature = _signWithOldSigner(address(bobIdentity), data);
        vm.warp(ROTATION_TIME);
        _revoke(oldSignerKeyHash, REVOKED_FROM_THE_START);

        _addIssuerKey(oldSigner, KeyPurposes.CLAIM_SIGNER);

        assertTrue(_isValid(address(bobIdentity), signature, data));
    }

    function test_revokeSigningKey_RevertWhen_AKeyRevokedFromTheStartIsRevokedAgain() public {
        vm.warp(ROTATION_TIME);
        _revoke(oldSignerKeyHash, REVOKED_FROM_THE_START);

        vm.prank(claimIssuerOwner);
        vm.expectRevert(abi.encodeWithSelector(ERC734Validator.KeyNotRegistered.selector, oldSignerKeyHash));
        ERC734Validator(address(claimIssuer)).revokeSigningKey(oldSignerKeyHash, ROTATION_TIME);
    }

    // --- reviewer follow-ups ------------------------------------------------------

    /// @notice An issuer whose managers act only through user ops makes the identity call itself.
    function test_revokeSigningKey_RotatesTheKeyWhen_AManagementUserOpMakesTheIssuerCallItself() public {
        Structs.ClaimData memory keptData = _claimData(START_TIME, 0, hex"01");
        bytes memory keptSignature = _signWithOldSigner(address(bobIdentity), keptData);
        vm.warp(ROTATION_TIME);
        bytes memory revokeCall = abi.encodeCall(ERC734Validator.revokeSigningKey, (oldSignerKeyHash, ROTATION_TIME));
        bytes memory selfCall = abi.encodePacked(address(claimIssuer), uint256(0), revokeCall);

        vm.expectEmit(true, true, false, true, address(onchainidSetup.signatureValidator));
        emit SigningKeyRevoked(address(claimIssuer), oldSignerKeyHash, ROTATION_TIME, address(claimIssuer));
        vm.prank(ENTRY_POINT);
        IERC7579Execution(address(claimIssuer)).execute(bytes32(0), selfCall);

        assertFalse(claimIssuer.keyHasPurpose(oldSignerKeyHash, KeyPurposes.CLAIM_SIGNER));
        assertTrue(_isValid(address(bobIdentity), keptSignature, keptData));
    }

    function test_revokeSigningKey_RevertWhen_TheIssuerHasNotInstalledTheSelector() public {
        _uninstallIssuerFallback(IClaimIssuer.revokeSigningKey.selector);

        vm.prank(claimIssuerOwner);
        vm.expectRevert(
            abi.encodeWithSelector(
                AccountERC7579Upgradeable.ERC7579MissingFallbackHandler.selector, IClaimIssuer.revokeSigningKey.selector
            )
        );
        IClaimIssuer(address(claimIssuer)).revokeSigningKey(oldSignerKeyHash, START_TIME);
    }

    /// @notice The migration of an issuer created before its bundle routed the selector.
    function test_revokeSigningKey_RotatesTheKeyWhen_AnIssuerWithoutTheSelectorInstallsIt() public {
        _uninstallIssuerFallback(IClaimIssuer.revokeSigningKey.selector);
        Structs.ClaimData memory keptData = _claimData(START_TIME, 0, hex"01");
        bytes memory keptSignature = _signWithOldSigner(address(bobIdentity), keptData);

        _installIssuerFallback(IClaimIssuer.revokeSigningKey.selector);
        _rotateOldSigner();

        assertFalse(claimIssuer.keyHasPurpose(oldSignerKeyHash, KeyPurposes.CLAIM_SIGNER));
        assertTrue(_isValid(address(bobIdentity), keptSignature, keptData));
    }

    /// @notice Moving `revokedAt` later is allowed on purpose: it corrects a date set too early, and
    ///         it also brings back claims dated in between.
    function test_revokeSigningKey_KeepsClaimsDatedInBetweenWhen_TheRevocationMovesLater() public {
        _rotateOldSigner();
        vm.warp(DAY_AFTER_ROTATION);
        Structs.ClaimData memory data = _claimData(ROTATION_TIME + 1, 0, hex"01");
        bytes memory signature = _signWithOldSigner(address(bobIdentity), data);
        assertEq(_status(address(bobIdentity), signature, data), uint256(IClaimIssuer.ClaimStatus.NotIssued));

        _revoke(oldSignerKeyHash, DAY_AFTER_ROTATION);

        assertTrue(_isValid(address(bobIdentity), signature, data));
    }

    /// @notice MANAGEMENT makes a key a claim signer too, so adding it back as MANAGEMENT also ends
    ///         the revocation: once MANAGEMENT is removed, the key keeps no claim.
    function test_addKeyWithData_EndsTheRevocationWhen_ARotatedKeyIsAddedBackAsManagement() public {
        Structs.ClaimData memory data = _claimData(START_TIME, 0, hex"01");
        bytes memory signature = _signWithOldSigner(address(bobIdentity), data);
        _rotateOldSigner();
        _addIssuerKey(oldSigner, KeyPurposes.MANAGEMENT);

        vm.prank(claimIssuerOwner);
        claimIssuer.removeKey(oldSignerKeyHash, KeyPurposes.MANAGEMENT);

        assertEq(_status(address(bobIdentity), signature, data), uint256(IClaimIssuer.ClaimStatus.NotIssued));
    }

    /// @notice The holder adds an off-chain claim to its own identity after the issuer rotated.
    function test_addClaim_WritesTheClaimWhen_TheHolderAddsAClaimSignedBeforeTheRotation() public {
        Structs.ClaimData memory data = _claimData(START_TIME, 0, hex"01");
        bytes memory signature = _signWithOldSigner(address(bobIdentity), data);
        _rotateOldSigner();

        vm.prank(bob);
        IIdentity(address(bobIdentity)).addClaim(TOPIC, SCHEME, address(claimIssuer), signature, data, URI);

        bytes32 claimId = ClaimSignerHelper.computeClaimId(address(claimIssuer), TOPIC);
        (uint256 storedTopic,,,,,) = IIdentity(address(bobIdentity)).getClaim(claimId);
        assertEq(storedTopic, TOPIC);
    }

    /// @notice A MANAGEMENT key that signed claims cannot be revoked directly; it rotates in three
    ///         steps: add CLAIM_SIGNER, remove MANAGEMENT, revoke. Its claims are kept.
    function test_revokeSigningKey_KeepsTheClaimsOfAManagementKeyRotatedInThreeSteps() public {
        (address managerSigner, uint256 managerSignerPk) = makeAddrAndKey("managerSigner");
        bytes32 managerKeyHash = ClaimSignerHelper.addressToKey(managerSigner);
        _addIssuerKey(managerSigner, KeyPurposes.MANAGEMENT);
        Structs.ClaimData memory data = _claimData(START_TIME, 0, hex"01");
        bytes memory signature = ClaimSignerHelper.signClaim(
            managerSignerPk, managerSigner, address(claimIssuer), address(bobIdentity), TOPIC, data
        );
        vm.warp(ROTATION_TIME);

        _addIssuerKey(managerSigner, KeyPurposes.CLAIM_SIGNER);
        vm.prank(claimIssuerOwner);
        IERC734(address(claimIssuer)).removeKey(managerKeyHash, KeyPurposes.MANAGEMENT);
        _revoke(managerKeyHash, ROTATION_TIME);

        assertTrue(_isValid(address(bobIdentity), signature, data));
    }

}
