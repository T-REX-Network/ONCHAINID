// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.27;

import { OnchainIDSetup } from "../../helpers/OnchainIDSetup.sol";
import { ERC7579DelayedExecutor } from "@openzeppelin/accounts/modules/executors/ERC7579DelayedExecutor.sol";
import { ERC7579Utils, Execution } from "@openzeppelin/contracts/account/utils/draft-ERC7579Utils.sol";
import { IERC7579Execution } from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import { Identity } from "contracts/Identity.sol";
import { IERC734 } from "contracts/interface/IERC734.sol";
import { IKeyExecutor } from "contracts/interface/IKeyExecutor.sol";
import { Errors } from "contracts/libraries/Errors.sol";
import { KeyPurposes } from "contracts/libraries/KeyPurposes.sol";
import { KeyTypes } from "contracts/libraries/KeyTypes.sol";
import { RecoveryModule } from "contracts/modules/executors/RecoveryModule.sol";

/// @notice Integration tests for {RecoveryModule} against an ONCHAINID identity.
///         Each test pins one part of the recovery surface:
///           * happy path: MANAGEMENT key replaced, recovered key works for every
///             MANAGEMENT-gated op (installModule, addKey, removeKey, queued self-call)
///           * threshold: a quorum below threshold is rejected
///           * signer set: a signature from a non-guardian does not count
///           * cross-identity replay: a signature scoped to alice cannot be used against bob
///           * typehash separation: a SCHEDULE signature cannot be reused as a CANCEL signature
///           * cancel paths: both the account-self-cancel path and the guardian-quorum-cancel path
///           * weighted multisig: a single high-weight guardian can meet a weighted threshold
///           * account-side control: a MANAGEMENT key can cancel a recovery and change the
///             guardian setup; ACTION keys and direct dispatches at the module cannot
///           * uninstall: a recovery scheduled before an uninstall can run neither while the
///             module is out nor after a reinstall; other accounts' schedules are untouched
///
///         setUp() installs the module on alice with 3 guardians, threshold 2,
///         delay 1 day, expiration 30 days, all weights 1.
contract RecoveryModuleTest is OnchainIDSetup {

    RecoveryModule internal recovery;

    address internal g1;
    uint256 internal g1Pk;
    address internal g2;
    uint256 internal g2Pk;
    address internal g3;
    uint256 internal g3Pk;

    address internal newOwner;
    uint256 internal newOwnerPk;

    // The setUp install payload, reused by the reinstall tests.
    bytes internal setUpInstallData;

    // Per OZ ERC7579DelayedExecutor.onInstall encoding:
    //   executorArgs = abi.encodePacked(uint32 delay, uint32 expiration)
    uint32 internal constant DELAY = 1 days;
    uint32 internal constant EXPIRATION = 30 days;

    // Per OZ ERC7579MultisigWeighted.onInstall encoding:
    //   multisigArgs = abi.encode(bytes[] signers, uint64 threshold, uint64[] weights)
    uint64 internal constant THRESHOLD = 2;

    // Same canonical EntryPoint the account trusts; see PrivilegedReentryGuard.t.sol.
    address internal constant ENTRY_POINT = 0x433709009B8330FDa32311DF1C2AFA402eD8D009;

    function setUp() public override {
        super.setUp();

        recovery = new RecoveryModule();

        (g1, g1Pk) = makeAddrAndKey("guardian1");
        (g2, g2Pk) = makeAddrAndKey("guardian2");
        (g3, g3Pk) = makeAddrAndKey("guardian3");
        (newOwner, newOwnerPk) = makeAddrAndKey("newOwner");

        // OZ's onInstall expects:
        //   [uint16(execLen), execArgs, uint16(msigLen), msigArgs]
        bytes memory execArgs = abi.encodePacked(DELAY, EXPIRATION);

        bytes[] memory guardians = new bytes[](3);
        guardians[0] = abi.encodePacked(g1);
        guardians[1] = abi.encodePacked(g2);
        guardians[2] = abi.encodePacked(g3);
        uint64[] memory weights = new uint64[](3);
        weights[0] = 1;
        weights[1] = 1;
        weights[2] = 1;
        bytes memory msigArgs = abi.encode(guardians, THRESHOLD, weights);

        setUpInstallData = abi.encodePacked(uint16(execArgs.length), execArgs, uint16(msigArgs.length), msigArgs);

        // Install as an executor, then register the module address as a MODULE-typed
        // MANAGEMENT key so SmartAccount accepts its self-targeted dispatches.
        // KeyApprovalModule does the same thing for the same reason.
        vm.startPrank(alice);
        aliceIdentity.installModule(
            2,
            /* MODULE_TYPE_EXECUTOR */
            address(recovery),
            setUpInstallData
        );
        aliceIdentity.addKeyWithData(
            keccak256(abi.encodePacked(address(recovery))),
            KeyPurposes.MANAGEMENT,
            KeyTypes.MODULE,
            abi.encodePacked(address(recovery)),
            ""
        );
        vm.stopPrank();
    }

    /// @notice Happy path. Schedule a recovery that grants newOwner the MANAGEMENT
    ///         purpose, warp past the delay, execute, then run every MANAGEMENT
    ///         gated operation as newOwner: installModule, addKey, removeKey, and
    ///         a self-targeted queued call through KeyApprovalModule. If any of
    ///         those fail, the recovered key isn't actually equivalent to the
    ///         original, which is the whole thing we're trying to prove.
    function test_recoveredKeyHasFullManagementAuthority() public {
        bytes32 salt = bytes32(uint256(1));
        bytes32 mode = bytes32(0); // CALLTYPE_SINGLE + EXECTYPE_DEFAULT

        // Payload: self-targeted addKey installing newOwner as MANAGEMENT.
        bytes memory inner = abi.encodeWithSignature(
            "addKeyWithData(bytes32,uint256,uint256,bytes,bytes)",
            keccak256(abi.encodePacked(newOwner)),
            KeyPurposes.MANAGEMENT,
            KeyTypes.ECDSA,
            abi.encodePacked(newOwner),
            ""
        );
        // ERC-7579 single-call shape: target ++ value ++ data.
        bytes memory recoveryData = abi.encodePacked(address(aliceIdentity), uint256(0), inner);

        // Digest is scoped to alice's EIP-712 domain (verifyingContract = aliceIdentity).
        // That's what stops the same signatures from being replayed against any other
        // identity that happens to use this same module singleton.
        bytes32 digest = _scheduleDigest(address(aliceIdentity), salt, mode, recoveryData);

        // Two parallel arrays. signers[i] is the signer for signatures[i].
        bytes[] memory signers = new bytes[](2);
        bytes[] memory sigs = new bytes[](2);
        signers[0] = abi.encodePacked(g1);
        signers[1] = abi.encodePacked(g2);
        sigs[0] = _sign(g1Pk, digest);
        sigs[1] = _sign(g2Pk, digest);

        bytes memory multisignature = abi.encode(signers, sigs);

        // Anyone can submit the bundle. The authorization lives in the sigs, not in msg.sender.
        recovery.startRecovery(address(aliceIdentity), salt, mode, recoveryData, multisignature);

        // Before the delay elapses the op is still Scheduled, so execute reverts.
        vm.expectRevert();
        recovery.executeRecovery(address(aliceIdentity), salt, mode, recoveryData);

        // After the delay, anyone (literally) can trigger the execution.
        vm.warp(block.timestamp + DELAY);
        recovery.executeRecovery(address(aliceIdentity), salt, mode, recoveryData);

        // Sanity check: the new MANAGEMENT key actually landed.
        assertTrue(
            IERC734(address(aliceIdentity)).keyHasPurpose(keccak256(abi.encodePacked(newOwner)), KeyPurposes.MANAGEMENT)
        );

        // Everything below this point runs as newOwner. If any of these revert,
        // the "recovered key" isn't actually a full-authority MANAGEMENT key.
        vm.startPrank(newOwner);

        // 1. installModule (gated by onlyManager on SmartAccount).
        RecoveryModule second = new RecoveryModule();
        bytes[] memory g = new bytes[](1);
        g[0] = abi.encodePacked(g1);
        uint64[] memory w = new uint64[](1);
        w[0] = 1;
        bytes memory msig2 = abi.encode(g, uint64(1), w);
        bytes memory exec2 = abi.encodePacked(uint32(2 days), uint32(30 days));
        bytes memory init2 = abi.encodePacked(uint16(exec2.length), exec2, uint16(msig2.length), msig2);
        aliceIdentity.installModule(2, address(second), init2);

        // 2. addKey directly (also onlyManager).
        address actionKey = makeAddr("recoveredActionKey");
        aliceIdentity.addKeyWithData(
            keccak256(abi.encodePacked(actionKey)), KeyPurposes.ACTION, KeyTypes.ECDSA, abi.encodePacked(actionKey), ""
        );

        // 3. removeKey on alice's old MANAGEMENT key, the one we're modelling as lost.
        aliceIdentity.removeKey(keccak256(abi.encodePacked(alice)), KeyPurposes.MANAGEMENT);
        assertFalse(
            IERC734(address(aliceIdentity)).keyHasPurpose(keccak256(abi.encodePacked(alice)), KeyPurposes.MANAGEMENT)
        );

        vm.stopPrank();

        // 4. Queue a self-targeted call through KeyApprovalModule. The queue's
        //    auto-approval for a self-target requires MANAGEMENT on the caller,
        //    so this is the strictest path that newOwner has to clear.
        vm.prank(newOwner);
        address queuedActionKey = makeAddr("queuedActionKey");
        IKeyExecutor(address(aliceIdentity))
            .execute(
                address(aliceIdentity),
                0,
                abi.encodeWithSignature(
                    "addKeyWithData(bytes32,uint256,uint256,bytes,bytes)",
                    keccak256(abi.encodePacked(queuedActionKey)),
                    KeyPurposes.ACTION,
                    KeyTypes.ECDSA,
                    abi.encodePacked(queuedActionKey),
                    ""
                )
            );
        assertTrue(
            IERC734(address(aliceIdentity))
                .keyHasPurpose(keccak256(abi.encodePacked(queuedActionKey)), KeyPurposes.ACTION)
        );
    }

    /// @notice One signature shouldn't be enough when threshold is 2. Pins this
    ///         in case anyone ever weakens the threshold check.
    function test_revertWhenBelowThreshold() public {
        bytes32 salt = bytes32(uint256(10));
        bytes32 mode = bytes32(0);
        bytes memory recoveryData = _addNewOwnerCalldata();

        bytes32 digest = _scheduleDigest(address(aliceIdentity), salt, mode, recoveryData);
        bytes[] memory signers = new bytes[](1);
        bytes[] memory sigs = new bytes[](1);
        signers[0] = abi.encodePacked(g1);
        sigs[0] = _sign(g1Pk, digest);

        vm.expectRevert();
        recovery.startRecovery(address(aliceIdentity), salt, mode, recoveryData, abi.encode(signers, sigs));
    }

    /// @notice A signature from someone who isn't a guardian must not count. Bob
    ///         signs alongside g1; bob is not in alice's guardian set, so the bundle
    ///         is effectively 1-of-2 and should be rejected.
    function test_revertWhenNonGuardianSigns() public {
        bytes32 salt = bytes32(uint256(11));
        bytes32 mode = bytes32(0);
        bytes memory recoveryData = _addNewOwnerCalldata();

        bytes32 digest = _scheduleDigest(address(aliceIdentity), salt, mode, recoveryData);
        bytes[] memory signers = new bytes[](2);
        bytes[] memory sigs = new bytes[](2);
        signers[0] = abi.encodePacked(g1);
        signers[1] = abi.encodePacked(bob); // not a guardian
        sigs[0] = _sign(g1Pk, digest);
        sigs[1] = _sign(bobPk, digest);

        vm.expectRevert();
        recovery.startRecovery(address(aliceIdentity), salt, mode, recoveryData, abi.encode(signers, sigs));
    }

    /// @notice The whole point of reading the domain from IERC5267(account) is
    ///         that a signature for alice cannot be replayed against bob. This
    ///         test verifies that, by signing for alice and trying to submit the
    ///         same bundle against bob's identity. Bob is configured identically
    ///         so the only relevant difference is the verifyingContract field
    ///         baked into the digest.
    function test_revertOnCrossIdentityReplay() public {
        // Bob gets the same config as alice. That way the only thing that differs
        // between the two startRecovery calls is the target identity itself.
        bytes memory execArgs = abi.encodePacked(DELAY, EXPIRATION);
        bytes[] memory guardians = new bytes[](3);
        guardians[0] = abi.encodePacked(g1);
        guardians[1] = abi.encodePacked(g2);
        guardians[2] = abi.encodePacked(g3);
        uint64[] memory weights = new uint64[](3);
        weights[0] = 1;
        weights[1] = 1;
        weights[2] = 1;
        bytes memory msigArgs = abi.encode(guardians, THRESHOLD, weights);
        bytes memory installData =
            abi.encodePacked(uint16(execArgs.length), execArgs, uint16(msigArgs.length), msigArgs);

        vm.startPrank(bob);
        bobIdentity.installModule(2, address(recovery), installData);
        bobIdentity.addKeyWithData(
            keccak256(abi.encodePacked(address(recovery))),
            KeyPurposes.MANAGEMENT,
            KeyTypes.MODULE,
            abi.encodePacked(address(recovery)),
            ""
        );
        vm.stopPrank();

        bytes32 salt = bytes32(uint256(12));
        bytes32 mode = bytes32(0);
        bytes memory recoveryData = _addNewOwnerCalldata();

        // Guardians sign for alice's identity.
        bytes32 aliceDigest = _scheduleDigest(address(aliceIdentity), salt, mode, recoveryData);
        bytes[] memory signers = new bytes[](2);
        bytes[] memory sigs = new bytes[](2);
        signers[0] = abi.encodePacked(g1);
        signers[1] = abi.encodePacked(g2);
        sigs[0] = _sign(g1Pk, aliceDigest);
        sigs[1] = _sign(g2Pk, aliceDigest);

        // Then we submit the same bundle against bob. It should revert because
        // the digest each guardian signed had aliceIdentity as verifyingContract,
        // and bobIdentity's domain has a different verifyingContract.
        vm.expectRevert();
        recovery.startRecovery(address(bobIdentity), salt, mode, recoveryData, abi.encode(signers, sigs));
    }

    /// @notice A guardian bundle signed for one module deployment must not be
    ///         accepted by a second module installed on the same identity with the
    ///         same guardian set, because the typed data commits to the module
    ///         address.
    function test_revertOnCrossModuleReplay() public {
        // Install a second module on alice with the exact same config as `recovery`.
        RecoveryModule other = new RecoveryModule();
        bytes memory execArgs = abi.encodePacked(DELAY, EXPIRATION);
        bytes[] memory guardians = new bytes[](3);
        guardians[0] = abi.encodePacked(g1);
        guardians[1] = abi.encodePacked(g2);
        guardians[2] = abi.encodePacked(g3);
        uint64[] memory weights = new uint64[](3);
        weights[0] = 1;
        weights[1] = 1;
        weights[2] = 1;
        bytes memory msigArgs = abi.encode(guardians, THRESHOLD, weights);
        bytes memory installData =
            abi.encodePacked(uint16(execArgs.length), execArgs, uint16(msigArgs.length), msigArgs);
        vm.prank(alice);
        aliceIdentity.installModule(2, address(other), installData);

        bytes32 salt = bytes32(uint256(13));
        bytes32 mode = bytes32(0);
        bytes memory recoveryData = _addNewOwnerCalldata();

        // Guardians sign for `recovery`, not `other`.
        bytes32 digest = _scheduleDigest(address(aliceIdentity), salt, mode, recoveryData);
        bytes[] memory signers = new bytes[](2);
        bytes[] memory sigs = new bytes[](2);
        signers[0] = abi.encodePacked(g1);
        signers[1] = abi.encodePacked(g2);
        sigs[0] = _sign(g1Pk, digest);
        sigs[1] = _sign(g2Pk, digest);

        // Same identity, same guardians, same calldata: still rejected by `other`.
        vm.expectRevert();
        other.startRecovery(address(aliceIdentity), salt, mode, recoveryData, abi.encode(signers, sigs));

        // And accepted by the module it was signed for.
        recovery.startRecovery(address(aliceIdentity), salt, mode, recoveryData, abi.encode(signers, sigs));
    }

    /// @notice Schedule signatures and cancel signatures use different EIP-712
    ///         typehashes, so a schedule bundle should not double as a cancel
    ///         bundle. Otherwise guardians who agreed to schedule a recovery
    ///         would implicitly authorize cancelling it too.
    function test_revertWhenScheduleSigReplayedAsCancel() public {
        bytes32 salt = bytes32(uint256(13));
        bytes32 mode = bytes32(0);
        bytes memory recoveryData = _addNewOwnerCalldata();

        // First, schedule with a real quorum so there's something to attempt cancelling.
        bytes32 scheduleDigest = _scheduleDigest(address(aliceIdentity), salt, mode, recoveryData);
        bytes[] memory signers = new bytes[](2);
        bytes[] memory sigs = new bytes[](2);
        signers[0] = abi.encodePacked(g1);
        signers[1] = abi.encodePacked(g2);
        sigs[0] = _sign(g1Pk, scheduleDigest);
        sigs[1] = _sign(g2Pk, scheduleDigest);
        recovery.startRecovery(address(aliceIdentity), salt, mode, recoveryData, abi.encode(signers, sigs));

        // Now try to cancel by handing in the schedule signatures. The default
        // caller is the test contract, not the identity, so OZ takes the multisig
        // branch. That branch validates against CANCEL_RECOVER_TYPEHASH, so the
        // schedule digest won't match.
        vm.expectRevert();
        recovery.cancelRecovery(address(aliceIdentity), salt, mode, recoveryData, abi.encode(signers, sigs));
    }

    /// @notice There are two cancel paths. The account-self path is covered in
    ///         test_accountSelfCancelStopsRecovery; this one covers the guardian
    ///         quorum path. We sign a fresh CANCEL bundle (different guardians
    ///         than the schedulers, for good measure) and submit from an
    ///         unrelated caller.
    function test_guardianQuorumCanCancel() public {
        bytes32 salt = bytes32(uint256(14));
        bytes32 mode = bytes32(0);
        bytes memory recoveryData = _addNewOwnerCalldata();

        // Same setup as above: schedule first so there's something to cancel.
        bytes32 scheduleDigest = _scheduleDigest(address(aliceIdentity), salt, mode, recoveryData);
        bytes[] memory signers = new bytes[](2);
        bytes[] memory sigs = new bytes[](2);
        signers[0] = abi.encodePacked(g1);
        signers[1] = abi.encodePacked(g2);
        sigs[0] = _sign(g1Pk, scheduleDigest);
        sigs[1] = _sign(g2Pk, scheduleDigest);
        recovery.startRecovery(address(aliceIdentity), salt, mode, recoveryData, abi.encode(signers, sigs));

        // Sign a fresh bundle over the CANCEL typehash. The caller (bob) doesn't
        // matter to OZ, only the signatures do.
        bytes32 cancelDigest = _cancelDigest(address(aliceIdentity), salt, mode, recoveryData);
        bytes[] memory cSigners = new bytes[](2);
        bytes[] memory cSigs = new bytes[](2);
        cSigners[0] = abi.encodePacked(g1);
        cSigners[1] = abi.encodePacked(g3); // different guardian than the scheduler
        cSigs[0] = _sign(g1Pk, cancelDigest);
        cSigs[1] = _sign(g3Pk, cancelDigest);

        vm.prank(bob);
        recovery.cancelRecovery(address(aliceIdentity), salt, mode, recoveryData, abi.encode(cSigners, cSigs));

        // Execute after the delay should now fail, because the op is Canceled.
        vm.warp(block.timestamp + DELAY);
        vm.expectRevert();
        recovery.executeRecovery(address(aliceIdentity), salt, mode, recoveryData);
    }

    /// @notice Sanity check on the weighted multisig: with weights {g1:3, g2:1,
    ///         g3:1} and threshold 3, g1 alone should be enough. If this fails,
    ///         the multisig is counting signatures instead of summing weights.
    function test_weightedThresholdReachedBySingleHeavyGuardian() public {
        // We install a fresh module on bob's identity with the weighted config.
        // Using a separate module + identity avoids stepping on the default
        // setUp() install on alice.
        RecoveryModule heavyRecovery = new RecoveryModule();

        bytes memory execArgs = abi.encodePacked(DELAY, EXPIRATION);
        bytes[] memory guardians = new bytes[](3);
        guardians[0] = abi.encodePacked(g1);
        guardians[1] = abi.encodePacked(g2);
        guardians[2] = abi.encodePacked(g3);
        uint64[] memory weights = new uint64[](3);
        weights[0] = 3; // g1 has weight 3
        weights[1] = 1;
        weights[2] = 1;
        uint64 weightedThreshold = 3;
        bytes memory msigArgs = abi.encode(guardians, weightedThreshold, weights);
        bytes memory installData =
            abi.encodePacked(uint16(execArgs.length), execArgs, uint16(msigArgs.length), msigArgs);

        // bob has no recovery module installed yet, so we install the weighted one.
        vm.startPrank(bob);
        bobIdentity.installModule(2, address(heavyRecovery), installData);
        bobIdentity.addKeyWithData(
            keccak256(abi.encodePacked(address(heavyRecovery))),
            KeyPurposes.MANAGEMENT,
            KeyTypes.MODULE,
            abi.encodePacked(address(heavyRecovery)),
            ""
        );
        vm.stopPrank();

        bytes32 salt = bytes32(uint256(15));
        bytes32 mode = bytes32(0);
        bytes memory recoveryData = _addNewOwnerCalldataFor(address(bobIdentity));

        // One signature, from g1, who has weight 3. Threshold is 3, so this alone passes.
        bytes32 digest = _scheduleDigestFor(heavyRecovery, address(bobIdentity), salt, mode, recoveryData);
        bytes[] memory signers = new bytes[](1);
        bytes[] memory sigs = new bytes[](1);
        signers[0] = abi.encodePacked(g1);
        sigs[0] = _sign(g1Pk, digest);

        heavyRecovery.startRecovery(address(bobIdentity), salt, mode, recoveryData, abi.encode(signers, sigs));

        vm.warp(block.timestamp + DELAY);
        heavyRecovery.executeRecovery(address(bobIdentity), salt, mode, recoveryData);

        assertTrue(
            IERC734(address(bobIdentity)).keyHasPurpose(keccak256(abi.encodePacked(newOwner)), KeyPurposes.MANAGEMENT)
        );
    }

    /// @notice The account can cancel a pending recovery on its own, without a
    ///         quorum. We schedule one, cancel as the identity, warp past the
    ///         delay, and confirm execute now rejects (op is Canceled).
    function test_accountSelfCancelStopsRecovery() public {
        bytes32 salt = bytes32(uint256(2));
        bytes32 mode = bytes32(0);
        bytes memory inner = abi.encodeWithSignature(
            "addKeyWithData(bytes32,uint256,uint256,bytes,bytes)",
            keccak256(abi.encodePacked(newOwner)),
            KeyPurposes.MANAGEMENT,
            KeyTypes.ECDSA,
            abi.encodePacked(newOwner),
            ""
        );
        bytes memory recoveryData = abi.encodePacked(address(aliceIdentity), uint256(0), inner);

        bytes32 digest = _scheduleDigest(address(aliceIdentity), salt, mode, recoveryData);
        bytes[] memory signers = new bytes[](2);
        bytes[] memory sigs = new bytes[](2);
        signers[0] = abi.encodePacked(g1);
        signers[1] = abi.encodePacked(g2);
        sigs[0] = _sign(g1Pk, digest);
        sigs[1] = _sign(g2Pk, digest);
        recovery.startRecovery(address(aliceIdentity), salt, mode, recoveryData, abi.encode(signers, sigs));

        // Account self-cancels.
        vm.prank(address(aliceIdentity));
        recovery.cancelRecovery(address(aliceIdentity), salt, mode, recoveryData);

        // Execute now reverts because the operation is in Canceled state.
        vm.warp(block.timestamp + DELAY);
        vm.expectRevert();
        recovery.executeRecovery(address(aliceIdentity), salt, mode, recoveryData);
    }

    // ---- account-side cancel and reconfiguration ----

    /// @notice alice (MANAGEMENT) cancels a pending recovery from a plain transaction. Her call
    ///         goes through the identity's KeyApprovalModule queue, which auto-approves for
    ///         MANAGEMENT and makes the account call `execute` on itself. That self-call then
    ///         targets the recovery module, so the module sees the identity as caller, which is
    ///         what its owner cancel path requires.
    function test_managementKeyCancelsRecovery_endToEnd() public {
        bytes32 salt = bytes32(uint256(31));
        bytes32 mode = bytes32(0);
        bytes memory recoveryData = _addNewOwnerCalldata();

        bytes32 digest = _scheduleDigest(address(aliceIdentity), salt, mode, recoveryData);
        bytes[] memory signers = new bytes[](2);
        bytes[] memory sigs = new bytes[](2);
        signers[0] = abi.encodePacked(g1);
        signers[1] = abi.encodePacked(g2);
        sigs[0] = _sign(g1Pk, digest);
        sigs[1] = _sign(g2Pk, digest);
        recovery.startRecovery(address(aliceIdentity), salt, mode, recoveryData, abi.encode(signers, sigs));

        bytes memory cancelCall = abi.encodeWithSignature(
            "cancelRecovery(address,bytes32,bytes32,bytes)", address(aliceIdentity), salt, mode, recoveryData
        );
        vm.prank(alice);
        IKeyExecutor(address(aliceIdentity)).execute(address(aliceIdentity), 0, _recoveryModuleCall(cancelCall));

        // The canceled operation can never execute.
        vm.warp(block.timestamp + DELAY);
        vm.expectRevert();
        recovery.executeRecovery(address(aliceIdentity), salt, mode, recoveryData);
    }

    /// @notice Guardians and parameters can be changed after install: alice swaps g3 for a new
    ///         guardian, raises the threshold, and updates the delay and expiration, all through
    ///         the same route as the cancel test above.
    function test_managementKeyRotatesGuardiansAndConfig_endToEnd() public {
        (address g4,) = makeAddrAndKey("guardian4");
        bytes[] memory toRemove = new bytes[](1);
        toRemove[0] = abi.encodePacked(g3);
        bytes[] memory toAdd = new bytes[](1);
        toAdd[0] = abi.encodePacked(g4);

        vm.startPrank(alice);
        IKeyExecutor(address(aliceIdentity))
            .execute(
                address(aliceIdentity), 0, _recoveryModuleCall(abi.encodeCall(recovery.removeGuardians, (toRemove)))
            );
        IKeyExecutor(address(aliceIdentity))
            .execute(address(aliceIdentity), 0, _recoveryModuleCall(abi.encodeCall(recovery.addGuardians, (toAdd))));
        IKeyExecutor(address(aliceIdentity))
            .execute(
                address(aliceIdentity),
                0,
                _recoveryModuleCall(abi.encodeWithSignature("setThreshold(uint64)", uint64(3)))
            );
        IKeyExecutor(address(aliceIdentity))
            .execute(
                address(aliceIdentity),
                0,
                _recoveryModuleCall(abi.encodeWithSignature("setDelay(uint32)", uint32(2 days)))
            );
        IKeyExecutor(address(aliceIdentity))
            .execute(
                address(aliceIdentity),
                0,
                _recoveryModuleCall(abi.encodeWithSignature("setExpiration(uint32)", uint32(60 days)))
            );
        vm.stopPrank();

        assertFalse(recovery.isGuardian(address(aliceIdentity), abi.encodePacked(g3)), "g3 rotated out");
        assertTrue(recovery.isGuardian(address(aliceIdentity), abi.encodePacked(g4)), "g4 rotated in");
        assertEq(recovery.getGuardianCount(address(aliceIdentity)), 3, "guardian count unchanged");
        assertEq(recovery.threshold(address(aliceIdentity)), 3, "threshold raised");
        assertEq(recovery.getExpiration(address(aliceIdentity)), uint32(60 days), "expiration retuned");
        // Delay increases take effect after a transition period; the new value is pending.
        (, uint32 pendingDelay,) = recovery.getDelay(address(aliceIdentity));
        assertEq(pendingDelay, uint32(2 days), "delay change scheduled");
    }

    /// @notice The nested route needs MANAGEMENT: david (ACTION) queues the same call, the
    ///         queue module refuses to auto-run a self-target for ACTION, and nothing changes.
    function test_actionKeyCannotReachRecoveryConfig() public {
        vm.prank(david);
        IKeyExecutor(address(aliceIdentity))
            .execute(
                address(aliceIdentity),
                0,
                _recoveryModuleCall(abi.encodeWithSignature("setThreshold(uint64)", uint64(1)))
            );
        assertEq(recovery.threshold(address(aliceIdentity)), THRESHOLD, "ACTION key must not change the config");
    }

    /// @notice A dispatched call straight at the module is still rejected; only the account
    ///         itself gets through the module-target guard.
    function test_directDispatchToRecoveryStillBlocked() public {
        bytes memory cancelCall = abi.encodeWithSignature(
            "cancelRecovery(address,bytes32,bytes32,bytes)", address(aliceIdentity), bytes32(0), bytes32(0), bytes("")
        );
        bytes memory callData = abi.encodeCall(
            IERC7579Execution.execute, (bytes32(0), abi.encodePacked(address(recovery), uint256(0), cancelCall))
        );

        vm.prank(ENTRY_POINT);
        (bool ok, bytes memory ret) = address(aliceIdentity).call(callData);
        assertFalse(ok, "dispatch into the recovery module must stay blocked");
        assertEq(ret, abi.encodeWithSelector(Errors.ModuleTargetBlocked.selector, address(recovery)));
    }

    // ---- uninstall and reinstall ----

    /// @notice A recovery scheduled on one installation cannot run after the module is
    ///         uninstalled, neither while the module is out nor after a reinstall: either way
    ///         the schedule belongs to a previous generation and execute reverts. The account
    ///         can still cancel it, and guardians can schedule a fresh recovery on the new
    ///         installation.
    function test_scheduledRecoveryDoesNotSurviveUninstall() public {
        bytes32 salt = bytes32(uint256(41));
        bytes32 mode = bytes32(0);
        bytes memory recoveryData = _addNewOwnerCalldata();
        recovery.startRecovery(
            address(aliceIdentity),
            salt,
            mode,
            recoveryData,
            _guardianBundle(_scheduleDigest(address(aliceIdentity), salt, mode, recoveryData))
        );

        vm.prank(alice);
        aliceIdentity.uninstallModule(2, address(recovery), "");

        // Past the delay, but the uninstall moved the generation, so the module refuses first.
        bytes32 id = recovery.hashOperation(address(aliceIdentity), salt, mode, recoveryData);
        vm.warp(block.timestamp + DELAY + 1);
        vm.expectRevert(abi.encodeWithSelector(Errors.RecoveryScheduledUnderPreviousInstall.selector, id));
        recovery.executeRecovery(address(aliceIdentity), salt, mode, recoveryData);

        _reinstall(aliceIdentity, alice);

        // OZ's state view still says Ready: it cannot see the generation. Execute refuses.
        assertEq(
            uint8(recovery.state(address(aliceIdentity), salt, mode, recoveryData)),
            uint8(ERC7579DelayedExecutor.OperationState.Ready)
        );
        vm.expectRevert(abi.encodeWithSelector(Errors.RecoveryScheduledUnderPreviousInstall.selector, id));
        recovery.executeRecovery(address(aliceIdentity), salt, mode, recoveryData);
        assertFalse(
            IERC734(address(aliceIdentity)).keyHasPurpose(keccak256(abi.encodePacked(newOwner)), KeyPurposes.MANAGEMENT)
        );

        // The account can still clear the stale schedule.
        bytes memory cancelCall = abi.encodeWithSignature(
            "cancelRecovery(address,bytes32,bytes32,bytes)", address(aliceIdentity), salt, mode, recoveryData
        );
        vm.prank(alice);
        IKeyExecutor(address(aliceIdentity)).execute(address(aliceIdentity), 0, _recoveryModuleCall(cancelCall));
        assertEq(
            uint8(recovery.state(address(aliceIdentity), salt, mode, recoveryData)),
            uint8(ERC7579DelayedExecutor.OperationState.Canceled)
        );

        // A fresh schedule on the new installation goes through as usual.
        bytes32 freshSalt = bytes32(uint256(42));
        recovery.startRecovery(
            address(aliceIdentity),
            freshSalt,
            mode,
            recoveryData,
            _guardianBundle(_scheduleDigest(address(aliceIdentity), freshSalt, mode, recoveryData))
        );
        vm.warp(block.timestamp + DELAY);
        recovery.executeRecovery(address(aliceIdentity), freshSalt, mode, recoveryData);
        assertTrue(
            IERC734(address(aliceIdentity)).keyHasPurpose(keccak256(abi.encodePacked(newOwner)), KeyPurposes.MANAGEMENT)
        );
    }

    /// @notice The account can call `onUninstall` on its own module without going through
    ///         `uninstallModule`. Guardians and threshold are cleared but the module stays
    ///         installed with its MANAGEMENT key, so the account no longer refuses its dispatch.
    ///         A recovery scheduled before must still be dead.
    function test_RevertWhen_ExecutingARecoveryScheduledBeforeADirectOnUninstall() public {
        bytes32 salt = bytes32(uint256(47));
        bytes32 mode = bytes32(0);
        bytes memory recoveryData = _addNewOwnerCalldata();
        recovery.startRecovery(
            address(aliceIdentity),
            salt,
            mode,
            recoveryData,
            _guardianBundle(_scheduleDigest(address(aliceIdentity), salt, mode, recoveryData))
        );

        bytes memory onUninstallCall = abi.encodeWithSignature("onUninstall(bytes)", bytes(""));
        vm.prank(alice);
        IKeyExecutor(address(aliceIdentity)).execute(address(aliceIdentity), 0, _recoveryModuleCall(onUninstallCall));
        assertTrue(aliceIdentity.isModuleInstalled(2, address(recovery), ""));

        bytes32 id = recovery.hashOperation(address(aliceIdentity), salt, mode, recoveryData);
        vm.warp(block.timestamp + DELAY + 1);
        vm.expectRevert(abi.encodeWithSelector(Errors.RecoveryScheduledUnderPreviousInstall.selector, id));
        recovery.executeRecovery(address(aliceIdentity), salt, mode, recoveryData);
        assertFalse(
            IERC734(address(aliceIdentity)).keyHasPurpose(keccak256(abi.encodePacked(newOwner)), KeyPurposes.MANAGEMENT)
        );
    }

    /// @notice Guardian approvals only sign salt, mode and payload, so they stay valid for as
    ///         long as the module is deployed. The operation id must therefore stay taken
    ///         across a reinstall, or the approval that scheduled the recovery the owner
    ///         uninstalled to stop could simply be submitted again.
    function test_RevertWhen_ApprovalOfStoppedRecoveryIsResubmittedAfterReinstall() public {
        bytes32 salt = bytes32(uint256(44));
        bytes32 mode = bytes32(0);
        bytes memory recoveryData = _addNewOwnerCalldata();
        bytes memory approval = _guardianBundle(_scheduleDigest(address(aliceIdentity), salt, mode, recoveryData));
        recovery.startRecovery(address(aliceIdentity), salt, mode, recoveryData, approval);

        vm.prank(alice);
        aliceIdentity.uninstallModule(2, address(recovery), "");
        _reinstall(aliceIdentity, alice);

        bytes32 id = recovery.hashOperation(address(aliceIdentity), salt, mode, recoveryData);
        vm.expectRevert(
            abi.encodeWithSelector(
                ERC7579DelayedExecutor.ERC7579ExecutorUnexpectedOperationState.selector,
                id,
                ERC7579DelayedExecutor.OperationState.Scheduled,
                bytes32(uint256(1) << uint8(ERC7579DelayedExecutor.OperationState.Unknown))
            )
        );
        recovery.startRecovery(address(aliceIdentity), salt, mode, recoveryData, approval);

        vm.warp(block.timestamp + DELAY + 1);
        vm.expectRevert(abi.encodeWithSelector(Errors.RecoveryScheduledUnderPreviousInstall.selector, id));
        recovery.executeRecovery(address(aliceIdentity), salt, mode, recoveryData);
        assertFalse(
            IERC734(address(aliceIdentity)).keyHasPurpose(keccak256(abi.encodePacked(newOwner)), KeyPurposes.MANAGEMENT)
        );
    }

    /// @notice Same approval, after the recovery already ran. The owner then removes the
    ///         recovered key and reinstalls the module. Resubmitting the old approval must
    ///         not put that key back.
    function test_RevertWhen_ApprovalOfExecutedRecoveryIsResubmittedAfterReinstall() public {
        bytes32 salt = bytes32(uint256(45));
        bytes32 mode = bytes32(0);
        bytes memory recoveryData = _addNewOwnerCalldata();
        bytes memory approval = _guardianBundle(_scheduleDigest(address(aliceIdentity), salt, mode, recoveryData));
        recovery.startRecovery(address(aliceIdentity), salt, mode, recoveryData, approval);
        vm.warp(block.timestamp + DELAY);
        recovery.executeRecovery(address(aliceIdentity), salt, mode, recoveryData);

        vm.startPrank(alice);
        aliceIdentity.removeKey(keccak256(abi.encodePacked(newOwner)), KeyPurposes.MANAGEMENT);
        aliceIdentity.uninstallModule(2, address(recovery), "");
        vm.stopPrank();
        _reinstall(aliceIdentity, alice);

        bytes32 id = recovery.hashOperation(address(aliceIdentity), salt, mode, recoveryData);
        vm.expectRevert(
            abi.encodeWithSelector(
                ERC7579DelayedExecutor.ERC7579ExecutorUnexpectedOperationState.selector,
                id,
                ERC7579DelayedExecutor.OperationState.Executed,
                bytes32(uint256(1) << uint8(ERC7579DelayedExecutor.OperationState.Unknown))
            )
        );
        recovery.startRecovery(address(aliceIdentity), salt, mode, recoveryData, approval);

        vm.warp(block.timestamp + DELAY + 1);
        vm.expectRevert(abi.encodeWithSelector(Errors.RecoveryScheduledUnderPreviousInstall.selector, id));
        recovery.executeRecovery(address(aliceIdentity), salt, mode, recoveryData);
        assertFalse(
            IERC734(address(aliceIdentity)).keyHasPurpose(keccak256(abi.encodePacked(newOwner)), KeyPurposes.MANAGEMENT)
        );
    }

    /// @notice An id that was never scheduled carries no generation, so the generation check
    ///         stays out of the way and OZ reports it as unknown, the same as before this module
    ///         existed.
    function test_RevertWhen_ExecutingARecoveryThatWasNeverScheduled() public {
        bytes32 salt = bytes32(uint256(46));
        bytes32 mode = bytes32(0);
        bytes memory recoveryData = _addNewOwnerCalldata();
        bytes32 id = recovery.hashOperation(address(aliceIdentity), salt, mode, recoveryData);

        vm.expectRevert(
            abi.encodeWithSelector(
                ERC7579DelayedExecutor.ERC7579ExecutorUnexpectedOperationState.selector,
                id,
                ERC7579DelayedExecutor.OperationState.Unknown,
                bytes32(uint256(1) << uint8(ERC7579DelayedExecutor.OperationState.Ready))
            )
        );
        recovery.executeRecovery(address(aliceIdentity), salt, mode, recoveryData);
    }

    /// @notice The generation is per account. Alice uninstalling and reinstalling leaves a
    ///         recovery scheduled on bob's identity exactly where it was.
    function test_uninstallOnOneAccountLeavesOtherSchedulesAlone() public {
        _reinstall(bobIdentity, bob);

        bytes32 salt = bytes32(uint256(43));
        bytes32 mode = bytes32(0);
        bytes memory recoveryData = _addNewOwnerCalldataFor(address(bobIdentity));
        recovery.startRecovery(
            address(bobIdentity),
            salt,
            mode,
            recoveryData,
            _guardianBundle(_scheduleDigest(address(bobIdentity), salt, mode, recoveryData))
        );

        vm.prank(alice);
        aliceIdentity.uninstallModule(2, address(recovery), "");
        vm.warp(block.timestamp + DELAY + 1);
        _reinstall(aliceIdentity, alice);

        recovery.executeRecovery(address(bobIdentity), salt, mode, recoveryData);
        assertTrue(
            IERC734(address(bobIdentity)).keyHasPurpose(keccak256(abi.encodePacked(newOwner)), KeyPurposes.MANAGEMENT)
        );
    }

    /// @notice A recovery in TRY mode is refused at scheduling. Anyone can run a ready recovery,
    ///         and with too little gas a TRY recovery would be used up without adding the key.
    function test_startRecovery_RevertWhen_GuardiansApproveTryMode() public {
        bytes32 salt = bytes32(uint256(47));
        bytes32 singleCallInTryMode = bytes32(abi.encodePacked(ERC7579Utils.CALLTYPE_SINGLE, ERC7579Utils.EXECTYPE_TRY));
        bytes memory recoveryData = _addNewOwnerCalldata();
        bytes memory approvals =
            _guardianBundle(_scheduleDigest(address(aliceIdentity), salt, singleCallInTryMode, recoveryData));

        vm.expectRevert(abi.encodeWithSelector(Errors.UnsupportedExecutionMode.selector, singleCallInTryMode));
        recovery.startRecovery(address(aliceIdentity), salt, singleCallInTryMode, recoveryData, approvals);
    }

    /// @notice A recovery that calls the account's own `execute` is refused at scheduling: the
    ///         inner call could run in TRY mode and use the recovery up without adding the key.
    function test_startRecovery_RevertWhen_TheRecoveryCallsTheAccountExecute() public {
        bytes32 salt = bytes32(uint256(48));
        bytes32 tryMode = bytes32(abi.encodePacked(ERC7579Utils.CALLTYPE_SINGLE, ERC7579Utils.EXECTYPE_TRY));
        bytes memory innerExecute = abi.encodeCall(IERC7579Execution.execute, (tryMode, _addNewOwnerCalldata()));
        bytes memory recoveryData = abi.encodePacked(address(aliceIdentity), uint256(0), innerExecute);
        bytes memory approvals =
            _guardianBundle(_scheduleDigest(address(aliceIdentity), salt, bytes32(0), recoveryData));

        vm.expectRevert(Errors.RecoveryCallsAccountExecute.selector);
        recovery.startRecovery(address(aliceIdentity), salt, bytes32(0), recoveryData, approvals);
    }

    /// @notice The same holds for one call of a batch, including a zero target, which the
    ///         account runs against itself.
    function test_startRecovery_RevertWhen_ABatchCallCallsTheAccountExecute() public {
        bytes32 salt = bytes32(uint256(49));
        bytes32 batchMode = bytes32(abi.encodePacked(ERC7579Utils.CALLTYPE_BATCH));
        bytes memory innerExecute = abi.encodeCall(IERC7579Execution.execute, (bytes32(0), _addNewOwnerCalldata()));
        Execution[] memory batch = new Execution[](2);
        batch[0] = Execution({ target: makeAddr("harmlessTarget"), value: 0, callData: "" });
        batch[1] = Execution({ target: address(0), value: 0, callData: innerExecute });
        bytes memory recoveryData = abi.encode(batch);
        bytes memory approvals = _guardianBundle(_scheduleDigest(address(aliceIdentity), salt, batchMode, recoveryData));

        vm.expectRevert(Errors.RecoveryCallsAccountExecute.selector);
        recovery.startRecovery(address(aliceIdentity), salt, batchMode, recoveryData, approvals);
    }

    /// @notice A DELEGATECALL recovery is refused at scheduling: its target runs as the account,
    ///         so the module cannot inspect what it does.
    function test_startRecovery_RevertWhen_GuardiansApproveADelegateCall() public {
        bytes32 salt = bytes32(uint256(50));
        bytes32 delegateCallMode = bytes32(abi.encodePacked(ERC7579Utils.CALLTYPE_DELEGATECALL));
        bytes memory recoveryData = abi.encodePacked(makeAddr("delegateTarget"), "");
        bytes memory approvals =
            _guardianBundle(_scheduleDigest(address(aliceIdentity), salt, delegateCallMode, recoveryData));

        vm.expectRevert(abi.encodeWithSelector(Errors.UnsupportedExecutionMode.selector, delegateCallMode));
        recovery.startRecovery(address(aliceIdentity), salt, delegateCallMode, recoveryData, approvals);
    }

    /// @notice Uninstalling clears every guardian or reverts. With 24 guardians, the lowest gas
    ///         limit at which the uninstall succeeds still leaves no guardian behind.
    function test_uninstallModule_atTheLowestGasThatSucceeds_leavesNoGuardian() public {
        uint256 guardianCount = 24;
        RecoveryModule largeRecovery = new RecoveryModule();
        bytes[] memory guardians = new bytes[](guardianCount);
        uint64[] memory weights = new uint64[](guardianCount);
        for (uint256 i = 0; i < guardianCount; i++) {
            guardians[i] = abi.encodePacked(makeAddr(string(abi.encodePacked("guardian", vm.toString(i)))));
            weights[i] = 1;
        }
        bytes memory execArgs = abi.encodePacked(DELAY, EXPIRATION);
        bytes memory msigArgs = abi.encode(guardians, THRESHOLD, weights);
        bytes memory installData =
            abi.encodePacked(uint16(execArgs.length), execArgs, uint16(msigArgs.length), msigArgs);
        vm.prank(alice);
        aliceIdentity.installModule(2, address(largeRecovery), installData);
        assertEq(largeRecovery.getGuardianCount(address(aliceIdentity)), guardianCount);

        // Raise the gas limit until the uninstall succeeds; every failed try is rolled back.
        bytes memory uninstallCall = abi.encodeCall(aliceIdentity.uninstallModule, (2, address(largeRecovery), ""));
        bool uninstalled = false;
        for (uint256 gasLimit = 50_000; !uninstalled && gasLimit < 2_000_000; gasLimit += 1000) {
            uint256 snapshotId = vm.snapshotState();
            vm.cool(address(largeRecovery)); // cold storage, as in a real transaction
            vm.prank(alice);
            (uninstalled,) = address(aliceIdentity).call{ gas: gasLimit }(uninstallCall);
            if (!uninstalled) vm.revertToState(snapshotId);
        }

        assertTrue(uninstalled, "the uninstall succeeded at some gas limit");
        assertFalse(aliceIdentity.isModuleInstalled(2, address(largeRecovery), ""), "uninstalled");
        assertEq(largeRecovery.getGuardianCount(address(aliceIdentity)), 0, "no guardian left behind");
    }

    // ---- helpers ----

    /// @dev Installs the module on `identity` with the setUp guardian config and registers its
    ///      MODULE key, the same two steps setUp runs for alice.
    function _reinstall(Identity identity, address manager) internal {
        vm.startPrank(manager);
        identity.installModule(2, address(recovery), setUpInstallData);
        identity.addKeyWithData(
            keccak256(abi.encodePacked(address(recovery))),
            KeyPurposes.MANAGEMENT,
            KeyTypes.MODULE,
            abi.encodePacked(address(recovery)),
            ""
        );
        vm.stopPrank();
    }

    /// @dev g1 + g2 signatures over `digest`, which meets the setUp threshold of 2.
    function _guardianBundle(bytes32 digest) internal view returns (bytes memory) {
        bytes[] memory signers = new bytes[](2);
        bytes[] memory sigs = new bytes[](2);
        signers[0] = abi.encodePacked(g1);
        signers[1] = abi.encodePacked(g2);
        sigs[0] = _sign(g1Pk, digest);
        sigs[1] = _sign(g2Pk, digest);
        return abi.encode(signers, sigs);
    }

    /// @dev Wraps a call to the recovery module in an inner `execute`. Queue this at the
    ///      identity with `to = identity` and the account calls `execute` on itself, and that
    ///      self-call is allowed to target its own module.
    function _recoveryModuleCall(bytes memory moduleCall) internal view returns (bytes memory) {
        return abi.encodeCall(
            IERC7579Execution.execute, (bytes32(0), abi.encodePacked(address(recovery), uint256(0), moduleCall))
        );
    }

    /// @dev Builds the SCHEDULE digest a guardian needs to sign. The domain we use
    ///      here is the identity's, not the module's, because OZ's _getTypedHash
    ///      reads it via IERC5267(account).eip712Domain(). The struct commits to the
    ///      module address, so the same bundle is rejected by any other module.
    function _scheduleDigest(address account, bytes32 salt, bytes32 mode, bytes memory recoveryData)
        internal
        view
        returns (bytes32)
    {
        bytes32 structHash = keccak256(
            abi.encode(recovery.SCHEDULE_RECOVER_TYPEHASH(), address(recovery), salt, mode, keccak256(recoveryData))
        );
        return _domainHash(account, structHash);
    }

    function _domainHash(address account, bytes32 structHash) internal view returns (bytes32) {
        (, string memory name, string memory version, uint256 chainId, address verifyingContract,,) =
            Identity(payable(account)).eip712Domain();
        bytes32 domainSeparator = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes(name)),
                keccak256(bytes(version)),
                chainId,
                verifyingContract
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator, structHash));
    }

    function _sign(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    /// @dev Same idea as _scheduleDigest, but for the CANCEL typehash.
    function _cancelDigest(address account, bytes32 salt, bytes32 mode, bytes memory recoveryData)
        internal
        view
        returns (bytes32)
    {
        bytes32 structHash = keccak256(
            abi.encode(recovery.CANCEL_RECOVER_TYPEHASH(), address(recovery), salt, mode, keccak256(recoveryData))
        );
        return _domainHash(account, structHash);
    }

    /// @dev The recovery payload most tests reuse: a self-targeted addKey that
    ///      installs newOwner as MANAGEMENT on alice's identity.
    function _addNewOwnerCalldata() internal view returns (bytes memory) {
        return _addNewOwnerCalldataFor(address(aliceIdentity));
    }

    /// @dev Same payload, but for whichever account you pass in.
    function _addNewOwnerCalldataFor(address account) internal view returns (bytes memory) {
        bytes memory inner = abi.encodeWithSignature(
            "addKeyWithData(bytes32,uint256,uint256,bytes,bytes)",
            keccak256(abi.encodePacked(newOwner)),
            KeyPurposes.MANAGEMENT,
            KeyTypes.ECDSA,
            abi.encodePacked(newOwner),
            ""
        );
        return abi.encodePacked(account, uint256(0), inner);
    }

    /// @dev Like _scheduleDigest, but lets you point at a specific module instance.
    ///      Needed by the weighted-threshold test, which uses a second module.
    function _scheduleDigestFor(
        RecoveryModule mod,
        address account,
        bytes32 salt,
        bytes32 mode,
        bytes memory recoveryData
    ) internal view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(mod.SCHEDULE_RECOVER_TYPEHASH(), address(mod), salt, mode, keccak256(recoveryData))
        );
        return _domainHash(account, structHash);
    }

}
