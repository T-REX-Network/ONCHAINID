// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.27;

import { IdentityHelper } from "../helpers/IdentityHelper.sol";
import { OnchainIDSetup } from "../helpers/OnchainIDSetup.sol";
import { MockTwoSidedERC7786Gateway } from "../mocks/MockTwoSidedERC7786Gateway.sol";
import { ERC4337Utils } from "@openzeppelin/contracts/account/utils/ERC4337Utils.sol";
import { ERC7579Utils, Execution } from "@openzeppelin/contracts/account/utils/draft-ERC7579Utils.sol";
import { IAccount, PackedUserOperation } from "@openzeppelin/contracts/interfaces/IERC4337.sol";
import { IERC7579Execution } from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";
import { InteroperableAddress } from "@openzeppelin/contracts/utils/draft-InteroperableAddress.sol";
import { Identity } from "contracts/Identity.sol";
import { IIdentityFactory } from "contracts/factory/IIdentityFactory.sol";
import { IdentityFactory } from "contracts/factory/IdentityFactory.sol";
import { IKeyExecutor } from "contracts/interface/IKeyExecutor.sol";
import { Errors } from "contracts/libraries/Errors.sol";
import { IdentityTypes } from "contracts/libraries/IdentityTypes.sol";
import { KeyPurposes } from "contracts/libraries/KeyPurposes.sol";
import { KeyTypes } from "contracts/libraries/KeyTypes.sol";
import { KeyApprovalModule } from "contracts/modules/executors/KeyApprovalModule.sol";
import { Structs } from "contracts/storage/Structs.sol";

/// @notice An identity that exists on a source chain only has no record in the home factory, so
///         the home factory cannot tell its address from an ordinary wallet. The guard sits on
///         the source chain: a message sent from the identity through a gateway proposes links in
///         its name, so the gateways its factory knows are management-grade there, and an ACTION
///         key cannot send one.
///
///         One EVM plays both chains here, so the source chain gets its own stack: two chains
///         never share factory state, even with the factory at the same address. The gateway
///         carries messages to the home chain: the home factory trusts it for the source chain,
///         and the source factory lists it as outbound.
contract CrossChainLinkFromSourceChainIdentityTest is OnchainIDSetup {

    uint256 internal constant HOME_CHAIN = 31_337;
    uint256 internal constant SOURCE_CHAIN = 1;

    /// @dev Same canonical EntryPoint the account trusts; see PrivilegedReentryGuard.t.sol.
    address internal constant ENTRY_POINT = 0x433709009B8330FDa32311DF1C2AFA402eD8D009;

    IdentityHelper.OnchainIDSetup internal sourceChainStack;
    IdentityFactory internal homeFactory;
    MockTwoSidedERC7786Gateway internal gateway;

    Identity internal sourceOnlyIdentity;
    Identity internal attackerIdentity;
    address internal identityOwner;
    address internal actionKeyHolder;
    uint256 internal actionKeyHolderPk;
    address internal attacker;

    function setUp() public override {
        super.setUp();
        homeFactory = onchainidSetup.idFactory;
        identityOwner = makeAddr("identityOwner");
        (actionKeyHolder, actionKeyHolderPk) = makeAddrAndKey("actionKeyHolder");
        attacker = makeAddr("attacker");

        // The source chain's own stack, and an identity created there only.
        vm.startPrank(deployer);
        sourceChainStack = IdentityHelper.deployFactory(deployer);
        vm.stopPrank();
        vm.startPrank(identityOwner);
        sourceOnlyIdentity = Identity(
            payable(sourceChainStack.idFactory
                    .createIdentity(IdentityTypes.INDIVIDUAL, "sourceOnly", _managementKey(identityOwner)))
        );
        sourceOnlyIdentity.addKeyWithData(
            keccak256(abi.encodePacked(actionKeyHolder)),
            KeyPurposes.ACTION,
            KeyTypes.ECDSA,
            abi.encodePacked(actionKeyHolder),
            ""
        );
        vm.stopPrank();

        // The attacker's identity on the home chain.
        vm.prank(attacker);
        attackerIdentity = Identity(
            payable(homeFactory.createIdentity(IdentityTypes.INDIVIDUAL, "attacker", _managementKey(attacker)))
        );

        gateway = new MockTwoSidedERC7786Gateway();
        vm.startPrank(deployer);
        homeFactory.setTrustedGateway(address(gateway), bytes2(0x0000), _chainReference(SOURCE_CHAIN), true);
        // The source chain only sends through the gateway, so it is listed as outbound there.
        sourceChainStack.idFactory.setOutboundGateway(address(gateway), true);
        vm.stopPrank();
    }

    /// @notice The home factory has no record of the identity, so only the source side can stop
    ///         an ACTION key from proposing a link in its name. Through the approval queue the call
    ///         does not auto-run, and an ACTION key cannot approve it.
    function test_execute_RevertWhen_AnActionKeyApprovesAMessageThroughAGateway() public {
        assertEq(homeFactory.identityTypeOf(address(sourceOnlyIdentity)), 0, "the home factory has no record of it");

        vm.chainId(SOURCE_CHAIN);
        vm.prank(actionKeyHolder);
        uint256 executionId = IKeyExecutor(address(sourceOnlyIdentity)).execute(address(gateway), 0, _proposalCall());

        KeyApprovalModule.Execution memory queued =
            sourceChainStack.keyApprovalModule.getExecutionData(address(sourceOnlyIdentity), executionId);
        assertFalse(queued.executed, "a gateway call must not auto-run for an ACTION key");

        vm.prank(actionKeyHolder);
        vm.expectRevert(Errors.SenderDoesNotHaveManagementKey.selector);
        IKeyExecutor(address(sourceOnlyIdentity)).approve(executionId, true);
        assertEq(gateway.messageCount(), 0, "no message was sent");
    }

    /// @notice The same call as a user op signed by the ACTION key fails validation.
    function test_validateUserOp_RevertWhen_AnActionKeySignsAMessageThroughAGateway() public {
        vm.chainId(SOURCE_CHAIN);
        bytes memory callData = abi.encodeCall(
            IERC7579Execution.execute, (bytes32(0), abi.encodePacked(address(gateway), uint256(0), _proposalCall()))
        );

        assertEq(_validate(callData), ERC4337Utils.SIG_VALIDATION_FAILED);
    }

    /// @notice The same call hidden in a batch behind a harmless call also fails validation.
    function test_validateUserOp_RevertWhen_AnActionKeySignsABatchWithAMessageThroughAGateway() public {
        vm.chainId(SOURCE_CHAIN);
        Execution[] memory batch = new Execution[](2);
        batch[0] = Execution({ target: makeAddr("harmlessTarget"), value: 0, callData: "" });
        batch[1] = Execution({ target: address(gateway), value: 0, callData: _proposalCall() });
        bytes32 batchMode = bytes32(abi.encodePacked(ERC7579Utils.CALLTYPE_BATCH));
        bytes memory callData = abi.encodeCall(IERC7579Execution.execute, (batchMode, abi.encode(batch)));

        assertEq(_validate(callData), ERC4337Utils.SIG_VALIDATION_FAILED);
    }

    /// @notice A MANAGEMENT key still sends messages through the gateway, without the account
    ///         asking the factory whether the target is a gateway.
    function test_execute_managementKeySendsAMessageThroughAGateway() public {
        vm.chainId(SOURCE_CHAIN);
        bytes memory isGatewayCall = abi.encodeCall(IIdentityFactory.isGateway, (address(gateway)));
        vm.expectCall(address(sourceChainStack.idFactory), isGatewayCall, 0);
        vm.prank(identityOwner);
        IKeyExecutor(address(sourceOnlyIdentity)).execute(address(gateway), 0, _proposalCall());

        assertEq(gateway.messageCount(), 1, "the message was sent");
    }

    /// @notice The gateway counts as management-grade because its factory lists it as outbound.
    function test_isManagementTarget_coversTheOutboundGateways() public {
        assertTrue(sourceOnlyIdentity.isManagementTarget(address(gateway)), "outbound gateway");
        assertFalse(sourceOnlyIdentity.isManagementTarget(makeAddr("unlistedGateway")), "unlisted gateway");
    }

    // ---- helpers ---------------------------------------------------------------------------

    /// @dev A gateway call proposing to link the identity's source-chain address to the attacker.
    function _proposalCall() internal view returns (bytes memory) {
        bytes memory identityWallet = InteroperableAddress.formatEvmV1(SOURCE_CHAIN, address(sourceOnlyIdentity));
        bytes memory proposal = abi.encode(identityWallet, address(attackerIdentity), block.timestamp + 1 days);
        bytes memory homeFactoryRecipient = InteroperableAddress.formatEvmV1(HOME_CHAIN, address(homeFactory));
        return abi.encodeCall(gateway.sendMessage, (homeFactoryRecipient, proposal, new bytes[](0)));
    }

    function _managementKey(address keyHolder) internal pure returns (Structs.KeyParam[] memory keys) {
        keys = new Structs.KeyParam[](1);
        keys[0] = Structs.KeyParam({
            keyHash: keccak256(abi.encodePacked(keyHolder)),
            purpose: KeyPurposes.MANAGEMENT,
            keyType: KeyTypes.ECDSA,
            signerData: abi.encodePacked(keyHolder),
            clientData: ""
        });
    }

    /// @dev An eip-155 chain id as the ERC-7930 chain reference the library emits.
    function _chainReference(uint256 chainId) internal pure returns (bytes memory chainReference) {
        (, chainReference,) = InteroperableAddress.parseV1(InteroperableAddress.formatEvmV1(chainId));
    }

    /// @dev Signs `callData` as a user op from the ACTION key and runs ERC-4337 validation on it.
    function _validate(bytes memory callData) internal returns (uint256) {
        PackedUserOperation memory userOp = PackedUserOperation({
            sender: address(sourceOnlyIdentity),
            nonce: uint256(uint160(address(sourceChainStack.signatureValidator))) << 96,
            initCode: "",
            callData: callData,
            accountGasLimits: bytes32(0),
            preVerificationGas: 0,
            gasFees: bytes32(0),
            paymasterAndData: "",
            signature: ""
        });
        bytes32 userOpHash = keccak256(abi.encode(userOp.sender, userOp.nonce, userOp.callData));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(actionKeyHolderPk, userOpHash);
        userOp.signature = abi.encode(abi.encodePacked(actionKeyHolder), abi.encodePacked(r, s, v));

        vm.prank(ENTRY_POINT);
        return IAccount(address(sourceOnlyIdentity)).validateUserOp(userOp, userOpHash, 0);
    }

}
