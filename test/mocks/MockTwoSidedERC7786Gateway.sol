// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.27;

import { IERC7786Recipient } from "@openzeppelin/contracts/interfaces/draft-IERC7786.sol";
import { InteroperableAddress } from "@openzeppelin/contracts/utils/draft-InteroperableAddress.sol";

/// @notice Test stand-in for both halves of an ERC-7786 gateway. `sendMessage` is the source-chain
///         half and records `msg.sender` as the authenticated sender, the way a real gateway does.
///         `relay` is the destination-chain half and delivers a recorded message.
contract MockTwoSidedERC7786Gateway {

    struct Message {
        bytes sender;
        address recipient;
        bytes payload;
    }

    Message[] public outbox;

    function sendMessage(bytes calldata recipient, bytes calldata payload, bytes[] calldata)
        external
        payable
        returns (bytes32 sendId)
    {
        (, address recipientAddress) = InteroperableAddress.parseEvmV1Calldata(recipient);
        bytes memory sender = InteroperableAddress.formatEvmV1(block.chainid, msg.sender);
        outbox.push(Message({ sender: sender, recipient: recipientAddress, payload: payload }));
        return bytes32(outbox.length);
    }

    function relay(uint256 messageIndex) external {
        Message storage message = outbox[messageIndex];
        IERC7786Recipient(message.recipient).receiveMessage(bytes32(messageIndex + 1), message.sender, message.payload);
    }

    function messageCount() external view returns (uint256) {
        return outbox.length;
    }

}
