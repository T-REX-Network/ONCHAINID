// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.27;

import { IERC1271 } from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import { ECDSA } from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

/// @notice ERC-1271 wallet whose decoder insists on ABI-conformant calldata: the signature bytes
///         must be padded to a word boundary, as the ABI specification requires. OpenZeppelin's
///         `SignatureChecker` pads them since 5.7.0; the release candidate did not.
contract MockStrictERC1271Wallet {

    address public immutable owner;

    constructor(address signer) {
        owner = signer;
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        bool calldataIsPadded = (msg.data.length - 4) % 32 == 0;
        require(calldataIsPadded, "calldata is not ABI-padded");
        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecover(hash, signature);
        if (err == ECDSA.RecoverError.NoError && recovered == owner) {
            return IERC1271.isValidSignature.selector;
        }
        return 0xffffffff;
    }

}
