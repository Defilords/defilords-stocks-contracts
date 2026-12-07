// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";

/// @title IBStock
/// @notice The one bStock getter DefiLordsGiftVault reads: the compliance contract that judges the token's transfers.
interface IBStock {
    /// @notice Returns the compliance contract the token consults on every transfer.
    /// @return The compliance contract address.
    function compliance() external view returns (address);
}

/// @title IBStockCompliance
/// @notice The issuer's compliance contract for bStock tokens.
interface IBStockCompliance {
    /// @notice Reverts when `user` may not hold or move `token` (blocked or sanctioned); returns nothing otherwise.
    /// @param token The token being moved.
    /// @param user The address being judged.
    function checkIsCompliant(address token, address user) external view;
}

/// @title DefiLordsCompliance
/// @notice The issuer compliance test DefiLordsGiftVault runs before a stock token leaves it (threat model C7).
library DefiLordsCompliance {
    /// @notice Whether the issuer's compliance contract for `token` accepts `user` right now.
    /// @param token The stock token about to move.
    /// @param user The address being judged.
    /// @return passed True only when every step below holds; anything unexpected counts as a fail.
    /// @dev Steps: `token` has code; its compliance() answers with exactly 32 bytes that hold a non-zero address
    ///      with clean upper bits; that address has code; and its checkIsCompliant(token, user) returns without
    ///      reverting. At most 64 bytes of return data are copied, so a token cannot force a revert by answering
    ///      with a huge payload.
    function passes(address token, address user) internal view returns (bool passed) {
        if (token.code.length == 0) return false;

        (bool answered, bytes32 word,) =
            LowLevelCall.staticcallReturn64Bytes(token, abi.encodeCall(IBStock.compliance, ()));
        if (!answered || LowLevelCall.returnDataSize() != 32) return false;

        uint256 value = uint256(word);
        if (value == 0 || value >> 160 != 0) return false;
        // The cast cannot truncate: the upper 96 bits were checked to be zero just above.
        // forge-lint: disable-next-line(unsafe-typecast)
        IBStockCompliance judge = IBStockCompliance(address(uint160(value)));
        if (address(judge).code.length == 0) return false;

        try judge.checkIsCompliant(token, user) {
            passed = true;
        } catch {
            passed = false;
        }
    }
}
