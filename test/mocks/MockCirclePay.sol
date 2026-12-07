// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

/// @notice The two Circle functions SpendPolicy.payCircle uses, and a ledger of what each member was credited.
contract MockCirclePay {
    address public immutable usdt;
    mapping(address member => uint256) public credited;
    uint256 public totalCredited;

    constructor(address usdt_) {
        usdt = usdt_;
    }

    function prepayFor(address member, uint256 amount) external {
        IERC20(usdt).transferFrom(msg.sender, address(this), amount);
        credited[member] += amount;
        totalCredited += amount;
    }
}
