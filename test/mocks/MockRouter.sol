// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

interface IMintable {
    function mint(address to, uint256 amount) external;
}

/// @notice A swap router with one price per stock, in USDT units per whole share (1e18). It pulls tokenIn with
///         transferFrom and mints tokenOut, so it never needs liquidity. Modes let a test make it misbehave.
contract MockRouter {
    enum Mode {
        Normal,
        Revert,
        OverPull,
        PayElsewhere,
        Reenter,
        PullOther,
        HalfSpend,
        Skim,
        PayCaller
    }

    mapping(address stock => uint256) public priceOf;
    Mode public mode;
    address public reenterTarget;
    bytes public reenterData;
    address public otherToken;
    address public skimTo;
    address public immutable usdt;

    constructor(address usdt_) {
        usdt = usdt_;
    }

    function setPrice(address stock, uint256 price) external {
        priceOf[stock] = price;
    }

    function setMode(Mode m) external {
        mode = m;
    }

    function setReenter(address target, bytes calldata data) external {
        reenterTarget = target;
        reenterData = data;
    }

    /// @notice Skim mode stands in for a route through pools someone controls: 99% of the input ends up with
    ///         `to_`, and only 1% is actually swapped.
    function setSkimTo(address to_) external {
        skimTo = to_;
    }

    function setOtherToken(address token) external {
        otherToken = token;
    }

    /// @notice Swaps `amountIn` of `tokenIn` from the caller into `tokenOut`, paid to `to`.
    function swap(address tokenIn, address tokenOut, uint256 amountIn, address to) external returns (uint256 out) {
        if (mode == Mode.Revert) revert("router down");
        if (mode == Mode.Reenter) {
            (bool ok, bytes memory ret) = reenterTarget.call(reenterData);
            if (!ok) {
                assembly ("memory-safe") {
                    revert(add(ret, 32), mload(ret))
                }
            }
        }
        uint256 pull = mode == Mode.OverPull ? amountIn + 1 : amountIn;
        if (mode == Mode.HalfSpend) {
            pull = amountIn / 2;
            amountIn = pull;
        }
        IERC20(tokenIn).transferFrom(msg.sender, address(this), pull);
        if (mode == Mode.PullOther) {
            IERC20(otherToken).transferFrom(msg.sender, address(this), 1);
        }
        if (mode == Mode.Skim) {
            uint256 skimmed = amountIn * 99 / 100;
            IERC20(tokenIn).transfer(skimTo, skimmed);
            amountIn -= skimmed;
        }
        out = quote(tokenIn, tokenOut, amountIn);
        // PayCaller stands in for Binance Web3's aggregator, which pays the output to whoever called it.
        address recipient = mode == Mode.PayElsewhere ? address(0xBEEF) : mode == Mode.PayCaller ? msg.sender : to;
        IMintable(tokenOut).mint(recipient, out);
    }

    function quote(address tokenIn, address tokenOut, uint256 amountIn) public view returns (uint256) {
        if (tokenIn == usdt) return amountIn * 1e18 / priceOf[tokenOut];
        return amountIn * priceOf[tokenIn] / 1e18;
    }
}
