// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {LowLevelCall} from "@openzeppelin/contracts/utils/LowLevelCall.sol";

/// @title ICirclePay
/// @notice The two Circle functions SpendPolicy uses to pay a user's contributions.
interface ICirclePay {
    /// @notice The token the circle is paid in.
    /// @return The token address.
    function usdt() external view returns (address);

    /// @notice Pays ahead for `member`, pulling `amount` from the caller.
    /// @param member The member credited.
    /// @param amount Raw token units.
    function prepayFor(address member, uint256 amount) external;
}

/// @title SpendPolicy
/// @notice Lets a user give an AI agent or autopilot key the power to spend from their wallet, within limits
///         the user sets and can take back at any moment. The user approves this contract for a token; the
///         agent can then only (a) send that token to a recipient the user listed, (b) swap it through one of
///         the routers fixed at deployment, with the output landing in the user's own wallet (paid there by the
///         router, or forwarded there by this contract in the same call), or (c) pay into
///         a savings circle the user listed, credited to the user's own membership. Every spend counts
///         against a per-transaction cap and a daily cap for that token. The daily cap is a refilling
///         allowance: each spend uses some of it, and it refills at the cap's size per 24 hours, so there is
///         no midnight reset that would let an agent spend the cap twice in a few minutes.
/// @dev No owner, no pause, no upgrade path. The router list is fixed in the constructor because an address
///      this contract calls with agent-supplied data must never be a token: such a call could move any token
///      the user approved here without passing the caps. A new router means a new deployment that users opt
///      into. If an agent key is stolen, the most it can move is what the caps allow until the user revokes
///      it; swap output can only reach the user's wallet. A router qualifies only if it pulls input from its
///      caller (this contract) and never from an address named in the call data. Amounts are raw token units.
///      Threat model: docs/security/threat-model-circle-spendpolicy.md, rules SP1 to SP8. The constructor
///      refuses any router that answers ERC-20 calls (SP5, finding F4), and script/DeploySpendPolicy.s.sol
///      pins each router to the code the deployer checked.
contract SpendPolicy is ReentrancyGuard {
    using SafeERC20 for IERC20;

    struct Limit {
        uint128 perTx;
        uint128 daily;
    }

    struct Usage {
        uint128 used;
        uint64 updatedAt;
    }

    /// @notice Most routers the contract can be deployed with.
    uint256 public constant MAX_ROUTERS = 4;
    /// @notice Longest an agent can be authorised for at once.
    uint64 public constant MAX_AGENT_LIFETIME = 365 days;

    /// @notice Whether an address is one of the fixed routers swaps may call.
    mapping(address => bool) public isRouter;
    /// @notice Bumped by revokeAll; agents granted under an older epoch stop working.
    mapping(address user => uint256) public epoch;
    /// @notice A token's caps for a user. Zero caps mean the agent cannot spend that token.
    mapping(address user => mapping(address token => Limit)) public limitOf;
    /// @notice Whether a user allows a token to be received from a swap.
    mapping(address user => mapping(address token => bool)) public canReceive;
    /// @notice Whether a user allows the agent to send tokens to an address.
    mapping(address user => mapping(address recipient => bool)) public isRecipient;
    /// @notice Whether a user allows the agent to pay into a circle on their behalf.
    mapping(address user => mapping(address circle => bool)) public isCircleFor;
    /// @notice How much of each daily cap is in use, as of `updatedAt`. It drains back to zero at the rate of
    ///         the daily cap per 24 hours. Read the current figure with usedNow.
    mapping(address user => mapping(address token => Usage)) public usage;

    mapping(address user => mapping(uint256 epoch => mapping(address agent => uint64))) private _agentExpiry;
    address[] private _routers;

    /// @notice A user authorised an agent until `expiry`, or revoked it (expiry 0).
    event AgentSet(address indexed user, address indexed agent, uint64 expiry);
    /// @notice A user revoked every agent at once.
    event AllAgentsRevoked(address indexed user, uint256 newEpoch);
    /// @notice A user set a token's caps.
    event LimitSet(address indexed user, address indexed token, uint128 perTx, uint128 daily);
    /// @notice A user allowed or stopped a token as swap output.
    event ReceiveSet(address indexed user, address indexed token, bool allowed);
    /// @notice A user allowed or stopped a recipient.
    event RecipientSet(address indexed user, address indexed recipient, bool allowed);
    /// @notice A user allowed or stopped a circle the agent may pay into.
    event CircleSet(address indexed user, address indexed circle, bool allowed);
    /// @notice An agent paid into a circle, credited to the user's membership.
    event CirclePaid(address indexed user, address indexed agent, address indexed circle, address token, uint256 amount);
    /// @notice An agent sent a user's tokens to a listed recipient.
    event Sent(address indexed user, address indexed agent, address indexed token, address to, uint256 amount);
    /// @notice An agent swapped a user's tokens; the output went to the user.
    event Swapped(
        address indexed user,
        address indexed agent,
        address indexed router,
        address tokenIn,
        uint256 spent,
        address tokenOut,
        uint256 received
    );

    error BadRouters();
    error RouterLooksLikeToken(address router);
    error NotAgent();
    error ZeroAddress();
    error ZeroAmount();
    error BadLimit();
    error BadExpiry();
    error TokenNotAllowed();
    error NotRecipient();
    error BadRecipient();
    error RecipientIsCircle();
    error NotCircle();
    error BadCircle();
    error NotRouter();
    error OverTransactionCap();
    error OverDailyCap();
    error InexactTransfer();
    error SwapFailed();
    error BadSwap();
    error SlippageExceeded();

    /// @notice Deploys the policy with its fixed routers.
    /// @param routers_ One to MAX_ROUTERS distinct, non-zero router contracts. Reverts BadRouters otherwise,
    ///        and RouterLooksLikeToken for any router that answers an ERC-20 call.
    /// @dev Threat model SP5, finding F4. A token in the router list would let an agent call
    ///      transferFrom(victim, agent, amount) on it as this contract, spending any user's approval past every
    ///      cap. A router that answers totalSupply(), balanceOf(address) or allowance(address,address) with at
    ///      least 32 bytes is refused. This also refuses a contract whose fallback answers every call; that is
    ///      the safe side. It cannot see a token that hides all three getters, which is why the deploy script
    ///      also pins each router's code hash.
    constructor(address[] memory routers_) {
        uint256 n = routers_.length;
        if (n == 0 || n > MAX_ROUTERS) revert BadRouters();
        for (uint256 i = 0; i < n; ++i) {
            address r = routers_[i];
            if (r == address(0) || r.code.length == 0 || isRouter[r]) revert BadRouters();
            if (looksLikeToken(r)) revert RouterLooksLikeToken(r);
            isRouter[r] = true;
            _routers.push(r);
        }
    }

    // ---------------------------------------------------------------- user settings

    /// @notice Authorises `agent` to spend for the caller until `expiry`, or revokes it with expiry 0.
    /// @param agent The agent or autopilot key. Reverts ZeroAddress if zero.
    /// @param expiry Unix time in seconds, after now and at most MAX_AGENT_LIFETIME away, or 0 to revoke.
    /// @dev Reverts BadExpiry. Emits AgentSet.
    function setAgent(address agent, uint64 expiry) external {
        if (agent == address(0)) revert ZeroAddress();
        if (expiry != 0 && (expiry <= block.timestamp || expiry > block.timestamp + MAX_AGENT_LIFETIME)) {
            revert BadExpiry();
        }
        _agentExpiry[msg.sender][epoch[msg.sender]][agent] = expiry;
        emit AgentSet(msg.sender, agent, expiry);
    }

    /// @notice Revokes every agent the caller ever authorised, in one call.
    /// @dev Emits AllAgentsRevoked.
    function revokeAll() external {
        uint256 next = ++epoch[msg.sender];
        emit AllAgentsRevoked(msg.sender, next);
    }

    /// @notice Sets the caller's caps for `token`. Both zero stops the agent spending it.
    /// @param token The token. Reverts ZeroAddress if zero.
    /// @param perTx Most one spend may move.
    /// @param daily The refilling allowance: most the agent can move at once, refilled at this much per 24 hours.
    /// @dev Reverts BadLimit when perTx > daily. Whatever is in use stays in use, so lowering a cap applies at
    ///      once and counts what was already spent; raising it frees the difference at once. A first cap starts
    ///      with nothing in use. Emits LimitSet.
    function setLimit(address token, uint128 perTx, uint128 daily) external {
        if (token == address(0)) revert ZeroAddress();
        if (perTx > daily) revert BadLimit();
        // Settle what is in use under the old cap's refill rate before the rate changes.
        // The cast cannot truncate: what is in use never exceeds a previous daily cap, a uint128.
        // forge-lint: disable-next-line(unsafe-typecast)
        usage[msg.sender][token] = Usage({used: uint128(_usedNow(msg.sender, token)), updatedAt: uint64(block.timestamp)});
        limitOf[msg.sender][token] = Limit({perTx: perTx, daily: daily});
        emit LimitSet(msg.sender, token, perTx, daily);
    }

    /// @notice Allows or stops `token` as something a swap may buy for the caller.
    /// @param token The token. Reverts ZeroAddress if zero.
    /// @param allowed True to allow.
    /// @dev Emits ReceiveSet.
    function setCanReceive(address token, bool allowed) external {
        if (token == address(0)) revert ZeroAddress();
        canReceive[msg.sender][token] = allowed;
        emit ReceiveSet(msg.sender, token, allowed);
    }

    /// @notice Allows or stops `recipient` as an address the agent may send the caller's tokens to.
    /// @param recipient The address. Reverts ZeroAddress if zero, BadRecipient if it is this contract, and
    ///        RecipientIsCircle if it answers like a Circle (use setCircle for those).
    /// @param allowed True to allow.
    /// @dev Emits RecipientSet.
    function setRecipient(address recipient, bool allowed) external {
        if (recipient == address(0)) revert ZeroAddress();
        if (recipient == address(this)) revert BadRecipient();
        // Threat model F8: tokens sent to a circle credit nobody and are lost. Circles go through setCircle.
        if (allowed && looksLikeCircle(recipient)) revert RecipientIsCircle();
        isRecipient[msg.sender][recipient] = allowed;
        emit RecipientSet(msg.sender, recipient, allowed);
    }

    /// @notice Allows or stops a savings circle the agent may pay into for the caller, with payCircle.
    /// @param circle The Circle. Reverts ZeroAddress if zero, BadCircle if it is this contract or has no code.
    /// @param allowed True to allow.
    /// @dev The app should list only circles its factory created (CircleFactory.isCircle). Emits CircleSet.
    function setCircle(address circle, bool allowed) external {
        if (circle == address(0)) revert ZeroAddress();
        if (circle == address(this) || circle.code.length == 0) revert BadCircle();
        isCircleFor[msg.sender][circle] = allowed;
        emit CircleSet(msg.sender, circle, allowed);
    }

    // ---------------------------------------------------------------- agent actions

    /// @notice Pays `amount` of the circle's token from `user` into a circle they listed, credited to their
    ///         own membership as a prepayment.
    /// @param user Whose tokens to pay with, and whose membership is credited.
    /// @param circle A circle the user allowed with setCircle.
    /// @param amount Raw units; counted against the caps for the circle's token.
    /// @dev Threat model F8. Only an unexpired agent of `user`. The circle is called with fixed functions
    ///      only, never agent-written data. Exactly `amount` is approved to it, the approval is reset to zero,
    ///      and the circle must take exactly `amount`. Reverts NotAgent, NotCircle, ZeroAmount,
    ///      TokenNotAllowed, OverTransactionCap, OverDailyCap, InexactTransfer, BadCircle, or the circle's own
    ///      errors (for example NotActive when the user is not a member). Emits CirclePaid.
    function payCircle(address user, address circle, uint256 amount) external nonReentrant {
        _requireAgent(user);
        if (!isCircleFor[user][circle]) revert NotCircle();
        address token = ICirclePay(circle).usdt();
        _charge(user, token, amount);
        IERC20 t = IERC20(token);
        uint256 heldBefore = t.balanceOf(address(this));
        t.safeTransferFrom(user, address(this), amount);
        if (t.balanceOf(address(this)) - heldBefore != amount) revert InexactTransfer();
        t.forceApprove(circle, amount);
        ICirclePay(circle).prepayFor(user, amount);
        t.forceApprove(circle, 0);
        if (t.balanceOf(address(this)) != heldBefore) revert BadCircle();
        emit CirclePaid(user, msg.sender, circle, token, amount);
    }

    /// @notice Sends `amount` of `user`'s `token` to a recipient the user listed.
    /// @param user Whose tokens to send. They must have approved this contract.
    /// @param token The token.
    /// @param amount Raw units to send.
    /// @param to A recipient the user allowed.
    /// @dev Only an unexpired agent of `user` in the current epoch. Reverts NotAgent, ZeroAmount, NotRecipient,
    ///      TokenNotAllowed, OverTransactionCap, OverDailyCap, or the token's own transfer error. Emits Sent.
    function send(address user, address token, uint256 amount, address to) external nonReentrant {
        _requireAgent(user);
        if (!isRecipient[user][to]) revert NotRecipient();
        _charge(user, token, amount);
        IERC20(token).safeTransferFrom(user, to, amount);
        emit Sent(user, msg.sender, token, to, amount);
    }

    /// @notice Swaps `amountIn` of `user`'s `tokenIn` through a fixed router, with the output paid straight to
    ///         the user.
    /// @param user Whose tokens to swap. They must have approved this contract for tokenIn.
    /// @param tokenIn The token to spend.
    /// @param amountIn Raw units to spend; counted in full against the caps.
    /// @param tokenOut The token to buy. The user must allow it with setCanReceive.
    /// @param minOut Fewest units of tokenOut the user's balance must grow by.
    /// @param router One of the fixed routers.
    /// @param data The router call, built off chain from a quote, paying the output to `user`.
    /// @dev Only an unexpired agent of `user`. Pulls exactly amountIn, approves exactly that to the router,
    ///      resets the approval to zero, and returns any unspent tokenIn to the user. The router may pay the
    ///      output to the user or to this contract; whatever this swap added here is forwarded to the user in
    ///      the same call, so this contract holds nothing between calls. Either way the user's own balance
    ///      must grow by at least minOut. Reverts NotAgent, ZeroAmount, NotRouter, TokenNotAllowed,
    ///      OverTransactionCap, OverDailyCap, InexactTransfer, SwapFailed, BadSwap or SlippageExceeded.
    ///      Emits Swapped.
    function swap(
        address user,
        address tokenIn,
        uint256 amountIn,
        address tokenOut,
        uint256 minOut,
        address router,
        bytes calldata data
    ) external nonReentrant {
        _requireAgent(user);
        if (!isRouter[router]) revert NotRouter();
        if (tokenIn == tokenOut || !canReceive[user][tokenOut]) revert TokenNotAllowed();
        _charge(user, tokenIn, amountIn);
        uint256 outBefore = IERC20(tokenOut).balanceOf(user);
        uint256 heldOutBefore = IERC20(tokenOut).balanceOf(address(this));
        uint256 spent = _routeIn(user, tokenIn, amountIn, router, data);
        _forwardOut(user, tokenOut, heldOutBefore);
        uint256 outAfter = IERC20(tokenOut).balanceOf(user);
        if (outAfter <= outBefore || outAfter - outBefore < minOut) revert SlippageExceeded();
        emit Swapped(user, msg.sender, router, tokenIn, spent, tokenOut, outAfter - outBefore);
    }

    // ---------------------------------------------------------------- views

    /// @notice When `agent` stops being able to spend for `user`. Zero when not authorised or revoked.
    /// @param user The user.
    /// @param agent The agent.
    /// @return Unix time in seconds.
    function agentExpiry(address user, address agent) public view returns (uint64) {
        return _agentExpiry[user][epoch[user]][agent];
    }

    /// @notice Whether `agent` can act for `user` right now.
    /// @param user The user.
    /// @param agent The agent.
    /// @return True when authorised in the current epoch and not expired.
    function isAgent(address user, address agent) public view returns (bool) {
        return block.timestamp < agentExpiry(user, agent);
    }

    /// @notice How much of `token` the agent may move for `user` right now under the daily cap.
    /// @param user The user.
    /// @param token The token.
    /// @return Raw units available, ignoring the per-transaction cap.
    function availableNow(address user, address token) public view returns (uint256) {
        uint256 cap = limitOf[user][token].daily;
        uint256 used = _usedNow(user, token);
        return cap > used ? cap - used : 0;
    }

    /// @notice How much of the daily cap is in use right now, after refilling since the last spend.
    /// @param user The user.
    /// @param token The token.
    /// @return Raw units in use.
    function usedNow(address user, address token) external view returns (uint256) {
        return _usedNow(user, token);
    }

    /// @notice The fixed routers.
    /// @return Router addresses in deployment order.
    function routers() external view returns (address[] memory) {
        return _routers;
    }

    /// @notice Whether `target` answers any of the ERC-20 getters totalSupply(), balanceOf(address) or
    ///         allowance(address,address) with at least 32 bytes.
    /// @param target The contract to probe.
    /// @return True when it looks like a token, which disqualifies it as a router.
    /// @dev Static calls only, and at most 64 bytes of each answer are copied, so a probed contract can neither
    ///      change state nor force a revert with a huge answer.
    function looksLikeToken(address target) public view returns (bool) {
        return _answers(target, abi.encodeCall(IERC20.totalSupply, ()))
            || _answers(target, abi.encodeCall(IERC20.balanceOf, (address(this))))
            || _answers(target, abi.encodeCall(IERC20.allowance, (address(this), address(this))));
    }

    /// @notice Whether `target` answers memberCount() and contribution() like a Circle does.
    /// @param target The contract to probe.
    /// @return True when it looks like a Circle, which setRecipient refuses.
    function looksLikeCircle(address target) public view returns (bool) {
        return target.code.length > 0 && _answers(target, abi.encodeWithSignature("memberCount()"))
            && _answers(target, abi.encodeWithSignature("contribution()"));
    }

    // ---------------------------------------------------------------- internals

    function _answers(address target, bytes memory data) private view returns (bool) {
        (bool ok,,) = LowLevelCall.staticcallReturn64Bytes(target, data);
        return ok && LowLevelCall.returnDataSize() >= 32;
    }

    function _requireAgent(address user) private view {
        if (!isAgent(user, msg.sender)) revert NotAgent();
    }

    /// @dev Pulls exactly amountIn from the user, approves exactly that to the router, calls it, resets the
    ///      approval and sends any unspent input back, so this contract holds nothing between calls.
    function _routeIn(address user, address tokenIn, uint256 amountIn, address router, bytes calldata data)
        private
        returns (uint256 spent)
    {
        IERC20 tin = IERC20(tokenIn);
        uint256 heldBefore = tin.balanceOf(address(this));
        tin.safeTransferFrom(user, address(this), amountIn);
        if (tin.balanceOf(address(this)) - heldBefore != amountIn) revert InexactTransfer();
        tin.forceApprove(router, amountIn);
        (bool ok,) = router.call(data);
        if (!ok) revert SwapFailed();
        tin.forceApprove(router, 0);
        uint256 heldAfter = tin.balanceOf(address(this));
        if (heldAfter < heldBefore || heldAfter - heldBefore > amountIn) revert BadSwap();
        uint256 unspent = heldAfter - heldBefore;
        if (unspent > 0) tin.safeTransfer(user, unspent);
        spent = amountIn - unspent;
    }

    /// @dev Routers that pay their caller leave the swap's output here. Binance Web3's aggregator does this,
    ///      and its calldata has no recipient field. Exactly what this swap added is forwarded to the user. A
    ///      balance someone sent here by mistake earlier stays where it is (SN4).
    function _forwardOut(address user, address tokenOut, uint256 heldBefore) private {
        IERC20 tout = IERC20(tokenOut);
        uint256 heldAfter = tout.balanceOf(address(this));
        if (heldAfter < heldBefore) revert BadSwap();
        if (heldAfter > heldBefore) tout.safeTransfer(user, heldAfter - heldBefore);
        if (tout.balanceOf(address(this)) != heldBefore) revert InexactTransfer();
    }

    /// @dev Threat model F5. What is in use drains at `daily` per 24 hours. Over any stretch of time T the
    ///      agent can move at most daily + daily * T / 24h, so never more than the cap at once and never twice
    ///      the cap around midnight.
    function _usedNow(address user, address token) private view returns (uint256) {
        Usage memory u = usage[user][token];
        uint256 refilled = (block.timestamp - u.updatedAt) * uint256(limitOf[user][token].daily) / 1 days;
        return refilled >= u.used ? 0 : u.used - refilled;
    }

    function _charge(address user, address token, uint256 amount) private {
        if (amount == 0) revert ZeroAmount();
        Limit memory lim = limitOf[user][token];
        if (lim.daily == 0) revert TokenNotAllowed();
        if (amount > lim.perTx) revert OverTransactionCap();
        uint256 used = _usedNow(user, token) + amount;
        if (used > lim.daily) revert OverDailyCap();
        // The cast cannot truncate: used is at most lim.daily, a uint128.
        // forge-lint: disable-next-line(unsafe-typecast)
        usage[user][token] = Usage({used: uint128(used), updatedAt: uint64(block.timestamp)});
    }
}
