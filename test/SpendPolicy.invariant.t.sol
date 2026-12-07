// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// Stateful invariant suite. A handler drives random sequences of sends, swaps and circle payments by the agent, a second agent
// and a stranger, interleaved with the user changing caps, granting and revoking agents, revoking all, and time
// jumps. The handler keeps its own model of who may spend and how much of the refilling daily allowance is
// left, and flags any call whose success disagrees with that model. Separately, it checks that over the last
// minute, hour and day no more moved than the largest cap ever set plus what that time could refill (F5). After every call the invariants check the model
// was never contradicted and that the policy never keeps a token or an approval.
// Runs and depth come from foundry.toml ([invariant] runs = 512, depth = 128).

import {Test} from "forge-std/Test.sol";
import {StdInvariant} from "forge-std/StdInvariant.sol";
import {SpendPolicy} from "../src/SpendPolicy.sol";
import {MockERC20} from "./mocks/MockERC20.sol";
import {MockCompliance} from "./mocks/MockCompliance.sol";
import {MockStockToken} from "./mocks/MockStockToken.sol";
import {MockRouter} from "./mocks/MockRouter.sol";
import {MockCirclePay} from "./mocks/MockCirclePay.sol";

contract SpendPolicyHandler is Test {
    SpendPolicy public immutable policy;
    MockERC20 public immutable usdt;
    MockStockToken public immutable stock;
    MockRouter public immutable router;
    address public immutable user;
    address public immutable shop;
    address[3] internal _actors;

    mapping(address => uint64) internal _expiry;
    uint128 internal _perTx;
    uint128 internal _daily;
    uint256 internal _used;
    uint256 internal _usedAt;
    uint256 internal _maxDaily;
    uint256[] internal _spendTimes;
    uint256[] internal _spendAmounts;
    bool public burstBroken;
    bool public creditMissed;

    bool public modelBroken;
    uint256 public successes;

    MockCirclePay public immutable circle;

    constructor(SpendPolicy policy_, MockERC20 usdt_, MockStockToken stock_, MockRouter router_, address user_) {
        circle = new MockCirclePay(address(usdt_));
        policy = policy_;
        usdt = usdt_;
        stock = stock_;
        router = router_;
        user = user_;
        shop = makeAddr("shop");
        _actors = [makeAddr("agent"), makeAddr("autopilot"), makeAddr("stranger")];
        vm.startPrank(user_);
        policy_.setRecipient(shop, true);
        policy_.setCanReceive(address(stock_), true);
        policy_.setCircle(address(circle), true);
        vm.stopPrank();
    }

    function _modelUsed() internal view returns (uint256) {
        uint256 refill = (block.timestamp - _usedAt) * _daily / 1 days;
        return refill >= _used ? 0 : _used - refill;
    }

    function _allowed(address actor, uint256 amount) internal view returns (bool) {
        return block.timestamp < _expiry[actor] && _daily > 0 && amount <= _perTx && _modelUsed() + amount <= _daily;
    }

    function _record(bool ok, bool expected, uint256 amount) internal {
        if (ok != expected) modelBroken = true;
        if (ok) {
            _used = _modelUsed() + amount;
            _usedAt = block.timestamp;
            ++successes;
            _spendTimes.push(block.timestamp);
            _spendAmounts.push(amount);
            _checkBursts();
        }
    }

    /// @dev Independent of the model above: whatever happened, the last minute, hour and day each moved no
    ///      more than the largest cap ever set plus what that much time refills at that cap.
    function _checkBursts() internal {
        uint256[3] memory windows = [uint256(1 minutes), 1 hours, 1 days];
        for (uint256 w = 0; w < 3; ++w) {
            uint256 sum;
            for (uint256 i = _spendTimes.length; i > 0; --i) {
                if (_spendTimes[i - 1] + windows[w] <= block.timestamp) break;
                sum += _spendAmounts[i - 1];
            }
            if (sum > _maxDaily + _maxDaily * windows[w] / 1 days) burstBroken = true;
        }
    }

    function send(uint256 actorSeed, uint256 amount) external {
        address actor = _actors[actorSeed % 3];
        amount = bound(amount, 1, 300 ether);
        bool expected = _allowed(actor, amount);
        vm.prank(actor);
        try policy.send(user, address(usdt), amount, shop) {
            _record(true, expected, amount);
        } catch {
            _record(false, expected, amount);
        }
    }

    function swap(uint256 actorSeed, uint256 amount, bool routerPaysCaller) external {
        address actor = _actors[actorSeed % 3];
        amount = bound(amount, 1 ether, 300 ether);
        bool expected = _allowed(actor, amount);
        // Half the swaps go through a router that pays its caller (as Binance Web3's aggregator does), so the
        // forwarding path is held to the same invariants.
        router.setMode(routerPaysCaller ? MockRouter.Mode.PayCaller : MockRouter.Mode.Normal);
        bytes memory data = abi.encodeCall(MockRouter.swap, (address(usdt), address(stock), amount, user));
        vm.prank(actor);
        try policy.swap(user, address(usdt), amount, address(stock), 0, address(router), data) {
            _record(true, expected, amount);
        } catch {
            _record(false, expected, amount);
        }
    }

    /// @dev Pays into a circle the user listed. Same caps as send and swap, and the credit must go to the user.
    function payCircle(uint256 actorSeed, uint256 amount) external {
        address actor = _actors[actorSeed % 3];
        amount = bound(amount, 1, 300 ether);
        bool expected = _allowed(actor, amount);
        uint256 before = circle.credited(user);
        vm.prank(actor);
        try policy.payCircle(user, address(circle), amount) {
            _record(true, expected, amount);
            if (circle.credited(user) != before + amount) creditMissed = true;
        } catch {
            _record(false, expected, amount);
        }
    }

    function setLimit(uint128 perTx, uint128 daily) external {
        daily = uint128(bound(daily, 0, 500 ether));
        perTx = uint128(bound(perTx, 0, daily));
        vm.prank(user);
        policy.setLimit(address(usdt), perTx, daily);
        _used = _modelUsed();
        _usedAt = block.timestamp;
        _perTx = perTx;
        _daily = daily;
        if (daily > _maxDaily) _maxDaily = daily;
    }

    function grant(uint256 actorSeed, uint256 lifetime) external {
        address actor = _actors[actorSeed % 2];
        uint64 expiry = uint64(block.timestamp + bound(lifetime, 1, 30 days));
        vm.prank(user);
        policy.setAgent(actor, expiry);
        _expiry[actor] = expiry;
    }

    function revokeOne(uint256 actorSeed) external {
        address actor = _actors[actorSeed % 2];
        vm.prank(user);
        policy.setAgent(actor, 0);
        _expiry[actor] = 0;
    }

    function revokeAll() external {
        vm.prank(user);
        policy.revokeAll();
        _expiry[_actors[0]] = 0;
        _expiry[_actors[1]] = 0;
    }

    function warp(uint256 dt) external {
        vm.warp(block.timestamp + bound(dt, 1 minutes, 3 days));
    }
}

contract SpendPolicyInvariantTest is StdInvariant, Test {
    SpendPolicyHandler internal handler;
    SpendPolicy internal policy;
    MockERC20 internal usdt;
    MockRouter internal router;

    function setUp() public {
        vm.warp(1_760_000_000);
        usdt = new MockERC20("Tether USD", "USDT");
        MockStockToken stock = new MockStockToken("Nvidia bStock", "NVDAB", address(new MockCompliance()));
        router = new MockRouter(address(usdt));
        router.setPrice(address(stock), 200 ether);
        address[] memory list = new address[](1);
        list[0] = address(router);
        policy = new SpendPolicy(list);
        address user = makeAddr("user");
        usdt.mint(user, 1e30);
        vm.prank(user);
        usdt.approve(address(policy), type(uint256).max);
        handler = new SpendPolicyHandler(policy, usdt, stock, router, user);
        targetContract(address(handler));
    }

    function invariant_everySuccessMatchesTheCapModel() public view {
        assertFalse(handler.modelBroken());
    }

    function invariant_noBurstBeyondTheCap() public view {
        assertFalse(handler.burstBroken());
    }

    function invariant_policyNeverKeepsTokensOrApprovals() public view {
        assertEq(usdt.balanceOf(address(policy)), 0);
        assertEq(handler.stock().balanceOf(address(policy)), 0);
        assertEq(usdt.allowance(address(policy), address(router)), 0);
        assertEq(usdt.allowance(address(policy), address(handler.circle())), 0);
    }

    function invariant_circlePaymentsAlwaysCreditTheUser() public view {
        assertFalse(handler.creditMissed());
        assertEq(handler.circle().totalCredited(), handler.circle().credited(handler.user()));
    }
}
