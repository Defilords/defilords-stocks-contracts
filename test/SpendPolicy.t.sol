// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

// Unit and fuzz tests for SpendPolicy: router list at deployment, agent grants, expiry and revocation, caps
// per transaction and the refilling daily allowance, recipients, swaps whose output must land in the user's wallet, unspent input
// returned, and a misbehaving router. Fuzz runs come from foundry.toml ([fuzz] runs = 10000).
// Does NOT cover: random call sequences (test/SpendPolicy.invariant.t.sol), or real BSC routers.

import {Test} from "forge-std/Test.sol";
import {SpendPolicy} from "../src/SpendPolicy.sol";
import {MockERC20} from "./mocks/MockERC20.sol";
import {MockCompliance} from "./mocks/MockCompliance.sol";
import {MockStockToken} from "./mocks/MockStockToken.sol";
import {MockRouter} from "./mocks/MockRouter.sol";
import {FeeOnTransferToken} from "./mocks/FeeOnTransferToken.sol";

contract SpendPolicyTest is Test {
    uint256 internal constant START_TIME = 1_760_000_000;
    uint128 internal constant PER_TX = 50 ether;
    uint128 internal constant DAILY = 120 ether;

    SpendPolicy internal policy;
    MockERC20 internal usdt;
    MockStockToken internal nvda;
    MockRouter internal router;
    address internal user;
    address internal agent;
    address internal shop;

    function setUp() public {
        vm.warp(START_TIME);
        user = makeAddr("user");
        agent = makeAddr("agent");
        shop = makeAddr("shop");
        usdt = new MockERC20("Tether USD", "USDT");
        nvda = new MockStockToken("Nvidia bStock", "NVDAB", address(new MockCompliance()));
        router = new MockRouter(address(usdt));
        router.setPrice(address(nvda), 200 ether);
        address[] memory list = new address[](1);
        list[0] = address(router);
        policy = new SpendPolicy(list);

        usdt.mint(user, 10_000 ether);
        vm.startPrank(user);
        usdt.approve(address(policy), type(uint256).max);
        policy.setAgent(agent, uint64(block.timestamp + 30 days));
        policy.setLimit(address(usdt), PER_TX, DAILY);
        policy.setRecipient(shop, true);
        policy.setCanReceive(address(nvda), true);
        vm.stopPrank();
    }

    function _send(uint256 amount) internal {
        vm.prank(agent);
        policy.send(user, address(usdt), amount, shop);
    }

    function _swapData(uint256 amountIn) internal view returns (bytes memory) {
        return abi.encodeCall(MockRouter.swap, (address(usdt), address(nvda), amountIn, user));
    }

    function _swap(uint256 amountIn, uint256 minOut) internal {
        bytes memory data = _swapData(amountIn);
        vm.prank(agent);
        policy.swap(user, address(usdt), amountIn, address(nvda), minOut, address(router), data);
    }

    // ------------------------------------------------------------ deployment

    function test_constructor_rejectsBadRouterLists() public {
        address[] memory list = new address[](0);
        vm.expectRevert(SpendPolicy.BadRouters.selector);
        new SpendPolicy(list);

        list = new address[](5);
        for (uint256 i = 0; i < 5; ++i) {
            list[i] = address(new MockRouter(address(usdt)));
        }
        vm.expectRevert(SpendPolicy.BadRouters.selector);
        new SpendPolicy(list);

        list = new address[](2);
        list[0] = address(router);
        list[1] = address(router);
        vm.expectRevert(SpendPolicy.BadRouters.selector);
        new SpendPolicy(list);

        list[1] = makeAddr("eoa");
        vm.expectRevert(SpendPolicy.BadRouters.selector);
        new SpendPolicy(list);

        list[1] = address(0);
        vm.expectRevert(SpendPolicy.BadRouters.selector);
        new SpendPolicy(list);
    }

    function test_constructor_storesRouters() public view {
        assertTrue(policy.isRouter(address(router)));
        assertEq(policy.routers().length, 1);
    }

    // ------------------------------------------------------------ agents

    function test_agent_onlyAuthorisedAgentCanSpend() public {
        vm.prank(makeAddr("stranger"));
        vm.expectRevert(SpendPolicy.NotAgent.selector);
        policy.send(user, address(usdt), 1 ether, shop);

        vm.prank(user);
        vm.expectRevert(SpendPolicy.NotAgent.selector);
        policy.send(user, address(usdt), 1 ether, shop);
    }

    function test_agent_expires() public {
        vm.warp(block.timestamp + 30 days);
        vm.prank(agent);
        vm.expectRevert(SpendPolicy.NotAgent.selector);
        policy.send(user, address(usdt), 1 ether, shop);
    }

    function test_agent_revokeOneAndRevokeAll() public {
        _send(1 ether);
        vm.prank(user);
        policy.setAgent(agent, 0);
        vm.prank(agent);
        vm.expectRevert(SpendPolicy.NotAgent.selector);
        policy.send(user, address(usdt), 1 ether, shop);

        address second = makeAddr("autopilot");
        vm.startPrank(user);
        policy.setAgent(agent, uint64(block.timestamp + 1 days));
        policy.setAgent(second, uint64(block.timestamp + 1 days));
        policy.revokeAll();
        vm.stopPrank();
        assertFalse(policy.isAgent(user, agent));
        assertFalse(policy.isAgent(user, second));
        vm.prank(second);
        vm.expectRevert(SpendPolicy.NotAgent.selector);
        policy.send(user, address(usdt), 1 ether, shop);
    }

    function test_agent_grantForOneUserDoesNotReachAnother() public {
        address other = makeAddr("other-user");
        usdt.mint(other, 100 ether);
        vm.startPrank(other);
        usdt.approve(address(policy), type(uint256).max);
        policy.setLimit(address(usdt), PER_TX, DAILY);
        policy.setRecipient(shop, true);
        vm.stopPrank();
        vm.prank(agent);
        vm.expectRevert(SpendPolicy.NotAgent.selector);
        policy.send(other, address(usdt), 1 ether, shop);
    }

    function test_setAgent_rejectsBadExpiry() public {
        vm.startPrank(user);
        vm.expectRevert(SpendPolicy.BadExpiry.selector);
        policy.setAgent(agent, uint64(block.timestamp));
        vm.expectRevert(SpendPolicy.BadExpiry.selector);
        policy.setAgent(agent, uint64(block.timestamp + 365 days + 1));
        vm.expectRevert(SpendPolicy.ZeroAddress.selector);
        policy.setAgent(address(0), uint64(block.timestamp + 1 days));
        vm.stopPrank();
    }

    // ------------------------------------------------------------ caps and recipients

    function test_send_withinCaps() public {
        _send(PER_TX);
        assertEq(usdt.balanceOf(shop), PER_TX);
        assertEq(policy.availableNow(user, address(usdt)), DAILY - PER_TX);
    }

    function test_send_overPerTransactionCap() public {
        vm.prank(agent);
        vm.expectRevert(SpendPolicy.OverTransactionCap.selector);
        policy.send(user, address(usdt), PER_TX + 1, shop);
    }

    function test_send_overDailyCapThenRefillsGradually() public {
        _send(PER_TX);
        _send(PER_TX);
        vm.prank(agent);
        vm.expectRevert(SpendPolicy.OverDailyCap.selector);
        policy.send(user, address(usdt), DAILY - 2 * PER_TX + 1, shop);
        _send(DAILY - 2 * PER_TX);
        assertEq(policy.availableNow(user, address(usdt)), 0);

        vm.warp(block.timestamp + 1 hours);
        assertEq(policy.availableNow(user, address(usdt)), DAILY / 24, "one hour refills a 24th of the cap");
        _send(DAILY / 24);
        vm.prank(agent);
        vm.expectRevert(SpendPolicy.OverDailyCap.selector);
        policy.send(user, address(usdt), 1, shop);

        vm.warp(block.timestamp + 3 days);
        assertEq(policy.availableNow(user, address(usdt)), DAILY, "never refills past the cap");
    }

    /// @dev Threat model F5: with UTC days, an agent could spend the cap at 23:59 and again at 00:00.
    function test_F5_noSecondCapAtMidnight() public {
        vm.warp((block.timestamp / 1 days + 1) * 1 days - 1 minutes);
        _send(PER_TX);
        _send(PER_TX);
        _send(DAILY - 2 * PER_TX);
        vm.warp(block.timestamp + 2 minutes);
        assertLt(policy.availableNow(user, address(usdt)), 0.2 ether, "two minutes refill almost nothing");
        vm.prank(agent);
        vm.expectRevert(SpendPolicy.OverDailyCap.selector);
        policy.send(user, address(usdt), PER_TX, shop);
    }

    function test_setLimit_raisingFreesTheDifferenceAndFirstCapStartsFull() public {
        _send(PER_TX);
        _send(PER_TX);
        _send(DAILY - 2 * PER_TX);
        vm.prank(user);
        policy.setLimit(address(usdt), PER_TX, DAILY + 30 ether);
        assertEq(policy.availableNow(user, address(usdt)), 30 ether);

        MockERC20 fresh = new MockERC20("Fresh", "FRS");
        vm.prank(user);
        policy.setLimit(address(fresh), 1 ether, 5 ether);
        assertEq(policy.availableNow(user, address(fresh)), 5 ether);
    }

    function test_setLimit_turningOffAndOnDoesNotReset() public {
        _send(PER_TX);
        _send(PER_TX);
        _send(DAILY - 2 * PER_TX);
        vm.startPrank(user);
        policy.setLimit(address(usdt), 0, 0);
        policy.setLimit(address(usdt), PER_TX, DAILY);
        vm.stopPrank();
        assertEq(policy.availableNow(user, address(usdt)), 0);
    }

    function test_send_loweringCapMidDayCountsWhatWasSpent() public {
        _send(PER_TX);
        vm.prank(user);
        policy.setLimit(address(usdt), PER_TX, PER_TX);
        vm.prank(agent);
        vm.expectRevert(SpendPolicy.OverDailyCap.selector);
        policy.send(user, address(usdt), 1, shop);
    }

    function test_send_unlistedTokenRecipientAndZero() public {
        vm.startPrank(agent);
        vm.expectRevert(SpendPolicy.TokenNotAllowed.selector);
        policy.send(user, address(nvda), 1, shop);
        vm.expectRevert(SpendPolicy.NotRecipient.selector);
        policy.send(user, address(usdt), 1, makeAddr("thief"));
        vm.expectRevert(SpendPolicy.ZeroAmount.selector);
        policy.send(user, address(usdt), 0, shop);
        vm.stopPrank();
    }

    function test_settings_rejectBadValues() public {
        vm.startPrank(user);
        vm.expectRevert(SpendPolicy.BadLimit.selector);
        policy.setLimit(address(usdt), 2, 1);
        vm.expectRevert(SpendPolicy.ZeroAddress.selector);
        policy.setLimit(address(0), 1, 1);
        vm.expectRevert(SpendPolicy.ZeroAddress.selector);
        policy.setRecipient(address(0), true);
        vm.expectRevert(SpendPolicy.BadRecipient.selector);
        policy.setRecipient(address(policy), true);
        vm.expectRevert(SpendPolicy.ZeroAddress.selector);
        policy.setCanReceive(address(0), true);
        vm.stopPrank();
    }

    function test_send_userRemovingApprovalStopsEverything() public {
        vm.prank(user);
        usdt.approve(address(policy), 0);
        vm.prank(agent);
        vm.expectRevert();
        policy.send(user, address(usdt), 1 ether, shop);
    }

    // ------------------------------------------------------------ swaps

    function test_swap_outputLandsWithUser() public {
        _swap(PER_TX, 0.25 ether);
        assertEq(nvda.balanceOf(user), 0.25 ether);
        assertEq(usdt.balanceOf(user), 10_000 ether - PER_TX);
        assertEq(usdt.balanceOf(address(policy)), 0);
        assertEq(usdt.allowance(address(policy), address(router)), 0);
        assertEq(policy.availableNow(user, address(usdt)), DAILY - PER_TX);
    }

    function test_swap_unspentInputGoesBack() public {
        router.setMode(MockRouter.Mode.HalfSpend);
        _swap(PER_TX, 0);
        assertEq(usdt.balanceOf(user), 10_000 ether - PER_TX / 2);
        assertEq(usdt.balanceOf(address(policy)), 0);
        assertEq(policy.availableNow(user, address(usdt)), DAILY - PER_TX, "the full amount still counts");
    }

    function test_swap_capsApply() public {
        bytes memory data = _swapData(PER_TX + 1);
        vm.prank(agent);
        vm.expectRevert(SpendPolicy.OverTransactionCap.selector);
        policy.swap(user, address(usdt), PER_TX + 1, address(nvda), 0, address(router), data);
    }

    function test_swap_rejectsNonRoutersAndTokensAsTargets() public {
        bytes memory steal = abi.encodeWithSignature("transferFrom(address,address,uint256)", user, agent, 1 ether);
        vm.startPrank(agent);
        vm.expectRevert(SpendPolicy.NotRouter.selector);
        policy.swap(user, address(usdt), 1 ether, address(nvda), 0, address(usdt), steal);
        vm.expectRevert(SpendPolicy.NotRouter.selector);
        policy.swap(user, address(usdt), 1 ether, address(nvda), 0, makeAddr("fake-router"), "");
        vm.stopPrank();
    }

    function test_swap_rejectsOutputTokensTheUserDidNotAllow() public {
        MockERC20 other = new MockERC20("Other", "OTH");
        bytes memory data = _swapData(1 ether);
        vm.startPrank(agent);
        vm.expectRevert(SpendPolicy.TokenNotAllowed.selector);
        policy.swap(user, address(usdt), 1 ether, address(other), 0, address(router), data);
        vm.expectRevert(SpendPolicy.TokenNotAllowed.selector);
        policy.swap(user, address(usdt), 1 ether, address(usdt), 0, address(router), data);
        vm.stopPrank();
    }

    function test_swap_routerThatPaysItsCallerIsForwardedToUser() public {
        router.setMode(MockRouter.Mode.PayCaller);
        _swap(PER_TX, 0.25 ether);
        assertEq(nvda.balanceOf(user), 0.25 ether);
        assertEq(nvda.balanceOf(address(policy)), 0);
        assertEq(usdt.balanceOf(address(policy)), 0);
        assertEq(usdt.allowance(address(policy), address(router)), 0);
    }

    function test_swap_forwardsOnlyWhatThisSwapPaid() public {
        // Someone sends NVDA to the policy by mistake (SN4). A later swap must not sweep it to the user.
        nvda.mint(address(policy), 3 ether);
        router.setMode(MockRouter.Mode.PayCaller);
        _swap(PER_TX, 0.25 ether);
        assertEq(nvda.balanceOf(user), 0.25 ether);
        assertEq(nvda.balanceOf(address(policy)), 3 ether);
    }

    function test_swap_routerThatPaysItsCallerStillMeetsMinOut() public {
        router.setMode(MockRouter.Mode.PayCaller);
        bytes memory data = _swapData(PER_TX);
        vm.prank(agent);
        vm.expectRevert(SpendPolicy.SlippageExceeded.selector);
        policy.swap(user, address(usdt), PER_TX, address(nvda), 0.25 ether + 1, address(router), data);
        assertEq(nvda.balanceOf(address(policy)), 0);
    }

    function test_swap_outputSentElsewhereIsRefused() public {
        router.setMode(MockRouter.Mode.PayElsewhere);
        bytes memory data = _swapData(1 ether);
        vm.prank(agent);
        vm.expectRevert(SpendPolicy.SlippageExceeded.selector);
        policy.swap(user, address(usdt), 1 ether, address(nvda), 0, address(router), data);
    }

    function test_swap_agentCannotRouteOutputToItself() public {
        bytes memory data = abi.encodeCall(MockRouter.swap, (address(usdt), address(nvda), 1 ether, agent));
        vm.prank(agent);
        vm.expectRevert(SpendPolicy.SlippageExceeded.selector);
        policy.swap(user, address(usdt), 1 ether, address(nvda), 0, address(router), data);
    }

    function test_swap_minOut() public {
        bytes memory data = _swapData(PER_TX);
        vm.prank(agent);
        vm.expectRevert(SpendPolicy.SlippageExceeded.selector);
        policy.swap(user, address(usdt), PER_TX, address(nvda), 0.25 ether + 1, address(router), data);
    }

    function test_swap_routerMisbehaviour() public {
        bytes memory data = _swapData(1 ether);
        router.setMode(MockRouter.Mode.Revert);
        vm.prank(agent);
        vm.expectRevert(SpendPolicy.SwapFailed.selector);
        policy.swap(user, address(usdt), 1 ether, address(nvda), 0, address(router), data);

        router.setMode(MockRouter.Mode.OverPull);
        vm.prank(agent);
        vm.expectRevert(SpendPolicy.SwapFailed.selector);
        policy.swap(user, address(usdt), 1 ether, address(nvda), 0, address(router), data);

        router.setMode(MockRouter.Mode.PullOther);
        router.setOtherToken(address(nvda));
        vm.prank(agent);
        vm.expectRevert(SpendPolicy.SwapFailed.selector);
        policy.swap(user, address(usdt), 1 ether, address(nvda), 0, address(router), data);
    }

    function test_swap_reentryIsBlocked() public {
        router.setMode(MockRouter.Mode.Reenter);
        router.setReenter(address(policy), abi.encodeCall(SpendPolicy.send, (user, address(usdt), 1 ether, shop)));
        bytes memory data = _swapData(1 ether);
        vm.prank(agent);
        vm.expectRevert(SpendPolicy.SwapFailed.selector);
        policy.swap(user, address(usdt), 1 ether, address(nvda), 0, address(router), data);
    }

    function test_swap_feeOnTransferInputRefused() public {
        FeeOnTransferToken fee = new FeeOnTransferToken(address(0), 100);
        fee.mint(user, 100 ether);
        vm.startPrank(user);
        fee.approve(address(policy), type(uint256).max);
        policy.setLimit(address(fee), PER_TX, DAILY);
        vm.stopPrank();
        bytes memory data = abi.encodeCall(MockRouter.swap, (address(fee), address(nvda), 1 ether, user));
        vm.prank(agent);
        vm.expectRevert(SpendPolicy.InexactTransfer.selector);
        policy.swap(user, address(fee), 1 ether, address(nvda), 0, address(router), data);
    }

    // ------------------------------------------------------------ fuzz

    /// @dev Any sequence of spends at any spacing succeeds exactly when the refilling-allowance model says it
    ///      should, and the total never exceeds the cap plus what the elapsed time refilled.
    function testFuzz_dailyCapHoldsOverAnySequence(
        uint256[8] memory amounts,
        uint256[8] memory gaps,
        uint128 perTx,
        uint128 daily
    ) public {
        daily = uint128(bound(daily, 1, 1_000 ether));
        perTx = uint128(bound(perTx, 1, daily));
        vm.prank(user);
        policy.setLimit(address(usdt), perTx, daily);
        uint256 start = block.timestamp;

        uint256 used;
        uint256 usedAt = block.timestamp;
        uint256 total;
        for (uint256 i = 0; i < 8; ++i) {
            vm.warp(block.timestamp + bound(gaps[i], 0, 30 hours));
            uint256 refill = (block.timestamp - usedAt) * daily / 1 days;
            uint256 current = refill >= used ? 0 : used - refill;
            uint256 amount = bound(amounts[i], 1, 2 * uint256(perTx));
            bool shouldPass = amount <= perTx && current + amount <= daily;
            vm.prank(agent);
            try policy.send(user, address(usdt), amount, shop) {
                assertTrue(shouldPass, "a spend over a cap succeeded");
                used = current + amount;
                usedAt = block.timestamp;
                total += amount;
            } catch {
                assertFalse(shouldPass, "a spend within caps failed");
            }
        }
        assertEq(usdt.balanceOf(shop), total);
        assertLe(total, daily + (block.timestamp - start) * daily / 1 days);
    }

    function testFuzz_strangerNeverSpends(address stranger, uint256 amount) public {
        vm.assume(stranger != agent);
        amount = bound(amount, 1, PER_TX);
        vm.prank(stranger);
        vm.expectRevert(SpendPolicy.NotAgent.selector);
        policy.send(user, address(usdt), amount, shop);
    }
}
