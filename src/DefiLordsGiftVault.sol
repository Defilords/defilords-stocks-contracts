// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {DefiLordsCompliance} from "./lib/DefiLordsCompliance.sol";

/// @title DefiLordsGiftVault
/// @notice DefiLords Stocks gifts. A sender locks a listed stock token here behind a one-time claim key that
///         travels in the gift link. Whoever holds the link can have it paid out through the DefiLords claim
///         relayer before expiry; after expiry only the sender can get it back. Nobody else, the owner
///         included, can move a gift.
/// @dev Successor to the first DefiLords gift vault (live at 0xAf92…6070), which keeps running
///      for the gifts it already holds. The external interface is the same, so one ABI serves both vaults.
///      What differs: the EIP-712 domain ("DefiLords Gifts") and message types (ClaimGift, RegisterGiftKey),
///      and gift ids, which start at FIRST_GIFT_ID so that an id alone says which vault a link belongs to.
///      Every safety rule of the first vault is kept: threat model references C1 to C32 point to
///      docs/security/threat-model.md section C. Amounts are raw token units.
contract DefiLordsGiftVault is Ownable2Step, Pausable, ReentrancyGuard, EIP712 {
    using SafeERC20 for IERC20;

    enum State {
        None,
        Open,
        Claimed,
        Refunded
    }

    struct Gift {
        address token;
        address sender;
        address claimKey;
        uint64 expiry;
        State state;
        uint256 amount;
        bytes sealedNote;
    }

    /// @notice The first gift id this vault hands out. Ids below it belong to the first DefiLords vault.
    uint256 public constant FIRST_GIFT_ID = 1_000_000;
    /// @notice Largest sealed note createGift accepts, in bytes.
    uint256 public constant MAX_NOTE_BYTES = 512;
    /// @notice Shortest allowed gift lifetime from creation to expiry.
    uint64 public constant MIN_LIFETIME = 1 hours;
    /// @notice Longest allowed gift lifetime from creation to expiry.
    uint64 public constant MAX_LIFETIME = 90 days;
    /// @notice Most tokens the list can hold at once, so delisting's search stays far below a block's gas.
    uint256 public constant MAX_TOKENS = 32;
    /// @notice EIP-712 type hash of the message a claim key signs to release its gift to one recipient.
    bytes32 public constant CLAIM_TYPEHASH = keccak256("ClaimGift(uint256 giftId,address recipient)");
    /// @notice EIP-712 type hash of the message a claim key signs so that one sender may lock a gift with it.
    bytes32 public constant REGISTER_TYPEHASH = keccak256("RegisterGiftKey(address sender)");

    /// @notice The only address allowed to call claim.
    address public relayer;
    /// @notice The id the next gift will get.
    uint256 public nextGiftId = FIRST_GIFT_ID;
    /// @notice Whether a claim key address has ever been used by a gift.
    mapping(address => bool) public claimKeyUsed;
    /// @notice Whether new gifts may use a token.
    mapping(address => bool) public isListed;
    /// @notice Sum of open gift amounts per token, in raw token units.
    mapping(address => uint256) public liabilities;

    mapping(uint256 => Gift) private _gifts;
    address[] private _listedTokens;

    /// @notice A gift was locked; `amount` is what the vault actually received, in raw token units.
    event GiftCreated(
        uint256 indexed giftId,
        address indexed token,
        address indexed sender,
        address claimKey,
        uint256 amount,
        uint64 expiry
    );
    /// @notice A gift was paid to the recipient its claim key signed for.
    event GiftClaimed(uint256 indexed giftId, address indexed recipient, uint256 amount);
    /// @notice An expired gift went back to its sender.
    event GiftRefunded(uint256 indexed giftId, address indexed sender, uint256 amount);
    /// @notice A token was added to or removed from the list new gifts may use.
    event TokenListed(address indexed token, bool listed);
    /// @notice The address allowed to submit claims changed.
    event RelayerSet(address indexed previousRelayer, address indexed newRelayer);
    /// @notice Tokens above what open gifts owe were sent out.
    event SurplusRescued(address indexed token, address indexed to, uint256 amount);

    error NotRelayer();
    error TokenNotListed();
    error ZeroAmount();
    error ZeroAddress();
    error ZeroClaimKey();
    error ClaimKeyAlreadyUsed();
    error ExpiryOutOfRange();
    error NoteTooLong();
    error NoAmountReceived();
    error GiftNotOpen();
    error GiftExpired();
    error GiftNotExpired();
    error BadRecipient();
    error BadSigner();
    error BadKeyProof();
    error SenderNotCompliant();
    error TooManyTokens();
    error NothingToRescue();
    error RenounceDisabled();

    /// @notice Deploys the vault with its owner, relayer and starting token list.
    /// @param initialOwner Owner of the admin powers. Reverts OwnableInvalidOwner if zero.
    /// @param initialRelayer The only address allowed to submit claims. Reverts ZeroAddress if zero.
    /// @param initialTokens Tokens to list, under the same rules as setTokenListed (ZeroAddress, TooManyTokens).
    /// @dev Emits OwnershipTransferred, RelayerSet and one TokenListed per newly listed token.
    constructor(address initialOwner, address initialRelayer, address[] memory initialTokens)
        Ownable(initialOwner)
        EIP712("DefiLords Gifts", "1")
    {
        _setRelayer(initialRelayer);
        uint256 count = initialTokens.length;
        for (uint256 i = 0; i < count; ++i) {
            _setTokenListed(initialTokens[i], true);
        }
    }

    // ------------------------------------------------------------------ gifts

    /// @notice Locks `amount` of a listed `token` from the caller as a new gift that the holder of `claimKey`
    ///         can claim before `expiry`, or the caller can take back from `expiry` on.
    /// @param token A listed token. The caller must have approved this vault for `amount`.
    /// @param amount Raw token units to pull from the caller.
    /// @param claimKey The address of the one-time key carried in the gift link. Never reused.
    /// @param expiry Unix time in seconds, from now + MIN_LIFETIME to now + MAX_LIFETIME inclusive.
    /// @param sealedNote The note, already encrypted by the sender, at most MAX_NOTE_BYTES bytes.
    /// @param keyProof A 65-byte signature by `claimKey` over registerDigest(caller).
    /// @return giftId The new gift's id, FIRST_GIFT_ID or above.
    /// @dev Reverts EnforcedPause, TokenNotListed, ZeroAmount, ZeroClaimKey, ClaimKeyAlreadyUsed,
    ///      ExpiryOutOfRange, NoteTooLong, an OpenZeppelin ECDSA error for a malformed, wrong-length or high-s
    ///      proof, BadKeyProof, NoAmountReceived, or the token's own transfer error.
    ///      C3: rejects keyless, shared-key, empty and over-long gifts; the expiry window also rejects
    ///      milliseconds passed as seconds. C4: records what the vault's balance actually grew by.
    ///      C32: the proof binds the caller, so a copy of a pending call sent from another address fails
    ///      BadKeyProof and cannot burn the claim key first. Emits GiftCreated with the received amount.
    function createGift(
        address token,
        uint256 amount,
        address claimKey,
        uint64 expiry,
        bytes calldata sealedNote,
        bytes calldata keyProof
    ) external nonReentrant whenNotPaused returns (uint256 giftId) {
        _checkNewGift(token, amount, claimKey, expiry, sealedNote.length);
        if (ECDSA.recover(registerDigest(msg.sender), keyProof) != claimKey) revert BadKeyProof();

        giftId = nextGiftId;
        nextGiftId = giftId + 1;
        claimKeyUsed[claimKey] = true;

        uint256 received = _pullAll(token, amount);
        liabilities[token] += received;
        _gifts[giftId] = Gift({
            token: token,
            sender: msg.sender,
            claimKey: claimKey,
            expiry: expiry,
            state: State.Open,
            amount: received,
            sealedNote: sealedNote
        });

        emit GiftCreated(giftId, token, msg.sender, claimKey, received, expiry);
    }

    /// @notice Pays an open gift to `recipient`, authorised by the gift's claim key.
    /// @param giftId The gift to claim.
    /// @param recipient The address that receives the tokens. Bound into the signature.
    /// @param signature A 65-byte signature by the gift's claim key over claimDigest(giftId, recipient).
    /// @dev Only the relayer may call (C31). Reverts EnforcedPause, NotRelayer, GiftNotOpen, GiftExpired,
    ///      BadRecipient, an OpenZeppelin ECDSA error for a malformed, wrong-length or high-s signature,
    ///      BadSigner, SenderNotCompliant, or the token's own transfer error.
    ///      C1: the gift is closed before the transfer, under a reentrancy guard, so it pays once.
    ///      C2: the EIP-712 digest binds this vault, the chain id at call time, the gift id and the recipient.
    ///      C6: a failing transfer reverts the whole call and the gift stays Open.
    ///      C7: the original sender must pass the token's own compliance check at the moment of release.
    ///      C8: works only strictly before expiry; the zero address and this vault are refused as recipients.
    ///      C10: touches only this gift's token and its liability. Emits GiftClaimed.
    function claim(uint256 giftId, address recipient, bytes calldata signature) external nonReentrant whenNotPaused {
        if (msg.sender != relayer) revert NotRelayer();
        Gift storage gift = _openGift(giftId);
        if (block.timestamp >= gift.expiry) revert GiftExpired();
        if (recipient == address(0) || recipient == address(this)) revert BadRecipient();
        if (ECDSA.recover(claimDigest(giftId, recipient), signature) != gift.claimKey) revert BadSigner();
        if (!DefiLordsCompliance.passes(gift.token, gift.sender)) revert SenderNotCompliant();

        uint256 amount = _close(gift, State.Claimed, recipient);
        emit GiftClaimed(giftId, recipient, amount);
    }

    /// @notice Returns an expired, unclaimed gift to its stored sender. Anyone may call.
    /// @param giftId The gift to refund.
    /// @dev Not pausable (C5), so the owner can never hold a sender's tokens hostage, and delisting does not
    ///      affect it. Reverts GiftNotOpen, GiftNotExpired, or the token's own transfer error.
    ///      C1: the gift is closed before the transfer, under a reentrancy guard. C6: a failing transfer
    ///      reverts the whole call. C8: works only at or after expiry. C10: touches only this gift's token.
    ///      Emits GiftRefunded.
    function refund(uint256 giftId) external nonReentrant {
        Gift storage gift = _openGift(giftId);
        if (block.timestamp < gift.expiry) revert GiftNotExpired();

        address sender = gift.sender;
        uint256 amount = _close(gift, State.Refunded, sender);
        emit GiftRefunded(giftId, sender, amount);
    }

    // ------------------------------------------------------------------ views

    /// @notice The EIP-712 digest a claim key signs to release `giftId` to `recipient`.
    /// @param giftId The gift being claimed.
    /// @param recipient The address that will receive the tokens.
    /// @return The digest to sign with the gift's claim key.
    /// @dev Domain: name "DefiLords Gifts", version "1", the current chain id and this vault (C2). The domain
    ///      is rebuilt if the chain id changes, so a signature never crosses chains.
    function claimDigest(uint256 giftId, address recipient) public view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(CLAIM_TYPEHASH, giftId, recipient)));
    }

    /// @notice The EIP-712 digest a claim key signs so that `sender` may create a gift with that key.
    /// @param sender The address that will call createGift.
    /// @return The digest to sign with the claim key, passed to createGift as keyProof.
    /// @dev Same domain as claimDigest, so a proof never crosses vaults or chains (C32).
    function registerDigest(address sender) public view returns (bytes32) {
        return _hashTypedDataV4(keccak256(abi.encode(REGISTER_TYPEHASH, sender)));
    }

    /// @notice Returns a gift record. An id that was never created returns an empty record with state None.
    /// @param giftId The gift to read.
    /// @return The stored gift.
    function getGift(uint256 giftId) external view returns (Gift memory) {
        return _gifts[giftId];
    }

    /// @notice Returns every listed token. This is the single token list the site reads (C22).
    /// @return The listed token addresses, in list order.
    function listedTokens() external view returns (address[] memory) {
        return _listedTokens;
    }

    /// @notice Whether the token would currently accept the gift's original sender, the same test claim runs.
    /// @param giftId The gift whose sender to check.
    /// @return True only if claim's compliance check would pass right now. Never reverts; an unknown id is false.
    function senderIsCompliant(uint256 giftId) external view returns (bool) {
        Gift storage gift = _gifts[giftId];
        return DefiLordsCompliance.passes(gift.token, gift.sender);
    }

    // ------------------------------------------------------------------ admin

    /// @notice Adds `token` to or removes it from the list of tokens new gifts may use.
    /// @param token The token to list or delist.
    /// @param listed True to list, false to delist.
    /// @dev Only the owner. Reverts ZeroAddress for the zero token and TooManyTokens past MAX_TOKENS. Setting a
    ///      token to the state it already has is a no-op with no event. C5: claim and refund never read the
    ///      list, so delisting cannot block an existing gift. Emits TokenListed when the list changes.
    function setTokenListed(address token, bool listed) external onlyOwner {
        _setTokenListed(token, listed);
    }

    /// @notice Replaces the relayer, the only address allowed to submit claims.
    /// @param newRelayer The new relayer address.
    /// @dev Only the owner. Reverts ZeroAddress. Without a claim-key signature the relayer cannot claim
    ///      anything (C31). Emits RelayerSet.
    function setRelayer(address newRelayer) external onlyOwner {
        _setRelayer(newRelayer);
    }

    /// @notice Stops new gifts and claims. Refunds keep working (C5).
    /// @dev Only the owner. Reverts EnforcedPause if already paused. Emits Paused.
    function pause() external onlyOwner {
        _pause();
    }

    /// @notice Resumes new gifts and claims.
    /// @dev Only the owner. Reverts ExpectedPause if not paused. Emits Unpaused.
    function unpause() external onlyOwner {
        _unpause();
    }

    /// @notice Sends `to` only the tokens held above what open gifts owe, such as tokens sent here by mistake.
    /// @param token The token to rescue.
    /// @param to Where the surplus goes.
    /// @dev Only the owner. Reverts ZeroAddress for a zero token or recipient, and NothingToRescue when the
    ///      balance does not exceed liabilities. C5: no open gift can be touched. Emits SurplusRescued.
    function rescueSurplus(address token, address to) external nonReentrant onlyOwner {
        if (token == address(0) || to == address(0)) revert ZeroAddress();
        uint256 balance = IERC20(token).balanceOf(address(this));
        uint256 owed = liabilities[token];
        if (balance <= owed) revert NothingToRescue();
        uint256 surplus = balance - owed;
        IERC20(token).safeTransfer(to, surplus);
        emit SurplusRescued(token, to, surplus);
    }

    /// @notice Always reverts RenounceDisabled. Ownership moves only through the two-step transfer.
    /// @dev C5: an owner-less vault left paused could never unpause, which would freeze every claim.
    function renounceOwnership() public pure override {
        revert RenounceDisabled();
    }

    // ------------------------------------------------------------------ internals

    /// @dev The C3 checks on a new gift, in the order the first vault ran them.
    function _checkNewGift(address token, uint256 amount, address claimKey, uint64 expiry, uint256 noteLength)
        private
        view
    {
        if (!isListed[token]) revert TokenNotListed();
        if (amount == 0) revert ZeroAmount();
        if (claimKey == address(0)) revert ZeroClaimKey();
        if (claimKeyUsed[claimKey]) revert ClaimKeyAlreadyUsed();
        if (expiry < block.timestamp + MIN_LIFETIME || expiry > block.timestamp + MAX_LIFETIME) {
            revert ExpiryOutOfRange();
        }
        if (noteLength > MAX_NOTE_BYTES) revert NoteTooLong();
    }

    /// @dev Pulls `amount` of `token` from the caller and returns what the vault's balance actually grew by (C4).
    function _pullAll(address token, uint256 amount) private returns (uint256 received) {
        IERC20 asset = IERC20(token);
        uint256 balanceBefore = asset.balanceOf(address(this));
        asset.safeTransferFrom(msg.sender, address(this), amount);
        uint256 balanceAfter = asset.balanceOf(address(this));
        if (balanceAfter <= balanceBefore) revert NoAmountReceived();
        received = balanceAfter - balanceBefore;
    }

    /// @dev The gift `giftId`, which must be Open.
    function _openGift(uint256 giftId) private view returns (Gift storage gift) {
        gift = _gifts[giftId];
        if (gift.state != State.Open) revert GiftNotOpen();
    }

    /// @dev Closes an open gift as `finalState`, releases its liability and pays its amount to `to` (C1, C6).
    function _close(Gift storage gift, State finalState, address to) private returns (uint256 amount) {
        address token = gift.token;
        amount = gift.amount;
        gift.state = finalState;
        liabilities[token] -= amount;
        IERC20(token).safeTransfer(to, amount);
    }

    function _setRelayer(address newRelayer) private {
        if (newRelayer == address(0)) revert ZeroAddress();
        emit RelayerSet(relayer, newRelayer);
        relayer = newRelayer;
    }

    function _setTokenListed(address token, bool listed) private {
        if (token == address(0)) revert ZeroAddress();
        if (isListed[token] == listed) return;
        if (listed) {
            if (_listedTokens.length >= MAX_TOKENS) revert TooManyTokens();
            _listedTokens.push(token);
        } else {
            uint256 lastIndex = _listedTokens.length - 1;
            for (uint256 i = 0; i < lastIndex; ++i) {
                if (_listedTokens[i] == token) {
                    _listedTokens[i] = _listedTokens[lastIndex];
                    break;
                }
            }
            _listedTokens.pop();
        }
        isListed[token] = listed;
        emit TokenListed(token, listed);
    }
}
