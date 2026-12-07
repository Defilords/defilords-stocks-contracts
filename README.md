# DefiLords Stocks Contracts

The smart contracts behind [DefiLords Stocks](https://stocks.defilords.finance): buy, gift and auto-invest in tokenised US stocks, deployed on **BNB Smart Chain (BSC) mainnet**.

This repository holds the exact source of both live contracts. Both are verified on BscScan and Sourcify (exact match) against the code in `src/`, compiled with the settings in `foundry.toml`.

## Technology Stack

- **Blockchain**: BNB Smart Chain mainnet (chain ID 56)
- **Smart Contracts**: Solidity 0.8.28, OpenZeppelin Contracts v5.7.0
- **Development**: Foundry (forge-std v1.17.0): unit, fuzz, invariant and reentrancy tests
- **Frontend**: Next.js + viem, at [stocks.defilords.finance](https://stocks.defilords.finance)
- **Stock tokens**: bStocks, tokenised US stocks on BNB Chain whose issuer runs an on-chain compliance check on every transfer

## Supported Networks

- **BNB Smart Chain Mainnet** (Chain ID: 56)

## Contract Addresses

| Network | Contract | Address | Deployed |
|---------|----------|---------|----------|
| BNB Smart Chain Mainnet | DefiLordsGiftVault | [`0xe04D3172E30d89945A0e1277c0d2C7736d3D513B`](https://bscscan.com/address/0xe04D3172E30d89945A0e1277c0d2C7736d3D513B#code) | 7 Dec 2026, block 137987026 |
| BNB Smart Chain Mainnet | SpendPolicy | [`0x92d82949680850a4831d3d6e30D9318630603c3F`](https://bscscan.com/address/0x92d82949680850a4831d3d6e30D9318630603c3F#code) | 23 Nov 2026, block 135255994 |

The full deployment record, including the vault's listed stock tokens and SpendPolicy's router, is in [`deployments/bsc.json`](deployments/bsc.json).

DefiLords Stocks has no token of its own.

## Features

### DefiLordsGiftVault: gift a stock by link

- **Create a gift:** a sender locks a listed bStock in the vault behind a one-time claim key that travels in the gift link. Each gift lasts from 1 hour to 90 days.
- **Claim without gas:** whoever holds the link signs an EIP-712 claim, and the DefiLords relayer submits it on BSC, so the recipient needs no BNB.
- **Refund:** after a gift expires, only its sender can take it back. Refunds still work while the vault is paused.
- **Issuer compliance:** before a stock leaves the vault, the vault runs the token issuer's own compliance check (`src/lib/DefiLordsCompliance.sol`), so it never sends a token the issuer would block.
- **Limited owner powers:** the owner can list stock tokens, change the relayer, pause new gifts and claims, and recover tokens sent to the vault by mistake (only the amount above what open gifts owe). Nobody, the owner included, can move a gift.
- **No upgrade path.** Ownership moves only through a two-step transfer and cannot be renounced.

### SpendPolicy: Autopilot with on-chain limits

- **Agent keys with expiry:** a user lets an AI agent or Autopilot key spend from their wallet until a time they choose, at most one year, and can revoke one key or all keys in a single call.
- **Hard caps:** every spend counts against a per-transaction cap and a daily cap per token. The daily cap refills continuously over 24 hours, so there is no midnight reset to exploit.
- **Swaps only to the user:** an agent can swap only through the router fixed at deployment (the Binance Web3 aggregator), and the output always lands in the user's own wallet with a minimum-output check.
- **Listed recipients and circles only:** an agent can send tokens only to addresses the user listed, or pay into a savings circle the user listed, credited to the user's own membership.
- **No owner, no pause, no upgrade path.** The router list cannot change after deployment.

## Build and Test

Install [Foundry](https://getfoundry.sh), then:

```bash
git clone --recurse-submodules https://github.com/Defilords/defilords-stocks-contracts.git
cd defilords-stocks-contracts
forge build
forge test
```

## Verify Against BNB Smart Chain

`forge build` reproduces the deployed bytecode. To check a contract against the chain:

```bash
cast code 0xe04D3172E30d89945A0e1277c0d2C7736d3D513B --rpc-url bsc
forge inspect src/DefiLordsGiftVault.sol:DefiLordsGiftVault deployedBytecode
```

The two outputs match apart from the values the contract fixes at deployment (its EIP-712 domain) and the trailing compiler metadata.

## Links

- App: [stocks.defilords.finance](https://stocks.defilords.finance)
- DefiLordsGiftVault on BscScan: [0xe04D…513B](https://bscscan.com/address/0xe04D3172E30d89945A0e1277c0d2C7736d3D513B#code)
- SpendPolicy on BscScan: [0x92d8…3c3F](https://bscscan.com/address/0x92d82949680850a4831d3d6e30D9318630603c3F#code)
- X: [@defilordsss](https://x.com/defilordsss)
- Telegram: [t.me/defilordss](https://t.me/defilordss)

## License

MIT
