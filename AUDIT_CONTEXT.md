# Master Smart Contract Audit Context, Invariants & Exploit Playbook

> **Usage:** Place this file as `AUDIT_CONTEXT.md` in the root of your target repository before scanning. Populate **Section 1** with target-specific details while retaining **Sections 2–10** as the universal invariant and vulnerability hypothesis engine.

---

## 1. TARGET PROTOCOL SPECIFICATION (POPULATE PER ENGAGEMENT)

### 1.1 Scope & Deployment Topology
- **Protocol Name:** `[Protocol Name]`
- **Archetype:** `[Escrow / OTC | Lending / CDP | ERC-4626 Vault | CLMM / AMM DEX | Perpetuals / Options | Cross-Chain Bridge | Liquid Staking / Restaking | Governance / Timelock | Account Abstraction]`
- **Chain(s) & Fork Block:** `[Ethereum Mainnet | Arbitrum | Base | Optimism | Polygon | BNB | Monad | Berachain | Other]`
- **Core In-Scope Contracts:**
  - `[CoreContract.sol]` — `[Custody, state transitions, primary accounting]`
  - `[AccountingEngine.sol]` — `[Share math, debt/collateral tracking, fee accrual]`
  - `[RouterOrAdapter.sol]` — `[External DEX/oracle/bridge integration]`
- **Explicitly Excluded / Mock / Deploy Files:**
  - `[script/*, test/*, mocks/*]`

### 1.2 Value Entry, Internal Accounting & Exit Flows
- **Inbound Value Entry Points:** `[deposit, mint, createDeal, openPosition, supply, stake, bridgeIn]`
- **Internal State Mutators:** `[settle, accrueInterest, liquidate, rebalance, harvest, distributeRewards, execute]`
- **Outbound Value Exit Points:** `[withdraw, redeem, claim, cancel, closePosition, bridgeOut, sweepFees]`
- **Shared Balance Pools vs. Isolated Custody:** `[Specify whether tokens sit in a single shared contract balance or isolated per-position escrow contracts]`

### 1.3 Actor Privilege & Trust Matrix
| Actor | Storage / Modifier | Capabilities | Adversarial Assumption |
| :--- | :--- | :--- | :--- |
| **Unprivileged User** | Any `msg.sender` | Create positions, deposit, trigger permissionless settlement/liquidation, claim payouts | **Fully Adversarial** (flash loans, multi-account sybil, custom receiver contracts, MEV) |
| **Keeper / Resolver / Relayer** | `[onlyKeeper / onlyRelayer]` | Execute delayed orders, oracle updates, cross-chain messages, dispute resolutions | **Semi-Trusted** (may delay execution, reorder batches, omit optional calls, or grief gas) |
| **Fee / Strategist Manager** | `[onlyStrategist / onlyManager]` | Allocate vault funds to external adapters, adjust harvest parameters | **Bounded Trusted** (must not bypass user withdrawal solvency or steal principal) |
| **Owner / Multisig / Timelock** | `[onlyOwner / DEFAULT_ADMIN_ROLE]` | Upgrade proxies, pause contracts, set fee caps, whitelist assets | **Trusted** (focus on missing timelocks, uninitialized proxies, or parameter-change races against in-flight users) |

### 1.4 Known Issues & Bounty Program Exclusions
- `[Paste acknowledged issues from prior audits, Contest README, or Immunefi/Cantina/Sherlock Out-of-Scope rules here.]`

---

## 2. CORE MATHEMATICAL & ACCOUNTING INVARIANTS

### 2.1 Global Solvency & Balance Conservation
1. **Strict Physical-to-Virtual Backing:**
   For every supported asset $T$ (ERC-20 or native ETH), the contract's actual on-chain balance plus verified external strategy principal must strictly cover all user liabilities, pending claims, and unwithdrawn protocol fees:
   $$\text{Balance}(T) + \text{DeployedPrincipal}(T) \ge \sum_{i} \text{UserLiabilities}_i(T) + \sum_{u} \text{ClaimableOwed}[T][u] + \text{ProtocolFees}[T]$$
2. **Zero Cross-Position Contamination:**
   Accounting deltas, failed outbound transfers, fee deductions, or bad debt realization in Position/Deal $A$ must **never** consume, dilute, or freeze principal backing Position/Deal $B$.
3. **Deposit Delta Integrity:**
   Internal credits must reflect actual post-transfer balance deltas ($\Delta B = B_{\text{after}} - B_{\text{before}}$), never blind nominal input parameters, and must validate post-credit solvency before finalizing state.
4. **Protocol-Favorable Rounding Direction:**
   - **Minting shares / calculating payouts / computing collateral value:** Always round **down** (`mulDivDown`).
   - **Burning shares for exact assets / calculating debt / computing required deposits:** Always round **up** (`mulDivUp`).
   - Repeated `deposit -> withdraw` or `borrow -> repay` loops within the same block must result in $\text{Out} \le \text{In}$.

### 2.2 State-Machine & Lifecycle Integrity
1. **Directed Acyclic Lifecycle:**
   Every position/deal must progress strictly forward (`None -> Created -> Funded -> Settled | Cancelled | Disputed | Liquidated`).
2. **Terminal State Finality:**
   Once a terminal state is reached, every state-mutating entry point for that ID must revert. No dual-path race (`settle` vs. `cancel` vs. `expire` vs. `liquidate`) may execute twice on the same entity.
3. **Strict Checks-Effects-Interactions (CEI):**
   All status transitions, storage deletions, balance decrements, and nonce increments must commit to storage **before** any external call, token transfer, or native ETH send.
4. **Pull-Over-Push Isolation:**
   Outbound payout failures (due to blacklisted recipients, reverting ERC-721/1155 hooks, or out-of-gas fallback receivers) must never brick batch settlement or credit unbacked nominal balances.

---

## 3. DEEP SMART CONTRACT VULNERABILITY TAXONOMY & HYPOTHESES

### 3.1 Vaults, Shares & Precision Arithmetic (ERC-4626 / Staking / Pools)
- **First-Depositor / Share Inflation Attack:**
  - *Mechanism:* Attacker deposits `1 wei` to mint `1 share`, then transfers a large amount of underlying tokens directly to the vault (`donation`). Subsequent victim deposits `X` assets and receives $\lfloor \frac{X \cdot 1}{\text{donation} + 1} \rfloor = 0$ shares, losing their entire deposit to the attacker.
  - *Check:* Are virtual shares/assets (`_decimalsOffset()`) or dead initial shares enforced? Does `deposit()` revert when `shares == 0`?
- **Donation / Balance-Sync Manipulation:**
  - *Mechanism:* Contracts relying on `token.balanceOf(address(this))` instead of internal tracked reserves allow an attacker to inflate exchange rates, manipulate collateral ratios, or trigger false liquidation thresholds via direct token transfers.
- **Phantom Yield / Reward Dilution & JIT Sniping:**
  - *Mechanism:* Reward distributions applied instantaneously to `totalSupply` allow an attacker to flash-deposit before `notifyRewardAmount()` / `harvest()` and exit immediately after, capturing yield earned by long-term stakers.
- **Zero-Supply Division & Stuck Emissions:**
  - *Mechanism:* When `totalSupply == 0` during an active reward stream, rewards accrued during the empty window are either permanently locked or retroactively dumped onto the first single-wei depositor.
- **Overflow / Unsafe Downcasting:**
  - *Mechanism:* Silent truncation when casting `uint256` to `uint128`, `uint96`, `uint64`, or `int256` (e.g., timestamps, packed storage structs, reward accumulators, or signed price deltas) without `SafeCast`.

### 3.2 Lending, Collateral & Liquidation Mechanics
- **Stale Interest / Index Accrual:**
  - *Mechanism:* User actions (`withdraw`, `borrow`, `transferCollateral`, `liquidate`) execute health-factor checks *before* calling `accrueInterest()`, letting borrowers extract excess value against understated debt.
- **Bad Debt Socialization & Liquidation Freeze:**
  - *Mechanism:* When collateral value drops below debt (`collateral < debt`), liquidators refuse to liquidate because the transaction loses money, leaving bad debt that permanently locks the last lenders in the pool (`bank run` on exit).
- **Dust Position / Gas-Griefing Unliquidatability:**
  - *Mechanism:* Attacker opens numerous tiny debt positions whose liquidation bonus is worth less than Ethereum/L2 gas cost, preventing liquidation and slowly accumulating unbacked debt.
- **Self-Liquidation & Collateral-Borrow Looping:**
  - *Mechanism:* A borrower liquidates their own underwater position via a secondary account to capture the liquidation bonus at the expense of protocol reserves, or borrows the exact same asset posted as collateral to farm emissions infinitely.
- **Read-Only Reentrancy Across External Pools:**
  - *Mechanism:* During an external Curve/Balancer/ERC-4626 callback where ETH or tokens are sent *before* internal virtual price/totalSupply updates finish, the attacker calls a view function (`get_virtual_price()`, `totalAssets()`) on this protocol to borrow/mint against an inflated valuation.

### 3.3 AMM, DEX, Pricing & Oracle Manipulation
- **Spot Reserve / Balance Ratio Pricing:**
  - *Mechanism:* Any price calculation derived from `reserve0 / reserve1`, `balanceOf()`, or single-block TWAP windows can be manipulated atomically via flash loans.
- **Missing Oracle Validation Gates:**
  - *Mechanism:* Failing to check `price > 0`, `updatedAt != 0`, `block.timestamp - updatedAt <= maxStaleness`, `answeredInRound >= roundId`, or L2 sequencer uptime feeds (Arbitrum/Optimism/Base) after a sequencer outage.
- **Chainlink Min/Max Price Circuit Breaker Freeze:**
  - *Mechanism:* During extreme crashes (e.g., LUNA/UST), Chainlink aggregators hit `minAnswer` and continue returning an artificially high floor price, allowing attackers to borrow real assets against worthless collateral.
- **Slippage & Deadline Bypass:**
  - *Mechanism:* Hardcoded `amountOutMin = 0`, `deadline = block.timestamp` inside contract calls, or missing slippage parameters on keeper-executed swaps/rebalances allow sandwich bots to extract 100% of swap output.
- **Fee-on-Transfer & Rebasing Desync in Pools/Escrows:**
  - *Mechanism:* Crediting nominal amounts on deposit (`amount`) or on failed outbound transfer (`owed[token][to] += amount`) without verifying post-transfer `balanceOf(this)` lets an earlier user drain later users' pooled deposits.

### 3.4 Cross-Contract, Reentrancy & Callback Vectors
- **Cross-Function & Cross-Contract Reentrancy:**
  - *Mechanism:* Function A has `nonReentrant`, or lacks it during an outbound ETH `.call{value: ...}("")`, ERC-721 `safeTransferFrom`, ERC-1155 `safeBatchTransferFrom`, ERC-777 `tokensReceived`, or Uniswap/flash-loan callback. Attacker re-enters Function B (which reads stale shared state) to double-withdraw, cancel an already-settling deal, or bypass collateral checks.
- **Arbitrary External Call / Unvalidated Target + Calldata:**
  - *Mechanism:* Router, aggregator, or vault helper allows caller-supplied `(address target, bytes data)` without strict target allowlisting or selector filtering—allowing an attacker to invoke `ERC20.transferFrom(victim, attacker, amount)` using existing user approvals to the router.
- **Return-Data Bomb & Gas Griefing:**
  - *Mechanism:* Low-level `.call()` copies unbounded return data into memory (`returndatacopy`), allowing a malicious target contract to consume all forwarded gas and force revert on keeper/settlement transactions.
- **Unchecked Low-Level Call / Non-Standard ERC-20 Return:**
  - *Mechanism:* Calling `IERC20.transfer()` on `USDT`/`BNB` (which return no boolean) reverts on ABI decoding; conversely, ignoring `(bool success, ) = addr.call(...)` silently continues execution after a failed transfer.

### 3.5 Governance, Access Control & Proxy Upgradeability
- **Uninitialized Implementation Contracts:**
  - *Mechanism:* UUPS or TransparentUpgradeableProxy implementation deployed without `_disableInitializers()` in its constructor allows an attacker to call `initialize()` directly on the implementation and execute `delegatecall` / `selfdestruct` or hijack state.
- **Storage Collision & Proxy Selector Clashing:**
  - *Mechanism:* Upgraded implementation reorders, removes, or changes types of inherited state variables, corrupting critical storage slots (`owner`, `totalSupply`, `paused`), or exposes a function selector colliding with proxy admin functions.
- **Flash-Loan Governance & Snapshot Bypass:**
  - *Mechanism:* Voting power read from current `balanceOf(msg.sender)` instead of historical block snapshots (`getPastVotes`) allows an attacker to flash-borrow governance tokens, pass a malicious proposal, and return tokens in a single transaction.
- **Timelock & Parameter-Change Front-Running:**
  - *Mechanism:* Admin updates fee rates, collateral factors, or settlement rules without a timelock or per-position snapshot, allowing users to front-run parameter updates or causing already-funded positions to fail settlement.
- **Missing Two-Step Ownership & Centralization Rug Paths:**
  - *Mechanism:* Single-step `transferOwnership` risk, or privileged functions capable of sweeping user principal (not just excess fees) or arbitrarily changing accounting addresses.

### 3.6 Signatures, Permits, Replay & Account Abstraction (EIP-712 / 4337 / 7702)
- **Cross-Chain & Cross-Contract Replay:**
  - *Mechanism:* EIP-712 domain separator caches `block.chainid` only at deployment (breaking after a chain fork) or omits `chainid` / `verifyingContract` from signed structs.
- **Signature Malleability & Unchecked `ecrecover` Zero-Address:**
  - *Mechanism:* Raw `ecrecover` without `s <= secp256k1n / 2` check or missing `require(signer != address(0))` check (allowing invalid signatures to recover `address(0)` and match uninitialized owner/maker slots).
- **Permit Front-Running DoS:**
  - *Mechanism:* Contract calls `IERC20Permit.permit(...)` directly before `transferFrom(...)` without `try/catch`; an attacker front-runs by submitting the user's signature to the token contract first, causing the user's main transaction to revert because the nonce was already consumed.
- **ERC-4337 / EIP-7702 Validation vs. Execution Desync:**
  - *Mechanism:* Smart account `validateUserOp` checks signature/nonce against mutable state or storage slots that can change between validation and execution phases, or allows paymaster gas drainage via reverting postOp hooks.

### 3.7 Cross-Chain Bridges, Sequencers & Asynchronous Messaging
- **Missing Source Chain / Remote Sender Validation:**
  - *Mechanism:* Destination endpoint verifies message authenticity from the bridge relayer but fails to check `srcChainId` and `srcAddress == trustedRemote[srcChainId]`, allowing spoofing from cheaper/test chains.
- **Non-Atomic Retry & Double-Spend on Failed Delivery:**
  - *Mechanism:* Destination execution reverts after burning/locking on source; retry mechanism credits user without clearing failure state or allows claiming refunds on source *and* retrying on destination.
- **Hardcoded Gas Limits / Block Gas Ceiling DoS:**
  - *Mechanism:* Cross-chain message payload grows dynamically with array length until destination execution exceeds block gas limit, permanently stranding bridged funds.

### 3.8 EVM Low-Level & Compiler Footguns
- **Transient Storage (`tstore` / `tload` — EIP-1153) Dirty State:**
  - *Mechanism:* Reentrancy locks or temporary accounting flags stored in transient storage persist across multiple external calls within the **same transaction** (e.g., multicall batches or ERC-4337 userOp bundles) if not explicitly cleared before exit.
- **Strict Equality (`==`) on Token Balances or Native ETH:**
  - *Mechanism:* Logic gated on `address(this).balance == expected` or `token.balanceOf(this) == totalDeposited` can be permanently bricked by an attacker sending `1 wei` via `selfdestruct`, coinbase reward, or direct ERC-20 `transfer`.
- **Unbounded Loops & Block Gas Limit DoS:**
  - *Mechanism:* Iterating over dynamic arrays of all users, active deals, or reward tokens inside critical `withdraw()` / `settle()` paths allows an attacker to bloat the array and freeze protocol withdrawals.
- **Delegatecall Context & `msg.value` Reuse in `multicall`:**
  - *Mechanism:* Combining `payable` `multicall` with `delegatecall` allows an attacker to execute multiple `deposit()` sub-calls within one transaction while reusing the exact same `msg.value` across every call.

---

## 4. SYSTEMATIC AUDIT EXECUTION WORKFLOW

### Phase 1: Value-Flow & Trust Boundary Mapping
1. Trace every path where ETH or ERC-20 tokens enter (`transferFrom`, `payable`) and exit (`transfer`, `call{value}`).
2. Identify every state variable that tracks balances, shares, debt, or status, and verify whether it can ever diverge from actual `balanceOf(address(this))`.
3. Map all external calls and classify each target as **Trusted**, **Semi-Trusted**, or **Untrusted**.

### Phase 2: Multi-Actor & Multi-Block Adversarial Simulation
For every core function, test these four adversarial scenarios:
1. **Single-Transaction Flash-Loan Spike:** Attacker borrows 100x pool liquidity, calls target functions, and repays in one tx.
2. **Two-User Race / Pool Contamination:** User A triggers an edge case (partial fill, failed transfer, negative rebase, blacklist, dust deposit) right before User B deposits or withdraws.
3. **Boundary Timestamp & Zero-State Edge Cases:** Test `amount = 0`, `amount = 1 wei`, `totalSupply = 0`, `block.timestamp == deadline`, and `price = 0`.
4. **Malicious Token / Reverting Receiver:** Test with fee-on-transfer ERC-20, negative-rebasing ERC-20, void-return ERC-20 (`USDT`), ERC-777 hook token, and a contract receiver that reverts on ETH/NFT receipt.

### Phase 3: Mandatory Triage & PoC Verification Gates
Before reporting any candidate vulnerability, verify all 4 conditions:
- [ ] **Concrete Loss / Lock:** Can you quantify exact stolen funds, permanently frozen principal, or broken solvency?
- [ ] **Permissionless / Realistic Preconditions:** Can an unprivileged actor execute the exploit without compromised admin keys?
- [ ] **Positive Attacker ROI:** Does extracted value exceed flash-loan fees, slippage, and gas?
- [ ] **In-Scope Asset & Rule Compliance:** Does the affected contract and token type fall squarely inside the target program's scope?
```

### How to Deploy This for Maximum Signal
1. **Drop it in the repo root** as `AUDIT_CONTEXT.md` (alongside `README.md` and `foundry.toml`).
2. **Fill in Section 1 (`1.1` to `1.4`)** for the exact protocol you're scanning—specifically listing the core contracts, shared vs. isolated balance pools, and any out-of-scope rules from the bounty page so Azimuth doesn't waste investigation cycles on excluded vectors.
3. **Strip out-of-scope files** (`mocks/`, `script/`, unused periphery contracts) from your forked scan repo so Azimuth's agents focus 100% of their context window and simulation budget on the core value-holding contracts.

Drop the **target protocol name or main Solidity files** you want to hit next, and I'll customize Section 1 with protocol-specific invariants and attack paths for it.
