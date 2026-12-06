# Coinbase Echo Distributor — leaf/entity mismatch PoC

Foundry proof-of-concept for a claim-authorization bug in the Coinbase Echo
`Distributor` contract (Cantina Coinbase bounty, Tier 1).

## The bug in one paragraph

`Distributor._release` computes how much a claim may take from the merkle
leaf the caller presents (`user.distributionShares`, `user.amountInvestedUSDC`,
`user.notChargedCarry`), but it debits the claim counter of
`claimData.entityUUID`. Nothing checks `user.entityUUID == claimData.entityUUID`.
An investor who holds two entities in the same distribution (a large one, A,
and a small one, B) can replay one platform-signed claim for B together with
A's leaf. Each replay is checked against A's entitlement but debits B. After
B's counter reaches A's entitlement, the attacker claims A's entitlement a
second time through the normal path. The extra money comes out of the other
investors' shares. Carry on the stolen amount is also skipped, because carry
is computed from A's larger invested amount.

## Numbers from the test

- Funded: 10,000 tokens. Shares: A = 450, B = 50, C = 9,500.
- Honest entitlements: A 450, B 50, C 9,500. Attacker owns A and B (500 total).
- The platform signs one claim for B: 50 tokens.
- The attacker replays it 9 times with A's leaf: +450 tokens, B debited 450.
- The attacker then claims A's 450 through the honest path. Total: 900.
- Victim C's 9,500 claim reverts (only 9,100 left). C recovers 9,100.
- Attacker profit: 400. Victim shortfall: 400.
- Carry check at price 2 USDC/token: B's honest 50-token claim pays 2 tokens
  of carry and receives 48. The same claim with A's leaf pays 0 carry.

## Run it

```
forge test -vv
```

6 tests pass: the exploit, an honest-flow control (everyone paid in full,
replay with the correct leaf reverts), a smaller-leaf control (reverts),
two carry tests, and a fuzz test showing honest claims never exceed
entitlement (256 runs).

## What is in this repo

- `src/` — the deployed Distributor sources, copied verbatim from the
  verified deployment bundle (Base implementation
  `0x1798D23f29968b4fff7A60A90645B0939d04f47E`, version 2.0.0), plus
  `StubGenericRegistry.sol`, a minimal stand-in for the registry (the
  Distributor only reads the carry receiver from it, which this PoC does
  not exercise).
- `test/DistributorLeafMismatch.t.sol` — the PoC. Includes a minimal
  ERC20 mock and an EIP-1167 clone deployer, because the deployed bundle
  ships pruned libraries without an ERC20 implementation.
- `lib/` — the pruned OpenZeppelin libraries from the verified bundle,
  plus forge-std for the test harness.

## The fix

One check in `_release`, before the entitlement computation:

```solidity
if (user.entityUUID != claimData.entityUUID) revert ...;
```

With that check in place, the exploit test reverts on the first mismatched
claim and the honest-flow test still passes (verified locally).
