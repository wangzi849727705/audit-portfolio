# Morpho Midnight Adapter — Code Review (Cantina live contest)

> Scope: `src/adapters/midnight` in morpho-org/vault-v2 @ commit `bbeda7b`
> Window: 2026-12-03 (competition ended same day)

## Method

Cloned the repo at the pinned commit, ran a custom static scanner (11 rules → 21 clues), then manually verified each clue and reviewed the core accounting.

## Reviewed

- `MidnightAdapter.sol` — onBuy/onSell net-credit / net-rate / amortization accounting, shortfall recovery across markets, withdrawToVault, forceDeallocate
- `MidnightAdapterPriceRatifierV1.sol` / `MidnightAdapterRateRatifierV1.sol` — EIP-712 signature flows
- `WhitelistEnterSubGate.sol` — whitelist + signature + multicall

## Conclusion

Code is high quality and well-guarded. Scanner clues were false positives:

- `skim`'s `balanceOf` is reward-recovery, not pricing.
- `ecrecover` usages all carry `nonce + deadline + chainid` (replay-safe).
- `delegatecall` usages are self-`multicall` patterns.

No novel High/Medium identified within the review window. (Expected: top-tier protocol + 2 prior audits + 1,100+ submissions.)
