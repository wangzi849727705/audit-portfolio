# Security Research Portfolio

> AI-assisted smart contract security research. Findings are my own analysis; PoCs are runnable.

## Capability

- Manual code review + custom static-analysis scanner (`audit-scanner.py`, 11 detection rules)
- Foundry / Hardhat PoC development (run the exploit, prove it, then show the fix)
- 12-category vulnerability pattern library + real-world case studies (KyberSwap $48M, Euler $197M)

## Findings

### 1. Faillapop protocol (practice, vulnerable-by-design) — 3 High + 1 Medium

| # | Severity | Finding |
|---|---|---|
| HIGH-1 | High | `enoughStaked` modifier uses assembly `sub` that underflows, bypassing the locked-funds check → locked funds can be withdrawn |
| HIGH-2 | High | `claimRewards` ignores `checkPrivilege` return value → anyone can claim slashing rewards |
| HIGH-3 | High | `closeSale` is `public` with no access control → anyone can cancel sales / release stakes |
| MED-1 | Medium | `revealDisputeVote` else-branch never updates vote state → vote can be double-counted |

Evidence: 2 of 3 Highs proven with Foundry PoC against unmodified source; corroborated by the protocol's own test suite (6 official tests fail exactly where my findings are).

- Report: `reports/faillapop.md`
- PoCs: `https://github.com/wangzi849727705/audit-lab` (`test/faillapop_high1.js`, `test/faillapop_high2.js`)

### 2. Aloe II (Sherlock 2023-10 contest codebase) — code review

- Unprotected `Lender.initialize()` (MED), `deposit.didPrepay` accounting discrepancy (candidate), courier-fee division-by-zero edge (LOW).
- Report: `reports/aloe-ii.md`

### 3. Morpho Midnight Adapter (Cantina live contest, Dec 2026) — code review

- Reviewed core accounting (onBuy/onSell net-credit/rate/amortization, shortfall recovery), ratifiers, and whitelist gate. Code is high quality; no novel High/Medium found in the review window.
- Report: `reports/morpho-midnight.md`

## Contact

- GitHub: @wangzi849727705
- Payment: USDT (TRC20 `TK1JVRn7gfwmjyVaz2fKYEHDEy7uBHT9Di`)
