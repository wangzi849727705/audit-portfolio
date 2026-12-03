# Faillapop 协议 · 安全审计报告

> 审计方：天启者（AI 审计）
> 目标：github.com/Faillapop/faillapop（v1.0，vulnerable-by-design 练习协议）
> 范围：src/ 下 7 个合约（FP_Vault / FP_Shop / FP_Token / FP_DAO / FP_PowersellerNFT / FP_CoolNFT / FP_Proxy）
> 方法：人工代码审阅 + 漏洞模式库逐条对照 + 攻击链推演
> 日期：2026-12-03

---

## 执行摘要

审计发现 **3 个高危（High）**、**1 个中危（Medium）**、若干低危/信息级问题。核心结论：**协议「卖家锁定资金防恶意」这一核心不变式可被绕过，且奖励分配与交易关闭逻辑存在未授权调用，可导致资金被盗或协议状态被任意破坏。**

---

## 高危发现

### [HIGH-1] Vault `enoughStaked` 修饰符汇编下溢，绕过锁定资金校验

**位置**：`src/FP_Vault.sol` L55-74

**Summary**
`enoughStaked` 用内联汇编的 `sub` 计算 `balance - locked - amount`，汇编 `sub` 溢出时回绕（不回退），使「余额不足」校验被绕过。

**Vulnerability Details**
```solidity
let res := sub(sub(userStake, userLocked), amount)
if lt(res, 1) { revert }  // 当 userStake - userLocked < amount 时，res 回绕成巨大值，此检查永远通过
```
当 `balance[user] - lockedFunds[user] < amount`（含资金全部被锁定的情形）时，`sub` 下溢回绕为 `2^256 - x`，`lt(res,1)` 为假 → 校验通过。

**Impact**
恶意卖家可先 `newSale` 锁定资金、再 `doUnstake` 直接取回已锁定资金，破坏「售卖期间资金锁定」这一核心反欺诈机制。锁定资金形同虚设。

**Recommended Mitigation**
用 Solidity checked 算术替代汇编：
```solidity
require(balance[user] - lockedFunds[user] >= amount, "Not enough unlocked funds");
```

---

### [HIGH-2] Vault `claimRewards` 忽略 `checkPrivilege` 返回值，任何人可领奖励

**位置**：`src/FP_Vault.sol` L175-194

**Summary**
`claimRewards` 对 `POWERSELLER_NFT_ADDRESS.call("checkPrivilege")` 的返回值完全不检查，特权校验形同虚设。

**Vulnerability Details**
`FP_PowersellerNFT.checkPrivilege()` 返回 `bool`（`tokenIds[user] != 0`），并不 revert。但 Vault 侧：
```solidity
POWERSELLER_NFT_ADDRESS.call(abi.encodeWithSignature("checkPrivilege(address)", msg.sender));
// 返回值被丢弃，未做任何校验
```
因此无论是否持有 Powerseller NFT，任何人都能走到支付逻辑，领取 `maxClaimableAmount` 上限的奖励。

**Impact**
任何地址都可领取 slashing 奖励，直接盗取 Vault 资金；且 `maxClaimableAmount` 随 slashing 累积增大后可重复领取。

**Recommended Mitigation**
```solidity
(bool ok, bytes memory data) = POWERSELLER_NFT_ADDRESS.call(...);
require(ok && abi.decode(data, (bool)), "Not a powerseller");
```

---

### [HIGH-3] Shop `closeSale` 为 `public` 且无鉴权，任何人可关单/放款/释放抵押

**位置**：`src/FP_Shop.sol` L365

**Summary**
`closeSale` 是 `public`，无任何 `onlyRole`/调用者/状态校验，任何人可用任意参数触发买家退款、卖家放款、释放卖家质押或删除订单。

**Vulnerability Details**
```solidity
function closeSale(uint256 itemId, bool reimburseBuyer, bool paySeller, bool releaseSellerStake) public {
```
- 攻击者可调 `closeSale(itemId, false, false, true)` 释放任意卖家质押并删除其订单（DoS）。
- 恶意卖家可在买家付款后立即调 `closeSale(itemId, false, true, true)` 拿走买家资金 + 释放自身质押，无需 `itemReceived` 的 30 天等待。

**Impact**
交易状态可被任意篡改；买家资金可被卖家瞬间取走；卖家的反欺诈质押可被任意释放。属核心业务逻辑失控。

**Recommended Mitigation**
将 `closeSale` 改为 `internal`，仅由受控的外部入口（`itemReceived`/`endDispute`/`cancelActiveSale`/`removeMaliciousSale`）调用。

---

## 中危发现

### [MED-1] DAO `revealDisputeVote` 反方投票分支未更新状态 → 可重复投票

**位置**：`src/FP_DAO.sol` L237-242

**Summary**
投票「反对」时（`else` 分支）未将 `hasVotedOnDispute` 更新为 `AGAINST`，仍保持 `COMMITTED`，导致同一用户可多次 reveal 反对票，膨胀 `votesAgainst`。

**Vulnerability Details**
```solidity
if (vote) {
    disputes[disputeId].votesFor += votingPower;
    hasVotedOnDispute[msg.sender][disputeId] = Vote.FOR;
} else {
    disputes[disputeId].votesAgainst += votingPower; // 缺 hasVotedOnDispute = Vote.AGAINST
}
```
再次调用 `revealDisputeVote` 时 `hasVotedOnDispute == COMMITTED` 仍成立，可重复计入反对票。

**Impact**
反对方可无限刷票，操纵争议结果；且反对票用户因状态仍为 COMMITTED 无法在 `checkLottery` 中匹配 `AGAINST` 结果。

**Recommended Mitigation**
else 分支补 `hasVotedOnDispute[msg.sender][disputeId] = Vote.AGAINST;`。

---

## 低危 / 信息级

- **[LOW-1]** `enoughStaked` 的 `if lt(res, 1)` 要求 `unlocked > amount`（严格大于），用户永远无法取出最后 1 wei，无法完全退出。
- **[LOW-2]** `FP_Shop.itemReceived` 允许卖家在 `MAX_PENDING_TIME` 后自证收货收款，卖家无需真实发货（逻辑漏洞）。
- **[INFO-1]** `FP_DAO._lotteryNFT` 用 `blockhash(block.number-1)+block.timestamp+user` 生成随机数，可被预测/操纵。
- **[INFO-2]** `FP_Token` 部署者同时持 MINTER/PAUSER/DEFAULT_ADMIN 角色，可无限增发（中心化风险）。
- **[INFO-3]** `FP_Shop.removeMaliciousSale` 的 ADMIN 可 slash 卖家**全部**质押（过度惩罚，中心化）。

---

## 审计结论

协议存在 3 个可直接导致资金损失/状态破坏的高危漏洞（锁定绕过、奖励盗领、交易关单越权），1 个投票操纵中危漏洞。**不建议部署**。核心问题集中在：① 汇编 unchecked 算术替代了 checked 算术；② 跨合约调用返回值未校验；③ 内部结算函数误设为 public 且无鉴权。

---

## 方法论复用说明

本次审计用到的漏洞模式库：`E:\claude_workspace\漏洞模式库.md`；PoC 环境：`E:\claude_workspace\audit-lab`。HIGH-1 对应「#2 权限/未保护」变体（unchecked 汇编绕过校验），HIGH-2 对应「#5 未检查返回值/静默失败」，HIGH-3 对应「#2 访问控制缺失」。
