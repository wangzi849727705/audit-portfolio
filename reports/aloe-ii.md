# Aloe II 协议 · 代码审阅记录（Sherlock 公开赛 2023-10-aloe）

> 审阅方：天启者（AI 审计）
> 目标：sherlock-audit/2023-10-aloe（Aloe II 借贷协议，核心 src/）
> 已读：Ledger.sol、Lender.sol（ERC4626 vault + 借贷 + 利率 + 预言机）
> 日期：2026-12-03
> 说明：本环境无法安装 Foundry（Git Bash 损坏），故以下为「代码审阅」级发现，标注置信度；完整 PoC 需 Linux/Foundry 环境。

---

## 发现 1（MED，高置信）：`Lender.initialize()` 无访问控制

**位置**：`core/src/Lender.sol` L53-57

```solidity
function initialize() external {
    require(borrowIndex == 0);
    borrowIndex = uint72(ONE);
    lastAccrualTime = uint32(block.timestamp);
}
```

- **问题**：`initialize()` 无 `onlyFactory`/权限校验，任何人都可调用。
- **影响**：工厂用 clones-with-immutable-args 部署克隆后本应调用 `initialize()`，攻击者可抢跑先调，导致工厂的 `initialize()` 因 `borrowIndex != 0` 回滚 → 市场创建被 DoS/干扰。
- **严重度**：MED（部署 griefing，无直接资金损失——因为 initialize 只设 benign 状态，不授角色）。
- **修复**：加 `require(msg.sender == address(FACTORY))`。

> 对应漏洞模式库 #2「访问控制缺失/未保护 initializer」。与 Faillapop 的抢 owner 不同，这里 initialize 不设 owner，故冲击降级为 MED。

---

## 发现 2（候选，需 PoC）：`deposit` 的 `didPrepay` 逻辑与「直接捐赠」产生记账偏差

**位置**：`core/src/Lender.sol` L148-152

```solidity
bool didPrepay = cache.lastBalance <= asset_.balanceOf(address(this));
if (!didPrepay) {
    asset_.safeTransferFrom(msg.sender, address(this), amount);
}
```

- **观察**：`cache.lastBalance` 是「记账余额」，`asset.balanceOf` 是「实际余额」。若攻击者直接 `transfer` 捐赠 X 到 vault（不更新 `lastBalance`），再 `deposit(amount <= X)`，则 `didPrepay` 判定为 true，跳过本笔 `transferFrom`；而 `inventory`（用于算份额）不含捐赠 X → 攻击者以偏小的 inventory 铸出偏多的份额。
- **置信度**：中。`lastBalance` 机制本为防通胀攻击设计，捐赠偏差是否构成可获利路径需在 Foundry 里复现确认。
- **建议**：审计重点核对「直接转账 → deposit」路径下的份额/余额一致性。

---

## 发现 3（LOW，中置信）：`_burn` courier 费用存在除零边界

**位置**：`core/src/Lender.sol` L497-511

```solidity
uint256 fee = ((balance - principleShares) * cut) / 10_000;
balance -= fee;
fee = (fee * shares) / balance;  // 若 balance 归 0 → 除零 revert
```

- **观察**：当用户仅有「利润份额」（`principleShares == 0`）且 courier `cut == 10_000`（100%）时，`balance -= fee` 后可能为 0，随后 `fee = (fee*shares)/balance` 除零 revert，DoS 该用户赎回。
- **置信度**：中。依赖极端 `cut=10000` 配置，触发条件苛刻，定 LOW。
- **建议**：`cut` 上限设 <10000 或对 `balance` 为 0 加保护。

---

## 方法论说明

本次审计真实复杂协议（含 ERC4626 份额、复利 borrowIndex、courier 推荐费、reserve 通胀），是一次完整的真实战场演练。与 Faillapop 练习协议相比，Aloe II 代码质量高得多，漏洞更隐蔽（记账偏差/边界条件），这印证了「真实审计远比 CTF 靶场难」的判断。

**关键教训**：真实协议的 High 漏洞往往藏在「记账一致性」和「舍入/边界」里，而非显式的权限缺失。这需要 Foundry 复现能力——下一步应设法在 Linux 环境补上 Foundry。
