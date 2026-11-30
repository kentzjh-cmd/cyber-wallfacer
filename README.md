# Cyber Wallfacer (面壁者)

> **Blue-team-first, white-box AI security agent for reverse attack-chain deduction, multi-layer verification, and risk closure.**

大多数自动化渗透框架站在纯红队黑盒视角盲目试错；**Cyber Wallfacer（面壁者）** 站在**甲方/蓝队全局透明视角**，打通代码审计、主机漏洞、云配置与 IAM、WAF 规则解析等多维上下文，通过**反向攻击链推导与沙箱验证**，实现从“理论告警”到“真实风险闭环”的自动化治理。

---

## 核心理念 (Core Philosophy)

1. **全局透明视角（Omniscient Blue-Team Context）**
   不再把代码、服务器、云资产和防护规则割裂看待，而是统一建模为跨层安全图谱：
   `Source Code / API Route` $\leftrightarrow$ `Host / Container` $\leftrightarrow$ `Cloud / IAM` $\leftrightarrow$ `LB / WAF Rules`

2. **反向攻击链推导（Backward-Chaining Deduction）**
   从高危漏洞点（Code Sink / CVE）或核心资产（Crown Jewels）出发逆向推演：
   * 代码层是否真实可达、是否经过鉴权？
   * 入口 WAF / API 网关规则是否能够拦截最小利用载荷？
   * 云上安全组 / 网络边界是否对外暴露？
   * 失陷后的 IAM / 内网权限爆炸半径有多大？

3. **沙箱验证与风险闭环（Verification & Closure）**
   在隔离环境中对疑似未阻断的缝隙进行最小代价验证，并依据修复成本给出最优闭环动作（代码修复建议、WAF 虚拟补丁或云权限收敛策略），修复后自动回归验证断链。

---

## 项目结构 (Repository Layout)

```text
.
├── AGENTS.md                 # AI Agent 开发协作规范与安全红线
├── docs/
│   └── ARCHITECTURE.md       # 初步构想、跨层安全图谱与演进路线图
├── pyproject.toml            # Python 包与测试工具配置
├── src/wallfacer/
│   ├── models.py             # 核心领域模型（安全图谱节点/边、控制门、攻击链）
│   ├── collectors/           # 只读采集器（代码/SAST、主机、云/IaC、WAF 规则）
│   ├── graph/                # 统一安全图谱与跨层实体对齐
│   ├── deduction/            # 破壁人（Wallbreaker）反向推导与剪枝引擎
│   ├── sandbox/              # 隔离验证沙箱（WAF/应用同构重放）
│   └── closure/              # 最小代价修复建议与断链回归验证
└── tests/                    # 单元测试
```

---

## 许可证 (License)

本项目基于 [Apache License 2.0](./LICENSE) 开源。
