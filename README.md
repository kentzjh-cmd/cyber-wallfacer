# Cyber Wallfacer (面壁者)

> **Blue-team-first, white-box AI security agent for Cyber Kill Chain reverse deduction, multi-layer sandbox verification, and risk closure.**

大多数自动化渗透框架站在纯红队黑盒视角盲目试错；**Cyber Wallfacer（面壁者）** 站在**甲方/蓝队全局透明视角**，通过统一的 **项目工作空间（Project Workspace）** 承载本地源码、云只读拓扑与 IAM、主机/容器基线（Defender / Qualys / Trivy）、EDR 监控策略以及 WAF 管理控制面，构建按项目隔离的 **Neo4j 统一安全图谱**，并以 **Cyber Kill Chain 尾部优先局部逆推 + 双容器隔离沙箱实证** 实现从“告警噪音”到“断链闭环”的自动化治理。

---

## 核心理念 (Core Philosophy)

1. **项目工作空间与全知蓝队上下文（Workspace & Omniscient Context）**
   不再把命令行参数和数据源割裂成片段：每个业务评估拥有独立的工作空间与 Neo4j `project_id` 命名空间，通过本地 Web 工作台（`127.0.0.1`）与模块化 CLI 统一接入 5 类双模式数据源：
   `Code / SAST` $\leftrightarrow$ `Host / Baseline (Defender/Qualys/Trivy)` $\leftrightarrow$ `EDR Runtime` $\leftrightarrow$ `Cloud / IAM` $\leftrightarrow$ `WAF Control Plane`

2. **Cyber Kill Chain 尾部优先局部逆推（Tail-First Reverse Deduction）**
   虽然锚定在代码侧潜在 Sink 或暴露工作负载，但验证优先级**从 APT 成立条件与静默扩张态倒推**：
   * **P1（最高优先级）**：横向移动与影响半径（IAM / 内网连通 / Crown Jewels）+ **EDR 静默与检测盲区**（是否未装探针或仅观察模式）；若已确认无扩散可能且被 EDR 强阻断，立即早剪枝省算力。
   * **P2（中优先级）**：持久化外联通道 + 容器/宿主基线与提权缺口。
   * **P3（深度实证）**：仅对高危未断链路径投入 Wallbreaker 多步 Agent 与沙箱算力，倒推代码鉴权、WAF 绕过与外网暴露面。

3. **全栈沙箱实证与最小代价闭环（Verification & Proof-of-Closure）**
   基于借鉴 ARTEX 的轻量 `agentcore`（入模自动脱敏、预算熔断、无证据禁写结论），在无外网出口的 **WAF + Target App + Canary** 双容器隔离沙箱中确定性重放最小载荷；对确认可穿透的链路按成本排序修复方案（WAF 虚拟补丁 / 代码补丁 / 云权限·基线·EDR 收敛），并在沙箱中加载补丁重放同一 PoC，获取证据后流转为 `CLOSED`。

---

## 文档导航 (Documentation)

* [产品需求文档（PRD）](docs/PRD.md) — 项目空间体验、本地 Web 工作台与 CLI 契约、5 类数据源规范、Hero Benchmark 与 M0~M4 里程碑
* [系统架构设计（ARCHITECTURE）](docs/ARCHITECTURE.md) — 5 层架构、Kill Chain P1→P2→P3 流程图、Neo4j Schema、ARTEX 风格 `agentcore` 与双容器隔离沙箱
* [逻辑沙盘推演报告（TABLETOP_SIMULATION）](docs/TABLETOP_SIMULATION.md) — 4 大核心与对抗性推演场景及可执行验证矩阵
* [Agent 协作与安全规范（AGENTS）](AGENTS.md) — 安全红线、凭证隔离与模块分层约束

---

## 项目结构 (Repository Layout)

```text
.
├── AGENTS.md                     # AI Agent 开发协作规范与安全红线
├── docs/
│   ├── PRD.md                    # 产品需求文档与工作空间体验规格
│   ├── ARCHITECTURE.md           # 系统架构、Neo4j Schema 与沙箱设计
│   └── TABLETOP_SIMULATION.md    # 逻辑沙盘推演与可行性验证报告
├── pyproject.toml                # Python 包与测试工具配置
├── src/wallfacer/
│   ├── models.py                 # 零第三方依赖核心领域模型与枚举
│   ├── workspace/                # 项目工作空间清单、隔离凭据与同步编排
│   ├── collectors/               # 双模式只读采集器（代码/基线/EDR/云/WAF）
│   ├── graph/                    # GraphStore 协议、Neo4j 适配、内存图谱与实体对齐
│   ├── agentcore/                # 轻量 Agent 内核（脱敏、预算与证据护栏）
│   ├── deduction/                # 破壁人（Wallbreaker）P1->P2->P3 逆推与剪枝引擎
│   ├── sandbox/                  # 隔离双容器验证沙箱（WAF + 应用 + Canary）
│   ├── closure/                  # 最小代价修复排序与 Proof-of-Closure 回归
│   ├── cli/                      # 模块化 CLI 命令契约
│   └── web/                      # 本地 Web 工作台（127.0.0.1）契约
└── tests/                        # 单元测试与可执行逻辑沙盘测试套件
```

---

## 快速本地验证 (Quick Local Verification)

核心领域模型与逻辑沙盘推演套组采用零第三方依赖的 Python 3.10+ 标准库实现，可在低资源本地环境一键运行：

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

---

## 许可证 (License)

本项目基于 [Apache License 2.0](./LICENSE) 开源。
