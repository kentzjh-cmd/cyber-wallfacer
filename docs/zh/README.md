# Cyber Wallfacer (面壁者)

[![CI](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/ci.yml/badge.svg)](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/ci.yml)
[![Security](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/security.yml/badge.svg)](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/security.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](../../LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)

> **Blue-team-first, white-box AI security agent for Cyber Kill Chain reverse deduction, multi-layer sandbox verification, and risk closure.**

大多数自动化渗透框架站在纯红队黑盒视角盲目试错；**Cyber Wallfacer（面壁者）** 站在**甲方/蓝队全局透明视角**，通过统一的 **项目工作空间（Project Workspace）** 承载本地源码、云只读拓扑与 IAM、主机/容器基线（Defender / Qualys / Trivy）、EDR 监控策略以及 WAF 管理控制面，构建按项目隔离的 **Neo4j 统一安全图谱**，并以 **Cyber Kill Chain 尾部优先局部逆推 + 隔离沙箱实证** 实现从“告警噪音”到“断链闭环”的自动化治理。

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

3. **沙箱实证与最小代价闭环（Verification & Proof-of-Closure）**
   基于借鉴 ARTEX 的轻量 `agentcore`（入模自动脱敏、预算熔断、无证据禁写结论），在隔离沙箱中确定性重放最小载荷（支持解析器差异评估与 `internal: true` 双容器编排）；对确认可穿透的链路按成本排序修复方案，并在沙箱中加载补丁重放同一 PoC，获取证据后流转为 `CLOSED`。

---

## 快速体验 (Quickstart)

核心引擎与内置 5 层靶场（[examples/orders-benchmark](../../examples/orders-benchmark/wallfacer.yaml)）**零第三方依赖**即可直接运行：

```bash
# 1. 运行全量单元测试与逻辑沙盘推演
PYTHONPATH=src python3 -m unittest discover -s tests -v

# 2. 在 5 层靶场工作空间一键运行：同步 -> 对齐 -> P1->P3 逆推 -> 沙箱实证 -> 最小代价闭环
PYTHONPATH=src python3 -m wallfacer.cli run \
  --workspace examples/orders-benchmark \
  --verify --close --format markdown

# 3. 导出标准 SARIF 2.1.0 报告并保存全量脱敏审计包（runs/）
PYTHONPATH=src python3 -m wallfacer.cli run \
  --workspace examples/orders-benchmark \
  --verify --close --format sarif \
  --save-run --runs-dir /tmp/wallfacer-runs > /tmp/orders-benchmark.sarif.json

# 4. 启动本地 Project Workspace Web 工作台 (仅绑定 127.0.0.1)
PYTHONPATH=src python3 -m wallfacer.cli serve --workspace examples/orders-benchmark
```

---

## 本地 Neo4j 开发环境 (Local Neo4j Development)

如需持久化安全图谱、Neo4j Browser 可视化与运行实时 Cypher 集成测试，可通过 Docker Compose 启动本地 Neo4j 5 Community：

```bash
# 1. 复制本地环境变量模板（.env.local 已被 .gitignore 忽略，切勿提交）
cp .env.example .env.local

# 2. 启动本地 Neo4j 5 Community 容器（仅绑定 127.0.0.1:7474 / 7687）并等待健康检查就绪
docker compose up -d --wait

# 3. 安装 Python Neo4j 驱动与开发依赖
python3 -m venv .venv && .venv/bin/pip install -e ".[neo4j,yaml,dev]"

# 4. 校验 Bolt 连通性与 Schema 约束/索引
.venv/bin/wallfacer graph check --workspace examples/orders-benchmark

# 5. 使用 Neo4j 持久化后端执行完整流水线与启动 Web 工作台
.venv/bin/wallfacer run --workspace examples/orders-benchmark --store neo4j --verify --close --format markdown
.venv/bin/wallfacer serve --workspace examples/orders-benchmark --store neo4j

# 6. 按 project_id 清理本地图谱数据 & 运行 live Neo4j 集成测试
.venv/bin/wallfacer workspace reset --workspace examples/orders-benchmark --store neo4j
set -a && . ./.env.local && set +a && .venv/bin/pytest tests/test_neo4j_integration.py -v
```

---

## 真实靶场开发环境 (Live Target Lab)

仓库内置 `dev/`，提供一套**真实运行**的白盒靶场：SafeLine CE（雷池 WAF）、Wazuh OSS
（EDR）、KVM 虚拟机里以 systemd 托管的 OWASP Juice Shop 源码，以及 Wallfacer 专用
Neo4j 5 实例。所有端口只绑 `127.0.0.1` 或 docker bridge 网关。

```bash
cd dev

make up          # 启动 Neo4j + Wazuh + KVM 靶机
make status      # 查看各组件状态与 WAF/直连对比
make verify      # SAST → 图谱对齐 → 逆推 → 真实靶机直连探针
make close       # 闭环并记录 proof-of-closure
```

实测：同一条 SQLi 载荷经 WAF 入口返回 **403**（雷池拦截页，附真实 `event_id`），
直连靶机返回 **200** 且注入成立——引擎据此把 `gate-p3-waf` 从 `PARTIAL` 升级为
`BLOCKED (sandbox_confirmed)`。

拓扑、端口表、设计取舍与安全边界详见 [dev/README.md](./dev/README.md)。

---

## 可模板化的沙箱验证环境 (Templated Verification Environments)

靶场不再只能手搓：`src/wallfacer/lab/` 把「一个项目需要的沙箱验证环境」抽象成一份
**声明式文档**（`apiVersion: wallfacer.dev/v1` / `kind: VerificationEnvironment`），
由工具链负责定位、覆盖、校验、渲染、构建、启动与观测。

```text
spec:
  network:    { name: lab-shared, gateway: 172.21.0.1 }
  components: [ neo4j(graph) · wazuh(edr) · safeline(waf) ]
  target:     { kind: kvm | container, image, runtime, app, health }
```

* **两种靶机形态**：`kind: kvm` 走 QEMU + cloud-init + 源码 CD；`kind: container` 直接用
  一个 Ubuntu 镜像起容器，生成的 provisioning 脚本负责装运行时、投源码、装依赖、拉起
  业务，**构建只需数秒、启动无需等待引导**。
* **共享模板库**：仓库根 `templates/` 提供全栈模板（`juice-shop-node.yaml` 虚拟机版 /
  `juice-shop-container.yaml` 容器版）；包内置 `container-node.yaml`、`kvm-node.yaml`
  作为最小可用环境。
* **项目自带环境**：项目也可以在 `environment.yaml` 里自带完整描述，manifest 里用
  `verification.environment.file` 引用；两者都支持点号路径覆盖（列表按 `id` 寻址）。

```bash
# 在项目工作区里生成一份本地环境文档
PYTHONPATH=src python3 -m wallfacer.cli lab init --workspace <project>

# 渲染 -> 构建 -> 启动 -> 查看 -> 关闭
PYTHONPATH=src python3 -m wallfacer.cli lab render --workspace <project>
PYTHONPATH=src python3 -m wallfacer.cli lab build  --workspace <project>
PYTHONPATH=src python3 -m wallfacer.cli lab up     --workspace <project>
PYTHONPATH=src python3 -m wallfacer.cli lab status --workspace <project>
PYTHONPATH=src python3 -m wallfacer.cli lab down   --workspace <project>
```

安全边界不变：宿主端口只允许绑 `127.0.0.1` 或 docker bridge 网关（模板校验会拒绝
其它地址）；模板里**不出现明文密钥**，组件只声明 `secret_env_keys`，值由工作区
`.env.local` 解析后注入 `0600` 的 env 文件；采集器依旧只读，唯一允许改动控制面的
地方是 `lab/waf.py`，且只改项目自己声明的那条保护应用。

---

## 迭代路线图与任务进度 (Roadmap & Tasks)

项目当前的迭代重点是**量化评测回归护航 + 复杂热点重构 + 静态/运行时上下文精确对齐**（冻结重型靶场与 Neo4j 增量特性，不做跨 run 记忆库或 Web SSE 等非核心基建）。完整设计与实时看板见 [迭代规划](./ITERATION_PLAN.md) 与 [执行任务看板](./TASKS.md)：

| 里程碑 | 目标版本 | GitHub Issue | 当前状态 | 核心焦点 |
| --- | --- | --- | --- | --- |
| **M1 门禁与遥测** | `v0.3.0` | [#8](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/8) | `✅ 6/6 Done` | `mypy --strict`、`85%` 核心覆盖率棘轮、`lab/waf.py` 单测、Token/探测遥测 |
| **M2 评测与精准清偿** | `v0.3.1` | [#9](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/9) | `🚧 4/6 In Progress` | 20 用例回归评测集（已完成）、stdlib 结构化日志（已完成）、`aligner.align` & `collaboration.run` 拆解 |
| **M3 上下文精确对齐** | `v0.4.0` | [#10](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/10) | `📋 0/6 Planned` | `VerificationContextCompiler` + Pre-flight 校验 + 参数化受控探针 + 多模型对比 |
| **M4 Agent 入口闭环** | `v0.5.0` | [#11](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/11) | `📋 0/4 Planned` | `gaps --json` + `discover --dry-run` + 零依赖 `wallfacer mcp` + `SKILL.md` |

---

## 文档与治理导航 (Documentation & Governance)

* [迭代规划（ITERATION_PLAN）](./ITERATION_PLAN.md) — 战略收口原则、实测指标对比、M1~M4 阶段规划与冻结边界
* [执行任务看板（TASKS）](./TASKS.md) — 按里程碑/冲刺组织的实时任务表、依赖关系、验收标准与交付记录
* [量化评测基线（BENCHMARK）](../BENCHMARK.md) — `wallfacer-core-eval-v1` 20 用例回归基准与复现命令
* [SearXNG 靶场闭环验证报告（SEARXNG_LAB_REPORT）](./SEARXNG_LAB_REPORT.md) — 真实上游项目上的五层采集 → 演绎 → 实弹回放 → 补救方案全量实测数据
* [Phase 1 输入契约规范（INPUT_SPEC）](./INPUT_SPEC.md) — 面向 Agent / LLM 的 `wallfacer.yaml`、5 层数据源字段级 Schema 与跨层对齐连接键速查
* [产品需求文档（PRD）](./PRD.md) — 项目空间体验、本地 Web 工作台与 CLI 契约、5 类数据源规范、Hero Benchmark 与 M0~M4 里程碑
* [系统架构设计（ARCHITECTURE）](./ARCHITECTURE.md) — 5 层架构、Kill Chain P1→P2→P3 流程图、Neo4j Schema、ARTEX 风格 `agentcore` 与双容器隔离沙箱
* [逻辑沙盘推演报告（TABLETOP_SIMULATION）](./TABLETOP_SIMULATION.md) — 4 大核心与对抗性推演场景及可执行验证矩阵
* [Agent 协作与工程规范（AGENTS）](../../AGENTS.md) — 安全红线、凭证隔离、模块分层与分支/CI 治理规范
* [贡献指南（CONTRIBUTING）](../../CONTRIBUTING.md) · [安全策略（SECURITY）](../../SECURITY.md) · [更新日志（CHANGELOG）](../../CHANGELOG.md)

---

## 许可证 (License)

本项目基于 [MIT License](../../LICENSE) 开源。
