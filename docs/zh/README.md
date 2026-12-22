# Cyber Wallfacer (面壁者)

[![CI](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/ci.yml/badge.svg)](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/ci.yml)
[![Security](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/security.yml/badge.svg)](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/security.yml)
[![Release](https://img.shields.io/github/v/release/kentzjh-cmd/cyber-wallfacer)](https://github.com/kentzjh-cmd/cyber-wallfacer/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](../../LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)

[English](README.md) | 简体中文

> **蓝队优先的白盒 AI 安全智能体：Cyber Kill Chain 尾部逆推、隔离沙箱实证与最小代价风险闭环。**

传统 SAST/ASPM 只会抛出大量未经验证的告警噪音，而纯红队黑盒 AI 渗透框架则缺乏甲方防线上下文、只能盲目试错。**Cyber Wallfacer（面壁者）** 站在**蓝队全局透明视角**，在统一的项目工作空间中将源码、云与 IAM 拓扑、主机/容器基线、EDR 策略和 WAF 规则对齐到同一张安全图谱。引擎按 **Cyber Kill Chain 尾部优先（P1 → P2 → P3）** 逆向推演攻击链，在隔离沙箱中确定性重放验证，并在补丁重放通过后才将链路标记为 `CLOSED`。

| 维度 | 传统 SAST / ASPM | 红队黑盒 AI 渗透 | Cyber Wallfacer (面壁者) |
| --- | --- | --- | --- |
| **视角** | 仅代码 / 告警割裂 | 外部黑盒盲测 | **蓝队全知视角**（5 层防线对齐到同一图谱） |
| **优先级判断** | 静态 CVSS / 规则级别 | 机会主义试探 | **Kill Chain 尾部优先（P1 → P3）**：无扩散半径或 EDR 强阻断立即早剪枝 |
| **漏洞验证** | 无（误报率高） | 线上直打（生产风险高） | **隔离沙箱重放**（本地规则 / Twin 容器 / 真实靶场） |
| **修复闭环** | 泛化修复建议 | 仅输出渗透报告 | **按成本排序的修复方案 + PoC 重放闭环证据**（含正常流量回归守卫） |
| **AI 与确定性** | 纯静态规则 | 纯 LLM 猜测 | **确定性核心（0 Token）** + 可选 BYOK LLM 与原生 **MCP Server** |

---

## 真实目标实测战果

Cyber Wallfacer 已在真实上游开源项目、真实 WAF/EDR 靶场与定量回归基准上完成端到端实证：

* **真实云端蓝队试点 — `usememos/memos v0.18.2`（`CVE-2024-29029`）**：在 2c2g 远程 Ubuntu 云主机（公网 HTTPS Nginx + ModSecurity OWASP CRS `3.3.5` 916 → 917 规则、SSH 隧道直连通道、跨网络 `wazuh-agent 4.14.11`）上完成全链路实证：静态提取 **62** 条 Echo 路由（**48** 条带 `JWTMiddleware` 保护），图谱对齐 **208 节点 / 315 边 / 0 未对齐**，实测重放真实 SSRF（`DetectionOnly` 观察模式 `200` 放行 → 部署虚拟补丁 `VP-99001` 后 `403` 阻断），自动登录获取 JWT Cookie 校验正常业务回归（`GET /api/v1/user/me` 返回 `200`，`control_passed=True`），并通过 `wallfacer mcp` 实现零密钥泄露闭环。详见 [真实云环境蓝队试点报告](MEMOS_CLOUD_PILOT_REPORT.md)。
* **Java / Spring Boot 靶场与 Antigravity（`agy`）端到端实测 — `yangzongzhuan/RuoYi-Vue v3.9.3`**：在腾讯云靶场节点（Nginx + ModSecurity CRS `3.3.8` 796 规则、`wazuh-agent 4.14.11` 与 Neo4j `5.26.2`）上完成 5 层接入（**1001 节点 / 1433 边 / 0 未对齐 / 18 条攻击链**），实测多角色 JWT 差分 IDOR / 鉴权绕过探针（`admin-console` 对比 `operator-console`）、Wazuh EDR 实时时间窗静默确认（`sandbox_confirmed`）、Antigravity（`agy`）stdio MCP 整合、10 项实证流程缺口（G2–G3 与 G5–G10 已修复并实测复验）及内层 Agent playbook 消融优化（`strategist_waf_differential` 耗时降 `23.3%`、`CodeAuditAgent` 128K 预算与上下文裁剪）。详见 [Java 靶场实验报告](JAVA_LAB_REPORT.md) · [Antigravity（`agy`）整合与靶场实测报告](AGY_RANGE_E2E_REPORT.md)。
* **真实上游项目 — SearXNG（commit `4101794`）**：完整 5 层白盒闭环将 **182 条原始 SAST 告警 → 152 条攻击链 → 20 条可达 Source-to-Sink 路径 → 真实 SSRF 实证确认 → 5 条按成本排序的修复方案**。详见 [SearXNG 真实靶场闭环报告](SEARXNG_LAB_REPORT.md)。
* **真实 WAF + EDR 靶场 — OWASP Juice Shop（KVM + 雷池 SafeLine CE + Wazuh）**：同一条 SQLi 载荷经雷池 WAF 返回 **HTTP 403**（附真实 `event_id`），直连靶机返回 **HTTP 200** 且注入成立，引擎据此将 `gate-p3-waf` 自动从 `PARTIAL` 升级为 `BLOCKED (sandbox_confirmed)`。拓扑与复现详见 [dev/README.md](dev/README.md)。
* **定量基准与多语言覆盖**：`wallfacer-core-eval-v1` 20 用例回归套件 **20/20** 全过（[BENCHMARK.md](BENCHMARK.md)），内置零第三方依赖静态提取器，覆盖 **Python**、**TypeScript/Express**、**Go**（`net/http`、Gin、Echo、Chi）与 **Java Spring**（`@RestController`、`@PreAuthorize`）。

---

## 架构与工作原理

```mermaid
flowchart LR
    subgraph L5["5 层只读项目工作空间"]
        C["源码 & SAST<br/>(Py / TS / Go / Java)"]
        H["主机 & 容器基线<br/>(Defender / Trivy)"]
        E["EDR 运行时<br/>(Wazuh / 策略)"]
        CL["云拓扑 & IAM<br/>(K8s / SG / 角色)"]
        W["WAF 控制面<br/>(雷池 / ModSec)"]
    end

    G["按项目隔离的<br/>统一安全图谱<br/>(内存 / Neo4j)"]
    D["尾部优先逆推引擎<br/>P1 影响与 EDR -> P2 提权 -> P3 代码/WAF"]
    S["隔离沙箱重放<br/>(本地规则 / Twin / 真实靶场)"]
    R["最小代价修复排序<br/>与闭环证明 (CLOSED)"]

    C & H & E & CL & W --> G --> D
    D -- "早剪枝<br/>(无扩散 / EDR 强阻断)" --> M["MITIGATED"]
    D -- "未阻断高危路径" --> S --> R
```

1. **全知 5 层安全图谱**：每个业务评估运行在独立项目工作空间（以及 Neo4j 的 `project_id` 命名空间）中，统一对齐 `Code/SAST`、`Host/Baseline`、`EDR`、`Cloud/IAM` 与 `WAF`。
2. **Cyber Kill Chain 尾部优先逆推（`P1 → P2 → P3`）**：先评估 **P1**（爆炸半径、Crown Jewels、IAM 权限与 EDR 阻断/静默盲区），确认无扩散或被 EDR 强阻断的链路立即剪枝省算力；仅对高危未断链路径继续推演 **P2**（持久化/提权）与 **P3**（鉴权、WAF 绕过与外网暴露面）。
3. **确定性核心 + 可选 BYOK LLM（`agentcore`）**：
   * **默认零 Token 确定性运行**：5 层数据同步、跨层图谱对齐、P1→P3 门控推演、沙箱实证与闭环验证**完全确定性执行，无需任何 LLM 调用与第三方依赖**。
   * **可选 BYOK LLM 增强**：仅在显式开启 `--use-llm`、`--audit-code`、`--recon-config` 或 `--collaborate` 时，才调用大模型执行多轮配置侦察、深度 Source-to-Sink 审计或双 Agent 协同。所有入模数据强制经过 `agentcore` 自动敏感脱敏、Token/探针预算熔断与机械化证据校验（无证据禁止写判定或标记 `CLOSED`）。

---

## 30 秒快速体验

核心引擎与内置 5 层靶场（[examples/orders-benchmark](../../examples/orders-benchmark/wallfacer.yaml)）仅需 **Python 3.10+**，**零第三方依赖**即可直接运行：

```bash
git clone https://github.com/kentzjh-cmd/cyber-wallfacer.git
cd cyber-wallfacer

# 1. 一键运行全流程：5 层同步 -> 图谱对齐 -> P1->P3 逆推 -> 沙箱实证 -> 最小代价闭环
PYTHONPATH=src python3 -m wallfacer.cli run \
  --workspace examples/orders-benchmark \
  --verify --close --format markdown

# 2. （可选）导出标准 SARIF 2.1.0 报告并保存全量脱敏审计包
PYTHONPATH=src python3 -m wallfacer.cli run \
  --workspace examples/orders-benchmark \
  --verify --close --format sarif \
  --save-run --runs-dir /tmp/wallfacer-runs > /tmp/orders-benchmark.sarif.json

# 3.（免 Docker 上手）一条命令从仓库或 IaC/K8s/Trivy 目录生成排序风险报告
PYTHONPATH=src python3 -m wallfacer.cli onboard examples/k8s-iam-ci-lab

# 4. diff 感知 PR 门禁：只有新引入的可达风险才失败（基线抑制）
PYTHONPATH=src python3 -m wallfacer.cli gate --workspace examples/orders-benchmark --format json

# 5. 启动本地只读 Web 工作台（仅绑定 127.0.0.1）
PYTHONPATH=src python3 -m wallfacer.cli serve --workspace examples/orders-benchmark
```

### 运行输出摘录（`orders-benchmark`）

```text
## Workspace Summary
- Nodes: 25 | Edges: 25 | Aligned Cross-Layer Edges: 12 | Unaligned Nodes: 0
- Sources: src-code=synced, src-waf=synced, src-baseline=synced, src-edr=synced, src-cloud=synced

## Executive Summary
| Total Attack Chains | Blocked / Mitigated | Verified Closed | Reachable Crown Jewels |
| 3                   | 1 (pruned at P1 EDR)| 2 (sandbox_confirmed) | rds-orders-prod  |

### Chain `orders-benchmark:sink-sqli-orders:2`  [Status: CLOSED | Impact: critical]
- Path: net-internet -> waf-orders -> ing-orders -> ep:get:/api/v1/orders/export -> sink-sqli-orders
- Top Fix [low/minutes] waf_virtual_patch: Deploy Coraza virtual patch on /api/v1/orders/export
- Proof-of-Closure: [rule:local-rule-sandbox] Virtual patch VP-99001 blocked normalized payload
```

### 本地 Web 工作台（`127.0.0.1`）

![Cyber Wallfacer 本地 Web 工作台](../assets/workbench-overview.png)

*腾讯云 Java 靶场 5 层实时沙箱验证实拍（`examples/java-lab`，`1001` 节点 / `1433` 边 / `0` 未对齐，`SANDBOX: LIVE`，`0` Token）：*

![Cyber Wallfacer Java 靶场实时验证工作台](../assets/java-lab-live-verify.png)

---

## 接入 AI 编程 Agent（MCP）与 BYOK 大模型配置

### 原生零依赖 MCP Server（Antigravity `agy` / Claude Code / Cursor / Codex）

项目内置零第三方依赖的 stdio MCP Server（`wallfacer mcp`，暴露 **23 个工具**）与随包分发的配套工作流技能（[skills/wallfacer/SKILL.md](../../skills/wallfacer/SKILL.md)）。外部 Coding Agent 可直接编排完整安全闭环：冷启动发现并初始化工作区、探测覆盖盲区、执行逆推、拉取结构化修复简报（`wallfacer_get_remediation_brief`）、修改源码、同时重放攻击载荷与正常业务回归校验，并自动生成可贴入 PR 的 `pr_proof_block`。

* **空白客户端安装与 Antigravity（`agy`）一键接入**：

```bash
# 1. 在干净的 Python 3.10+ 环境中安装 Cyber Wallfacer（零第三方依赖）
pip install cyber-wallfacer
# 如需安装最新主分支：pip install "git+https://github.com/kentzjh-cmd/cyber-wallfacer.git"

# 2. 注册 stdio MCP Server 到 Antigravity（agy）
agy mcp add wallfacer -- "$(which wallfacer)" mcp --allow-root /path/to/your/workspace

# 3. 安装随包分发的 Agent Skill
wallfacer skill install --target agy      # 全局目录：~/.gemini/config/skills/wallfacer/SKILL.md
# 如需仅对当前仓库生效：wallfacer skill install --target agents
```

* **真实使用场景与端到端闭环流程**：

| 场景 | 启用防御层 | 沙箱层级 | 核心目标 |
| --- | --- | --- | --- |
| **日常研发 / PR 前自查** | 仅 `code`（可选 SARIF），禁用缺失层 | `local_rule`（零 Docker） | 冷启动自动发现路由与漏洞、精准修补并产出闭环说明 |
| **五层蓝队联防降噪** | `code` + `waf` + `edr` + `host` + `cloud`（只读） | `twin` 或授权预发 `live` | 通过 P1→P3 尾端逆推剪掉不可达/已拦截误报，收敛 Top Choke Points |
| **漏洞 / CVE 应急与 PR 举证** | 目标工作区 + 多角色 `auth_profiles` | `live` 隔离预发环境 / 容器沙箱 | 复现绕过/越权/CVE，修复后验证攻击拦截且正常业务无损（`CLOSED`） |

接入完成后，在项目目录中直接用自然语言向 Coding Agent 发起审计与修复请求，全流程经由 MCP 编排（不碰生产、不在聊天中传递明文密钥）：
1. `wallfacer_discover_workspace` → `wallfacer_init_workspace`（自动生成 `wallfacer.yaml` 与 `.env.local.example`，禁用未部署的可选层）。
2. 如需凭据，由用户在本地填入 `.env.local`（`chmod 600`）→ `wallfacer_check_readiness` 确认 `ready=true`。
3. `wallfacer_list_gaps` → `wallfacer_run_pipeline(verify=true, save_run=true)` → `wallfacer_plan_choke_points`。
4. `wallfacer_get_remediation_brief` → 在本地分支完成最小化代码/配置修复并跑项目单测。
5. `wallfacer_close_chain(apply_sandbox=true)` → 将返回的 `closure_proof_markdown` 贴入 PR 作为闭环证明。

* **直接从源码目录运行（无需 `pip install`）**：将下方配置写入 `~/.gemini/config/mcp_config.json`（Claude Code / Cursor / Codex 写入项目 `.mcp.json`）：

```json
{
  "mcpServers": {
    "wallfacer": {
      "command": "python3",
      "args": ["-m", "wallfacer.cli", "mcp", "--allow-root", "/path/to/your/workspace"],
      "env": { "PYTHONPATH": "/path/to/cyber-wallfacer/src" }
    }
  }
}
```

完整实测结果见 [Antigravity（`agy`）整合与靶场实测报告](AGY_RANGE_E2E_REPORT.md)。

### 自带大模型（BYOK LLM）

如需启用可选的 LLM 增强模式（`--use-llm`、`--audit-code`、`--recon-config`、`--collaborate`），在工作空间的 `.env.local`（已 git-ignore）或环境变量中配置任意 **OpenAI 兼容接口**（OpenAI、OpenRouter、xAI/Grok、DeepSeek、Anthropic 兼容网关或本地 Ollama/vLLM）：

```bash
export WALLFACER_LLM_BASE_URL="https://api.openai.com/v1"   # 本地 Ollama 可用 http://127.0.0.1:11434/v1
export WALLFACER_LLM_MODEL="gpt-4o-mini"
export WALLFACER_LLM_API_KEY="sk-..."

PYTHONPATH=src python3 -m wallfacer.cli run \
  --workspace examples/orders-benchmark \
  --use-llm --verify --close --format markdown
```

---

## 进阶：Neo4j 持久化与真实靶场环境

### 本地 Neo4j 5 安全图谱

持久化按项目隔离的安全图谱并在 Neo4j Browser 中可视化查询（仅绑定 `127.0.0.1:7474 / 7687`）：

```bash
cp .env.example .env.local
docker compose up -d --wait
python3 -m venv .venv && .venv/bin/pip install -e ".[neo4j,yaml,dev]"
.venv/bin/wallfacer run --workspace examples/orders-benchmark --store neo4j --verify --close
```

### 真实靶场与声明式验证环境

如需在真实攻防组件上进行端到端验证，仓库提供：

* **真实白盒靶场（`dev/`）**：雷池 SafeLine CE（WAF）+ Wazuh OSS（EDR）+ KVM OWASP Juice Shop + Neo4j 5，全部仅绑定 `127.0.0.1` 或 Docker bridge 网关（`cd dev && make up && make verify && make close`）。详见 [dev/README.md](dev/README.md)。
* **声明式验证环境（`src/wallfacer/lab/`、`templates/`）**：通过一份 `wallfacer.dev/v1` `VerificationEnvironment` YAML 定义靶机形态（`kind: kvm` 或秒级启动的 `kind: container`）与组件，模板中零明文密钥（从 `.env.local` 渲染至 `0600` 环境文件）：

```bash
PYTHONPATH=src python3 -m wallfacer.cli lab init   --workspace <project>
PYTHONPATH=src python3 -m wallfacer.cli lab up     --workspace <project>
PYTHONPATH=src python3 -m wallfacer.cli lab status --workspace <project>
PYTHONPATH=src python3 -m wallfacer.cli lab down   --workspace <project>
```

---

## 版本状态、开发与文档

### `v0.8.0` 核心亮点

* **高级 APT 平面与离线快照夹具（M14-1 & M14-2）**：为 `HOST`/`CLOUD` P2 控制点扩展 `_GATE_APPLICABILITY_MATRIX`，新增 `RelationType.CAN_ASSUME_ROLE` 与 `gate-p2-identity-pivot`，支持局部 `SecurityEdge.requires_all` / `ControlGate.requires_all` AND 前置条件，并新增 K8s RBAC/NetworkPolicy/工作负载、原生 AWS IAM `Roles` JSON 与 CI Runner 快照采集器及零密钥离线夹具 [examples/k8s-iam-ci-lab/](../../examples/k8s-iam-ci-lab)。
* **MCP 暴露 Assume Breach、咽喉点与增量恢复（M14-3）**：扩展 `wallfacer_run_pipeline`、`wallfacer_verify_gate`、`wallfacer_get_remediation_brief` 与 `wallfacer_close_chain`，支持 `assume_breach_node_id`、`include_crown_jewels`、`save_run`/`resume_run_id`、Choke Point 排序与资产覆盖率统计，并新增专用 `wallfacer_plan_choke_points` 与 `wallfacer_get_coverage` MCP 工具。
* **轻量 Web 覆盖率、探索谱系与咽喉点面板（M14-4）**：新增只读 `/api/workspaces/<id>/coverage`、`/lineage`、`/runs/<run_id>/lineage` 与 `/choke-points` 接口，在本地回环工作台以纯 DOM/SVG 与脱敏 Mermaid `flowchart LR` 渲染。
* **Java / Spring Boot 靶场与后续改进（`JAVA-1`–`JAVA-8`）**：[examples/java-lab/](../../examples/java-lab)（`RuoYi-Vue v3.9.3`）、`code_java.py` 有界多跳 BFS 调用解析与权限注解保留、`IDOR`/`AUTH_BYPASS` 代码优先修复排序与非破坏性只读探针。

### 路线图：M11–M14（`v0.6.0` → `v0.8.0`）

| 里程碑 | 目标版本 | 状态 | 主题 | 核心交付 |
| --- | --- | --- | --- | --- |
| **M11** | `v0.6.0` | ✅ 已完成 (5/5) | 确定性 APT 逆推与咽喉点收敛 | 控制面适用性矩阵、正交 `detection_coverage`、Crown Jewel 逆向遍历 + `Assume Breach`、跨链贪心 Choke Point 排序、0-Token APT 回归用例 |
| **M12** | `v0.6.5` | ✅ 已完成 (7/7) | 双图谱系、可复核收据与 `ModelPool` | 纯 stdlib `ExplorationGraph`（`exploration.jsonl` + `TRACE_REF`）、指纹失效 `--resume-run`、线索接力、`ModelPool` 优先级列表、冷却与分级路由 |
| **M13** | `v0.7.0` | ✅ 已完成 (7/7) | 意图驱动闭环与只读 Worker | `AuditIntent` / `WorkerReceipt` + 租约 + 0-intent 完成、Trivy 与 Semgrep Worker（argv 白名单 + nonce 隔离，进攻性二进制工具排除在外）、内部剧本 + 机器可校验技能契约、有界 `select_many` 探针、Coverage Delta 停滞刹车 |
| **M14** | `v0.8.0` | ✅ 已完成 (4/4) | 高级 APT 平面、MCP 暴露与工作台视图 | Identity Pivot + 局部 `requires_all` 前置条件（`M14-1`）、CI / K8s RBAC / NetworkPolicy / IAM 快照采集器与夹具（`M14-2`）、MCP 暴露（`Assume Breach` / Choke Point / 增量恢复，`M14-3`）、SVG-Mermaid 覆盖率与谱系面板（`M14-4`） |

任务级状态、依赖与验收标准见 [docs/TASKS.md](TASKS.md)（§4.8 M11 · §4.9 M12 · §4.10 M13 · §4.11 M14）；M11–M14 的战略取舍与不可妥协护栏见 [docs/ITERATION_PLAN.md](ITERATION_PLAN.md) §9。

### 下一步规划

* **M11–M14（`v0.7.0`–`v0.8.0`）已全部交付**：后 M14 候选方向（`M15`）聚焦多漏洞应用级串联、有状态多步沙箱探针与证据门控的业务逻辑缺陷动态发现。
* **按需偿还**：按 [docs/TECHDEBT.md](TECHDEBT.md) 规则拆分被触碰模块登记的复杂度热点（如 `cli/mcp_server.py`、`collectors/cloud.py`、`web/server.py`、`agentcore/config_tools.py`），并扩展 MCP 编排能力（靶场生命周期控制、细粒度图谱与历史查询、受控自定义探针重放）。

<details>
<summary>已完成里程碑历史（M1–M14）</summary>

| 里程碑 | 版本 | 状态 | 核心交付 |
| --- | --- | --- | --- |
| **M1** 质量门禁与遥测 | `v0.3.0` | 已完成 | `mypy --strict`、85% 核心覆盖率门禁、`lab/waf.py` 单测、Token/探针遥测 |
| **M2** 评估基线与热点拆分 | `v0.3.1` | 已完成 | 20 用例 `wallfacer-core-eval-v1`、结构化日志、`aligner` 与 `collaboration` 拆分 |
| **M3-A/B** 上下文对齐与 Twin 沙箱 | `v0.4.0` | 已完成 | `VerificationContextCompiler`、参数化探针、`TwinSandbox`、EDR 动态观测 |
| **M4** 轻量 Agent 入口 | `v0.4.0` | 已完成 | `wallfacer gaps --json`、`discover --dry-run`、零依赖 `wallfacer mcp`、`SKILL.md` |
| **M5** 真实上游项目闭环 | `v0.4.0` | 已完成 | SearXNG（`4101794`）白盒闭环：182 告警 → 20 路径 → SSRF 实证 → 5 修复方案 |
| **M6** 运行时 EDR 证据闭环 | `v0.4.0` | 已完成 | 运行时告警归因，将 EDR 判定从静态快照升级为动态实证 |
| **M7** 自动化修复闭环 | `v0.5.0` | 已完成 | `wallfacer_get_remediation_brief`、正常流量回归守卫、`pr_proof_block` |
| **M8** Go 与 Java Spring 提取器 | `v0.5.0` | 已完成 | 零依赖 Go（`net/http`/Gin/Echo/Chi）与 Java Spring 路由/鉴权/CALLS 提取 |
| **M9** 真实公网试点与登录态闭环 | `v0.7.0` | 已完成 | `AuthSessionProvider`、`verify_tls`、Memos `v0.18.2` 公网试点（[报告](MEMOS_CLOUD_PILOT_REPORT.md)） |
| **M10** 接入、IDOR 审计与 CVE 验证 | `v0.7.0` | 已完成 | MCP 引导式接入、IDOR/BOLA 与鉴权绕过审计、CVE 可达性 + 运行时验证 |
| **M11** 确定性 APT 逆推与咽喉点收敛 | `v0.7.0` | 已完成 | `PrimitiveType` 控制面适用性矩阵、正交 `detection_coverage`、`deduce_from_crown_jewels()` / `Assume Breach`、跨链 Choke Point 排序、0-Token APT 回归用例 |
| **M12** 双图谱系、可复核收据与 `ModelPool` | `v0.7.0` | 已完成 | 纯 stdlib `ExplorationGraph`（`exploration.jsonl` + `TRACE_REF`）、指纹失效 `--resume-run`、线索接力、`TerminationReason`、`HttpReceipt` 逐字校验、`ModelPool` 故障转移与分级路由 |
| **M13** 意图驱动闭环、防御 Worker 与停滞刹车 | `v0.7.0` | 已完成 | `AuditIntent`/`WorkerReceipt` + 租约、只读 Trivy 与 Semgrep Worker（argv 白名单 + nonce 隔离）、内部 `playbooks/` + 技能契约、有界 `select_many` 探针、Coverage Delta 停滞刹车 |
| **M14** 高级 APT 平面、MCP 暴露与工作台视图 | `v0.8.0` | 已完成 | 正交 P2 适用性 + Identity Pivot + `requires_all`、K8s/AWS IAM/CI 采集器与夹具、MCP Assume Breach / Choke Point / 增量恢复、轻量 SVG/Mermaid 覆盖率与谱系面板 |

</details>

### 本地开发与校验

```bash
# 一键运行单测、架构与文档守卫、mypy --strict、ruff、覆盖率与 20 用例回归基准
make check

# 或零依赖直接运行全量单元测试
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

---

## 文档导航

**项目以英文为主文档语言**，下列每篇指南在 [docs/zh/](INDEX.md) 下都有一份 **并行维护的中文对照版**。两版出现分歧时，**以英文文档为准**。

### 核心文档

* [系统架构设计 (ARCHITECTURE.md)](ARCHITECTURE.md) — 5 层架构、Kill Chain P1→P3 流程图、Neo4j Schema、`agentcore` 护栏与沙箱体系
* [真实云环境蓝队试点报告 (MEMOS_CLOUD_PILOT_REPORT.md)](MEMOS_CLOUD_PILOT_REPORT.md) — `usememos/memos v0.18.2`（`CVE-2024-29029`）公网 HTTPS ModSecurity WAF + 跨网 Wazuh EDR + 登录态 MCP 闭环实测数据
* [Java 靶场实验报告 (JAVA_LAB_REPORT.md)](JAVA_LAB_REPORT.md) — Spring Boot（`RuoYi-Vue v3.9.3`）5 层实时靶场验证、修复演练与闭环证明
* [Antigravity（`agy`）整合与靶场实测报告 (AGY_RANGE_E2E_REPORT.md)](AGY_RANGE_E2E_REPORT.md) — Antigravity MCP/Skill 整合、腾讯云靶场实测、截图验证与发现的流程缺口
* [SearXNG 真实靶场闭环报告 (SEARXNG_LAB_REPORT.md)](SEARXNG_LAB_REPORT.md) — 真实上游项目的完整实测闭环数据
* [定量评估基准 (BENCHMARK.md)](BENCHMARK.md) — `wallfacer-core-eval-v1` 20 用例回归基准与复现命令
* [Phase 1 输入契约规范 (INPUT_SPEC.md)](INPUT_SPEC.md) — `wallfacer.yaml` 与 5 层数据源字段及对齐键
* [AI Agent 编排技能 (SKILL.md)](../../skills/wallfacer/SKILL.md) — Coding Agent 通过 MCP 编排闭环的标准步骤
* [技术债台账 (TECHDEBT.md)](TECHDEBT.md) — 复杂度热点实测基线与偿还规则

<details>
<summary>工程与迭代文档</summary>

* [产品需求文档 (PRD.md)](PRD.md)
* [阶段迭代计划 (ITERATION_PLAN.md)](ITERATION_PLAN.md)
* [实时任务看板 (TASKS.md)](TASKS.md)
* [沙箱演进计划 (SANDBOX_PLAN.md)](SANDBOX_PLAN.md)
* [阶段复盘与战略评估 (RETROSPECTIVE.md)](RETROSPECTIVE.md)
* [逻辑沙盘推演报告 (TABLETOP_SIMULATION.md)](TABLETOP_SIMULATION.md)
* [真实靶场环境复现指南 (LAB_ENV_REPRODUCTION.md)](LAB_ENV_REPRODUCTION.md)
* [端到端 Live-LLM 验证日志 (E2E_LIVE_LLM_VALIDATION.md)](E2E_LIVE_LLM_VALIDATION.md)
* [Agent 协作与工程规范 (AGENTS.md)](../../AGENTS.md)

</details>

[贡献指南](../../CONTRIBUTING.md) · [安全策略](../../SECURITY.md) · [更新日志](../../CHANGELOG.md)

---

## License

本项目采用 [MIT License](../../LICENSE) 开源。
