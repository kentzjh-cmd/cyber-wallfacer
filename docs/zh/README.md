# Cyber Wallfacer (面壁者)

[![CI](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/ci.yml/badge.svg)](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/ci.yml)
[![Security](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/security.yml/badge.svg)](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/security.yml)
[![Release](https://img.shields.io/github/v/release/kentzjh-cmd/cyber-wallfacer)](https://github.com/kentzjh-cmd/cyber-wallfacer/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](../../LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/runtime%20deps-0%20(pure%20stdlib)-brightgreen.svg)](../../pyproject.toml)

[English](../../README.md) | 简体中文

> **零第三方运行时依赖、机械防幻觉（`LayeredAnchor` + 三态认知分级）、带隔离沙箱自动复现闭环的蓝队安全 MCP & CLI。**

![Cyber Wallfacer agy MCP 防幻觉闭环演示](../assets/mcp-anti-hallucination-demo.gif)

---

## 直接复制给你的 Coding Agent

把这一句话直接粘贴给 **Antigravity (`agy`)**、**Claude Code**、**Cursor** 或 **Codex**：

```text
请使用 wallfacer MCP Server（或安装 `cyber-wallfacer` 后运行 `wallfacer onboard .`）对当前仓库执行一次只读安全分析。若缺少 semgrep、trivy、Docker 或云/WAF/EDR 快照，请通过 `disabled_layers` 优雅降级并继续。写入图谱前必须通过 LayeredAnchor 机械校验，最后输出降噪比例与 Top 1 Choke Point。
```

## 2 行极速安装

```bash
pip install cyber-wallfacer && wallfacer onboard .
# 或零安装直接跑：
uvx --from cyber-wallfacer wallfacer onboard .
```

## 4 大客户端 1 行 MCP 接入

| 客户端 | 注册 MCP Server 并安装随包 Skill |
| --- | --- |
| **Antigravity (`agy`)** | `agy mcp add wallfacer -- "$(which wallfacer)" mcp --allow-root . && wallfacer skill install --target agy` |
| **Claude Code** | `claude mcp add wallfacer -- "$(which wallfacer)" mcp --allow-root . && wallfacer skill install --target claude` |
| **Codex** | `codex mcp add wallfacer -- "$(which wallfacer)" mcp --allow-root . && wallfacer skill install --target codex` |
| **Cursor** | 写入下方 `.cursor/mcp.json` 并运行 `wallfacer skill install --target cursor` |

<details>
<summary>Cursor <code>.cursor/mcp.json</code>、更多 Coding Agent（mcode/zcode/pi/opencode/kimi）与源码运行配置</summary>

```json
{
  "mcpServers": {
    "wallfacer": {
      "command": "wallfacer",
      "args": ["mcp", "--allow-root", "."]
    }
  }
}
```

为更多 Coding Agent 安装随包 Skill（或使用 `--target agents` 写入 OpenCode、Pi、ZCode、Kimi Code 共同识别的项目级 `./.agents/skills/`）：

```bash
wallfacer skill install --target mcode     # MiniMax Code CLI / Desktop (~/.minimax/skills/)
wallfacer skill install --target zcode     # 智谱 ZCode CLI / Desktop (~/.zcode/skills/)
wallfacer skill install --target pi        # Pi Coding Agent (~/.pi/agent/skills/)
wallfacer skill install --target opencode  # OpenCode (~/.config/opencode/skills/)
wallfacer skill install --target kimi      # Kimi Code CLI (~/.kimi/skills/)
wallfacer skill install --target agents    # 项目级 ./.agents/skills/（OpenCode、Pi、ZCode、Kimi Code 通用）
```

直接从源码目录运行（无需 `pip install`）：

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

</details>

---

## 为什么选择 Cyber Wallfacer？

传统 SAST/ASPM 只会抛出大量割裂、未经验证的告警噪音，而纯红队黑盒 AI 渗透框架则缺乏甲方防线上下文、只能盲目试错。**Cyber Wallfacer（面壁者）** 将**五层只读蓝队上下文**——源码与 SAST、Web 代理与 WAF、云/IaC/IAM、主机/容器基线与 EDR 运行时遥测——与 **Agent 锚定的深度发现**有机融合到同一张按项目隔离的 `SecurityGraph` 中；在隔离沙箱中优先验证**攻击者阻力最小的路径**，并且仅在攻击 PoC 被拦截且正常业务回归校验通过后才将攻击链标记为 `CLOSED`。

| 维度 | 传统 SAST / ASPM | 红队黑盒 AI 渗透 | Cyber Wallfacer (面壁者) |
| --- | --- | --- | --- |
| **视角** | 仅代码 / 告警割裂 | 外部黑盒盲测 | **蓝队全知视角**（5 层只读上下文 + Agent 锚定图谱） |
| **发现上限** | 硬编码语言/网关正则规则 | 无约束黑盒试探 | **模型决定上限 + 框架守住底线**：LLM 发现逻辑与配置缺陷；代码保障持久化融合、锚点校验与覆盖率 |
| **优先级判断** | 静态 CVSS / 规则级别 | 机会主义试探 | **尾部优先（`P1 → P3`）+ 最小阻力贪心前沿**（`Impact * Evidence / Resistance`，三层角色预言机） |
| **证据与认知严谨性** | 未经验证（高误报） | 口头断言 / 生产直打风险 | **三态认知分级（`configured` / `effective` / `verified`）** + 机械化 `LayeredAnchor` 与 `HttpReceipt` 校验 |
| **修复闭环** | 泛化修复建议 | 仅输出渗透报告 | **跨层建议性 Choke Point 咽喉点 + PoC 重放闭环证明**（含正常流量回归守卫） |
| **运行与集成** | 依赖繁重闭源栈 | 纯 LLM 黑盒 | **纯标准库零 Token 确定性核心** + 可选 BYOK LLM（`ModelPool`）+ 原生 **10 工具正交 MCP Server** |

---

## 30 秒 CLI 快速体验（源码模式）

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

# 3. 免 Docker 上手：一条命令从源码仓库或非代码 IaC/K8s/Trivy 目录生成排序风险报告
PYTHONPATH=src python3 -m wallfacer.cli onboard examples/k8s-iam-ci-lab

# 4. diff 感知 PR 门禁：只有新引入的可达风险才失败（基线抑制）
PYTHONPATH=src python3 -m wallfacer.cli gate --workspace examples/orders-benchmark --format json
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

## 架构与工作原理

```mermaid
flowchart LR
    subgraph L5["5 层只读项目工作空间"]
        C["源码 & SAST<br/>(Py / TS / Go / Java / 任意仓库)"]
        W["Web 代理 & WAF<br/>(Nginx / Caddy / 雷池 / ModSec)"]
        CL["云拓扑 & IaC / IAM<br/>(K8s / AWS IAM / Terraform / CI)"]
        H["主机 & 容器基线<br/>(Trivy / Defender / 主机姿态)"]
        E["EDR 运行时<br/>(Wazuh / 策略与告警)"]
    end

    G["按项目隔离的 SecurityGraph<br/>(Collector 预热 + Agent 锚定融合<br/>内存 / Neo4j)"]
    D["尾部优先暴露走廊 (P1 -> P3)<br/>+ N6 最小阻力贪心前沿<br/>(Impact * Evidence / Resistance)"]
    S["隔离沙箱重放<br/>(本地规则 / Twin / 真实靶场<br/>+ 有状态 HTTP & HttpReceipt)"]
    R["建议性 Choke Point<br/>与实证闭环证明 (CLOSED)"]

    C & W & CL & H & E --> G --> D
    D -- "早剪枝<br/>(effective 阻断 / 无扩散)" --> M["MITIGATED"]
    D -- "最小阻力<br/>高危前沿" --> S
    S -- "LayeredAnchor 写回<br/>+ 落脚点解锁" --> G
    S -- "攻击拦截 +<br/>正常业务回归通过" --> R
```

### 10 个标准正交 MCP 工具

项目内置零依赖 stdio JSON-RPC 2.0 MCP Server（`wallfacer mcp`）与 `_state` 游标信封，随包分发配套工作流技能（[skills/wallfacer/SKILL.md](../../skills/wallfacer/SKILL.md)、[skills/wallfacer-collect/SKILL.md](../../skills/wallfacer-collect/SKILL.md)）：

* **定向与工作区**：`wallfacer_workspace`、`wallfacer_orient`
* **全景巡检**：`wallfacer_graph_query`
* **锚定断言、证伪与沙箱验证**：`wallfacer_verify_anchor`、`wallfacer_graph_write`、`wallfacer_sandbox_http`、`wallfacer_sandbox_probe`
* **收敛与闭环**：`wallfacer_run_pipeline`、`wallfacer_plan_choke_points`、`wallfacer_closure`

完整 MCP 编排实测见 [Antigravity（`agy`）整合与靶场实测报告](AGY_RANGE_E2E_REPORT.md)。

### 可插拔业务 Skill（`.wallfacer/skills/`）

阶段绑定的 Markdown Skill（`recon`、`code_audit`、`stage3_verify`、`closure`）按 **Operator-First** 三级优先级加载（同名高优先级覆盖低优先级）：

1. **工作区级**：`<workspace>/.wallfacer/skills/**/*.md`（最高优先级，用于沉淀团队自有框架与业务 ACL 规则）
2. **用户 / 插件级**：`--skills-dir`、`WALLFACER_SKILLS_DIR` 或 `~/.wallfacer/skills/**/*.md`
3. **内置默认级**：随包分发的 `src/wallfacer/playbooks/skills/`

所有外部 Skill 必须通过 `<!-- wallfacer-contract: {...} -->` 机械准入闸门（`non_destructive_only: true`、沙箱权限封顶、10 个规范 MCP 工具白名单、`contextual` 正文 `<= 1,200` 字符及安全覆盖指令拦截）。可用以下命令本地查看与离线校验：

```bash
wallfacer skill list --workspace /path/to/workspace
wallfacer skill validate /path/to/workspace/.wallfacer/skills
```

完整的 Frontmatter 规范、`core`/`contextual` 缓存边界隔离与确定性触发器说明见 [skills/wallfacer/references/custom-skill-authoring.md](../../skills/wallfacer/references/custom-skill-authoring.md)。

> 注：当前运行时自动注入已接通 `code_audit` 与 `stage3_verify`；`recon` 与 `closure` 契约槽位已注册并支持离线校验，将在后续版本接入运行时注入。

### 自带大模型（BYOK LLM）与 `ModelPool` 容灾切换

可选的 LLM 增强模式（`--use-llm`、`--recon-config`、`--audit-code`）支持任意 **OpenAI 兼容接口**（OpenAI、OpenRouter、DeepSeek、MiniMax、GLM、Anthropic 兼容网关或本地 Ollama/vLLM），内置 `ModelPool` 主备容灾切换：

```bash
export WALLFACER_LLM_BASE_URL="https://api.openai.com/v1"   # 本地 Ollama 可用 http://127.0.0.1:11434/v1
export WALLFACER_LLM_MODEL="gpt-4o-mini"
export WALLFACER_LLM_API_KEY="sk-..."

PYTHONPATH=src python3 -m wallfacer.cli run \
  --workspace examples/orders-benchmark \
  --use-llm --recon-config --audit-code --verify --close --format markdown
```

---

<details>
<summary><b>设计哲学：模型决定能力上限 + 框架守住工程底线</b></summary>

1. **LLM/Agent 决定发现能力上限 —— 冻结无限堆砌正则解析器**：现有确定性采集器作为零 Token 预热底盘；业务逻辑越权（IDOR/BOLA）、鉴权对称性缺口、任意反向代理配置与多步链交给 Agent 在框架剧本（[skills/wallfacer/SKILL.md](../../skills/wallfacer/SKILL.md)）引导下自主发现。
2. **双源有机持久化融合（`Collector` 预热 + `Agent-Anchored` 知识沉淀）**：统一融合进按 `project_id` 隔离的 `SecurityGraph`，记录 `provenance`、`review_status` 与内容哈希陈旧失效校验。
3. **机械化防幻觉与三态认知分级**：所有写入必须通过 `LayeredAnchor` 或 `HttpReceipt` 校验。门控严格区分 `configured`（绝不剪枝或闭环）、`effective`（可剪枝低影响噪音，绝不声称 `CLOSED`）与 `verified`（隔离沙箱实证 + 正常业务回归通过，唯一允许标记 `CLOSED`）。
4. **防偷懒机制与“暴露走廊 vs. 攻击链”边界**：待审队列、`unconsumed_signals` 与显式覆盖盲区持续暴露直到以证据确认或证伪；走廊仅表达 Assume Breach 可达性，交汇真实缺陷原语时才实例化 `AttackChain`。
5. **对抗性最小阻力贪心探索 & LLM 增量发现度量**：按 `Impact * Evidence / Resistance` 结合三层角色预言机排序，每轮实弹基准强制分离零 Token 确定性底盘与 LLM 增量发现。

理论基石见 [AGENTS.md](../../AGENTS.md)：**复合误差律与验证器主导（$p^k$）**、**POMDP 与信息价值理论（VoI）**、**上下文是稀缺工作寄存器**与**苦涩的教训（The Bitter Lesson）**。

</details>

<details>
<summary><b>实测战果与定量基准数据（6 个真实上游开源应用）</b></summary>

#### 1. 真实上游目标实测全景

| 目标与技术栈 | 接入防御层 | 图谱规模与降噪实测 | 标志性实弹实证与 LLM 增量发现 | 完整报告 |
| --- | --- | --- | --- | --- |
| **Dolibarr 24.0.4**（PHP 8.5-FPM + Nginx + MariaDB） | Caddy + Nginx + 主机基线 + Trivy + Semgrep（`4` 层） | `180` 节点 / `211` 边（Agent `+111` 跨层边）；SARIF 聚类 **`-53.0%`**；BFS **`-95.4%`**；**`166` 条 `sandbox_confirmed`** | 未鉴权 `/install/step1.php` 绕过 `install.lock`；`/admin/tools/ui/components/test_buttons.php` `NOLOGIN`；`2` 处 `takepos/invoice.php` IDOR + `1` 处 SQLi 误报抑制 | [DOLIBARR_LAB_REPORT.md](DOLIBARR_LAB_REPORT.md) |
| **RuoYi-Vue v3.9.3**（Java 17 / Spring Boot 4.1.2） | ModSecurity CRS v4 + Wazuh `4.14.11` + Trivy + Cloud（`5` 层） | `1,007` 节点 / `1,576` 边 / `0` 未对齐；`135–138` 链（`11–12` `sandbox_confirmed`） | `/system/notice/{id}` 与 `/test/user/{id}` 三门控 IDOR；`/test/user/list` 明文凭据泄露；`CacheController` 非破坏性护栏拒发 `DELETE`；`/druid/basic.json` 与 jar 漂移证伪 | [JAVA_LAB_REPORT.md](JAVA_LAB_REPORT.md) · [AGY_RANGE_E2E_REPORT.md](AGY_RANGE_E2E_REPORT.md) |
| **usememos/memos v0.18.2**（Go / Echo 云主机） | 公网 HTTPS ModSecurity CRS `3.3.5` + 跨网 Wazuh | `62` Echo 路由；`208` 节点 / `315` 边 / `0` 未对齐 | 实测重放 **`CVE-2024-29029`** SSRF（`200` → `VP-99001` `403`），登录态正常业务回归通过并经 `wallfacer mcp` 闭环 | [MEMOS_CLOUD_PILOT_REPORT.md](MEMOS_CLOUD_PILOT_REPORT.md) |
| **Gogs v0.14.4**（Go / Macaron，未魔改官方发行版） | OWASP CRS `4.31.0` + Wazuh + Trivy + Semgrep | `1,384` 节点 / `2,298` 边 / `0` 未对齐；`236` 链 → **`8`** 条可达路径 | `sandbox_confirmed` WAF 实弹拦截 + 声明式 CSRF 登录；修复 4 项通用提取与对齐缺陷（D1–D4） | [GOGS_LAB_REPORT.md](GOGS_LAB_REPORT.md) |
| **SearXNG `4101794`**（Python / Flask） | OWASP CRS + Wazuh + Trivy + Semgrep | `2,557` 节点 / `2,931` 边；**`182` SAST → `152` 链 → `20` 可达路径** | 实弹 **`sandbox_confirmed` SSRF**（CWE-918）；Wazuh 运行时盲区推翻静态 `block` 假设 | [SEARXNG_LAB_REPORT.md](SEARXNG_LAB_REPORT.md) |
| **OWASP Juice Shop**（Node.js / Express KVM 靶机） | 雷池 SafeLine CE + Wazuh + Neo4j 5（`dev/`） | 双通道重放（`403` + `event_id` 对比直连 `200`） | 机械化将 `gate-p3-waf` 升级为 `BLOCKED (sandbox_confirmed)` | [dev/README.md](dev/README.md) |

#### 2. PHP + Java 双技术栈 N6 实弹基线

| 对比维度 | PHP 栈（`Dolibarr 24.0.4`，Round 13b） | Java 栈（`RuoYi-Vue v3.9.3`，PR #148 Runs 2–3） |
| --- | --- | --- |
| **鉴权与拒绝协议** | Form POST + HTML CSRF + Cookie；HTTP `200` HTML 拒绝页 | JSON `POST /login` JWT `Bearer` + `JSESSIONID`；HTTP `200` JSON `{"code":401\|403}` |
| **确定性底盘（0 Token）** | `127` 节点 / `69` 边 / `1` 对齐边 / `12` 回执 | `12` Semgrep 候选 / `147` Spring 路由 / `796` CRS 规则 / `7` 静态探针 |
| **LLM 增量发现** | **`+111` 跨层边**、**`12` 新 Sink**、**`182` 回执**、**`166` `sandbox_confirmed`** | **冷启动 `8` Sink / `7` 自动挂接路由**、**`11–12` `sandbox_confirmed` 门控**、**`3` 个超探针发现** |

#### 3. 定量基准套件与 CI 质量门禁

| 套件 / 门禁 | 覆盖范围 | 实测基线数据 | 参考文档 |
| --- | --- | --- | --- |
| **`wallfacer-core-eval-v1`（确定性）** | 20 用例（`tp` / `tn` / `waf_block` / `drift`） | **20 / 20 (100%)** · Recall `1.0000` · Precision `1.0000` · **FPR `0.0000`** · `0` Token | [BENCHMARK.md](BENCHMARK.md) |
| **`wallfacer-core-eval-v1`（实测 LLM）** | 同一 20 用例接入 2 款真实大模型 | `glm-5.3-flash`：**18/20**（`FPR 0.0000`）· `deepseek-v4.1-flash`：**13/20**（`FPR 0.0000`） | [BENCHMARK.md](BENCHMARK.md) §2.1 |
| **Phase 0 静态审计（`Semgrep 1.188.0`）** | OWASP Python Benchmark（`1,230` 文件） | `P=0.4906` / `R=0.4298` / `F1=0.4581` · `100%` 幂等 | [BENCHMARK.md](BENCHMARK.md) §P2 |
| **离线真实产品分层 CI 基线** | 免 Docker PR 门禁夹具（Gogs、SearXNG、非代码 K8s/IAM/CI） | 全量 **Recall `1.00`**；Gogs 降噪 **`69.9%`**、SearXNG 降噪 **`50.0%`** | [BENCHMARK.md](BENCHMARK.md) §R2 |
| **单测、类型与安全 CI 门禁** | Python `3.10–3.12` + Wheel E2E + 文档/架构守卫 | **`1,265+` 测试**（零运行时依赖）· `mypy --strict` · `ruff` + `ruff --select S` · `≥ 85%` 覆盖率 | [Makefile](../../Makefile) |

</details>

<details>
<summary><b>演进历程与交付状态（N1–N8 与归档 M1–M16-A）</b></summary>

| 阶段 | 状态 | 主题 | 核心交付能力 |
| --- | --- | --- | --- |
| **N1** | ✅ 已交付 | 真实攻击链语义重构 | 显式 `AnchorRole` + 暴露走廊与 `AttackChain`、全层 `RiskSignal`、三态门控、正交 `reachability` × `exploitability` |
| **N2** | ✅ 已交付 | MCP 优先可用性与产品化 | 只读 MCP 工具、免 Docker `wallfacer onboard`、diff 感知 `wallfacer gate` + SARIF GitHub Action、决策优先报告 |
| **N3** | ✅ 已交付 | 分层证据与状态连续性 | 分层 `LayeredAnchor`、`ChainStep` 能力交接、`HttpReceipt` 绑定、锚定策略门禁、K8s 建议动作 |
| **N4** | ✅ 已交付 | 层对等性与阶段深度 | 分层新鲜度与时间漂移守卫、在线只读 K8s/AWS IAM 连接器、ATT&CK 阶段词表、多漏洞组合链 |
| **N5** | ✅ 已交付 | Agent 优先有机融合 | 双源持久化图谱、`review_status` + 哈希陈旧失效、SSE 流式与 400K/70% 压缩、Dolibarr 24.0.4 基准 |
| **N6** | ✅ 已交付 | 最小阻力贪心探索 | 单 Agent `WallbreakerAgentEngine` + `AsyncProbeDispatcher`、贪心前沿 + 三层角色预言机、PHP + Java 双栈基线 |
| **N7** | ✅ 已交付 | 开放标准入图漏斗与交互面收敛 | 5 个开放标准适配器（`sarif`、`cyclonedx`、`ocsf`、`iac_ir`、`gateway_ir`）、插件入口、`wallfacer export`、10 工具 MCP + `_state`、移除 `legacy/` 与 `web/` |
| **N8** | 🔄 进行中 | Token 效率、预装证据包与 Stage 6 验证 | 工具出口蒸馏与 Token 账本、`UncertaintyItem` 前沿、已路由链等价折叠、第 0 轮证据包、`WIND_DOWN` 只写护栏 |

历史 `M1–M16-A` 里程碑归档见 [docs/DELIVERED_MILESTONES.md](DELIVERED_MILESTONES.md)。任务级细节见 [docs/ITERATION_PLAN.md](ITERATION_PLAN.md)、[docs/TASKS.md](TASKS.md) 与 [CHANGELOG.md](../../CHANGELOG.md)。

</details>

<details>
<summary><b>进阶：Neo4j 持久化、真实靶场与本地开发</b></summary>

* **本地 Neo4j 5 安全图谱**（仅绑定 `127.0.0.1:7474 / 7687`）：
  ```bash
  cp .env.example .env.local
  docker compose up -d --wait
  python3 -m venv .venv && .venv/bin/pip install -e ".[neo4j,yaml,dev]"
  .venv/bin/wallfacer run --workspace examples/orders-benchmark --store neo4j --verify --close
  ```
* **完整本地靶场（`dev/`）**：雷池 SafeLine CE + Wazuh OSS + KVM OWASP Juice Shop + Neo4j 5（`cd dev && make up && make verify && make close`）。详见 [dev/README.md](dev/README.md)。
* **本地开发与校验**：
  ```bash
  make check
  PYTHONPATH=src python3 -m unittest discover -s tests -v
  ```

</details>

---

## 文档导航

**项目以英文为主文档语言**，下列指南在 [docs/zh/](INDEX.md) 下均有 **并行维护的中文对照版**。两版出现分歧时，**以英文文档为准**。

* [系统架构 (ARCHITECTURE.md)](ARCHITECTURE.md) · [输入规范 (INPUT_SPEC.md)](INPUT_SPEC.md) · [定量基准 (BENCHMARK.md)](BENCHMARK.md)
* [Dolibarr 24.0.4 报告](DOLIBARR_LAB_REPORT.md) · [Java 靶场报告](JAVA_LAB_REPORT.md) · [Memos 云试点](MEMOS_CLOUD_PILOT_REPORT.md) · [Gogs 报告](GOGS_LAB_REPORT.md) · [SearXNG 报告](SEARXNG_LAB_REPORT.md) · [N7 实弹与 Stage 6](N7_LIVEFIRE_REPORT.md) · [Antigravity (`agy`) 实测报告](AGY_RANGE_E2E_REPORT.md)
* [AI Agent 技能 (SKILL.md)](../../skills/wallfacer/SKILL.md) · [采集技能](../../skills/wallfacer-collect/SKILL.md) · [贡献指南](../../CONTRIBUTING.md) · [行为准则](CODE_OF_CONDUCT.md) · [安全策略](../../SECURITY.md) · [更新日志](../../CHANGELOG.md)

<details>
<summary>工程与治理文档</summary>

* [Agent 协作与工程规范 (AGENTS.md)](../../AGENTS.md)
* [产品需求文档 (PRD.md)](PRD.md)
* [阶段迭代计划 (ITERATION_PLAN.md)](ITERATION_PLAN.md)
* [实时任务看板 (TASKS.md)](TASKS.md)
* [已交付里程碑归档 (DELIVERED_MILESTONES.md)](DELIVERED_MILESTONES.md)
* [技术债台账 (TECHDEBT.md)](TECHDEBT.md)
* [沙箱演进计划 (SANDBOX_PLAN.md)](SANDBOX_PLAN.md)
* [阶段复盘与战略评估 (RETROSPECTIVE.md)](RETROSPECTIVE.md)
* [逻辑沙盘推演报告 (TABLETOP_SIMULATION.md)](TABLETOP_SIMULATION.md)
* [真实靶场环境复现指南 (LAB_ENV_REPRODUCTION.md)](LAB_ENV_REPRODUCTION.md)
* [端到端 Live-LLM 验证日志 (E2E_LIVE_LLM_VALIDATION.md)](E2E_LIVE_LLM_VALIDATION.md)

</details>

---

## License

本项目采用 [MIT License](../../LICENSE) 开源。

<!-- mcp-name: io.github.kentzjh-cmd/cyber-wallfacer -->
