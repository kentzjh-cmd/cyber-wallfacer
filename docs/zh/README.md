# Cyber Wallfacer (面壁者)

[![CI](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/ci.yml/badge.svg)](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/ci.yml)
[![Security](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/security.yml/badge.svg)](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/workflows/security.yml)
[![Release](https://img.shields.io/github/v/release/kentzjh-cmd/cyber-wallfacer)](https://github.com/kentzjh-cmd/cyber-wallfacer/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](../../LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/runtime%20deps-0%20(pure%20stdlib)-brightgreen.svg)](../../pyproject.toml)

[English](../../README.md) | 简体中文

> **蓝队优先的多层安全上下文融合与 Agent 驱动风险发现平台 —— 融合全知白盒安全图谱、对抗性最小阻力贪心推演、隔离沙箱实证与证据门控风险闭环。**

传统 SAST/ASPM 只会抛出大量割裂、未经验证的告警噪音，而纯红队黑盒 AI 渗透框架则缺乏甲方防线上下文、只能盲目试错。**Cyber Wallfacer（面壁者）** 将**五层只读蓝队上下文**——源码与 SAST、Web 代理与 WAF、云/IaC/IAM、主机/容器基线与 EDR 运行时遥测——与 **Agent 锚定的深度发现**有机融合到同一张按项目隔离的 `SecurityGraph` 中；从高价值目标逆向计算潜在暴露走廊，在隔离沙箱中优先验证**攻击者阻力最小的路径**，并且仅在攻击 PoC 被拦截且正常业务回归校验通过后才将攻击链标记为 `CLOSED`。

| 维度 | 传统 SAST / ASPM | 红队黑盒 AI 渗透 | Cyber Wallfacer (面壁者) |
| --- | --- | --- | --- |
| **视角** | 仅代码 / 告警割裂 | 外部黑盒盲测 | **蓝队全知视角**（5 层只读上下文 + Agent 锚定图谱） |
| **发现上限** | 硬编码语言/网关正则规则 | 无约束黑盒试探 | **模型决定上限 + 框架守住底线**：LLM 发现逻辑与配置缺陷；代码保障持久化融合、锚点校验与覆盖率 |
| **优先级判断** | 静态 CVSS / 规则级别 | 机会主义试探 | **尾部优先（`P1 → P3`）+ 最小阻力贪心前沿**（`Impact * Evidence / Resistance`，三层角色预言机） |
| **证据与认知严谨性** | 未经验证（高误报） | 口头断言 / 生产直打风险 | **三态认知分级（`configured` / `effective` / `verified`）** + 机械化 `LayeredAnchor` 与 `HttpReceipt` 校验 |
| **修复闭环** | 泛化修复建议 | 仅输出渗透报告 | **跨层建议性 Choke Point 咽喉点 + PoC 重放闭环证明**（含正常流量回归守卫） |
| **运行与集成** | 依赖繁重闭源栈 | 纯 LLM 黑盒 | **纯标准库零 Token 确定性核心** + 可选 BYOK LLM（`ModelPool`）+ 原生 **33 工具 MCP Server** |

---

## 设计哲学：模型决定能力上限 + 框架守住工程底线

Cyber Wallfacer 围绕五条明确且机械化落地的工程原则构建（完整规范见 [AGENTS.md](../../AGENTS.md)）：

1. **LLM/Agent 决定发现能力上限 —— 冻结无限堆砌正则解析器**
   传统安全工具往往陷入无休止编写特定网关（`httpd.py`、`caddy.py`、`envoy.py`）和语言（`code_php.py`、`code_rust.py`）正则解析器的泥潭。本项目将现有确定性采集器明确定位为**零 Token 预热底盘**，而应用业务逻辑越权（IDOR/BOLA）、鉴权对称性缺口、任意反向代理配置与多步有状态攻击链，则交由 Agent 在框架级剧本（[skills/wallfacer/SKILL.md](../../skills/wallfacer/SKILL.md)、`playbooks/`）引导下自主发现与解读。
2. **双源有机持久化融合（`Collector` 预热 + `Agent-Anchored` 知识沉淀）**
   采集器快照与 Agent 发现的缺陷及跨层边统一融合进按 `project_id` 隔离的持久化 `SecurityGraph`，记录 `provenance`（`collector` 对比 `agent_anchored`）、`review_status`（`unreviewed` / `confirmed` / `refuted`）与内容哈希陈旧失效机制——经过验证的知识可跨轮次复用，而一旦底层源码或配置变更则自动回退为 `unreviewed`。
3. **机械化防幻觉与三态认知分级（Epistemic Grading）**
   任何漏洞断言、跨层连边、门控判定或证伪都**禁止仅凭 LLM 直觉入库**。所有写入必须通过机械化 `LayeredAnchor` 校验（受限工作区路径 + 行号范围 + 逐字摘录/哈希、只读云回执或内容寻址 `HttpReceipt`），且控制门控严格区分三态认知等级：
   * **`configured`**（仅静态配置姿态）—— **绝不允许单独剪枝、标记 `MITIGATED` 或闭环**。
   * **`effective`**（含适用性与绕过分析及环境 `scope` 的确定性判定）—— 可用于剪枝低影响噪音，但绝不允许声称 `CLOSED`。
   * **`verified`**（隔离沙箱实证重放 + 正常业务回归通过）—— **唯一**允许标记 `CLOSED` 或 `sandbox_confirmed` 的状态。
4. **防偷懒机制与“暴露走廊 vs. 攻击链”边界**
   持久化待审队列（`wallfacer_get_review_queue`）、`unconsumed_signals` 与显式覆盖盲区让未审查的代理配置、公网入口与过期层持续暴露，直到 Agent 以证据明确确认或证伪。从核心资产（Crown Jewels）出发的逆向推演只产出**潜在暴露走廊（Exposure Corridor）**（Assume Breach 拓扑可达性，不臆测 IAM 业务意图）；仅当走廊与真实暴露面/缺陷原语交汇时才实例化为 `AttackChain`，且非 HTTP 跨层 Choke Point 始终明确标注为**建议性（advisory）**。
5. **对抗性最小阻力贪心探索 & 以“LLM 增量发现”为核心标尺**
   蓝队全知白盒视角的终极用途，是先一步算清并实证**红队阻力最小的突破路径**。N6 单 Agent 内核（`WallbreakerAgentEngine` + `deduction/frontier.py`）使用领域无关的 `Impact * Evidence / Resistance` 动态排序候选链，结合**三层角色预言机**（`anonymous` Tier 0 → `low_priv` Tier 1 起始落脚点 → `privileged` Tier 2 差分参照），实时剪枝死胡同兄弟分支、动态提升已确认落脚点解锁的下游链，并支持运行时 HTTP 差分（`sandbox_diff_request`）与只读源码跳转（`read_code_context`）联动。每一轮实弹基准都强制执行**双层归因**：清晰区分**零 Token 确定性底盘**与**LLM 超越 SAST/Trivy/静态探针的增量发现**。

#### 理论基石：为什么这些护栏会随模型进步而复利增值

上述五条工程原则并非单纯依赖试错调优，而是建立在四条架构不变量之上：

- **复合误差律与验证器主导（$p^k$）**：无校验的 $k$ 步随机轨迹端到端可靠性呈指数衰减（$p^k$）。将确定性工作移出 LLM 可以压缩 $k$，而机械验证器（`LayeredAnchor`、`HttpReceipt`、`enforce_verdict_evidence`）则把开环衰减转化为有界的闭环收敛。
- **POMDP 与信息价值理论（VoI）**：蓝队调查本质上是在共享信念状态（`SecurityGraph`）上运行的部分可观测马尔可夫决策过程。最优动作永远追求单位成本下风险不确定性的最大熵减（$\Delta H / C(a)$）——模拟的是**蓝队分析处理流程**，而非人类技能组织架构。
- **上下文是稀缺工作寄存器**：多轮对话输入开销按 $O(N^2)$ 增长，且无关载荷会稀释有效注意力。在工具出口当场蒸馏载荷（支持按需 `expand_receipt`），配合 **L1/L2 压缩保留共享全局工作记忆**（而非无状态清空跨目标上下文），并仅对**已路由链**执行等价类折叠，在实弹信噪比与发现深度上显著优于朴素的无状态重置（经 N7 Stage 6 A/B 实证）。
- **苦涩的教训（The Bitter Lesson）标尺**：把人类岗位剧本硬编码成复杂多 Agent 协作的代码，会随下一代基座模型变强而迅速贬值。Cyber Wallfacer 只重投会随模型变强而**复利增值**的三类资产：开放标准确定性入图（N7）、不可伪造的验证器，以及高信噪比的图搜索与剪枝结构。

---

## 实测战果与定量基准数据

Cyber Wallfacer 已在跨越 PHP、Java、Go、Python、Node.js 的 **6 个未魔改真实上游开源应用**与零依赖定量回归基准上完成持续实证。

### 1. 真实上游目标实测全景（未魔改上游源码/制品）

| 目标与技术栈 | 接入防御层 | 图谱规模与降噪实测 | 标志性实弹实证与 LLM 增量发现 | 完整报告 |
| --- | --- | --- | --- | --- |
| **Dolibarr 24.0.4**（PHP 8.5-FPM + Nginx + MariaDB，3 节点 B2B ERP/CRM） | Caddy 边界代理 + Nginx + 主机基线姿态 + Trivy CVE + Semgrep（`4` 层） | `180` 节点 / `211` 边（Agent 新增 **`+111`** 跨层边，对比确定性 `1` 条）；SARIF 聚类降噪 **`-53.0%`**；有界 BFS 降噪 **`-95.4%`**（`7,098 → 323` 链）；**`166` 条 `sandbox_confirmed`**、`182` 份 HTTP 回执 | **未鉴权 `/install/step1.php` 绕过 `install.lock` 安装锁**（`DONOTLOADCONF` → `DOL_DATA_ROOT` 为空 → 结合宿主机可写 `conf.php` 触发配置覆写 —— Semgrep、Trivy 与 Round 1–13a 均未发现）；`/admin/tools/ui/components/test_buttons.php` `NOLOGIN`（`15` 条 `exploitable`）；`/api/index.php` 通配符 CORS；Semgrep 漏报的 `2` 处 `takepos/invoice.php` IDOR + `1` 处 SQLi 误报抑制；`4` 个真实 CVE 实弹验证 | [DOLIBARR_LAB_REPORT.md](DOLIBARR_LAB_REPORT.md) |
| **RuoYi-Vue v3.9.3**（Java 17 / Spring Boot 4.1.2 + MySQL 8 + Redis 7.4） | OWASP ModSecurity CRS v4（`796–864` 规则）+ Wazuh EDR `4.14.11` + Trivy + Cloud（`5` 全层） | `1,007` 节点 / `1,576` 边 / `0` 未对齐；`135–138` 攻击链（`11–12` 个 `sandbox_confirmed` 门控、`8–11` 条 `exploitable`）；冷启动 `CodeAuditAgent` `8` 个代码 Sink / `7` 条自动关联路由边 | **`/system/notice/{id}` 与 `/test/user/{id}` 端到端三门控 `sandbox_confirmed` IDOR**（鉴权绕过 + WAF 放行 + Wazuh EDR 静默盲区，动态解锁 `10` 条核心资产下游链）；**`/test/user/list`** 明文凭据泄露；`CacheController` 仅凭只读权限删除 Redis 缓存（非破坏性护栏准确拒发 `DELETE`）；`SecurityConfig.java:106` + `application-druid.yml` + 自主探测 **`/druid/basic.json`** 内部泄露；源码与已部署 jar 漂移证伪及 `/roleMenuTreeselect/{roleId}` 静态探针盲区捕获（自主换参 `roleId=2`） | [JAVA_LAB_REPORT.md](JAVA_LAB_REPORT.md) · [AGY_RANGE_E2E_REPORT.md](AGY_RANGE_E2E_REPORT.md) |
| **usememos/memos v0.18.2**（Go / Echo，2c2g 远程云主机） | 公网 HTTPS Nginx + ModSecurity CRS `3.3.5`（`916 → 917` 规则）+ 跨网 Wazuh `4.14.11` | `62` 条 Echo 路由（`48` 条 `JWTMiddleware` 保护）；`208` 节点 / `315` 边 / `0` 未对齐 | 实测重放真实 **`CVE-2024-29029`** SSRF（`DetectionOnly` `200` 放行 → 虚拟补丁 `VP-99001` `403` 拦截），自动登录态正常业务回归校验（`GET /api/v1/user/me`，`control_passed=True`），经 `wallfacer mcp` 零密钥泄露闭环 | [MEMOS_CLOUD_PILOT_REPORT.md](MEMOS_CLOUD_PILOT_REPORT.md) |
| **Gogs v0.14.4**（Go / Macaron，未修改官方发行版二进制） | OWASP CRS `4.31.0`（`706` 规则）+ Wazuh EDR + Trivy（`91` CVE）+ Semgrep（`255` 告警） | `1,384` 节点 / `2,298` 边 / `0` 未对齐；`236` 链 → **`8`** 条可达 Source-to-Sink 路径 | `sandbox_confirmed` WAF 实弹拦截（CRS `941xxx` `403` 对比直连 `200`）+ 声明式 CSRF 登录；暴露并修复 4 项通用平台提取与对齐缺陷（D1–D4） | [GOGS_LAB_REPORT.md](GOGS_LAB_REPORT.md) |
| **SearXNG `4101794`**（Python / Flask） | OWASP CRS + Wazuh EDR + Trivy（`2,248` CVE）+ Semgrep（`182` 告警） | `2,557` 节点 / `2,931` 边（`528` 跨层边）/ `0` 未对齐；**`182` SAST → `152` 链 → `20` 可达路径** | 实弹 **`sandbox_confirmed` SSRF**（CWE-918，含签名/未签名/协议/Canary 四组对照）；Wazuh 运行时时间窗 `0` 告警推翻静态 `policy_mode=block` 假设 → 产出横跨 5 层的 `6` 条排序修复方案 | [SEARXNG_LAB_REPORT.md](SEARXNG_LAB_REPORT.md) |
| **OWASP Juice Shop**（Node.js / Express，KVM 靶机） | 雷池 SafeLine CE WAF + Wazuh OSS EDR + Neo4j 5（`dev/` 完整本地靶场） | 双通道重放（经 WAF `403` 附真实 `event_id` 对比直连 `200` 注入成立） | 机械化将 `gate-p3-waf` 从 `PARTIAL` 升级为 `BLOCKED (sandbox_confirmed)` 并挂载运行时证据 | [dev/README.md](dev/README.md) |

### 2. PHP + Java 双技术栈 N6 实弹基线与 LLM 增量发现

同一套 **N6 单 Agent 内核**（`WallbreakerAgentEngine` + `deduction/frontier.py` + `SandboxHttpSession` + `AsyncProbeDispatcher`）已在两套架构迥异的企业级真实系统与两组独立大模型上跑通双栈实弹基线，且**零目标专属规则、零新增硬编码解析器**：

| 对比维度 | PHP 栈实弹基线（`Dolibarr 24.0.4`，Round 13b） | Java 栈实弹基线（`RuoYi-Vue v3.9.3`，PR #148 Runs 2–3） |
| --- | --- | --- |
| **鉴权与拒绝协议** | Form POST + HTML 隐藏 CSRF + PHP Session Cookie；HTTP `200` HTML 拒绝页 | JSON `POST /login` JWT `Bearer` + Servlet `JSESSIONID`；HTTP `200` JSON `{"code":401\|403}` 响应体 |
| **实测模型与容灾切换** | `MiniMax-M3.1-Flash`（实测 `glm-5.3-flash` 硬配额 `429` 零退避切换 **`2.88s`**、`primary_hits=1`；冷却粘性路由 **`1.63s`**） | `glm-5.3-flash`（零改配置跨模型冷启动与热图谱实弹） |
| **确定性底盘（0 Token）** | `127` 节点 / `69` 边 / `1` 对齐边 / `12` 回执 / `0` 有状态发现 | `12` Semgrep 候选 / `147` Spring 路由 / `796` CRS 规则 / `7` 静态探针 |
| **LLM 增量发现** | **`+111` 跨层边**、**`12` 个新 `CODE_SINK`**、**`182` 份回执**、**`166` 条 `sandbox_confirmed`**、**`15` 条 `exploitable`**、突破性 `/install/step1.php` 绕过 `install.lock` | **冷启动 `8` 代码 Sink / `7` 自动挂接路由**、**`11–12` 个 `sandbox_confirmed` 门控**、**`3` 个超出 `probes.json` 的 `code_anchored` 发现**（`/test/user/list`、`/druid/basic.json`、`/roleMenuTreeselect/2`）、动态解锁 `10` 条下游链 |
| **护栏与工程表现** | `0` 次畸形工具调用，L1–L3 无损上下文压缩（`320.6K → 159.2K`），真实 `length_spread` / `body_sha256` 差分判定 | 拒绝向 `CacheController` 发出破坏性 `DELETE`；Run 1 运行时证伪陈旧静态 IDOR；允许锚定 `application-druid.yml:44-51` 同时拦截文档/清单类非代码锚点 |

### 3. 定量基准套件与 CI 质量门禁

| 套件 / 门禁 | 覆盖范围 | 实测基线数据 | 参考文档 |
| --- | --- | --- | --- |
| **`wallfacer-core-eval-v1`（确定性）** | 20 用例（`tp` / `tn` / `waf_block` / `drift`，本地规则 + 回环 HTTP） | **20 / 20 (100%)** · Recall `1.0000` · Precision `1.0000` · **FPR `0.0000`** · 门控准确率 `19/19` · `0` 无效探针 · `0` Token · 总耗时 `52.7 ms`（`P50 1.17 ms`） | [BENCHMARK.md](BENCHMARK.md) |
| **`wallfacer-core-eval-v1`（实测 LLM）** | 同一 20 用例接入 2 款真实大模型评估防幻觉护栏 | `glm-5.3-flash`：**18/20**（`Recall 1.00`，**`FPR 0.0000`**）· `deepseek-v4.1-flash`：**13/20**（`Precision 1.00`，**`FPR 0.0000`**）· **`0` 次幻觉判定或认知越级违规** | [BENCHMARK.md](BENCHMARK.md) §2.1 |
| **Phase 0 静态审计（`Semgrep 1.188.0`）** | OWASP Python Benchmark（`1,230` 个 Flask 文件，`311` 计分） | `P=0.4906` / `R=0.4298` / `F1=0.4581` · `400` 关联 Sink / `777` `CALLS` 边 · **`0` 不可解析文件** · `100%` 幂等 | [BENCHMARK.md](BENCHMARK.md) §P2 |
| **离线真实产品分层 CI 基线** | 免 Docker PR 门禁夹具（Gogs、SearXNG、非代码 K8s/IAM/CI） | 全量标注预期 **Recall `1.00`**；Gogs 降噪 **`69.9%`**（`664` 链）、SearXNG 降噪 **`50.0%`**（`278` 链） | [BENCHMARK.md](BENCHMARK.md) §R2 |
| **单测、类型与安全 CI 门禁** | Python `3.10–3.12` 矩阵 + Wheel 端到端 + 文档/架构守卫 | **`1,306+` 单元测试**（零运行时依赖）· `mypy --strict` · `ruff` + `ruff --select S` · 核心覆盖率 `≥ 85%` 棘轮 · `100%` 中英镜像一致性 | [Makefile](../../Makefile) |

---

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

1. **全知 5 层持久化图谱**：每次评估运行在独立 `project_id` 工作空间（内存或 Neo4j 5）中，将零 Token 采集器预热数据与通过 `LayeredAnchor` 校验的 Agent 发现和跨层连边有机融合（含 `provenance`、`review_status` 与内容哈希陈旧失效校验）。
2. **尾部优先暴露走廊（`P1 → P2 → P3`）与最小阻力贪心前沿**：破壁人引擎先评估 **P1**（Crown Jewels、爆炸半径、IAM 可达性与 EDR 阻断/静默盲区）快速剪枝，严格区分纯**潜在暴露走廊**与缺陷驱动的**攻击链**，再按 `Impact * Evidence / Resistance` 结合三层角色预言机（`anonymous` < `low_priv` < `privileged` 参照）动态调度验证，并实时触发落脚点解锁。
3. **确定性核心 + 可选 BYOK LLM（`agentcore`）**：
   * **默认零 Token 确定性运行**：5 层同步、跨层对齐、P1→P3 推演、建议性 Choke Point 排序、本地/Twin/真实探针重放、diff 感知 PR 门禁与闭环校验**完全确定性执行，零 LLM 调用、零第三方依赖**。
   * **可选 BYOK LLM（`--use-llm`、`--recon-config`、`--audit-code`）**：运行 N6 单 Agent 内核，内置 `ModelPool` 优先级容灾切换与冷却路由、SSE 流式响应、400K/70% 上下文压缩、`Redactor` 自动脱敏、非破坏性沙箱护栏及机械化证据校验（`enforce_verdict_evidence`、`verify_layered_anchor`）。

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

# 3.（免 Docker 上手）一条命令从源码仓库或非代码 IaC/K8s/Trivy 目录生成排序风险报告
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

### 本地 Web 工作台（`127.0.0.1`）

![Cyber Wallfacer 本地 Web 工作台](../assets/workbench-overview.png)

*Java Spring Boot 靶场 5 层实时沙箱验证实拍（`examples/java-lab`，`1001` 节点 / `1433` 边 / `0` 未对齐，`SANDBOX: LIVE`，`0` Token）：*

![Cyber Wallfacer Java 靶场实时验证工作台](../assets/java-lab-live-verify.png)

---

## 接入 AI 编程 Agent（MCP）与 BYOK 大模型

### 原生零依赖 MCP Server（Antigravity `agy` / Claude Code / Cursor / Codex）

项目内置零第三方依赖的 stdio JSON-RPC 2.0 MCP Server（`wallfacer mcp`，暴露 **10 个正交工具**）与随包分发的配套工作流技能（[skills/wallfacer/SKILL.md](../../skills/wallfacer/SKILL.md)）。外部 Coding Agent 可跨四大工具族编排完整发现、实证与修复闭环：

* **定向与就绪（Orient）**：`wallfacer_discover_workspace`、`wallfacer_init_workspace`、`wallfacer_configure_source`、`wallfacer_check_readiness`、`wallfacer_workspace_status`、`wallfacer_list_gaps`、`wallfacer_get_coverage`
* **全景巡检（Inspect）**：`wallfacer_get_priority_frontier`、`wallfacer_context_query`、`wallfacer_layer_signals`、`wallfacer_exposure_corridors`、`wallfacer_unconsumed_signals`、`wallfacer_get_review_queue`
* **锚定断言、证伪与沙箱验证（Assert / Refute & Verify）**：`wallfacer_verify_layered_anchor`、`wallfacer_assert_finding`、`wallfacer_assert_link`、`wallfacer_refute_item`、`wallfacer_sandbox_request`、`wallfacer_sandbox_diff_request`、`wallfacer_sandbox_session_reset`、`wallfacer_record_stateful_finding`、`wallfacer_anchor_runtime_observation`、`wallfacer_refute_runtime_observation`、`wallfacer_submit_sandbox_probe`、`wallfacer_poll_sandbox_probes`、`wallfacer_cancel_chain_probes`、`wallfacer_verify_gate`、`wallfacer_verify_cve_runtime`
* **收敛与闭环（Converge & Close）**：`wallfacer_run_pipeline`、`wallfacer_plan_choke_points`、`wallfacer_get_remediation_brief`、`wallfacer_close_chain`、`wallfacer_replay_stateful_closure`

* **空白客户端安装与 Antigravity（`agy`）一键接入**：

```bash
# 1. 在干净的 Python 3.10+ 环境中安装 Cyber Wallfacer（零运行时依赖）
pip install cyber-wallfacer
# 如需安装最新主分支：pip install "git+https://github.com/kentzjh-cmd/cyber-wallfacer.git"

# 2. 注册 stdio MCP Server 到 Antigravity（agy）
agy mcp add wallfacer -- "$(which wallfacer)" mcp --allow-root /path/to/your/workspace

# 3. 安装随包分发的 Agent Skill
wallfacer skill install --target agy      # 全局目录：~/.gemini/config/skills/wallfacer/SKILL.md
# 如需仅对当前仓库生效：wallfacer skill install --target agents
```

* **典型使用场景**：

| 场景 | 启用防御层 | 沙箱层级 | 核心目标 |
| --- | --- | --- | --- |
| **日常研发 / PR 前自查** | 仅 `code`（可选 SARIF），禁用缺失层 | `local_rule`（零 Docker） | 冷启动路由与漏洞发现、最小化修补、diff 感知 PR 门禁 |
| **五层蓝队联防降噪** | `code` + `waf` + `edr` + `host` + `cloud`（只读） | `twin` 或授权预发 `live` | 通过 P1→P3 走廊剪掉不可达误报，收敛 Top Choke Points |
| **Agent 深度审计与 CVE 闭环** | 目标工作区 + 多角色 `auth_profiles` | `live` 隔离预发环境 / 容器沙箱 | 清零 `review_queue`、实证业务逻辑/IDOR/CVE 攻击链并验证补丁与正常业务回归（`CLOSED`） |

* **直接从源码目录运行（无需 `pip install`）**：将下方配置写入 `~/.gemini/config/mcp_config.json`（Claude Code / Cursor / Codex 写入 `.mcp.json`）：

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

完整 MCP 编排实测见 [Antigravity（`agy`）整合与靶场实测报告](AGY_RANGE_E2E_REPORT.md)。

### 自带大模型（BYOK LLM）与 `ModelPool` 容灾切换

如需启用可选的 LLM 增强模式（`--use-llm`、`--recon-config`、`--audit-code`），在已 git-ignore 的 `.env.local` 或环境变量中配置任意 **OpenAI 兼容接口**（OpenAI、OpenRouter、DeepSeek、MiniMax、GLM、Anthropic 兼容网关或本地 Ollama/vLLM）。`ModelPool` 原生支持主备优先级容灾切换、硬配额 `429` 快速失败与冷却粘性路由：

```bash
export WALLFACER_LLM_BASE_URL="https://api.openai.com/v1"   # 本地 Ollama 可用 http://127.0.0.1:11434/v1
export WALLFACER_LLM_MODEL="gpt-4o-mini"
export WALLFACER_LLM_API_KEY="sk-..."

PYTHONPATH=src python3 -m wallfacer.cli run \
  --workspace examples/orders-benchmark \
  --use-llm --recon-config --audit-code --verify --close --format markdown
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

* **完整本地靶场（`dev/`）**：雷池 SafeLine CE（WAF）+ Wazuh OSS（EDR）+ KVM OWASP Juice Shop + Neo4j 5，全部仅绑定 `127.0.0.1` 或 Docker bridge 网关（`cd dev && make up && make verify && make close`）。详见 [dev/README.md](dev/README.md)。

---

## 演进历程与交付状态（N1–N6）

在已交付的 `M1–M16-A` 基础架构（归档于 [docs/DELIVERED_MILESTONES.md](DELIVERED_MILESTONES.md)）之上，**N1–N6** 多层上下文融合与 Agent 优先体系已全部交付并合入 `main`：

| 阶段 | 状态 | 主题 | 核心交付能力 |
| --- | --- | --- | --- |
| **N1** | ✅ 已交付 | 真实攻击链语义重构 | 显式 `AnchorRole` + 暴露走廊与 `AttackChain` 交汇规则、全层 `RiskSignal` 默认路径 + 配额/`unconsumed_signals`、三态认知门控（`configured`/`effective`/`verified`）+ 剪枝失效、正交 `reachability` × `exploitability`、类型化攻击迁移、免 Docker 真实产品 CI 夹具 |
| **N2** | ✅ 已交付 | MCP 优先可用性与产品化 | 只读 MCP 层信号/走廊/上下文查询工具、免 Docker `wallfacer onboard`（源码仓与非代码 IaC/K8s/Trivy 目录）、diff 感知 `wallfacer gate` + SARIF GitHub Action、决策优先报告、分层 Web 上下文矩阵 |
| **N3** | ✅ 已交付 | 分层证据与状态连续性 | 分层 `LayeredAnchor` 校验（`code`/`config`/`cloud_k8s`/`runtime`）、`ChainStep` 能力交接模型、有状态 `HttpReceipt` 步骤绑定与闭环、锚定策略门禁、动作实例 Choke Point 切点成本与 K8s 建议动作类型 |
| **N4** | ✅ 已交付 | 层对等性与阶段深度 | 分层上下文新鲜度与跨层时间漂移守卫、在线只读 K8s 与 AWS IAM 连接器、ATT&CK 对齐阶段词表、多漏洞跨层组合链、真实产品分层精度基线发布 |
| **N5** | ✅ 已交付 | Agent 优先有机融合、防幻觉与防偷懒 | 双源持久化图谱（`collector` + `agent_anchored` + `review_status` + 哈希陈旧失效）、MCP `assert_finding`/`assert_link`/`refute_item` + `get_review_queue`、SSE 流式与 400K/70% 压缩、脱敏 Dolibarr 24.0.4 三节点基准 |
| **N6** | ✅ 已交付 | 最小阻力贪心探索与双栈实弹基线 | 单 Agent `WallbreakerAgentEngine` + `AsyncProbeDispatcher`、领域无关最小阻力贪心前沿（`Impact * Evidence / Resistance`）+ 三层角色预言机、`sandbox_diff_request`（`length_spread`/`body_sha256`）、`read_code_context`、代码发现自动挂接路由、PHP + Java 双栈实弹基线 |

任务级细节与战略护栏见 [docs/ITERATION_PLAN.md](ITERATION_PLAN.md)、[docs/TASKS.md](TASKS.md) 与 [CHANGELOG.md](../../CHANGELOG.md)。

<details>
<summary>历史已完成里程碑归档（M1–M16-A）</summary>

完整 M1–M16-A 归档见 [docs/DELIVERED_MILESTONES.md](DELIVERED_MILESTONES.md)，涵盖质量门禁与遥测（M1）、`wallfacer-core-eval-v1`（M2）、`TwinSandbox` 与上下文编译器（M3）、stdio MCP 与 `SKILL.md`（M4）、SearXNG 真实闭环（M5）、运行时 EDR 归因（M6）、修复简报与正常业务回归（M7）、Go 与 Java Spring 提取器（M8）、Memos 云试点与 `AuthSessionProvider`（M9）、IDOR/CVE 验证（M10）、APT 咽喉点与 Assume Breach（M11）、`ExplorationGraph` 与 `ModelPool`（M12）、意图驱动只读 Worker（M13）、Identity Pivot 与 K8s/IAM/CI 夹具（M14）、交互式有状态 HTTP 会话（M15）及 `EvidenceGrade` 代码锚定（M16-A）。

</details>

### 本地开发与校验

```bash
# 一键运行 lint、安全检查、mypy --strict、架构与文档守卫、单元测试、覆盖率、20 用例回归与冒烟测试
make check

# 或零依赖直接运行全量单元测试
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

---

## 文档导航

**项目以英文为主文档语言**，下列每篇指南在 [docs/zh/](INDEX.md) 下都有一份 **并行维护的中文对照版**。两版出现分歧时，**以英文文档为准**。

### 核心指南与实测报告

* [系统架构设计 (ARCHITECTURE.md)](ARCHITECTURE.md) — 5 层安全图谱、走廊与攻击链逆推、Neo4j Schema、`agentcore` 护栏与沙箱体系
* [Dolibarr 24.0.4 实弹基准与 N6 报告 (DOLIBARR_LAB_REPORT.md)](DOLIBARR_LAB_REPORT.md) — 3 节点 B2B PHP ERP/CRM 实弹演练系列、Round 13b `/install/step1.php` 安装锁绕过实证与备用模型切换实测
* [Java 靶场与双栈 N6 基线报告 (JAVA_LAB_REPORT.md)](JAVA_LAB_REPORT.md) — Spring Boot（`RuoYi-Vue v3.9.3`）5 层实时验证、Role-Tier 前沿与 PHP+Java 双栈 N6 基线
* [真实云环境蓝队试点报告 (MEMOS_CLOUD_PILOT_REPORT.md)](MEMOS_CLOUD_PILOT_REPORT.md) — `usememos/memos v0.18.2`（`CVE-2024-29029`）公网 HTTPS ModSecurity WAF + 跨网 Wazuh EDR + 登录态 MCP 闭环
* [Gogs 未魔改发行版靶场报告 (GOGS_LAB_REPORT.md)](GOGS_LAB_REPORT.md) — 未修改 `Gogs v0.14.4` 5 层回归实测与平台缺陷 D1–D4
* [SearXNG 真实靶场闭环报告 (SEARXNG_LAB_REPORT.md)](SEARXNG_LAB_REPORT.md) — `182` 条 SAST 告警收敛至真实 SSRF 实证与运行时 EDR 盲区闭环
* [Antigravity（`agy`）整合与靶场实测报告 (AGY_RANGE_E2E_REPORT.md)](AGY_RANGE_E2E_REPORT.md) — MCP/Skill 整合、腾讯云靶场实测与流程缺口分析
* [定量评估基准 (BENCHMARK.md)](BENCHMARK.md) — `wallfacer-core-eval-v1`（0-Token + 多模型 LLM）、Phase 0 OWASP Python 基准、分层精度基线与 LLM 增量发现度量规范
* [Phase 1 输入契约规范 (INPUT_SPEC.md)](INPUT_SPEC.md) — `wallfacer.yaml` 契约、5 层数据源字段与跨层对齐键
* [AI Agent 编排技能 (SKILL.md)](../../skills/wallfacer/SKILL.md) — 技术栈无关的 Coding Agent MCP 编排剧本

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

[贡献指南](../../CONTRIBUTING.md) · [安全策略](../../SECURITY.md) · [更新日志](../../CHANGELOG.md)

---

## License

本项目采用 [MIT License](../../LICENSE) 开源。
