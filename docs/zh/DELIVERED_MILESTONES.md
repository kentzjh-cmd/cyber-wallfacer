# 已交付里程碑归档（M1–M16-A）

> **状态**：已交付里程碑与 v0.9 之前迭代计划的历史归档，逐字抽取自 v0.8.1 版的 [TASKS.md](TASKS.md) 与 [ITERATION_PLAN.md](ITERATION_PLAN.md)。
> **抽取时基线**：`v0.8.1` + Gogs 靶场缺陷修复 D1–D4（`9443d76`）。
> **当前文档**：[PRD](PRD.md) · [系统架构](ARCHITECTURE.md) · [迭代计划](ITERATION_PLAN.md) · [实时任务看板](TASKS.md) · [English archive](../DELIVERED_MILESTONES.md)

---

## Part A — 里程碑与任务归档（自 TASKS.md 迁出）

以下看板按已交付状态保留。状态标签反映抽取时的情况；当前工作只在 [TASKS.md](TASKS.md) 跟踪。

### 1. 里程碑总览（Milestones）

| 里程碑 | 覆盖 Sprint | 目标版本 | GitHub Issue | 进度 | 状态 | 关键交付 / 出口判据 |
| --- | --- | --- | --- | --- | --- | --- |
| **M1 质量门禁与遥测底座** | Sprint 1 | `v0.3.0` | [#8](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/8) | `6 / 6` (`100%`) | `✅ Done` | PR [#12](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/12)（`a090d6a`）+ `815c787`；`mypy --strict` 0 error、`85%` 核心覆盖率棘轮、`lab/waf.py` 单测、Token/探测遥测 |
| **M2 评测基准与精准热点重构** | Sprint 2 | `v0.3.1` | [#9](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/9) | `6 / 6` (`100%`) | `✅ Done` | 20 用例评测基线、正交遥测口径、`observability.py`、`make check` 与 `align` / `run` 两处 rank F 清零全部完成 |
| **M3-A 静态审计 ↔ 运行时上下文精确对齐** | Sprint 3 (主线) | `v0.4.0-rc1` | [#10](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/10) | `6 / 6` (`100%`) | `✅ Done` | `VerificationContextCompiler` + Pre-flight 拦截 + 参数化探针 + 双真实 LLM（`glm-5.3-flash` / `deepseek-v4.1-flash`）多模型评测收口（0.0000 FPR、~3.8k–5.6k tokens/turn） |
| **M3-B 运行时仿真沙箱（EDR 静默实测）** | Sprint 3 (增补) | `v0.4.0` | [#10](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/10) | `18 / 28` (`64%`) | `✅ Done (L2 Frozen)` | 按 [docs/SANDBOX_PLAN.md](./SANDBOX_PLAN.md) 交付 `S0`、`S1`（L1 `TwinSandbox`）、`S2-5`（可插拔 WAF 判据）、`S4`（EDR 动态观察）与 `S5-3`/`S5-4`；剩余 L2 `compose-lite` 项已冻结（优先本地 L3 实弹靶场 + L1 Twin），Issue `#10` 已关闭 |
| **M4 轻量化 Agent 入口闭环** | Sprint 4 | `v0.4.0` | [#11](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/11) | `4 / 4` (`100%`) | `✅ Done` | `wallfacer gaps --json`（`wallfacer.gaps.v1`）+ `validate_workspace_manifest` + `wallfacer discover --dry-run` + 零依赖 `wallfacer mcp`（stdio JSON-RPC 2.0 + 负向证据/越权单测）+ `skills/wallfacer/SKILL.md` |
| **P0 Phase 0 静态审查双块稳固** | Phase 0 Track | `v0.3.2` | [#18](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/18) | `8 / 10` (`80%`) | `✅ Done (OSS SAST)` | OWASP Benchmark 度量基线 + L1/L2/L4/L5 均已落地；`P0-7`/`P0-9` 经验证自研 AST 易过拟合，坚持使用 Semgrep OSS 开源方案并保留 CI Py 3.12 棘轮防退化 |
| **Hardening 全仓 Review 批量加固** | Quality Track | `v0.4.0-rc1` | [#32](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/32) | `15 / 15` (`100%`) | `✅ Done` | Batch 1（PR [#33](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/33) `8935cf7`）与 Batch 2（PR [#34](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/34) `f213264`）已合入 `main`；Batch 3（Lab/Web/Sandbox/Parser/CLI `B3-1`–`B3-4`，PR [#35](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/35) `9c8b83f`）均已合入 `main` |
| **M5 真实生产项目靶场闭环** | Sprint 5 | `v0.4.0` | — | `6 / 6` (`100%`) | `✅ Done` | 以**真实上游开源项目**（SearXNG，commit `4101794`）为靶标跑通完整白盒闭环：182 findings → 152 链 → 20 条带 source-to-sink 路径 → 实弹 SSRF 确认（服务端抓取仅内网可解析的 canary，CRS 入口 `200`）→ 5 条排序补救方案；过程中修复 4 项**通用**平台缺陷（目标 secret 注入 / 探针 secret 插值 / 闭环资格 / 报告可读性）。PR [#43](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/43) 已合入 `main`（merge commit `9c2fb6d`）；完整验证数据见 [docs/SEARXNG_LAB_REPORT.md](./SEARXNG_LAB_REPORT.md)（归档 PR [#44](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/44)） |
| **M6 运行时 EDR 证据闭环** | Sprint 6 | `v0.4.0` | — | `3 / 3` (`100%`) | `✅ Done` | 把 EDR 判定从**快照级**升级为**运行时证据**：告警存储由 EDR 层来源声明（`indexer_url`）、凭证只认环境变量名；告警查询按图谱 `DEPLOYED_ON → MONITORED_BY` 精确归属到**监控该靶机工作负载**的智能体。实测在 SearXNG 靶场**推翻**了快照结论（`policy_mode=block` → 运行时 `edr_silent_observed`，门控翻转为 bypassed，链条 `broken_stage` 前移，补救方案 +1 条 EDR 加固） |
| **M7 自动化补救闭环** | Sprint 7 | `v0.5.0` | — | `4 / 4` (`100%`) | `✅ Done` | 打通面向外部 Coding Agent 的端到端「修复并验证」闭环：MCP 工具 `wallfacer_get_remediation_brief` 输出结构化补救简报（脱敏源码片段、排序后的修复选项、攻击探针与良性对照探针）；**良性对照回归护栏**确保过宽的修复（破坏正常请求）无法把链条置为 `CLOSED`；并可生成可直接贴进 PR 的 `pr_proof_block`。PR [#56](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/56) |
| **M8 多语言静态提取器** | Sprint 8 | `v0.5.0` | — | `4 / 4` (`100%`) | `✅ Done` | 在 Python 与 TypeScript/Express 之外新增两套**零依赖**白盒提取：**Go**（`net/http`、Gin、Echo、Chi 路由组，内联/组级认证中间件）与 **Java Spring**（Spring Boot / Spring MVC），二者统一挂在共享的 `CodeStructureExtractor` 协议之下。PR [#57](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/57) |
| **M9 真实公网蓝队试点与登录态闭环** | Sprint 9 | `v0.6.0` | — | `4 / 4` (`100%`) | `✅ Done` | 在 2C2G 远端云服务器上以原生 `usememos/memos v0.18.2` + 公网 HTTPS ModSecurity OWASP CRS + SSH 直连隧道 + 远端 `wazuh-agent` 回连本地 `wallfacer-wazuh-manager` 完成端到端实战闭环：交付纯 stdlib `AuthSessionProvider`（声明式登录、Cookie/JWT/CSRF、`401` 续期、多角色、字面量脱敏）与 `verify_tls`（PR [#64](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/64)）、Go 跨文件路由组与多行 `.Use(...)` 传播（PR [#65](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/65)）、`${ENV_VAR}` 占位符豁免与自建 Nginx/宿主机缓解建议（PR [#66](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/66)），以及 CI SARIF/双语镜像守卫（PR [#63](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/63)）。完整试点报告见 [docs/MEMOS_CLOUD_PILOT_REPORT.md](./MEMOS_CLOUD_PILOT_REPORT.md) |
| **M10 Coding Agent 接入、访问控制审计与 CVE 验证** | Sprint 10 | `v0.6.0` | — | `4 / 4` (`100%`) | `✅ Done` | 已随 `v0.7.0` 发布：带可选 `disabled_layers` 的 MCP 引导式冷启动接入（PR [#68](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/68)）、多角色 IDOR/BOLA 与鉴权绕过审计（差分实时探针 + 代码优先闭环，PR [#69](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/69)）、系统/组件 CVE 可达性与前置条件验证及升级闭环（PR [#70](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/70)）、在已声明沙箱容器内执行的非破坏性 P1–P3 CVE 动态运行时验证（PR [#71](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/71)）。详见 §4.7 |
| **M11 确定性 APT 逆推核心与全局咽喉点收敛** | Sprint 11 | `v0.6.0` | — | `5 / 5` (`100%`) | `✅ Done` | `PrimitiveType` 控制面适用性矩阵（严禁基于盲区控制面执行 P1 早剪枝）、正交 `detection_coverage`、`deduce_from_crown_jewels()` + `Assume Breach`、跨链贪心 Choke Point 排序，以及 `benchmarks/eval/apt_m11_cases.json` 0-Token 回归用例。详见 §4.8 |
| **M12 双图探索谱系、可复核证据收据与 ModelPool 路由** | Sprint 12 | `v0.6.5` | — | `7 / 7` (`100%`) | `✅ Done` | 纯 stdlib `ExplorationGraph`（追加写 `exploration.jsonl` + `TRACE_REF` + `audit_anchors`，Neo4j 保持冻结）、指纹失效 `--resume-run`、线索回流与 `agent_engine.py` 预算透传、`TerminationReason`、`HttpReceipt` + 逐字引用校验（保留 `raw_ref`），以及 `ModelPool` 路由（优先级列表、429/500/超时自动冷却切换、Planner/Worker 分级路由）。详见 §4.9 |
| **M13 意图驱动闭环、只读防御 Worker、技能契约与刹车** | Sprint 13 | `v0.7.0` | [#84](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/84) | `7 / 7` (`100%`) | `✅ Done` | `AuditIntent` / `WorkerReceipt` + 意图租约与 0-intent 完成语义、首批 Trivy/Semgrep 只读 Worker（argv 白名单 + nonce 隔离，排除红队二进制工具）、内部 `playbooks/` + `test_skill_contract.py`、有界 `select_many` 非破坏性探针，以及 Coverage Delta 停滞刹车。详见 §4.10 |
| **M14 高级 APT 平面、MCP 暴露与轻量可视化** | Sprint 14 | `v0.8.0` | — | `4 / 4` (`100%`) | `✅ Done` | M14-1（PR [#95](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/95)）、M14-2（PR [#96](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/96)）、M14-3（PR [#98](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/98)）与 M14-4（PR [#99](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/99)）已全部交付（正交 `HOST`/`CLOUD` P2 适用性 + Identity Pivot + 局部 `requires_all` AND 前置条件、K8s RBAC/NetworkPolicy/AWS IAM/CI Runner 离线快照采集器与 `examples/k8s-iam-ci-lab/`、MCP 暴露 Assume Breach / Choke Point / 增量恢复，以及 `web/` 轻量 SVG/Mermaid 覆盖率与谱系面板）。详见 §4.11 |
| **M15 Agent 原生交互式有状态沙箱验证与闭环** | Sprint 15 | `v0.8.1` | — | `2 / 2` (`100%`) | `✅ Done` | 由 PR [#109](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/109) 交付并经 PR [#111](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/111) 加固：交互式多步有状态沙箱会话、Cookie/Token/变量传递、发现持久化与证据门控的有状态闭环 |
| **M16-A 运行时观测分级、空白客户端 Wheel 与 Gogs 靶场** | Sprint 16 | `v0.8.1` | — | `4 / 4` (`100%`) | `✅ Done` | 由 PR [#112](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/112)（`NodeType.RUNTIME_OBSERVATION`、`EvidenceGrade`、机器校验 `verify_code_anchor()`、MCP 锚定/证伪工具）、PR [#113](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/113)（真实上游 Gogs `v0.14.4` 五层靶场）、PR [#114](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/114)（打包 `SKILL.md`、`wallfacer skill` CLI、本地良性对照验证、空白客户端 wheel CI 任务）与 Gogs 靶场 D1–D4 缺陷修复（§4.14）构成 |

---

### 2. 当前冲刺看板（Sprint 2 / M2 — Issue `#9`）

| ID | 状态 | 优先级 | 任务 | 依赖 | 目标文件 | 验收标准 | 交付记录 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **S2-1** | `✅ Done` | P0 | 轻量评测运行器与指标面板 | S1-5 | `scripts/run_eval.py` | 纯 stdlib + 进程内 loopback HTTP 靶桩 + `LocalRuleSandbox`，聚合 Recall/FPR/Gate/WAF/Token/耗时 P50&P95 | PR [#13](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/13) (`e9abfe8`) |
| **S2-2** | `✅ Done` | P0 | 20 用例回归评测集（4 类场景） | S2-1 | `benchmarks/eval/cases.json` | 覆盖 TP(6)/TN(6)/WAF拦截(4)/漂移改写(4)，20/20 PASS | PR [#13](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/13) (`e9abfe8`) |
| **S2-3** | `✅ Done` | P0 | 固化评测基线与 CI 回归检查 | S2-2 | `benchmarks/eval/baseline.json`、`docs/BENCHMARK.md`、`.github/workflows/ci.yml` | 固化基线 JSON、Markdown 报告与 `--fail-on-regression` CI 门禁 | PR [#13](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/13) (`e9abfe8`) |
| **S2-3b** | `✅ Done` | P0 | 遥测语义修正、纯 stdlib 日志与发布收口 | S2-3 | `deduction/collaboration.py`、`observability.py`、`scripts/run_eval.py`、`Makefile`、`.github/workflows/release.yml`、`py.typed` | 拆清 `probes_sent`/`wasted_probes`/`unexecuted_probes` 与 `waf_blocked` 口径，重算基线；上线 `wallfacer.observability`；补 `make check`、`py.typed` 与 `SHA256SUMS`/provenance | PR [#14](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/14) (`50b7048`) |
| **S2-4** | `✅ Done` | P0 | 精准重构 #1：`aligner.align` 规则表化 | S2-3b | `src/wallfacer/graph/aligner.py`、`tests/test_aligner_rules.py` | 抽出 `AlignmentRule` 与 `DEFAULT_ALIGNMENT_RULES` 9 条规则表；`align` 从 CC 191 降至 **CC 4**（全模块最高 CC 18，`< 25`）；补全规则边界用例、固定种子不变量与 `orders-benchmark` 12 条对齐边黄金回归；`run_eval` 零退化 | PR [#16](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/16) (`16a8d7c`) |
| **S2-5** | `✅ Done` | P0 | 精准重构 #2：`collaboration.run` 状态机显式化 | S2-4 | `src/wallfacer/deduction/collaboration.py`、`tests/test_collaboration_fsm.py` | 抽出 `CollaborationPhase`、`COLLABORATION_TRANSITIONS` 转移表与 `_CoordinatorSession` 处理器；`run` 从 CC 78 降至 **CC 4**（会话处理器最高 CC 11，`< 25`）；补表驱动状态机/版本/优先级裁剪与并发交错不变量测试；`run_eval` 零退化 | PR [#17](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/17) (`0d23588`) |

**Sprint 2 出口检验命令**：
```bash
make check
radon cc src/wallfacer/graph/aligner.py src/wallfacer/deduction/collaboration.py -s
```

---

### 3. Phase 0 静态审查双块稳固（Issue `#18`）

> 背景：Phase 0（确定性静态审查 + LLM 分析审查）**从未在真实源码上跑过完整流程**；仅在合成样例 `examples/orders-benchmark`（3 端点 / 2 规则）上验证过。  
> 本轨道以 **OWASP Benchmark**（官方 ground truth）建立度量基线，再按 L0→L6 逐层稳固。  
> 基线报告：[`docs/BENCHMARK.md`](../BENCHMARK.md) 的 `phase0-sast-v2-semgrep` 章节；基线数字：[`benchmarks/phase0/baseline.json`](../../benchmarks/phase0/baseline.json)；评审修复追踪：[#20](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/20)。  
> **分支收敛记录（2026-12-03）**：本轨道三条分支已按「PR 合入 → 回归 → 删除分支」收敛为单一 `main` —— [#19](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/19)（主干 `feat/phase0-sast-solidify`）、[#22](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/22)（评审修复 `fix/phase0-semgrep-review`）、[#21](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/21)（L5 契约 `feat/phase0-llm-contract`）。合并回归在 `main` @ `732e24c` 上重跑通过：`make check` 全绿（281 单测、覆盖率 89.93%、链路级 eval 20/20 零 delta、Phase 0 门禁 `no regression`：`P=0.4906 R=0.4298 F1=0.4581` / 400 连通 sink / 777 CALLS 边、`orders-benchmark` 3 链零回退），本地与远端均只剩 `main`。

| ID | 状态 | 优先级 | 任务 | 依赖 | 目标文件 | 验收标准 | 交付记录 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **P0-1** | `✅ Done` | P0 | 引入 OWASP Benchmark 固定 commit 固化件（不 vendor GPL 源码，仅派生标注） | — | `scripts/fetch_owasp_benchmark.py` | 1 230 用例物化成功，产出 `annotations.jsonl` + `manifest.json`；缓存不入库 | PR [#19](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/19) |
| **P0-2** | `✅ Done` | P0 | Phase 0 量化评测运行器（分类 P/R/F1 + 耗时 + 幂等性） | P0-1 | `scripts/eval_phase0.py` | 在 311 个 in-scope 用例上输出分类指标与总体指标，幂等检查通过 | PR [#19](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/19) |
| **P0-3** | `✅ Done` | P0 | 基线入库 + 外包开源 SAST（Semgrep OSS `1.188.0`）+ CI 回归门禁 | P0-2 | `benchmarks/phase0/baseline.json`、`docs/BENCHMARK.md`、`.github/workflows/ci.yml`、`Makefile` | 基线：**P=0.4906 R=0.4298 F1=0.4581**（`777 CALLS` 边 / `400` 连通 sink）；CI 检出指标或连通率退化即失败 | PR [#19](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/19) + [#20](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/20) |
| **P0-4** | `✅ Done` | P0 | L1 坐标与身份统一（`{repo_id}/{rel_path}` + 绝对 URI 归一化 + 严格匹配） | P0-2 | `src/wallfacer/paths.py`、`collectors/code.py`、`collectors/code_ts.py`、`agentcore/code_tools.py`、`tests/test_paths_coordinates.py` | 跨仓库同名文件不串扰；绝对路径 SARIF URI 正常绑定 `CALLS` 边；Phase 0 指标零退化 | PR [#19](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/19) + [#20](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/20) |
| **P0-4b** | `✅ Done` | P0 | 解析失败可观测性（不再静默跳过无法解析的文件） | P0-4 | `collectors/code.py`、`scripts/eval_phase0.py` | `CodeCollector.unparsed_files` + 基线含 `unparsed_file_count`；CI 首次运行即靠此发现 3.10/3.11 盲区 | PR [#19](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/19) |
| **P0-4c** | `✅ Done` | P1 | 基线可比性判定：把「解释器读不了语料」与「代码真实退化」分开 | P0-4b | `scripts/eval_phase0.py`、`Makefile`、`tests/test_phase0_eval.py` | 逐个复检未解析文件的成因：解释器 `SyntaxError` → 报「本次运行与基线不可比」并以退出码 **3** 结束；采集器自身缺陷 → 仍是退出码 **1** 的真实回归（棘轮不被削弱）；`make phase0-eval` 在旧解释器上输出 `[phase0] SKIPPED`，CI 仍在 3.12 强制棘轮 | PR [#43](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/43) (`9c2fb6d`) |
| **P0-5** | `✅ Done` | P0 | L2 词表与规则：`VulnType` 枚举 + CWE 优先映射 + 规则集版本化 | P0-4 | `src/wallfacer/vulns.py`、`src/wallfacer/models.py`、`collectors/code.py`、`agentcore/code_tools.py`、`tests/test_vuln_vocabulary.py` | `vuln_type` 100% 落在受控词表内；`CWE-95` / `CWE-1336` 不再退化为 rule_id 字符串；真实 Semgrep 规则集上 `rce`⊂`source` 误判已消除 | PR [#19](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/19) |
| **P0-6** | `✅ Done` | P1 | L4 证据与写入语义：属性分层写入 + 节点级 evidence + FP 显式 `suppressed` + 快照指纹 | P0-5 | `graph/attributes.py`、`graph/__init__.py`、`graph/neo4j_store.py`、`agentcore/code_tools.py`、`workspace/manager.py`、`tests/test_graph_layered_attributes.py` | `source sync` 不再抹掉 Agent 复核结论；一个 sink 可同时展示多来源证据；被抑制的 sink 不再进入攻击链；快照指纹标记已消失的结论 | PR [#19](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/19) |
| **P0-7** | `📋 Planned` | P1 | L3 精确率与召回补齐：外部 SAST 规则集增强（`PATH_TRAVERSAL`）+ LLM 污点/缓解研判 | P0-6 | `dev/sast/`、`deduction/code_audit.py` | in-scope 精确率 ≥ 0.6（当前 0.4906）且补齐 `PATH_TRAVERSAL` 召回；FP 显式标记 `suppressed` | —（按路线 A 暂挂支线，保留 CI 棘轮） |
| **P0-8** | `✅ Done` | P1 | L5 LLM 块契约：入口多样化 + 空转不发请求 + 写回证据校验 + 读过的严格定义 | P0-6 | `deduction/code_audit.py`、`agentcore/code_tools.py`、`tests/test_code_audit_llm_contract.py` | 无 endpoint 的仓库不再空转烧 Token；写回必须带机器可验 `evidence_refs` | PR [#21](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/21)（`feat/phase0-llm-contract`）：入口扩到 `endpoint`/`sink`/`changed_file`/`high_risk_dir` 四类；无审计目标时 **0 次** LLM 请求（报告给出 `llm_skipped` + `skip_reason`）；`record_code_finding`/`review_ast_finding` 强制 `evidence_refs`（必须落在工作区内、指向真实在范围行、被 `read_code_context` 实际读过、且覆盖待写区间），校验通过后写入节点 `evidence_refs` 与 `code-audit-read` 节点证据；`search_code` 命中不再解锁写回。验收：278 单测全绿（新增 8 例契约单测）、覆盖率 89.93%、链路级 eval 20/20 零 delta、Phase 0 基线无回归（3.12）、`orders-benchmark` 3 链零回退；CI [run 47137303571](https://github.com/kentzjh-cmd/cyber-wallfacer/actions/runs/47137303571) 5 job 全绿 |
| **P0-9** | `📋 Planned` | P2 | L6 端到端验收：真实项目链质量指标 + CI 门禁收紧 | P0-7, P0-8 | `docs/BENCHMARK.md`、`.github/workflows/ci.yml` | 噪声链比例 / 闸门正确率 / 复现率入基线 | — |

---

### 4. 计划中任务（Sprint 3 & Sprint 4）

#### 4.0 代码全量 Review 批量加固（Issue `#32`）

> 覆盖基于 `main` @ `33cda84` 全量代码审查的 P0/P1/P2 问题，分 Batch 1–3 按作用域分支渐进合入 `main`。

| ID | 状态 | 优先级 | Batch | 任务 | 目标文件 | 验收标准 / 交付记录 |
| --- | --- | --- | --- | --- | --- | --- |
| **B1-1** | `✅ Done` | P0 | Batch 1 | 裁决工具强校验与黑板防降级保护 | `agentcore/{strategist_tools,graph_tools,tools}.py`、`deduction/collaboration.py` | PR [#33](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/33) (`8935cf7`)：LLM WAF 裁决强制 `SANDBOX_CONFIRMED`；`record_gate_verdict` 校验会话内 `replay_in_sandbox`；`apply_verified_gate` 禁降级 `SANDBOX_CONFIRMED` 与改写 `CLOSED` 链 |
| **B1-2** | `✅ Done` | P1 | Batch 1 | 引号键值/工具调用历史/沙箱产物全链路脱敏 | `agentcore/{__init__,harness}.py`、`deduction/collaboration.py`、`sandbox/{live,local}.py` | PR [#33](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/33) (`8935cf7`)：`RegexRedactor` 支持 JSON/YAML 引号键值与列表脱敏；`AgentHarness` 脱敏 `tool_calls`；`LiveHttpSandbox` URL/query/error/details 与 `LocalRuleSandbox` 产物全脱敏 |
| **B1-3** | `✅ Done` | P1 | Batch 1 | 符号链接 `.env*` 逃逸与外部单文件父目录越权封堵 | `agentcore/code_tools.py`、`graph/config_recon.py` | PR [#33](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/33) (`8935cf7`)：`iter_confined_files` 在 `resolve()` 后复检 `_is_secret_env_file`；`resolve_workspace_config_roots` 仅放行外部单文件本身而非 `.parent` |
| **B1-4** | `✅ Done` | P1 | Batch 1 | 禁用沙箱重定向跟随、绕过环境代理与屏蔽元数据地址 | `src/wallfacer/sandbox/live.py` | PR [#33](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/33) (`8935cf7`)：`_NoRedirectHandler` 原样返回 `3xx` 保留 `Location`（修复 `302` 拦截与 `OPEN_REDIRECT`）；`ProxyHandler({})`；`validate_target_url` 无条件拒绝 `169.254.0.0/16`、`fe80::/10`、`fd00:ec2::254`、`0.0.0.0` |
| **B1-5** | `✅ Done` | P1 | Batch 1 | 破坏性载荷护栏补齐 `entry_point`、`+` 与 `/*...*/` 绕过 | `src/wallfacer/sandbox/live.py` | PR [#33](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/33) (`8935cf7`)：`is_destructive_payload` 使用 `unquote_plus` 并剥离 `/*...*/`；`_check_overrides_destructive` 覆盖 `entry_point`；最终 `LiveProbe` 执行前复验 |
| **B1-6** | `✅ Done` | P1 | Batch 1 | 修复空/非法 `sink` 假 `BLOCKED`/假闭环并对齐闭包证据 | `src/wallfacer/sandbox/live.py` | PR [#33](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/33) (`8935cf7`)：追踪 `sink_evaluated`；WAF 放行且无有效 sink 时返回 `INCONCLUSIVE`/`probe_executed=False`/`closed=False`；禁覆盖静态探针 `sink`；`replay_result.evidences` 含闭包证据 |
| **B2-1** | `✅ Done` | P1 | Batch 2 | 推演侧挂 WAF 与基线白名单、抽离共享策略模块 | `deduction/{policies,engine,context_compiler,code_audit}.py` | PR [#34](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/34) (`f213264`)：抽出 `deduction/policies.py` 共享 WAF/EDR/基线语义；P3 读取 `PROTECTED_BY` 侧挂 WAF 并按 `min_confidence` 过滤；P2 基线改用通过白名单 |
| **B2-2** | `✅ Done` | P1 | Batch 2 | 协作异步竞态/乱序保护与 LLM 网络异常处理 | `deduction/{collaboration,code_audit}.py`、`agentcore/{__init__,llm}.py` | PR [#34](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/34) (`f213264`)：`active_reaction_tasks` 绑定 `task_id`；`BLOCKED`/`INCONCLUSIVE` 不覆盖 `SANDBOX_CONFIRMED BYPASSED`；`OpenAICompatibleClient` 限长/重试/脱敏包装 `LLMClientError`；coordinator `try/finally` 清理 futures |
| **B2-3** | `✅ Done` | P1 | Batch 2 | `attr_owners` 初始化、Neo4j 跨租户与先点后边落库 | `graph/{attributes,__init__,neo4j_store}.py`、`workspace/manager.py` | PR [#34](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/34) (`f213264`)：`SecurityGraph` 首次写入初始化 `attr_owners` 且 `MANUAL` 可覆盖 `AGENT`；Neo4j `_scoped_id` 编码防 `:` 碰撞并包 `execute_write` 事务；`sync_sources` 两阶段先点后边落库 |
| **B2-4** | `✅ Done` | P1 | Batch 2 | Wazuh 保守组聚合与 `network_scope` 隔离保护 | `collectors/{live/wazuh,edr}.py`、`graph/{aligner,llm_aligner}.py` | PR [#34](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/34) (`f213264`)：Wazuh 混合组拆分子策略防非阻断节点继承 `block` 并校验 `ENFORCING_AR_COMMANDS`；`EdrCollector` 保留单机 `policy_mode`；`DeploymentBinding` 与 `LLMEntityAligner` 强校 `network_scope` 并保护权威边 |
| **B2-5** | `✅ Done` | P1 | Batch 2 | Phase 0 评测默认基线与幂等性回归校验 | `scripts/eval_phase0.py` | PR [#34](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/34) (`f213264`)：`--fail-on-regression` 默认加载 `DEFAULT_BASELINE`；`compare_to_baseline` 校验 `idempotent` 回归 |
| **B3-1** | `✅ Done` | P0 | Batch 3 | `lab/` Shell/Heredoc/YAML/Git/Curl/SSH 注入与隔离加固 | `src/wallfacer/lab/{errors,render,builder,template,target,waf}.py` | 参数/标签/CIDR/私有 IP 严格校验、base64/`--` 分隔防注入、gateway/只读卷白名单、`.env` `0600` 原子写入、`provision_waf` 域约束与 `PUT` 字段保留、`status`/`ssh_command` 修复 (`fix/review-batch3-lab-web-cli-parsers`) |
| **B3-2** | `✅ Done` | P1 | Batch 3 | Web Workbench、`runs.py` 与 `collectors/live/` 客户端加固 | `web/{__init__,server}.py`、`workspace/runs.py`、`collectors/live/{safeline,wazuh}.py`、`graph/neo4j_store.py` | 工作区/源/`run_id` 路径边界、请求体上限/`Content-Type`/Host 校验/线程池/淘汰/响应脱敏；live 客户端禁重定向、scheme/只读动词白名单、`repr=False` (`fix/review-batch3-lab-web-cli-parsers`) |
| **B3-3** | `✅ Done` | P2 | Batch 3 | `sandbox`/`closure`/`service`/`paths`/`agentcore` P2 缺陷收口 | `sandbox/`、`closure/`、`service/pipeline.py`、`paths.py`、`models.py`、`vulns.py`、`agentcore/`、`deduction/`、`graph/config_recon.py` | `verify_gate` 保留已确认裁决、`path`/`json+unicode` 合成、`close_chain` 强校实测闭环、`paths.py` URI/斜杠归一化、`ReviewAstFindingTool` 验证先于落库、`target_files` 作用域过滤、`total_tokens`/Pre-flight/`ConfigReconAgent` 累计预算与跳过陈旧节点 (`fix/review-batch3-lab-web-cli-parsers`) |
| **B3-4** | `✅ Done` | P2 | Batch 3 | `collectors/` 解析器边界与 `cli/` 命令/SARIF 收口 | `workspace/manager.py`、`graph/aligner.py`、`collectors/`、`_yaml_fallback.py`、`cli/{app,sarif,commands/*}.py`、`scripts/` | 嵌套密钥检测/`source_id` 粒度 stale、`private_ips` 与路径 `/` 边界对齐、多装饰器路由/`dependencies`/`Annotated` 鉴权/`code_ts` 括号扫描/`waf` 转义与 `is_enabled`、Terraform 递归子模块与 IPv6、Nginx 跨文件 upstream、`_yaml_fallback` 与 `sarif.py` 全量脱敏 (`fix/review-batch3-lab-web-cli-parsers`) |

#### 4.1 Sprint 3 / M3（Issue `#10`）— 两段式交付（M3-A 主线对齐 → M3-B 仿真沙箱）

##### 4.1a M3-A：静态审计与运行时上下文精确对齐（`v0.4.0-rc1`，优先交付）

| ID | 状态 | 优先级 | 任务 | 依赖 | 目标文件 | 验收标准 |
| --- | --- | --- | --- | --- | --- | --- |
| **S3-1** | `✅ Done` | P0 | 修复协作阶段配置根断层 | S2-5 | `src/wallfacer/service/pipeline.py` (`resolve_workspace_collaboration_roots`) | `collaborate()` 传入 `resolve_workspace_code_roots(ws) + resolve_workspace_config_roots(ws)`（PR [#28](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/28) / `822e826`） |
| **S3-2** | `✅ Done` | P0 | 实现确定性 `VerificationContextCompiler` | S3-1 | `src/wallfacer/models.py`、`src/wallfacer/deduction/context_compiler.py` | 零 LLM Token 沿 `AttackChain` 编译入口契约（rewrite/Method/参数位/鉴权）、防线画像（WAF/EDR 模式与规则特征）与 Sink 判据（PR [#28](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/28) / `822e826`） |
| **S3-3** | `✅ Done` | P0 | `ThreatStrategistAgent` 首轮约束注入 | S3-2 | `src/wallfacer/deduction/collaboration.py`、`agentcore/strategist_tools.py` | `plan_initial()` / `react_to_observations()` / `expand_chain_anchor` 自动注入脱敏后的编译态 `VerificationContext`（PR [#29](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/29) / `3d50692`） |
| **S3-4** | `✅ Done` | P0 | `dispatch_verification_task` Pre-flight 约束校验 | S3-2 | `src/wallfacer/agentcore/strategist_tools.py`、`deduction/collaboration.py` | 入队前确定性拦截偏离路由表 / 非法 Method / 重复撞击已知阻断规则的请求并返回结构化原因；记录 `preflight_rejections` 遥测而不计入发包或消耗轮次（PR [#29](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/29) / `3d50692`） |
| **S3-5** | `✅ Done` | P1 | `LiveHttpSandbox` 参数化受控探针合成 + Live 只读契约单测 | S3-2 | `src/wallfacer/sandbox/{live,factory,__init__}.py`、`tests/test_live_{probe_synthesis,collectors_contract}.py` | 严守 loopback/RFC1918 与无破坏性 canary，支持从 `VerificationContext` 合成探针；补 `collectors/live/{safeline,wazuh}.py` 只读契约单测（`feat/m3a-live-probe-synthesis`） |
| **S3-6** | `✅ Done` | P0 | 多模型评测对比与基线刷新 | S3-3..S3-5 | `docs/BENCHMARK.md`、`benchmarks/eval/`、`scripts/run_eval.py` | 已在 `glm-5.3-flash`（18/20 PASS、Recall 1.0、FPR 0.0、~3,820 tok/turn）与 `deepseek-v4.1-flash`（13/20 PASS、FPR 0.0、~5,562 tok/turn）完成实测对比并入档 `docs/BENCHMARK.md` §2.1 |

##### 4.1b M3-B：运行时仿真沙箱（`v0.4.0`，M3-A 收口后接续交付）

| ID | 状态 | 优先级 | 任务 | 依赖 | 目标文件 | 验收标准 |
| --- | --- | --- | --- | --- | --- | --- |
| **SB-1** | `📋 Planned` | P1 | 运行时仿真沙箱拓扑硬化 | 无 | `src/wallfacer/sandbox/local.py`、`templates/` | 真 Mock IMDS（169.254 路径 + canary credential）、coraza audit log 挂载、healthcheck、镜像 pin、资源限制与只读挂载 |
| **SB-2** | `📋 Planned` | P1 | `MockEdrControlPlane` 纯 stdlib EDR 控制平面 + agent 桩 | SB-1 | 新增 `src/wallfacer/sandbox/edr_plane.py` | agent 注册/心跳/策略分发（`block`/`detect_only`）/告警查询 API；与 `EdrCollector` 同一只读快照契约；零第三方依赖 |
| **SB-3** | `📋 Planned` | P1 | 沙箱内快照生产者（配置 + 漏洞基线） | SB-1 | `sandbox/` provisioning 脚本 | provisioning 产出 `runtime-config.json` + trivy 产出 `baseline.json` → 原样喂现有 `collectors/{nginx,baseline}.py` 离线管道进图谱；零新判定代码 |
| **SB-4** | `📋 Planned` | P1 | EDR 静默实测（`EDR_EVASION` 沙箱实证） | SB-2 | `src/wallfacer/sandbox/{__init__,local,live}.py`、`deduction/engine.py` | `SUPPORTED_STAGES` 扩展 `EDR_EVASION` + `observe_edr(chain, window)`；sink 触发 + 无告警 → `edr_silent_observed` 证据；detect_only 告警 → 「可见不可阻断」证据 |
| **SB-5** | `📋 Planned` | P2 | factory `kind: compose` 执行器 + 优雅降级 | SB-1..SB-4 | `src/wallfacer/sandbox/factory.py`、`benchmarks/` | `up → health → replay → down` 生命周期（subprocess 显式参数）；docker 不可用时降级 L0 并记 `sandbox_backend=downgraded`，结论 `INCONCLUSIVE`；eval L1 冒烟无 docker skip |
| **SB-6** | `📋 Planned` | P3 | `wazuh-manager` 单容器验收档 | SB-2 | `templates/`、`docs/` | manual-only optional profile；仅 55000/1514/1515；`EdrCollector` 快照契约与 Mock 档一致，factory 开关切换（延后） |

> DB 取舍：沙箱目标容器内合并 SQLite（与 `orders-benchmark` 语义一致、零额外容器），不设独立 db service。原 SB 计划详见 [ITERATION_PLAN.md §4.2](./ITERATION_PLAN.md)（已被 SANDBOX_PLAN 收敛替代）。

##### 4.1b M3-B：运行时仿真沙箱（`v0.4.0`）——按 [docs/SANDBOX_PLAN.md](./SANDBOX_PLAN.md) 执行

> **执行口径（2026-12-04）**：原 `SB-1`..`SB-6` 已被 [docs/SANDBOX_PLAN.md](./SANDBOX_PLAN.md) **收敛替代**（分层 + 轻量预算 + 真实实验对接），下表为其逐项映射，实际执行以 `S0`..`S5` 为准。

| 原任务 | 新任务 | 处置 |
| --- | --- | --- |
| `SB-1` 拓扑硬化 | `S2-1` / `S2-5` | 收敛：新增 canary 语义、pin digest、healthcheck、资源限制、WAF 判据可插拔 |
| `SB-2` `MockEdrControlPlane` | `S4-1` / `S4-2` / `S4-4` | 保留：纯 stdlib 零依赖，补 Mock↔Wazuh 字段级同构 |
| `SB-3` 快照生产者 | `S3-1` / `S3-2` / `S3-3` | 保留：trivy 移出 CI，改预计算 fixture |
| `SB-4` EDR 静默实测 | `S4-3` | 保留：`EDR_EVASION` + `observe_edr` 窗口取证 |
| `SB-5` `kind: compose` 执行器 + 降级 | `S2-2` / `S2-3` / `S2-4` | 保留：生命周期执行器 + 优雅降级（结论 `INCONCLUSIVE`） |
| `SB-6` wazuh 单容器验收档 | —— | 继续 **P3 延后**（L3 `lab` 手动档） |
| （新增） | `S0-*` / `S1-*` / `S5-3` / `S5-4` | 层级标签与结论强度、L1 契约靶标、实弹验收清单 |

##### 4.1c 沙箱任务明细（`S0`..`S5`，共 28 项 ≈ 12.5 人日）

| ID | 状态 | 优先级 | 任务 | 依赖 | 目标文件 | 验收标准 |
| --- | --- | --- | --- | --- | --- | --- |
| **S0-1** | ✅ Done | P0 | 沙箱层级标签 `SandboxTier`（`rule`/`twin`/`compose`/`lab`）写入证据与遥测 | — | `models.py`、`sandbox/{local,live}.py`、`cli/sarif.py` | 现有 20 用例 eval **零 delta**；产出可判读层级 |
| **S0-2** | ✅ Done | P1 | `sandbox_backend` 遥测落盘（`rule`/`live`/`downgraded`） | S0-1 | `sandbox/factory.py`、`deduction/collaboration.py`、`cli/render.py`、`workspace/runs.py`、`cli/commands/run.py` | `--save-run` JSON 含该字段 |
| **S0-3** | ✅ Done | P1 | 结论强度护栏（**先标签后收紧**） | S0-1 | `sandbox/local.py`、`docs/BENCHMARK.md` | 收紧前 eval 零退化；收紧在 `S5-3` 执行并刷新基线 |
| **S0-4** | ✅ Done | P1 | 沙箱契约文档化（分层 + 覆盖矩阵 + 结论强度） | S0-1 | `docs/ARCHITECTURE.md` §6.0 | 文档与代码标签一致 |
| **S1-1** | ✅ Done | P0 | 声明式 target 契约 schema（routes/method/参数载体/鉴权/sink/改写），纯 stdlib | S0-1 | `src/wallfacer/sandbox/twin/contract.py` | 错误定位到字段路径；非法契约拒绝启动 |
| **S1-2** | ✅ Done | P0 | 进程内 loopback twin server（复用 `run_eval.py` 靶桩范式） | S1-1 | `src/wallfacer/sandbox/twin/server.py` | 单进程、随机端口、仅 `127.0.0.1`、确定性应答与鉴权校验 |
| **S1-3** | ✅ Done | P0 | WAF 垫片（规则快照驱动，证据源强制 `twin-*`） | S1-1 | `src/wallfacer/sandbox/twin/waf_shim.py` | 规则快照变更即改变判定；**不得**产出 `SANDBOX_CONFIRMED` |
| **S1-4** | ✅ Done | P0 | `TwinSandbox` 实现 `VerificationSandbox` 协议 | S1-2, S1-3 | `src/wallfacer/sandbox/twin/sandbox.py`、`src/wallfacer/sandbox/factory.py` | 与 L0/L2 同契约；未声明阶段 `INCONCLUSIVE` |
| **S1-5** | ✅ Done | P1 | eval 接入 twin 用例族（探针合成 / WAF 规则拦截 / 鉴权端点） | S1-4 | `benchmarks/eval/twin_cases.json`、`scripts/run_eval.py` | `wallfacer-twin-eval-v1` 3/3 PASS + `wallfacer-core-eval-v1` 20/20 零退化 |
| **S1-6** | ✅ Done | P1 | twin 单测（契约 / 应答 / 垫片 / 标签 / 越权拒绝 / 鉴权） | S1-4 | `tests/test_sandbox_twin.py` | L1 分支全覆盖 |
| **S1-7** | ✅ Done | P0 | **探针契约唯一化**：复用 `LiveProbeProfile`，不另立 schema | S1-2 | `src/wallfacer/sandbox/twin/*`、`src/wallfacer/sandbox/live.py` | 实弹 profile `examples/juice-shop-lab/probes/juice-shop.probes.json` 原样驱动 twin |
| **S2-1** | 📋 Planned | P1 | compose 生成器硬化（pin digest / healthcheck / 资源限制 / 只读挂载 / 真 169.254 canary + 凭证） | S0-1 | `sandbox/local.py` | 渲染单测：禁 `latest`、禁外网、canary 响应含凭证 |
| **S2-2** | 📋 Planned | P1 | factory 新增 `kind: compose`（`up→health→replay→down`，显式参数列表） | S2-1 | `sandbox/factory.py`、新增 `sandbox/compose.py` | 失败/超时后无残留容器与网络 |
| **S2-3** | 📋 Planned | P0 | 优雅降级：docker 缺失/超时 → 降级 L0 且结论 `INCONCLUSIVE` | S2-2 | `sandbox/factory.py` | 负向单测：不得产出假 `BLOCKED`/`TRIGGERED` |
| **S2-4** | 📋 Planned | P2 | `wallfacer sandbox up/down/status` 薄 CLI | S2-2 | `cli/commands/` | 端口仅 `127.0.0.1`；`status` 输出健康与层级 |
| **S2-5** | ✅ Done | P0 | **WAF 后端可插拔**：判据全由 profile 声明，`matched_rule_ids` 归一（CRS ↔ SafeLine） | S1-7 | `sandbox/live.py`、`tests/test_waf_criteria_pluggable.py` | `WafBackendCriteria` / `WAF_BACKEND_PRESETS` / `normalize_matched_rule_ids` / `with_waf_criteria` 已落地；单测验证同一 profile 在 CRS ↔ SafeLine 判据下结论与规则 ID 归一可切换且**无需起 SafeLine** |
| **S3-1** | 📋 Planned | P1 | provisioning 产出 `runtime-config.json`（真实路由/改写/Method/鉴权/env） | S2-1 | `sandbox/` provisioning | **零新判定代码**，原样喂 `collectors/nginx.py` 离线管道 |
| **S3-2** | 📋 Planned | P1 | 基线快照：CI 用预计算 fixture，手动档可选 trivy（不进 CI） | S2-1 | `sandbox/`、`templates/` | `collectors/baseline.py` 无改动消费 |
| **S3-3** | 📋 Planned | P1 | 配置漂移门消费沙箱实测快照 | S3-1 | `deduction/engine.py` | 漂移用例可复现；缺快照保持原降级路径 |
| **S4-1** | ✅ Done | P1 | `MockEdrControlPlane`（注册/心跳/策略/告警查询，零依赖） | S0-1 | `src/wallfacer/sandbox/edr_plane.py` | 与 `EdrCollector` 同一只读快照契约；策略即时生效 |
| **S4-2** | ✅ Done | P1 | 目标侧 agent 桩 + 只读 `WazuhIndexerClient` 告警窗口查询 | S4-1 | `src/wallfacer/sandbox/edr_plane.py`、`src/wallfacer/collectors/live/wazuh.py` | 心跳/策略/告警三面单测 + `wazuh-alerts-*` 只读查询与失败降级 |
| **S4-3** | ✅ Done | P0 | `EDR_EVASION` 实测：`observe_edr(chain, window)` + `edr_silent_observed` 证据 | S4-1, S4-2 | `src/wallfacer/sandbox/{__init__,factory,live}.py` | 可落盘证据；保留静态快照降级路径；无证据禁写结论 |
| **S4-4** | ✅ Done | P0 | **Mock ↔ Wazuh 字段级对齐**（复用 `WAZUH_RULE_TACTICS`） | S4-1 | `src/wallfacer/sandbox/edr_plane.py`、`tests/test_edr_dynamic_verification.py` | 以 `examples/juice-shop-lab/sources/edr/wazuh/wazuh-edr.json` 为夹具产出同构节点（字段级 + 边级单测通过） |
| **S5-1** | 📋 Planned | P1 | L2 闭环：虚拟补丁只读挂载到**沙箱自身** WAF 容器后重放 | S2-2 | `sandbox/compose.py`、`closure/planner.py` | L2 产出可落盘 `ProofOfClosureResult` |
| **S5-2** | 📋 Planned | P2 | eval 增加 L2 冒烟用例（无 docker 时 **skip 不红**） | S5-1 | `benchmarks/eval/` | CI 在无 docker runner 上保持绿 |
| **S5-3** | ✅ Done | P0 | 结论强度收紧（非 `compose`/`live` 禁 `SANDBOX_CONFIRMED`）+ 基线刷新 | S0-3 | `models.py`、`sandbox/local.py`、`deduction/collaboration.py`、`agentcore/strategist_tools.py`、`benchmarks/eval/baseline.json`、`docs/BENCHMARK.md` | `SandboxTier.confirms_empirically` 统一门禁：L0/L1 严禁产出 `SANDBOX_CONFIRMED`；eval 自动校验且基线已刷新；迁移说明入 CHANGELOG |
| **S5-4** | ✅ Done | P1 | **实弹验收清单固化** + 真实 EDR 外部依赖登记 | S1-7, S4-4 | `docs/LAB_ENV_REPRODUCTION.md` §7 | 清单可逐条勾验；轻量层用例与实弹同构；**Wazuh 外部依赖已解除**（agent 预装进目标镜像 + 具名卷持久化密钥 + entrypoint 自动注册，见 `docs/LAB_ENV_REPRODUCTION.md` §6） |

> 沙箱轻量预算（硬约束）：**0 新增第三方依赖**；CI 必跑层级 = `rule` + `twin`；L2 **≤3 容器 / ≤512MB / ≤90s**；镜像全 pin digest；**不新增靶场模板**；探针契约**唯一**（`LiveProbeProfile`）。完整拆解与真实实验对接（R1–R8 / G1–G6）见 [docs/SANDBOX_PLAN.md](./SANDBOX_PLAN.md)。


#### 4.2 Sprint 4 / M4（Issue `#11`）— 轻量化 Agent 入口暴露（`v0.4.0`）

| ID | 状态 | 优先级 | 任务 | 依赖 | 目标文件 | 验收标准 |
| --- | --- | --- | --- | --- | --- | --- |
| **S4-1** | `✅ Done` | P1 | `wallfacer gaps --json` | S3-6 | `src/wallfacer/cli/commands/agent.py`、`src/wallfacer/service/gaps.py` | 输出稳定版本化结构清单（`wallfacer.gaps.v1`），动作与 `wallfacer_*` 工具一一对应 |
| **S4-2** | `✅ Done` | P1 | manifest 轻量 Schema 校验 + `wallfacer discover --dry-run` | S4-1 | `src/wallfacer/workspace/schema.py`、`src/wallfacer/cli/commands/agent.py` | pure stdlib 校验 `wallfacer.yaml` 与明文凭据；`discover` 默认只预览不写盘（需 `--write`） |
| **S4-3** | `✅ Done` | P0 | 零依赖 `wallfacer mcp`（stdio MCP Server）+ 越权负向测试 | S4-1 | `src/wallfacer/cli/mcp_server.py`、`tests/test_m4_agent_surface.py` | 暴露安全工具并强制复用 `enforce_verdict_evidence`，含无证据写 `CLOSED` 与路径越权被拦截负向单测 |
| **S4-4** | `✅ Done` | P1 | `skills/wallfacer/SKILL.md` + 本仓 CI SARIF 接入 | S4-3 | `skills/wallfacer/SKILL.md` | 外部 Agent 端到端蓝队剧本就绪，支持 `wallfacer run --format sarif` 与 `wallfacer mcp` |

#### 4.3 M5 真实生产项目靶场闭环（SearXNG 靶场）

> 目标：把**真实上游开源项目**接成验证靶标，确认白盒闭环（SAST → 五层图谱 → 演绎 → 实弹验证 → 补救方案）在生产级代码上成立，并借此发现平台的**通用**缺陷（不为靶场特例过拟合）。  
> **不新增靶场模板**（遵守 §6「靶场模板不新增」冻结边界）：走「项目自带 `environment.yaml` + 既有模板 overrides」。  
> 分支：`feat/searxng-lab-blue-team-loop` → 已通过 PR [#43](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/43) 合入 `main`（`9c2fb6d`）；实测数据归档于 [docs/SEARXNG_LAB_REPORT.md](./SEARXNG_LAB_REPORT.md)。

| ID | 状态 | 优先级 | 任务 | 目标文件 | 验收标准 / 交付记录 |
| --- | --- | --- | --- | --- | --- |
| **M5-1** | `✅ Done` | P0 | SearXNG 靶场落地（五层来源 + 独立 CRS 入口 + 运行态 Trivy 基线） | `examples/searxng-lab/` | 真实上游项目 commit `4101794`；SAST **182 findings** → **152 链** → **20 条带 source-to-sink 路径**；五层全部 synced（2 557 节点 / 2 931 边） |
| **M5-2** | `✅ Done` | P0 | 实弹 SSRF 验证（`/image` 图片代理，CWE-918） | `examples/searxng-lab/probes/searxng-crs.probes.json` | 服务端抓取**仅内网可解析**的 TLS canary（宿主直连 `000`）→ 证明是服务端代请求；CRS 入口 `200` → `initial_access` / `waf_bypass` 双 **bypassed**；对照：不签名 `400`、`http://` 明文地址 `400` |
| **M5-3** | `✅ Done` | P0 | 通用能力：目标运行时 secret 注入 + 探针 secret 插值 | `src/wallfacer/lab/{template,target,render}.py`、`src/wallfacer/sandbox/{live,factory}.py` | `runtime.secret_env` → `0600` env 文件 → `docker run --env-file`（secret 不进 argv/日志）；探针 `${VAR}` 未解析即硬错误，解析值在证据中脱敏；`tests/test_secret_injection.py` 10 例 |
| **M5-4** | `✅ Done` | P0 | 通用能力：闭环资格 + 报告可读性 | `src/wallfacer/service/pipeline.py`、`src/wallfacer/cli/render.py` | `sandbox_confirmed` 链即使整体 `MITIGATED` 也产出补救方案；爆炸半径封顶；无路由可达的链标记 `candidate: no route reaches the sink` 并新增 `Chains With A Source-to-Sink Path`；**引擎链条语义不变**，Phase-0 基线不受影响 |
| **M5-5** | `✅ Done` | P1 | 通用 SAST 规则 + 共享脚本提升 | `dev/sast/lab.rules.yaml`、`dev/sast/run-semgrep.sh`、`scripts/make-trivy-fixture.py` | 4 条引擎无关规则（CWE-918 taint / CWE-89 / CWE-78 / CWE-79）+ `SEMGREP_EXTRA_CONFIGS`；Trivy 夹具脚本提升到仓库根供两个靶场共用 |
| **M5-6** | `✅ Done` | P0 | Phase-0 基线可比性判定（解释器缺口 ≠ 回归） | `scripts/eval_phase0.py`、`Makefile` | 逐个复检未解析文件成因：解释器 `SyntaxError` → 退出码 **3** + 明确提示；采集器缺陷 → 仍是退出码 **1** 的真实回归；`make phase0-eval` 输出 `[phase0] SKIPPED` |
| **M5-7** | `✅ Done` | P1 | 验证报告归档（实弹证据 + 对照矩阵 + 门禁回归数据，PR [#44](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/44)） | `docs/SEARXNG_LAB_REPORT.md` | 五层采集（2 557 节点 / 2 931 边 / **528 跨层边**）、152 链（20 条带路径）、SSRF 实弹回放三段证据 + **5 组对照**（WAF `200` / 不签名 `400` / 明文 `http` `400` / 宿主直连 canary `000`）、5 条排序补救方案、门禁回归（467 单测 / 88.88% 覆盖 / eval 20-20 / Phase-0 3.12 `no regression`）全量入档 |

#### 4.4 M6 运行时 EDR 证据闭环（快照 ≠ 运行时）

> 目标：M5 的实弹闭环暴露出 `edr_evasion` 门控只有**姿态快照**证据（`policy_mode=block`），无法回答「这次活动到底有没有被 EDR 看见」。M6 把运行时告警观测接进闭环，并修正告警归属。

| ID | 状态 | 优先级 | 任务 | 目标文件 | 验收标准 / 交付记录 |
| --- | --- | --- | --- | --- | --- |
| **M6-1** | `✅ Done` | P0 | 运行时 EDR 观测接线（**通用**） | `src/wallfacer/sandbox/factory.py` | 告警存储地址由 **EDR 层来源**声明（`sources[].options.indexer_url` / `indexer_username`），`verification.options.edr_indexer_url` 仍可覆盖；凭证只认环境变量名（`WAZUH_INDEXER_USER` / `WAZUH_INDEXER_PASSWORD`，可用 `edr_indexer_password_env` 改名），**manifest 内不出现明文** |
| **M6-2** | `✅ Done` | P0 | 告警归属精确化（**通用**） | `src/wallfacer/sandbox/live.py` | 告警查询按图谱关系 `DEPLOYED_ON → MONITORED_BY` 解析**监控该链条靶机工作负载**的 EDR 智能体；无该关系时才回退爆炸半径扫描。实测同一告警库内存在 5 个智能体（`000/001/002/004/005`），旧逻辑会张冠李戴 |
| **M6-3** | `✅ Done` | P0 | SearXNG 实测复核 + 文档同步 | `examples/searxng-lab/`、`docs/SEARXNG_LAB_REPORT.md` §4.4 | 探针窗口内 `wazuh-agent-005` **0 条告警** → `edr_silent_observed` → `gate-p1-edr` 由 blocked 翻转为 **bypassed**（`sandbox_confirmed`）；链条 `broken_stage` 由 `edr_evasion` 前移到 `perimeter_exposure`；补救方案由 5 条增至 **6 条**（新增 `edr_policy_harden`）；单测 `tests/test_edr_runtime_attribution.py` 4 例，`make check` 全绿（471 单测 / 88.94%） |
#### 4.5 M7 自动化补救闭环（面向外部 Coding Agent）

> 目标：让外部 Coding Agent（Claude Code / Cursor / Codex）能够独立完成整套**修复并验证**闭环 —— 读取缺口、取结构化补救简报、
> 修补代码、重放攻击 PoC **与**良性对照回归检查，并输出可直接贴进 PR 的证明块。

| ID | 状态 | 优先级 | 任务 | 目标文件 | 验收标准 / 交付记录 |
| --- | --- | --- | --- | --- | --- |
| **M7-1** | `✅ Done` | P0 | 结构化补救简报 | `src/wallfacer/closure/brief.py` | `RemediationBrief` + `build_remediation_brief` 返回脱敏源码片段、排序后的修复选项、攻击探针，以及必须继续可用的**良性对照探针** |
| **M7-2** | `✅ Done` | P0 | MCP 暴露补救简报 | `src/wallfacer/cli/mcp_server.py` | 工具 `wallfacer_get_remediation_brief` 以稳定的入参 schema 注册，并复用既有的脱敏与证据护栏 |
| **M7-3** | `✅ Done` | P0 | 良性对照闭环回归护栏 | `src/wallfacer/models.py`、`src/wallfacer/sandbox/live.py`、`src/wallfacer/sandbox/twin/sandbox.py` | 过宽的修复（破坏正常请求）**无法**把链条置为 `CLOSED`；该护栏在 live 沙箱与 L1 twin 沙箱中同时生效 |
| **M7-4** | `✅ Done` | P1 | PR 证明块 + Agent 手册 | `src/wallfacer/cli/mcp_server.py`、`skills/wallfacer/SKILL.md` | `wallfacer_close_chain` 输出结构化 `pr_proof_block`，Agent 手册完整记录该闭环 |

#### 4.6 M8 多语言静态提取器

> 目标：把白盒覆盖面从 Python 与 TypeScript/Express 扩展到真实多技术栈靶标，同时保持**零第三方依赖**这一硬约束。

| ID | 状态 | 优先级 | 任务 | 目标文件 | 验收标准 / 交付记录 |
| --- | --- | --- | --- | --- | --- |
| **M8-1** | `✅ Done` | P0 | 共享提取器协议 | `src/wallfacer/collectors/code_extractors.py` | `CodeStructureExtractor` 协议与共享辅助函数让各语言接入同一套 Python / SARIF 流水线 |
| **M8-2** | `✅ Done` | P0 | Go 提取器 | `src/wallfacer/collectors/code_go.py` | 支持 `net/http`、Gin、Echo、Chi 路由组，内联与组级认证中间件（`Use`、`Group`、`With`）、参数载体，以及到 SARIF sink 的 1 跳 `CALLS` 边 |
| **M8-3** | `✅ Done` | P0 | Java Spring 提取器 | `src/wallfacer/collectors/code_java.py` | 支持 `@RestController`/`@Controller`、`@RequestMapping`/`@GetMapping`/`@PostMapping` 等注解族、`@PreAuthorize`/`@Secured`/`@RolesAllowed`、`@RequestParam`/`@PathVariable`/`@RequestBody`/`@RequestHeader` 参数载体，以及 1 跳 service `CALLS` 边 |
| **M8-4** | `✅ Done` | P1 | 接线 + 测试套件 | `src/wallfacer/collectors/code.py`、`tests/test_code_go.py`、`tests/test_code_java.py` | Go 与 Java 与 Python、TypeScript 在同一采集器中一并采集，并各自配有单元测试套件 |

#### 4.7 M10 Coding Agent 接入、访问控制审计与 CVE 验证

> 目标：让外部 Coding Agent 零配置完成工作区接入，把审计从注入类 Sink 扩展到访问控制缺陷，并以同样的证据纪律把攻击链锚定到系统/组件 CVE（先静态可达性，再在已声明沙箱容器内做非破坏性运行时验证）。

| ID | 状态 | 优先级 | 任务 | 目标文件 | 验收标准 / 交付记录 |
| --- | --- | --- | --- | --- | --- |
| **M10-1** | `✅ Done` | P0 | MCP 引导式接入 + 可选层 | `src/wallfacer/service/onboarding.py`, `src/wallfacer/cli/mcp_server.py`, `src/wallfacer/workspace/schema.py`, `skills/wallfacer/SKILL.md` | `wallfacer_init_workspace` / `wallfacer_configure_source` / `wallfacer_check_readiness`（无密钥的 `.env.local.example`、仅检查凭据是否存在而不回显取值）；`disabled_layers` 消除虚假的 `missing_layer` 缺口，同时 `code` 仍为必选层；PR [#68](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/68) |
| **M10-2** | `✅ Done` | P0 | 多角色 IDOR/BOLA 与鉴权绕过审计 | `src/wallfacer/models.py`, `src/wallfacer/vulns.py`, `src/wallfacer/deduction/code_audit.py`, `src/wallfacer/sandbox/live.py`, `src/wallfacer/closure/planner.py` | `VulnType.IDOR` / `VulnType.AUTH_BYPASS`；`baseline_auth_profile` 差分探针（`live-target-probe:role-diff`，基线角色失败时拒绝产生误报）；优先输出代码级归属/鉴权补丁，这两类不再生成 WAF 虚拟补丁；PR [#69](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/69) |
| **M10-3** | `✅ Done` | P0 | 系统/组件 CVE 可达性与升级闭环 | `src/wallfacer/collectors/baseline.py`, `src/wallfacer/deduction/cve_verifier.py`, `src/wallfacer/deduction/engine.py`, `src/wallfacer/closure/planner.py` | 保留 Trivy `InstalledVersion`/`FixedVersion`；产出 `reachable_in_code` 与 `unused_in_code`、`runtime_precondition_met` 与 `mitigated_by_runtime` 结论；可选开关 `include_cves`；输出带具体目标版本的 `dependency_upgrade` / `package_upgrade` 修复项；PR [#70](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/70) |
| **M10-4** | `✅ Done` | P0 | P1–P3 CVE 动态运行时验证 | `src/wallfacer/sandbox/runtime_cve.py`, `src/wallfacer/sandbox/factory.py`, `src/wallfacer/agentcore/tools.py`, `src/wallfacer/cli/mcp_server.py` | `CveRuntimeVerifier` + `DockerExecRunner` 执行严格非破坏性检查（惰性 canary + EDR 告警窗口、`Uid`/`CapEff`/`NoNewPrivs`、在线包版本对比 `fixed_version`），并把攻击链升级为 `SANDBOX_CONFIRMED`；工具 `verify_cve_runtime` / `wallfacer_verify_cve_runtime` 与 CVE 动态闭环；PR [#71](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/71) |

#### 4.8 M11 确定性 APT 逆推核心与全局咽喉点收敛（`v0.6.0`，`✅ Done`）

> 目标：优先补齐最高杠杆的纯确定性缺口（零 LLM Token 成本、不触碰冻结的 Neo4j）：消除进程级 EDR 对应用层/数据查询原语的 P1 盲区误剪枝，支持 Crown-Jewel 双向逆推与 `Assume Breach`，并将单链修复排序升级为跨链 Choke Point 全局收敛。

| ID | 状态 | 优先级 | 任务 | 依赖 | 目标文件 | 验收标准 |
| --- | --- | --- | --- | --- | --- | --- |
| **M11-1** | `✅ Done` | P0 | `PrimitiveType` 与控制面适用性矩阵 | — | `src/wallfacer/models.py`, `src/wallfacer/deduction/policies.py`, `src/wallfacer/deduction/engine.py` | 引入 `PrimitiveType`（`code_exec`、`data_query`、`identity_abuse`、`network_pivot`、`supply_chain`）并在剪枝前校验 `Applicable` 与 `Blind`；进程级 EDR 对纯应用层 `IDOR`/`AUTH_BYPASS` 或 `data_query` 标记为 `Blind`，**严禁**据此触发 P1 早剪枝 |
| **M11-2** | `✅ Done` | P0 | `ControlGate` 正交检测可见性 `detection_coverage` | M11-1 | `src/wallfacer/models.py`, `src/wallfacer/deduction/engine.py`, `src/wallfacer/cli/render.py`, `src/wallfacer/cli/sarif.py` | 拆分阻断能力（保留 `GateVerdict` 枚举兼容不变）与检测可见性（`detection_coverage`：`alerting` / `silent` / `unknown`），区分静默失陷与可告警风险，且 `wallfacer-core-eval-v1` 零退化 |
| **M11-3** | `✅ Done` | P0 | 多类型锚点、`deduce_from_crown_jewels()` 与 `Assume Breach` | M11-1 | `src/wallfacer/deduction/engine.py`, `src/wallfacer/graph/aligner.py`, `src/wallfacer/service/pipeline.py`, `src/wallfacer/cli/commands/run.py` | 泛化入口锚点模式（`Workload/Host`、`Identity/Credential`、`CrownJewel`）；新增 `deduce_from_crown_jewels()` 反向枚举无代码 Sink 的纯配置/身份越权路径；支持 CLI/API 指定任意节点运行 `Assume Breach` |
| **M11-4** | `✅ Done` | P1 | 跨链咽喉点（Choke Point）加权集合覆盖排序 | M11-3 | `src/wallfacer/closure/planner.py`, `src/wallfacer/closure/brief.py`, `src/wallfacer/cli/render.py` | 基于跨链路径交集统计可控节点（IAM Role、WAF 策略、鉴权中间件、NetworkPolicy、基础镜像）覆盖的链路集合，按 `加权切断风险 / 改造成本` 迭代贪心输出 Top-N Choke Points 与量化路径切断比例 |
| **M11-5** | `✅ Done` | P0 | 确定性 APT 与咽喉点回归评测用例 | M11-1..M11-4 | `benchmarks/eval/apt_m11_cases.json`, `tests/test_apt_deduction_m11.py` | 新增 0-Token 确定性用例覆盖：（a）应用层直达数据遇 EDR 盲区不误剪枝，（b）Crown-Jewel 反向发现配置/身份越权，（c）多链汇聚 Top-N Choke Point 收敛；`make check` 与 `wallfacer-core-eval-v1` 全绿 |

#### 4.9 M12 双图探索谱系底座、可复核证据收据与 `ModelPool`（`v0.6.5`，`✅ Done`）

> 目标：在纯 stdlib 下解耦资产拓扑真相与单次运行的探索谱系（保持 Neo4j 冻结），补齐程序化终止语义（`TerminationReason`）与可逐字复核的原始证据收据（`HttpReceipt`），解绑 `agent_engine.py` 预算硬编码，并在开放自主循环前落地 `ModelPool` 容错与分级路由。

| ID | 状态 | 优先级 | 任务 | 依赖 | 目标文件 | 验收标准 |
| --- | --- | --- | --- | --- | --- | --- |
| **M12-1** | `✅ Done` | P0 | 纯 stdlib `ExplorationGraph`（`exploration.jsonl`）与 `audit_anchors` Schema | — | `src/wallfacer/models.py`, 新增 `src/wallfacer/graph/exploration.py`, `src/wallfacer/workspace/runs.py` | 5 类节点（`Goal`、`Intent`、`Fact`、`Hint`、`Finding`）+ `TRACE_REF`、5 类谱系边（`spawns`、`derived_from`、`yields`、`proves`、`invalidates`）与 `audit_anchors(exploration_node_id, asset_node_id)`，以追加写落盘 `runs/<run_id>/exploration.jsonl`（不改 Neo4j）；输出 `covered_assets / total_assets` |
| **M12-2** | `✅ Done` | P0 | 基于资产指纹失效的显式 `--resume-run` 增量恢复 | M12-1 | `src/wallfacer/graph/exploration.py`, `src/wallfacer/paths.py`, `src/wallfacer/service/pipeline.py` | 探索状态默认随 run 目录独立可丢弃（不复活跨项目通用 Memory DB）；显式 `--resume-run <run_id>` 时续跑未闭环 `Hint`，仅在规范资产/文件内容指纹未变更时跳过已证伪 `Intent` |
| **M12-3** | `✅ Done` | P1 | 双图黑板、线索回流、轨迹互查与 `agent_engine.py` 预算透传 | M12-1 | `src/wallfacer/deduction/blackboard.py`, `src/wallfacer/deduction/agent_engine.py`, `src/wallfacer/deduction/code_audit.py`, `src/wallfacer/graph/config_recon.py` | 已交付：移除 `max_rounds_per_gate=1` / `max_concurrent_verifications=1` 硬编码默认钳制，协作预算保持可注入；`CollaborationBlackboard` 承载共享 `ExplorationGraph`（双图），`CodeAuditAgent` 与 `ConfigReconAgent` 通过它完成 `Hint` 接力回流，`search_worker_traces` / `get_worker_trace` 工具基于 `TRACE_REF` 读取轨迹谱系 |
| **M12-4** | `✅ Done` | P0 | 程序化终止语义（`TerminationReason`） | — | `src/wallfacer/agentcore/__init__.py`, `src/wallfacer/agentcore/harness.py`, `src/wallfacer/workspace/runs.py`, `src/wallfacer/cli/{render,sarif}.py` | 引入 `TerminationReason`（`COMPLETED`、`TRUNCATED_BUDGET`、`TRUNCATED_WALL_CLOCK`、`ERROR`）；预算耗尽返回带截断标记的结构化结果而非与正常完成混淆，并完整透出到 `audit_log.json`、`report.md` 与 `report.sarif.json` |
| **M12-5** | `✅ Done` | P0 | 可复核 `HttpReceipt`、`raw_ref` 保留与逐字引用校验 | — | 新增 `src/wallfacer/sandbox/receipt.py`, `src/wallfacer/sandbox/live.py`, `src/wallfacer/workspace/runs.py`, `src/wallfacer/agentcore/__init__.py` | 内容寻址落盘 `runs/<run_id>/receipts/<receipt_id>.json`；修复 `runs.py:167-170` / `:187-189` 使 `chains.json` 保留 `raw_ref`；扩展 `enforce_verdict_evidence` 实现确定性逐字响应引用校验；闭环重放优先重放收据中的原始请求 |
| **M12-6** | `✅ Done` | P0 | `ModelPool` 多 Provider 熔断冷却与角色分级路由 | — | `src/wallfacer/agentcore/llm.py`, `src/wallfacer/workspace/schema.py`, `tests/test_model_pool.py` | 已交付：[`src/wallfacer/agentcore/llm.py`](../../src/wallfacer/agentcore/llm.py) 中的 `ModelPool`（优先级列表、429/500/超时自动故障转移与按 Provider 冷却、按角色分级路由）、[`src/wallfacer/workspace/schema.py`](../../src/wallfacer/workspace/schema.py) 与 [`src/wallfacer/workspace/manager.py`](../../src/wallfacer/workspace/manager.py) 中的声明式 `llm.providers` 清单段（仅凭据**变量名**），以及 `ThreatStrategistAgent` / `CodeAuditAgent` / `ConfigReconAgent` / `LLMEntityAligner` 上的 Planner/Worker 角色绑定；注入 429/500 故障时无缝切换 Provider 且不丢失双图状态；供应商故障（`401`/`402`/`403`/`404`）同样会切换，但会将该 Provider 置入 10 倍长的熔断冷却，无凭据的本地 Provider（vLLM / Ollama，省略 `api_key_env`）可正常往返清单校验，池的冷却状态由锁保护以适配单次运行的并发 Worker |
| **M12-7** | `✅ Done` | P0 | 质量收口：探索/续跑正确性、MCP 与沙箱收敛、收据可核验 | M12-1, M12-2, M12-5 | `src/wallfacer/graph/exploration.py`, `src/wallfacer/service/pipeline.py`, `src/wallfacer/deduction/blackboard.py`, `src/wallfacer/cli/mcp_server.py`, `src/wallfacer/sandbox/runtime_cve.py`, `src/wallfacer/agentcore/__init__.py` | 续跑闭环（失效 `Intent` 复位为 OPEN、复用门控真正被跳过）、非文件资产按语义指纹比对（WAF/EDR/IAM 策略漂移必然使既有证伪失效）、探索日志去重且脱敏字面量密钥、引用收据的证据必须携带可核验逐字引用、MCP 面的 `container`/`repo_paths`/`location` 收敛到工作空间声明范围、运行时探针的基础设施故障不再被误报为阻断、工作台 SSE 并发上限 |

#### 4.10 M13 意图驱动闭环、只读防御 Worker、技能契约与刹车（`v0.7.0`，`✅ Done`）

> 目标：通过带意图租约与 0-intent 完成语义的 `AuditIntent` / `WorkerReceipt` 打破单向瀑布流，首批收敛落地 Trivy 与 Semgrep 只读 Worker（明确排除 `nmap`/`ffuf`/`sqlmap`/`nuclei` 等红队进攻性二进制工具），用机器可校验契约把技能/剧本绑定到领域模型，收口有界多探针能力，并内置 Coverage Delta 停滞刹车。该里程碑同时承载按 [docs/TECHDEBT.md](TECHDEBT.md) 对被触碰复杂度热点的按需结构拆分。GitHub 追踪载体：Milestone #1 与 Issue [#84](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/84) 承载五项未完成任务，其清单与本表保持同步。

| ID | 状态 | 优先级 | 任务 | 依赖 | 目标文件 | 验收标准 |
| --- | --- | --- | --- | --- | --- | --- |
| **M13-1** | `✅ Done` | P0 | `AuditIntent` / `WorkerReceipt` 调度、意图租约与 0-intent 完成语义 | M12-1, M12-3 | `src/wallfacer/deduction/collaboration.py`, `src/wallfacer/deduction/collab_agents.py`, `src/wallfacer/deduction/blackboard.py`, `src/wallfacer/models.py` | 复用 `CollaborationPhase` FSM、取消令牌、版本门控与 `validate_dispatch_preflight`；保留 `VerificationTask` 作为 `AuditIntent` 兼容子类型；新增 `lease_expires_at` 超时回收、图变更事件唤醒与程序化“派发 0 个新意图 = 完成”推进语义。已交付：`AuditIntent` 基础契约（`lease_expires_at` / `version` / `attempts`）、作为其兼容子类型的 `VerificationTask`（保留 `task_id` 别名，既有调用点零改动）、验证执行器返回的 `WorkerReceipt`、带租约打戳与超时回收的黑板意图登记、有界图变更唤醒，以及记录在 `CollaborationReport.completion_reason`、并暴露到 CLI 报告与持久化运行包中的程序化 0-intent 完成语义。状态机在 [#87](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/87) 中加固：被取代、被回收或已取消的意图现在会拒收迟到的 worker 回执而不是写入其观测，崩溃的验证器会释放租约而不是滞留在 `RUNNING`，`graph_wakeup_exhausted` 只在仍有待办工作时才上报（PR [#85](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/85)、[#86](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/86) 与 [#87](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/87)，追踪 Issue [#84](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/84)） |
| **M13-2** | `✅ Done` | P0 | 首批只读 Worker（Trivy 与 Semgrep）+ argv 白名单与 nonce 隔离 | M13-1 | 新增 `src/wallfacer/workers/`, `dev/sast/run-semgrep.sh`, `src/wallfacer/collectors/baseline.py` | 首批交付 Trivy Worker（SCA/SBOM + IaC 基线）与定向 Semgrep SAST Worker（Grype/OSV-Scanner/Checkov/OPA 预留扩展点；明确不引入 `nmap`/`ffuf`/`sqlmap`/`nuclei`）；在 Worker 边界强制单一简单命令 argv 精确前缀白名单、Schema 归一化、脱敏与 nonce 标记 Prompt-Injection Framing。已交付：纯 stdlib `src/wallfacer/workers/`（`policy.py`、`base.py`、`trivy.py`、`semgrep.py`），实现 `DefensiveScanIntent`（`AuditIntent` 子类型）、`WorkerExecutionResult`、`WorkerRegistry`（`default_worker_registry()`）、精确 argv 前缀与参数白名单（`shell=False` 与净化环境变量）、无条件 `DISALLOWED_OFFENSIVE_BINARIES` 黑名单、`frame_untrusted_output()` / `verify_framed_output()` nonce 隔离、`TrivyWorker`（`fs`/`config`/`sbom`，复用 `BaselineCollector.parse_trivy_report()`）、定向 `SemgrepWorker`（`scan --sarif`，复用 `CodeCollector.parse_sarif_data()`）、`dev/sast/run-semgrep.sh` 的 `/workspace:ro` 只读挂载、`CollaborationBlackboard.record_worker_artifacts()`，以及零 LLM/零二进制单测 `tests/test_defensive_workers_m13.py` |
| **M13-3** | `✅ Done` | P0 | 内部防御剧本（衔接 `cve_verifier.py`）与机器可校验技能契约 | M13-1, M13-2 | 新增 `src/wallfacer/playbooks/`, `skills/wallfacer/SKILL.md`, `tests/test_skill_contract.py`, `pyproject.toml` | 物理区分内部 Planner 剧本（`src/wallfacer/playbooks/`，随 `package-data` 打包）与外部 `skills/wallfacer/SKILL.md`；新增机器可校验契约块（`covers_vuln_types ⊆ VulnType`、`touches_gates`、`verification_ceiling`、MCP 工具一致）并由 `tests/test_skill_contract.py` 守卫；补齐 `SKILL.md` 事实缺口（`twin`、`--collaborate`、`lab`、`source`、`serve`）；在 `cve_verifier.py` 之上派生非利用式调用链与缓解核验 Intent |
| **M13-4** | `✅ Done` | P1 | 有界多探针候选（`select_many`）与 `synthesize_live_probe` 拆分 | M12-5 | `src/wallfacer/sandbox/probe_profile.py`, `src/wallfacer/sandbox/probe_synthesis.py`, `src/wallfacer/sandbox/live.py` | 按 `docs/TECHDEBT.md` 拆分 CC-103 的 `synthesize_live_probe`；`select` 扩展为有界 `select_many`（上限 3–5 条非破坏性 canary 候选）；`IDOR`/`AUTH_BYPASS` 坚持 `baseline_auth_profile` 角色差分主路径；用单测固化“变体载荷可证 `BYPASSED`、绝不可证 `BLOCKED`” |
| **M13-5** | `✅ Done` | P0 | Coverage Delta 停滞刹车与编排评测集 | M12-1, M13-1..M13-3 | `src/wallfacer/deduction/collaboration.py`, `src/wallfacer/models.py`, `benchmarks/eval/`, `tests/test_intent_orchestration_m13.py` | 将 0-intent 完成语义与 `CollaborationBudget` 的 Coverage Delta 停滞阈值双保险叠加（连续 K 轮无新 Fact/Anchor 自动切换方向或收敛）；新增编排评测用例覆盖跨模块 Hint 回流、nonce 防注入负例拦截与空转刹车终止 |
| **M13-6** | `✅ Done` | P1 | 按需拆分 live HTTP 沙箱门面 | M12-5 | `src/wallfacer/sandbox/live.py`, `src/wallfacer/sandbox/live_transport.py`, `src/wallfacer/sandbox/live_verdict.py`, `src/wallfacer/sandbox/live_probe.py`, `src/wallfacer/sandbox/live_evidence.py`, `src/wallfacer/sandbox/live_execution.py`, `src/wallfacer/sandbox/live_observation.py` | 按 [docs/TECHDEBT.md](TECHDEBT.md) 偿还规则 5 把 1958 行的 `sandbox/live.py` 拆成内聚的同级模块；被搬移的方法体逐字复制，`self.<attr>` 改写后与原方法体做 AST 级等价校验，因此公开 API、再导出与测试接缝（`_request`、`_compile_context`、`_redactor`、`_edr_observer`、`_evidences`）保持不变；技术债登记册按两种语言重新实测并刷新；`make check` 保持全绿，`wallfacer-core-eval-v1` 保持 20/20 且指标零漂移（PR [#82](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/82)） |
| **M13-7** | `✅ Done` | P1 | 按需拆分 Wallbreaker 推演引擎 | M12-5 | `src/wallfacer/deduction/engine.py`, `src/wallfacer/deduction/engine_graph.py`, `src/wallfacer/deduction/engine_paths.py`, `src/wallfacer/deduction/engine_impact.py`, `src/wallfacer/deduction/engine_gates.py`, `src/wallfacer/deduction/engine_p3.py` | 按 [docs/TECHDEBT.md](TECHDEBT.md) 偿还规则 5 把 1222 行的 `deduction/engine.py` 拆成内聚的同级模块；被搬移的方法体逐字复制，`self.<attr>` 改写后与原方法体做 AST 级等价校验，因此公开 API 与每一个 gate 结论都保持不变；技术债登记册按两种语言重新实测并刷新；`make check` 保持全绿，`wallfacer-core-eval-v1` 保持 20/20 且指标零漂移（PR [#83](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/83)） |

#### 4.10.1 M13 执行队列（执行顺序、收口闸门与首批切片）

> 上表是 M13 的验收契约，本小节给出**执行顺序**。它遵循该表的依赖边与 [docs/ITERATION_PLAN.md](./ITERATION_PLAN.md) §9.1 的不可妥协护栏：0-Token 确定性快路径不得退化，因此每一项 M13 任务都必须保持 `make check` 全绿、保持 `wallfacer-core-eval-v1` 20/20 且指标零漂移，并且不得削弱 `enforce_verdict_evidence`。`槽位`列给出的是推荐排序，`启动条件`列才是硬性依赖闸门，因此某槽位在其依赖已交付时可以提前启动。槽位 1（**M13-1**）已在 PR [#85](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/85) 交付并在 PR [#87](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/87) 中加固，队列继续推进槽位 2（**M13-4**）与槽位 3（**M13-2**）。

| 槽位 | 任务 | 启动条件 | 推进闸门 | 排此位次的原因 |
| --- | --- | --- | --- | --- |
| 1 | **M13-1** `AuditIntent` / `WorkerReceipt` 调度器 | 立即 | 被派发的意图返回 `WorkerReceipt`，过期租约被回收，且一轮派发不出新意图即终止 | 它是唯一改动编排契约的任务，其余任务都要等它的形态定型 |
| 2 | **M13-4** 有界 `select_many` + `synthesize_live_probe` 拆分 | 立即（M12-5 已交付） | `select_many` 至多返回 3–5 条非破坏性候选，且变体载荷可证 `BYPASSED`、绝不可证 `BLOCKED` | 它只依赖 M12-5，因此可与槽位 1、3 并行推进 |
| 3 | **M13-2** 只读 Trivy 与 Semgrep Worker | M13-1 之后 | 每次 Worker 调用都是 argv 前缀白名单内的单一简单命令，进攻性二进制不可达，扫描输出经 nonce 隔离与脱敏 | 它引入了仓库第一条**外部**子进程边界，因此需要先有 M13-1 的收据协议 |
| 4 | **M13-3** 内部剧本 + 技能契约 | M13-2 之后 | `tests/test_skill_contract.py` 在未知 `VulnType`、缺失 MCP 工具或 `verification_ceiling` 高于沙箱档位时必须失败 | 只有 Worker 落地后，这些契约才有真实对象 |
| 5 | **M13-5** Coverage Delta 停滞刹车与编排评测 | M13-1..M13-3 之后 | 连续 K 轮没有新 Fact/Anchor 时以记录在案的原因终止本次运行，新增评测用例保持 0-Token | 刹车是这套闭环自主运行时的安全网 |

**M13-1 首批切片**（开启下一轮 Sprint 的那项任务）：

1. `src/wallfacer/models.py`：新增 `AuditIntent`（含 `intent_id`、`lease_expires_at`、`version`）与 `WorkerReceipt`（含 `worker_id`、`facts`、`anchors`、`status`），并保留 `VerificationTask` 作为兼容子类型，使既有调用方零改动。
2. `src/wallfacer/deduction/blackboard.py`：承载未决意图，暴露 `lease_expires_at` 超时回收与图变更唤醒信号。
3. `src/wallfacer/deduction/collaboration.py`：复用既有 `CollaborationPhase` FSM、取消令牌、版本门控与 `validate_dispatch_preflight`，并以程序化的“派发 0 个新意图即完成”推进语义替换轮次计数。
4. `src/wallfacer/deduction/collab_agents.py`：每个被派发意图返回一份 `WorkerReceipt`，而不是裸观测对象。
5. `tests/test_intent_orchestration_m13.py`：租约超时回收、取消、版本门控与 0-intent 完成推进语义——全部零 LLM 调用。状态机加固另外补齐了过期回执、已回收未重新派发、意图取消、验证器崩溃、单次唤醒正常收敛与唤醒预算耗尽这六组回归。

**排序风险**：

- 若 Sprint 被压缩，应把 **M13-1 与 M13-5 一起落地**：没有 Coverage Delta 刹车的自主意图闭环没有有界出口，而刹车正是让这套闭环敢被打开的前提。
- **M13-2 打开了仓库第一条外部子进程边界**：白名单保持“单一简单命令 + 精确前缀匹配”，Worker 保持只读，`nmap`/`ffuf`/`sqlmap`/`nuclei` 等进攻性二进制保持不可达。
- **M13-3 的契约是机器闸门而非散文约定**：`skills/wallfacer/SKILL.md` 与领域模型之间的漂移必须由测试套件拦下，而不是靠评审者的记忆。

#### 4.11 M14 高级 APT 平面、MCP 暴露与轻量可视化（`v0.8.0`，`✅ Done`）

> 目标：将高级 APT 图推理（正交 P2 适用性 + 身份切换 + 局部 AND 条件）与真实的 CI/K8s/IAM 离线快照夹具配套落地，通过 `wallfacer mcp` 暴露新能力，并在本地 Web 工作台新增轻量覆盖率、谱系与咽喉点视图。

| ID | 状态 | 优先级 | 任务 | 依赖 | 目标文件 | 验收标准 |
| --- | --- | --- | --- | --- | --- | --- |
| **M14-1** | `✅ Done` | P0 | 正交控制点适用性（`HOST`/`CLOUD` P2 门控）、身份切换（Identity Pivot）与局部 `requires_all` AND 前置条件 | M11-1, M11-3 | `src/wallfacer/models.py`, `src/wallfacer/deduction/{policies,engine_paths,engine_gates,engine}.py`, `tests/test_gate_applicability_m11.py`, `tests/test_apt_pivot_and_m14.py` | 已交付：`_GATE_APPLICABILITY_MATRIX` 与 `evaluate_p2_gates` 按 `PrimitiveType` 对 `HOST` 加固与 `CLOUD` 出向/持久化做适用性门控，纯应用/数据层漏洞（`IDOR`/`AUTH_BYPASS`/`DATA_QUERY`）在加固容器上绝不被误判为已缓解；`RelationType.CAN_ASSUME_ROLE` + `detect_identity_pivots` + `evaluate_identity_pivot_gates` 判定角色间 Identity Pivot 切换；`SecurityEdge.requires_all` + `evaluate_edge_preconditions` 评估局部 AND 合取条件而不引发超图爆炸，保持 `AttackChain` / SARIF / MCP 契约兼容 |
| **M14-2** | `✅ Done` | P0 | ControlPlane/CI 与 K8s RBAC/NetworkPolicy/IAM 快照采集补齐 | M14-1, M13-1 | `src/wallfacer/collectors/cloud.py`, `src/wallfacer/graph/aligner.py`, `src/wallfacer/deduction/{engine_paths,engine_gates}.py`, `examples/k8s-iam-ci-lab/`, `tests/test_m14_2_k8s_iam_ci_snapshots.py` | 已交付：`CloudCollector` 解析 K8s `ServiceAccount`/`Role`/`ClusterRole`/`RoleBinding`/`ClusterRoleBinding`/`NetworkPolicy`/`StatefulSet`/`DaemonSet`/`Pod`、原生 AWS IAM `Roles` JSON（MFA/ExternalId/信任策略/`sts:AssumeRole`）与 CI Runner 快照（透传 `requires_all`）；`DeterministicEntityAligner` 新增 `iam_identity_pivot_alignment` 与 `network_policy_scopes_container`；`evaluate_p2_gates` 识别 `NetworkPolicy` 出向限制；在零密钥离线夹具 `examples/k8s-iam-ci-lab/` 上实现 0 未对齐节点端到端跑通 |
| **M14-3** | `✅ Done` | P1 | MCP 暴露 Assume Breach、Choke Points 与增量恢复 | M11-3, M11-4, M12-2, M13-1 | `src/wallfacer/cli/mcp_server.py`, `src/wallfacer/service/pipeline.py`, `skills/wallfacer/SKILL.md`, `tests/test_mcp_m14.py` | 已交付：为 `wallfacer_run_pipeline`（及下游 `wallfacer_verify_gate`/`wallfacer_get_remediation_brief`/`wallfacer_close_chain`）扩展 `assume_breach_node_id`、`include_crown_jewels`、`save_run`/`run_id`、`resume_run_id`、Choke Point 排序与资产覆盖率摘要；新增 `wallfacer_plan_choke_points` 与 `wallfacer_get_coverage` 两个 MCP 工具及 `WorkspacePipelineService.record_gate_verification_lineage()` 支撑指纹校验的增量恢复；在 `tests/test_mcp_m14.py` 中完成 `enforce_verdict_evidence`、`skills/wallfacer/SKILL.md` 契约一致性与 0-Token 回归验证 |
| **M14-4** | `✅ Done` | P2 | 本地 Web 工作台轻量覆盖率、谱系与咽喉点面板 | M11-4, M12-1 | `src/wallfacer/web/server.py`, `src/wallfacer/web/dashboard.py`, `tests/test_web_m14.py` | 已交付：新增只读接口 `GET /api/workspaces/<id>/coverage`、`/lineage`、`/runs/<run_id>/lineage` 与 `/choke-points`，同时支持实时 `GraphStore` 与持久化运行记录（`exploration.jsonl` / `chains.json`），并生成经净化与脱敏的 Mermaid `flowchart LR`；在 `DASHBOARD_HTML` 新增资产覆盖率汇总、Choke Point 收敛收益与 SVG/Mermaid 探索谱系面板，保持零前端构建依赖、零 `innerHTML` 与严格 CSP/Origin 护栏；由 `tests/test_web_m14.py` 验证 |

**M14 入场条件**：M14-1（正交 P2 适用性 + Identity Pivot + 局部 `requires_all`）可立即启动，因为它只依赖已交付的 M11-1/M11-3；M14-2（快照夹具）与 M14-3（MCP 暴露）基于已交付的 M13 意图/收据契约构建，通过 MCP 线路暴露同一批链路与门控对象，不引入第二套分叉的编排形态。

**M14 之后演进（`M15` 与 `M16-A`，已随 `v0.8.1` 交付）**：PR [#109](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/109) / [#111](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/111) 已交付 Agent 原生交互式有状态沙箱验证与闭环（`M15`），PR [#112](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/112) 已交付运行时观测证据分级与机器校验代码锚定（`M16-A`）。

---

#### 4.12 腾讯云靶场回归测试（M9 重跑）

> Goal: 在真实腾讯云靶场（`usememos/memos v0.18.2` + 原生 Nginx ModSecurity OWASP CRS + 远端 `wazuh-agent`）上重跑 **M9 真实云蓝队试点**，并与归档的结论矩阵逐项比对。该演练是质量门禁而非新里程碑：它必须复现两阶段结论、暴露 **通用** 缺陷，并在结束后把靶场恢复原状。实测数据归档于 [docs/TENCENT_RANGE_REGRESSION_REPORT.md](./TENCENT_RANGE_REGRESSION_REPORT.md)。

| ID | 状态 | 优先级 | 任务 | 目标文件 | 验收标准 / 交付记录 |
| --- | --- | --- | --- | --- | --- |
| **REG-1** | `✅ Done` | P0 | 靶场回归工装（工作区重建、只读层快照、本地 EDR 控制平面、SSH 正向 / 反向隧道） | 试点工作区（本地，位于仓库之外） | 1039 节点 / 941 边 / 210 条对齐边；62 个 Echo 端点；**795** 条 WAF 规则；EDR agent `range-host-memos` **在线**；拦截阶段收口 **151** 条链（`waf_bypass = blocked (sandbox_confirmed)`、良性对照 `200`、每条 5 条实时证据），仅检测阶段报 `bypassed (sandbox_confirmed)`、收口 **0** 条并把 `waf_virtual_patch` 排在首位——与 M9 试点结论一致；演练后靶场恢复为 `SecRuleEngine On` + `VP-99001` |
| **REG-2** | `✅ Done` | P0 | Go 提取器：位于**其他包**的 helper 内的 sink 关联回端点（**通用**） | `src/wallfacer/collectors/code_go.py` | 调用的 import 限定符解析到它真正指向的包（含别名导入）；无法解析的限定符绝不连边；`tests/test_code_go.py` 新增 3 例 |
| **REG-3** | `✅ Done` | P0 | WAF 采集器：每个来源一个策略节点，取生效的 `SecRuleEngine` 模式与真实规则数（**通用**） | `src/wallfacer/collectors/waf.py` | 策略模式取自包含其他规则文件的那份配置（阶段 1B 为 `block`，阶段 1A 为 `detection_only`）；`rule_count` 为真实总数（795）；无 `id` 规则跨文件保持唯一；`tests/test_collectors.py` 新增 3 例 |
| **REG-4** | `✅ Done` | P1 | 实验室 SAST 配置：补 Go CWE-918 规则，使试点攻击链可由仓库复现 | `dev/sast/lab.rules.yaml` | `wallfacer-go-outgoing-http-request-with-variable-url` 把标准库 HTTP 客户端调用中的非字面量 URL 映射到 `CWE-918`；memos 扫描得到 **8** 个 SSRF sink 与 `ep:get:/o/get/image -> CALLS -> sink:...:ssrf` |

#### 4.13 Java / Spring Boot 靶场覆盖（第二个腾讯云节点上的 `RuoYi-Vue v3.9.3`）

> 目标：在第二个云靶场节点上，用一个真实的上游企业级应用补齐靶场的 Java 维度，并端到端跑通（五层采集、对齐、逆向推导、实弹验证、运维修复、闭环证明），同时修复演练暴露出的每一个通用平台缺陷。

| ID | 状态 | 优先级 | 任务 | 依赖 | 目标文件 | 验收标准 |
| --- | --- | --- | --- | --- | --- | --- |
| **JAVA-1** | `✅ Done` | P0 | 第二个腾讯云靶场节点上的真实 Java 目标 | M9、M10 | `examples/java-lab/**` | `RuoYi-Vue v3.9.3`（Spring Boot `4.1.2`、MyBatis、springdoc、Druid 控制台、Quartz）以原生方式运行在靶场节点上，位于 Nginx + ModSecurity CRS `3.3.8` TLS 入口之后；MySQL `8.4` 与 Redis `8` 仅绑定回环地址；目标自身从不被公网直接触达 |
| **JAVA-2** | `✅ Done` | P0 | Java 工作区的五层采集、对齐与逆向推导 | JAVA-1 | `examples/java-lab/wallfacer.yaml`、`examples/java-lab/sources/**` | 1001 节点 / 1433 边 / 481 条对齐边 / 0 个未对齐节点；解析出 147 个 Java 路由与 17 个汇；796 个 WAF 规则节点；16 条 SCA 发现；推导出 18 条攻击链（14 条 mitigated、2 条 exploitable、2 条在演练后闭环） |
| **JAVA-3** | `✅ Done` | P0 | 实弹验证、运维修复与闭环证明 | JAVA-2 | `examples/java-lab/probes/java-lab.probes.json` | 两条 IDOR 链在带真实登录态的运行中目标上被命中（`bypass_confirmed=True`），在运维施加 `@PreAuthorize` 后翻转为 `BLOCKED`，并各自带着 6 条闭环证据与 `closure_verified=True` 完成闭环 |
| **JAVA-4** | `✅ Done` | P0 | 演练暴露的通用平台缺陷 | JAVA-3 | `src/wallfacer/collectors/edr.py`、`src/wallfacer/sandbox/live_transport.py`、`src/wallfacer/sandbox/live.py` | 隧道 agent 的 EDR 机器身份、实时传输层的 REST 路径模板替换、重复验证时的实时证据替换三项均已修复，并各自配齐回归测试 |
| **JAVA-5** | `✅ Done` | P1 | 演练后恢复靶场原状，并在报告中写明本靶场没有证明什么 | JAVA-3 | `docs/JAVA_LAB_REPORT.md` | 上游 jar 已恢复（`sha256sum` 完全一致）、服务为 `active`、节点上的临时凭据文件已删除，报告把实测事实与仍然开放的边界分开陈述 |
| **JAVA-6** | `✅ Done` | P0 | 应用层漏洞的修复建议排序 | JAVA-3 | `src/wallfacer/closure/planner.py` | 已交付：对 `IDOR` / `AUTH_BYPASS`，`code_patch` 恒优先于网络层动作（`sg_tighten`）并指名控制器/处理器与 `@PreAuthorize` 权限检查（回归测试见 `tests/test_idor_auth_verification.py`） |
| **JAVA-7** | `✅ Done` | P0 | 为破坏性汇补一条只读探针 | JAVA-3 | `examples/java-lab/probes/java-lab.probes.json` | 已交付：为 `/test/user/{userId}` 补充非破坏性只读 `GET` 探针（`ruoyi-test-user-idor` 与 `ruoyi-test-user-auth-bypass-readonly`）及双角色差异比对，使 `TestController` 越权/未授权链无需改动目标即可验证 |
| **JAVA-8** | `✅ Done` | P1 | Java 抽取器的多跳与注解感知 | JAVA-2 | `src/wallfacer/collectors/code_java.py` | 已交付：有界多跳 BFS 调用链解析（`Controller -> IService/ServiceImpl -> Helper/StaticUtil`）并在 `CODE_ENDPOINT` 节点保留完整 `permission_annotations`（`@PreAuthorize`/`@Secured`/`@RolesAllowed`，回归测试见 `tests/test_code_java.py`） |

#### 4.14 真实上游 Gogs 靶场（`v0.14.4`）与平台缺陷修复（D1–D4）

> 目标：在未改动任何上游代码的前提下端到端验证 `Gogs v0.14.4` 五层闭环（PR [#113](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/113)），并修复 [docs/GOGS_LAB_REPORT.md](./GOGS_LAB_REPORT.md) 暴露的四项通用平台缺陷。

| ID | 状态 | 优先级 | 任务 | 目标文件 | 验收标准 / 交付记录 |
| --- | --- | --- | --- | --- | --- |
| **GOGS-D1** | `✅ Done` | P0 | Macaron 块级 `m.Group("/prefix", func() { ... }, mw...)` 与按包限定的跨文件委托绑定 | `src/wallfacer/collectors/code_go.py`, `tests/test_code_go.py` | 提取出完整带 `/api/v1` 前缀的 `ep:post:/api/v1/markdown`（不再产生裸 `ep:post:/markdown`）；`apiv1.RegisterRoutes(m)` 与 `lfs.RegisterRoutes(m.Router)` 不再跨包互相覆盖 |
| **GOGS-D2** | `✅ Done` | P0 | 多语言提取器冲突安全的端点 ID 消歧 | `src/wallfacer/collectors/{code_go,code_ts,code_java}.py`, `tests/test_code_go.py` | 共享同一 `(method, path)` 的不同路由注册按 `@{file}:{line}` 消歧（与 `code.py` 一致），不再静默覆盖先前节点；Gogs 全部 210 条路由记录产出 210 个独立端点节点 |
| **GOGS-D3** | `✅ Done` | P0 | Trivy 文件系统基线的稳定工作负载/镜像身份 | `src/wallfacer/collectors/baseline.py`, `scripts/make-trivy-fixture.py`, `examples/gogs-lab/scripts/make-baseline.sh`, `examples/gogs-lab/sources/baseline/trivy_target.json`, `tests/test_collectors.py` | `--artifact-name` 将工作负载身份写入投影夹具（`wallfacer-gogs-target:0.14.4`），`BaselineCollector` 将临时 `/tmp/...` `ArtifactName` 替换为已声明的工作负载选项并保留 `raw_artifact_name` |
| **GOGS-D4** | `✅ Done` | P0 | 登录/仓库角色中间件与 Go 处理器内早退鉴权守卫识别 | `src/wallfacer/collectors/{code_extractors,code_go}.py`, `tests/test_code_go.py` | 识别 `reqSignIn`、`reqRepoWriter`、`reqRepoOwner`、`reqAdmin`、`reqToken` 以及处理器内取反早退守卫（`if !c.IsLogged`、`if !c.User.IsAdmin` 等），同时排除非强制辅助项（`ignSignIn`、`reqSignOut`、`session.Sessioner`）；Gogs `GUARDED_BY_AUTH` 边由 7 条增至 175 条 |

---
### 5. 已完成归档（Sprint 1 / M1 — Issue `#8`）

| ID | 状态 | 任务 | 交付记录 |
| --- | --- | --- | --- |
| **S1-1** | `✅ Done` | 核心 7 包覆盖率门禁（`--cov-fail-under=85`） | PR [#12](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/12) (`a090d6a`) |
| **S1-2** | `✅ Done` | `mypy --strict` 19 处错误清零并开启 `strict = true` | PR [#12](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/12) (`a090d6a`) |
| **S1-3** | `✅ Done` | Ruff `E/F/I/B/UP` + `S` 口径归一 | PR [#12](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/12) (`a090d6a`) |
| **S1-4** | `✅ Done` | 控制面唯一写路径 `lab/waf.py` 安全单测（`100%` 覆盖） | PR [#12](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/12) (`a090d6a`) |
| **S1-5** | `✅ Done` | Token 拆分、`elapsed_ms` 与探测/WAF 遥测落盘 `--save-run` | PR [#12](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/12) (`a090d6a`) |
| **S1-6** | `✅ Done` | `0.3.0` 版本号与 `CHANGELOG.md` 对齐 + 冻结边界 | `815c787` |

---

---

## Part B — v0.9 之前迭代计划归档（自 ITERATION_PLAN.md 迁出）

通向 M1–M16-A 的战略基线与 Sprint 1–4 规划。当前规划见 [ITERATION_PLAN.md](ITERATION_PLAN.md)。

### 0. 战略纠偏与已完成的收敛（Stage A）

#### 0.1 四项战略原则（核心加减法）

1. **冻结靶场基础形态，避免维护成本反客为主**：
   - 保留**容器单模式**（`templates/juice-shop-container.yaml`）与轻量本地 HTTP 靶桩作为可复现基线；
   - KVM 模式（`templates/juice-shop-node.yaml`、`dev/vm/`）标记为 `frozen / manual-only`，**停止横向扩充新靶场模板**；
   - 仅补齐控制面唯一写路径 [src/wallfacer/lab/waf.py](../../src/wallfacer/lab/waf.py) 与配置渲染 [src/wallfacer/lab/render.py](../../src/wallfacer/lab/render.py) 的安全边界单测；**砍掉原计划中 `lab/builder.py` / `lab/target.py` 的低 ROI 生命周期补测**。
2. **明确 Neo4j 5 的投入产出比（ROI）边界**：
   - 保留现有的 `GraphStore` Protocol 隔离与 CI 基线，**不做增量特性投入**；
   - 日常开发、评测基准与单项目运行一律以纯 stdlib 的 `SecurityGraph`（+ 轻量 JSON 快照）为一等路径；
   - 在出现明确“必须依赖跨多仓 / 万级节点 / 跨账号 IAM 信任链多跳图遍历才能做出的攻击链决策”之前，**不再要求每次模型微调同步扩展 Cypher 查询**。
3. **量化评测基准前置（从“跑通单个靶标”转向“硬指标回归”）**：
   - 不依赖重型 KVM/SafeLine 栈，基于轻量可控 HTTP 靶桩 + `LocalRuleSandbox` + 真实规则快照建立包含 **真阳性（TP）、负样本（TN 防误报）、WAF 有效拦截、配置漂移/路由改写** 四类场景的回归评测集；
   - 每次调整 Prompt、切换模型或重构核心引擎，必须产出 Recall / FPR / Gate 准确率 / WAF 触发率 / 无效探测率 / Token（`prompt` + `completion`）/ 耗时 P50/P95 对比。
4. **深耕核心护城河：静态审计与运行时上下文精确对齐**：
   - 用确定性 `VerificationContextCompiler` 将 `ConfigReconAgent` 与只读 live collectors 收集到的真实路由、Nginx/Ingress 改写、HTTP Method、参数载体、鉴权要求与 WAF 策略，直接编译为 Stage 3/4 的强约束输入；
   - 配合 `dispatch_verification_task` 的 Pre-flight 校验与参数化受控探针合成，将无效探测与噪音告警消灭在发包前。

#### 0.2 已完成的收敛（Stage A）

| 动作 | 结果 |
| --- | --- |
| PR #6 `fix/p0-impact-gate-and-web-security` | CLOSED（被 #7 取代） |
| PR #7 `feat/lab-container-env` | MERGED → squash `4c54ca9` |
| 远端特性分支 | 两条全部删除，`origin/` 仅剩 `main` |
| P0 语义 | `ImpactLevel` 与 gate 解耦；`gate-p1-lateral` 不再因“无 crown jewel”被判 `BLOCKED` |
| Web 加固 | `innerHTML` 零残留；`Origin`/`Sec-Fetch-Site` 校验 + CSP/X-Frame-Options/X-Content-Type-Options |
| 回归 | 189 单测通过；`chain_counts_by_status == {'mitigated':1,'closed':2}` 未变 |

---

### 1. 实测基线与结构诊断

#### 1.1 工程指标实测对比（收敛起点 `4c54ca9` → Sprint 2 收敛 `50b7048`）

| 指标 | 起点值 (`4c54ca9`) | Sprint 2 收敛 (`50b7048`) | 采集命令 |
| --- | --- | --- | --- |
| 核心 7 包行覆盖率 | —（全仓 81%） | **89.96%**（门禁 `--cov-fail-under=85`） | `make coverage` |
| 单测通过数 | 185 passed / 4 skipped | **205 tests OK**（skipped=4） | `make test` |
| Ruff (`src/tests/scripts` + `S`) | All checks passed | **0 issue**（含 `--select S`） | `make lint && make security-lint` |
| `mypy --strict` | **19 errors / 10 files** | **0 error（65 files，`strict = true`）** | `make typecheck` |
| 量化评测 (`wallfacer-core-eval-v1`) | 未建（依赖重型单靶烟测） | **20/20 (100.0%)**；Recall `1.0000` / FPR `0.0000` / Gate `19/19` / `probes_sent=8` / `waf_triggered=5 (62.5%)` / `wasted_probes=0` / `unexecuted_probes=1` | `make eval` |
| **radon 圈复杂度** | 785 blocks，平均 CC 6.36；`align` CC 191 / `run` CC 78 | **`align` CC 4 / `run` CC 4**（两处热点 rank F 清零，模块/会话均 `< 25`） | `radon cc src/wallfacer -s` |

> 本表是一份**冻结的 Sprint 1 → Sprint 2 收敛记录**：两列都是各自具名 commit 上的实测值。**当前**基线是文首声明的那个（`main` @ `d5759d9`，`v0.8.0` + 发布后加固）；§1.3 是那一收敛点冻结的复杂度排名，**当前**实测登记册见 [docs/TECHDEBT.md](TECHDEBT.md)。

#### 1.2 结构成本与断层实测表

| 维度 | 实测事实 | 文件定位 | 规划决策 |
| --- | --- | --- | --- |
| 靶场代码比重 | `src/wallfacer/lab/` 累计 ~2,400 LOC（占总源码 >11%，不含 `dev/` 与模板），其中 `builder.py` 856 行、`render.py` 759 行、`template.py` 421 行、`target.py` 271 行 | `src/wallfacer/lab/*` | **冻结形态**，只测安全写路径 |
| 图后端复杂度 | `Neo4jGraphStore` 700 LOC；核心引擎仅调用 `find_backward_paths` 与 `find_blast_radius`，纯 stdlib `SecurityGraph`（329 LOC）已完整覆盖 | `src/wallfacer/graph/neo4j_store.py`、`graph/__init__.py` | **冻结 Neo4j 增量开发**，默认 `SecurityGraph` |
| 遥测缺口 | 仅记录合并后的 `tokens_used`（`total_tokens`），缺少 `prompt`/`completion` 拆分、分阶段耗时 `elapsed_ms` 及探测/WAF/无效探测计数 | `src/wallfacer/agentcore/harness.py:29,98-118`、`agentcore/llm.py:64-96` | **Sprint 1 补齐**，服务 Sprint 2 评测 |
| 协作配置根断层 | `collaborate()` 仅传入 `resolve_workspace_code_roots(ws)`，遗漏 `resolve_workspace_config_roots(ws)` | `src/wallfacer/service/pipeline.py:181-215`（L205） | **Sprint 3 首个修复项** |
| 首轮上下文缺失 | `plan_initial()` 仅序列化极简 `chain` 摘要，未注入 Nginx 改写/Method/鉴权与 WAF 规则摘要 | `src/wallfacer/deduction/collaboration.py:903-980` | **Sprint 3 引入 `VerificationContextCompiler`** |
| 探针静态耦合 | `replay_task()` 强制命中静态 `probe.json` 才发包，否则返回 `INCONCLUSIVE / no_probe_match` | `src/wallfacer/sandbox/live.py:863-900` | **Sprint 3 改为受控参数化探针合成** |

#### 1.3 复杂度 Top 10（radon，实测于 `main` @ `v0.5.0` / `a9c3767`）

| CC | 文件:行 | 函数 | 处理策略 |
| --- | --- | --- | --- |
| **192/191 → 3/4** | `graph/aligner.py` | `DeterministicEntityAligner` / `.align`（`S2-4` 已拆为 9 规则注册表） | `✅ Done`（PR `#16` / `16a8d7c`） |
| **78 → 4** | `deduction/collaboration.py` | `AsyncCollaborationCoordinator.run`（`S2-5` 已拆为 `CollaborationPhase` FSM） | `✅ Done`（`S2-5`） |
| 103 | `sandbox/probe_synthesis.py:440` | `synthesize_live_probe` | 登记 [docs/TECHDEBT.md](TECHDEBT.md)，按需拆分 |
| 79 | `cli/commands/run.py:54` | `handle_pipeline` | 登记 [docs/TECHDEBT.md](TECHDEBT.md)，按需拆分 |
| 67 | `lab/template.py:499` | `validate_document` | 登记 [docs/TECHDEBT.md](TECHDEBT.md)，按需拆分 |
| 60 | `workspace/runs.py:482` | `_build_run_record` | 登记 [docs/TECHDEBT.md](TECHDEBT.md)，按需拆分 |
| 60 | `sandbox/probe_profile.py:447` | `load_probe_profile` | 登记 [docs/TECHDEBT.md](TECHDEBT.md)，按需拆分 |
| 56 | `closure/brief.py:77` | `build_remediation_brief` | 登记 [docs/TECHDEBT.md](TECHDEBT.md)，按需拆分 |
| 56 | `workspace/discovery.py:74` | `discover_workspace` | 登记 [docs/TECHDEBT.md](TECHDEBT.md)，按需拆分 |
| 50 | `agentcore/strategist_tools.py:280` | `validate_dispatch_preflight` | 登记 [docs/TECHDEBT.md](TECHDEBT.md)，按需拆分 |
| 47 | `closure/planner.py:49` | `_extract_chain_context` | 登记 [docs/TECHDEBT.md](TECHDEBT.md)，按需拆分 |
| 46 | `agentcore/config_tools.py:190` | `_parse_yaml_sections` | 登记 [docs/TECHDEBT.md](TECHDEBT.md)，按需拆分 |

#### 1.4 覆盖洼地与处置策略

| 模块 | 覆盖率 | 未覆盖 | 处置策略 |
| --- | --- | --- | --- |
| `lab/waf.py` | **0%** | 29 | **Sprint 1 必测**（全仓唯一允许变更控制面的写路径） |
| `lab/builder.py` / `lab/target.py` | 31% / 33% | 303 / 93 | **冻结，不追测试覆盖**（核心包门禁剔除 `lab/` 绑架） |
| `cli/commands/{workspace,lab,common,source}.py` | 31%~60% | 174 | 随入口与评测按需补测，不单独列高优 Sprint |
| `agentcore/llm.py` | 48% | 26 | **Sprint 1 随遥测拆分一并补测** |
| `collectors/live/{wazuh,safeline}.py` | 53% / 67% | 97 / 73 | **Sprint 3 随上下文对齐补齐只读契约测试** |

#### 1.5 本地环境注意（影响复现）

- pip 默认指向 `http://mirrors.tencentyun.com/pypi/simple`，该镜像代理被重置 → **必须显式换源**；
- 系统无 `ensurepip` → **无法创建带 pip 的 venv**，只能用 `--user --break-system-packages`；
- pypi.org 与 files.pythonhosted.org 直连可达。

```bash
python3 -m pip install --user --break-system-packages \
  --index-url https://pypi.org/simple pytest pytest-cov ruff mypy radon
```

---

### 2. Sprint 1 — 质量门禁收口与遥测底座（Issue `#8`，已完成）

> 目标：在冻结重型基建的前提下，将工程门禁锁死，并补齐 Sprint 2 量化评测必需的细粒度成本与行为遥测。

| ID | 状态 | 任务 | 文件 | 验收标准 | 工时 |
| --- | --- | --- | --- | --- | --- |
| **S1-1** | `✅ Done` | 核心包覆盖率门禁与棘轮 | `.github/workflows/ci.yml`、`pyproject.toml` | CI 对核心引擎包（`models/graph/deduction/agentcore/sandbox/closure/service`）执行 `--cov-fail-under=85`，避免被冻结的 `lab/` 拉低（PR `#12` / `a090d6a`） | 0.5d |
| **S1-2** | `✅ Done` | `mypy --strict` 19 处错误收敛与开关启用 | `pyproject.toml`、`deduction/collaboration.py` 等 10 文件 | `strict = true` 达到 **0 error**，无 blanket ignore（PR `#12` / `a090d6a`） | 1d |
| **S1-3** | `✅ Done` | Ruff 口径归一 | `pyproject.toml:49`、`AGENTS.md` §4 | 明确 `S` 安全规则口径并保持本地与 CI 一致（PR `#12` / `a090d6a`） | 0.2d |
| **S1-4** | `✅ Done` | `lab/waf.py` 唯一控制面写路径安全单测 | `tests/test_lab_waf.py` | 覆盖非声明应用/越权目标拒绝与零写操作；`lab/waf.py` **100%** 覆盖（PR `#12` / `a090d6a`） | 0.5d |
| **S1-5** | `✅ Done` | 细粒度成本与行为遥测埋点 | `agentcore/llm.py`、`agentcore/harness.py`、`deduction/collaboration.py`、`workspace/runs.py` | 拆分 `prompt_tokens` / `completion_tokens`，记录 `elapsed_ms`、`probes_sent` / `waf_triggered` / `wasted_probes` 并持久化 `--save-run`（PR `#12` / `a090d6a`） | 1d |
| **S1-6** | `✅ Done` | 版本口径对齐与冻结边界声明 | `pyproject.toml`、`CHANGELOG.md`、`AGENTS.md` | `0.3.0` 与 `[0.3.0]` CHANGELOG 对齐（`815c787`） | 0.2d |

**Sprint 1 出口条件**：CI 核心包覆盖率门禁与 `mypy --strict src`（0 error）全绿；`tests/test_lab_waf.py` 通过；遥测 JSON 落盘可用（Issue `#8` 已关闭）。

---

### 3. Sprint 2 — 量化评测基准 + 精准热点重构（Issue `#9`，已完成）

> 目标：建立不依赖重型容器/KVM 的量化评测体系，为后续 Prompt 调优、模型切换和上下文对齐提供硬指标锚点；并在此护航下只拆解直接影响审计精准度的 2 个核心复杂度热点。
> 注：**明确砍掉原规划 `S2-7`（`lab/builder.py` / `lab/target.py` 生命周期补测）以及与核心推理无关的批量 CC 清偿。**

| ID | 状态 | 任务 | 文件 / 载体 | 验收标准 | 工时 |
| --- | --- | --- | --- | --- | --- |
| **S2-1** | `✅ Done` | 轻量评测运行器与指标面板 | `benchmarks/eval/`、`scripts/run_eval.py` | 纯 stdlib + 本地轻量 HTTP 靶桩 + `LocalRuleSandbox`，零 Docker/KVM 依赖，聚合 Recall / FPR / Gate / WAF / Token / P50 & P95（PR `#13` / `e9abfe8`） | 3d |
| **S2-2** | `✅ Done` | 20 用例回归评测样本集 | `benchmarks/eval/cases.json` | 覆盖 **TP(6) / TN(6) / WAF 拦截(4) / 配置漂移与路由改写(4)**，20/20 PASS（PR `#13` / `e9abfe8`） | 4d |
| **S2-3** | `✅ Done` | 固化评测基线与 CI 回归 | `docs/BENCHMARK.md`、`benchmarks/eval/baseline.json`、`.github/workflows/ci.yml` | 产出基线并接入 `--baseline` diff 与 `--fail-on-regression` CI 检查（PR `#13` / `e9abfe8`） | 1d |
| **S2-3b** | `✅ Done` | 遥测语义修正、纯 stdlib 结构化日志与发布工程收敛 | `deduction/collaboration.py`、`observability.py`、`py.typed`、`Makefile`、`.github/workflows/release.yml` | 1) 按 `probe_executed` 拆清 `probes_sent` / `wasted_probes` / `unexecuted_probes` 并修正 `waf_triggered` 判据与评测分母，重算 `baseline.json`；2) 新增纯 stdlib `wallfacer.observability`（`contextvars` + JSON line）接入执行链；3) 补 `src/wallfacer/py.typed`、顶层 `Makefile`（`make check`）与 `release.yml` `SHA256SUMS` + provenance attestation（PR `#14` / `50b7048`） | 0.5d |
| **S2-4** | `✅ Done` | 精准重构 #1：`aligner.align` 规则表化 | `src/wallfacer/graph/aligner.py`、`tests/test_aligner_rules.py` | 抽出 `AlignmentRule` / `AlignmentContext` / `AlignmentMatch` 与 `DEFAULT_ALIGNMENT_RULES` 9 条规则表，`align` 由 CC 191 降至 **CC 4**（全模块最高 CC 18）；补全每条规则边界测试、固定种子不变量与 `orders-benchmark` 12 条对齐边黄金回归，评测基线零退化（PR `#16` / `16a8d7c`） | 3d |
| **S2-5** | `✅ Done` | 精准重构 #2：`collaboration.run` 状态机显式化 | `src/wallfacer/deduction/collaboration.py`、`tests/test_collaboration_fsm.py` | 抽出 `CollaborationPhase` 枚举 + `COLLABORATION_TRANSITIONS` 转移表 + `_CoordinatorSession`，`run` 由 CC 78 降至 **CC 4**（新增方法最高 CC 11）；补表驱动状态机/版本/优先级裁剪与并发交错不变量测试，**评测基线零退化** | 3d |

**Sprint 2 出口条件**：一条命令完成全量评测并生成 `docs/BENCHMARK.md` 基线；`aligner.align` 与 `collaboration.run` 两处 rank F 热点清零且评测分数无退化；形成“改 Prompt/换模型/改引擎先跑 eval diff”的铁律。

---

### 4. Sprint 3 — 核心深水区（Issue `#10`，两段式交付）

> 为防止 12 项任务在同一迭代周期内并行导致主线失焦，Sprint 3 明确拆分为两段连续交付：
> - **M3-A（主线上下文对齐 · `v0.4.0-rc1`）**：`S3-1`..`S3-6` 优先闭环，不被容器仿真基础设施阻塞；
> - **M3-B（运行时仿真沙箱 · `v0.4.0`）**：`SB-1`..`SB-5` 在 M3-A 主线指标验证后接续交付（`SB-6` 保持 P3 延后）。

#### 4.1 M3-A — 静态审计与运行时上下文精确对齐（`S3-1..S3-6`）

> 目标：打通 `ConfigReconAgent` / 只读 live collectors 与 Stage 3/4 载荷验证之间的数据断层，用精确的静态+运行时约束驱动探测，显著降低误报率、无效探测率与 Token 消耗。

| ID | 状态 | 任务 | 文件 | 验收标准 | 工时 |
| --- | --- | --- | --- | --- | --- |
| **S3-1** | `✅ Done` | 修复协作阶段配置根断层 | `src/wallfacer/service/pipeline.py` (`resolve_workspace_collaboration_roots`) | `collaborate()` 向 `AsyncCollaborationCoordinator` 传入合并后的 `resolve_workspace_code_roots(ws) + resolve_workspace_config_roots(ws)`，使 Stage 3/4 可读取 Nginx/Compose/WAF 配置文件 | 0.5d |
| **S3-2** | `✅ Done` | 确定性 `VerificationContextCompiler` | `src/wallfacer/models.py`、`src/wallfacer/deduction/context_compiler.py` | 零 LLM Token 成本，沿 `AttackChain` 编译强类型 `VerificationContext`：1) **入口契约**（叠加 Nginx/Ingress `location`/`rewrite` 后的真实外部路径、HTTP Method、参数载体、鉴权前提）；2) **防线画像**（WAF `block`/`detect_only`、生效规则族/正则摘要、EDR 策略）；3) **Sink 判据**（漏洞类型与无害触发特征） | 4d |
| **S3-3** | `✅ Done` | `ThreatStrategistAgent` 首轮约束注入 | `src/wallfacer/deduction/collaboration.py`、`agentcore/strategist_tools.py` | `plan_initial()`、`react_to_observations()` 与 `expand_chain_anchor` 自动携带脱敏后的编译态 `VerificationContext`（PR [#29](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/29) / `3d50692`） | 2d |
| **S3-4** | `✅ Done` | `dispatch_verification_task` Pre-flight 约束校验 | `src/wallfacer/agentcore/strategist_tools.py`、`deduction/collaboration.py` | 在入队前对探测请求做确定性拦截（路由偏差 / Method 不匹配 / 重复撞击已阻断规则载荷）并返回结构化原因；不计入发包且记录 `preflight_rejections` 遥测（PR [#29](https://github.com/kentzjh-cmd/cyber-wallfacer/pull/29) / `3d50692`） | 3d |
| **S3-5** | `✅ Done` | `LiveHttpSandbox` 参数化受控探针合成 | `src/wallfacer/sandbox/live.py`、`tests/test_live_{probe_synthesis,collectors_contract}.py` | 在严守 loopback/RFC1918、无破坏性 canary、预算熔断边界的前提下，支持从 `VerificationContext` + `ExploitHypothesis` 自动实例化请求，摆脱对静态手写 `probe.json` 的强绑定；补 `collectors/live/{safeline,wazuh}.py` 只读契约单测（`feat/m3a-live-probe-synthesis`） | 4d |
| **S3-6** | `✅ Done` | 多模型评测对比与回归验收 | `docs/BENCHMARK.md` | 在 Sprint 2 同一套评测集（至少覆盖 **2 个不同 LLM 模型**）跑出前后对比：验证 **FPR 下降、无效探测率下降、WAF 拦截判准率上升、单次审计 Token 与平均轮次下降** | 2d |

**M3-A 出口条件**：在 `docs/BENCHMARK.md` 上证明对齐增强版在 2 个不同模型上均显著优于 Sprint 2 基线（FPR、无效探测率、Token 成本三项正向改善），且 `juice-shop-container` 实弹冒烟无需手写专属新探针即可覆盖目标路径。

#### 4.2 M3-B — 运行时仿真沙箱（Runtime Emulation Sandbox，`SB-1..SB-6`）

> **⚠️ 已被 [docs/SANDBOX_PLAN.md](SANDBOX_PLAN.md) 收敛替代（2026-12-04）**：本节 `SB-1`..`SB-6` 保留为历史立项依据，
> 实际执行以 SANDBOX_PLAN 的 `S0`..`S5`（里程碑 `SB-A`/`SB-B`/`SB-C`）为准。差异：新增 **L1 契约靶标（零 Docker）**
> 与**结论强度分层**、**trivy 移出 CI**，并新增**真实实验对接约束**（SANDBOX_PLAN §11）。逐项映射见 SANDBOX_PLAN §9。

> 目标：把当前「纸面」的全栈双容器编排（`generate_sandbox_compose` 仅渲染 YAML 字符串、无执行器）落地为一个**自包含、确定性、可进 CI 的运行时仿真环境**，实证三类门控：**运行时环境配置检查**、**系统漏洞分析**、**WAF 规则分析**，并首次将 **EDR 静默（`EDR_EVASION`）从静态快照推断升级为沙箱实测证据**。
> 定位：与 `S3-5`（参数化探针合成）互补——S3-5 解决「探针怎么来」，本节解决「探针打到哪里、打完看什么」。不触碰已冻结的 `lab/` 模板体系。

##### 拓扑（单 compose，`internal: true`，发布端口仅绑定 `127.0.0.1`）

```text
sandbox-net (internal)
├─ waf-nginx        nginx + modsecurity (CRS)，audit log 挂出供 event_id 解析
│    └─→ target      Ubuntu 容器：web app + SQLite（DB 合并在目标容器内，零额外容器）
│                     ├─ provisioning → runtime-config.json（真实路由/nginx 改写/鉴权/env 快照）
│                     └─ trivy 扫描 → baseline.json（系统漏洞基线快照）
├─ edr-manager      EDR 控制平面（CI 档：纯 stdlib MockEdrControlPlane）
│    └─← edr-agent   目标容器内 agent 桩（心跳 + 按策略上报告警）
└─ canary-imds      真 Mock IMDS（169.254.169.254 路径 + 固定 credential 响应）
```

关键取舍：**DB 使用 SQLite 合并在目标容器内**（与 `orders-benchmark` 语义一致、少一个容器）；`wazuh-manager` 单容器验收档（复用 `collectors/live/wazuh.py` 只读适配器）作为 optional profile 延后交付，不进 CI。

| ID | 状态 | 优先级 | 任务 | 文件 | 验收标准 | 工时 |
| --- | --- | --- | --- | --- | --- | --- |
| **SB-1** | `✅ Done` | P1 | compose 拓扑硬化：真 Mock IMDS（169.254 路径 + canary credential）、coraza audit log 挂载、healthcheck、镜像 pin、资源限制与只读挂载 | `src/wallfacer/sandbox/local.py`（`generate_sandbox_compose`）、`templates/` | 渲染出的 compose 具备有语义的 canary 响应；audit log 可被 `event_id_pattern` 解析；全部镜像 pin tag、无 `latest`；模板单测覆盖新语义 | 1d |
| **SB-2** | `✅ Done` | P1 | `MockEdrControlPlane`（纯 stdlib HTTP 控制平面）：agent 注册/心跳（`agent_status: online/offline`）、策略分发（`policy_mode: block/detect_only`）、告警查询 API + 目标容器内 agent 桩（心跳 + 按策略规则上报告警） | 新增 `src/wallfacer/sandbox/edr_plane.py` | 对上层暴露与 `EdrCollector` 相同的只读快照契约；零第三方依赖；`policy_mode` 切换即时生效；单测覆盖心跳/策略/告警三面 | 2d |
| **SB-3** | `✅ Done` | P1 | 沙箱内快照生产者：provisioning 产出 `runtime-config.json`（真实路由/nginx 改写/Method/鉴权/env）+ trivy 产出 `baseline.json` → 挂载到 `sandbox/artifacts/` 并原样喂现有 `collectors/{nginx,baseline}.py` 离线管道进图谱 | `sandbox/` provisioning 脚本、`src/wallfacer/sandbox/` | 配置漂移检测（静态审计 vs 运行时快照）与 P2 门控判定消费沙箱实测快照；零新判定代码，仅快照生成 | 1.5d |
| **SB-4** | `✅ Done` | P1 | EDR 静默实测：沙箱 `SUPPORTED_STAGES` 扩展 `EDR_EVASION`，新增 `observe_edr(chain, window)` 协议方法；探针重放后按相关性窗口查询控制面告警（复用 `WAZUH_RULE_TACTICS` tactics 映射） | `src/wallfacer/sandbox/{__init__,local,live}.py`、`src/wallfacer/deduction/engine.py` | sink 触发 + 窗口内无告警 → `edr_silent_observed` 证据 + `BYPASSED`；sink 触发 + 仅 detect_only 告警 → 「可见不可阻断」证据；`gate-p1-edr` 可选消费实测证据（保留静态快照推断为降级路径） | 2d |
| **SB-5** | `❄️ Frozen` | P2 | factory 第三档 `kind: compose` 执行器（`up → health → replay → down`，subprocess 显式参数列表）+ docker 不可用/超时优雅降级到 L0 并记录 `sandbox_backend=downgraded` 遥测；`benchmarks/eval` 增加 L1 冒烟用例（CI 无 docker 时 skip） | `src/wallfacer/sandbox/factory.py`、`benchmarks/` | 降级路径结论为 `INCONCLUSIVE` 而非假成功；eval 冒烟在无 docker 环境 skip 不红 | 2d |
| **SB-6** | `❄️ Deferred` | P3 | `wazuh-manager` 单容器验收档（仅 55000/1514/1515，不拉 indexer/dashboard）对接 `collectors/live/wazuh.py` 冒烟 | `templates/`、`docs/` | manual-only optional profile；`EdrCollector` 快照契约与 Mock 档一致，factory 开关切换 | 延后 |

**SB 出口条件**：E2E 起一套内存 ≤ 512MB（wazuh 验收档另计）；CI 仅跑 Mock 档；EDR 静默场景产出可落盘 `Evidence`（无证据禁写结论护栏不变）；不新增任何 Python 第三方依赖。

---

### 5. Sprint 4 — 轻量化 Agent 入口暴露（Issue `#11`，已排期）

> 目标：在审计内核与评测指标过硬之后，将能力以最小摩擦暴露给外部 Coding Agent 与 CI 流水线。Web 工作台深度美化与复杂连接器延后。

| ID | 状态 | 任务 | 验收标准 | 工时 |
| --- | --- | --- | --- | --- |
| **S4-1** | `✅ Done` | `wallfacer gaps --json` | 输出带版本号的稳定结构化缺口清单（`{gap_type, evidence, impacted_chains, suggested_action}`），动作与 `agentcore` 工具一一对应 | 3d |
| **S4-2** | `✅ Done` | manifest 轻量 Schema 校验 + `wallfacer discover --dry-run` | stdlib 实现 `wallfacer.yaml` 与 `options` 校验（精确报错路径）；`discover` 自动嗅探源码/IaC/代理配置产出候选 manifest diff，**默认不写盘**，需 `--write` | 5d |
| **S4-3** | `✅ Done` | 零依赖 `wallfacer mcp`（stdio MCP Server）+ 越权测试 | 暴露 `record_gate_verdict` / `query_graph` / `replay_in_sandbox` / `read_code_context`，**全部复用 `agentcore` 证据与权限护栏**；必含外部 Agent 尝试无证据写 `CLOSED` 被拦截的负向单测 | 5d |
| **S4-4** | `✅ Done` | `skills/wallfacer/SKILL.md` + 本仓 CI 无人值守 | 提供面向 Claude Code / Codex 的标准剧本；本仓库 CI 接入 `wallfacer run --format sarif` 产出 SARIF 扫描结果 | 2d |

**Sprint 4 出口条件**：外部 Coding Agent 可通过 `discover` → `gaps --json` → `mcp` 完成端到端验证与修复闭环，且机制上无法绕过 `enforce_verdict_evidence`。

---

### 6. 里程碑与发布

| 里程碑 | 覆盖 Sprint | Issue | 版本 | 当前进度 | 发布判据 |
| --- | --- | --- | --- | --- | --- |
| **M1 门禁与遥测** | S1 | `#8` | `v0.3.0` | `✅ 6/6 (100%)` | 核心包覆盖率与 `mypy --strict` 门禁生效；`lab/waf.py` 补测；细粒度 Token/耗时/探测遥测上线；版本号对齐 |
| **M2 评测与精准清偿** | S2 | `#9` | `v0.3.1` | `✅ 6/6 (100%)` | 20 案例评测集、正交遥测口径、stdlib 日志、`docs/BENCHMARK.md` 与 `aligner.align` / `collaboration.run` rank F 清零全部完成，评测零退化 |
| **M3-A 上下文精确对齐** | S3 (主线) | `#10` | `v0.4.0-rc1` | `✅ 6/6 (100%)` | `VerificationContextCompiler` + Pre-flight 校验 + 参数化探针上线；在 ≥2 个 LLM 模型上跑赢 M2 基线指标 |
| **M3-B 运行时仿真沙箱** | S3 (增补) | `#10` | `v0.4.0` | `✅ 18/28 (64%, L2 Frozen)` | 按 [docs/SANDBOX_PLAN.md](SANDBOX_PLAN.md) 的 `SB-A`/`SB-B`/`SB-C` 交付：L1 契约靶标（零 Docker）+ L2 真实最小闭环 + EDR 静默实测 + 结论强度分层；真实实验对接约束（G1–G6）满足，`SB-6` 延后 |
| **M4 Agent 入口闭环** | S4 | `#11` | `v0.4.0` | `✅ 4/4 (100%)` | `gaps --json` + `discover` + `mcp` + `SKILL.md` 齐备，外部 Agent 闭环与证据护栏负测通过 |
| **M5 真实上游靶场闭环** | S5 | — | `v0.4.0` | `✅ 6/6 (100%)` | 以真实上游开源项目（SearXNG，commit `4101794`）跑通完整白盒闭环：182 findings → 152 链 → 20 条带 source-to-sink 路径 → 实弹 SSRF 确认 → 5 条排序补救方案；过程中修复 4 项**通用**平台缺陷 |
| **M6 运行时 EDR 证据闭环** | S6 | — | `v0.4.0` | `✅ 3/3 (100%)` | `edr_evasion` 门控从静态姿态快照升级为运行时证据，并精确归属到监控该链靶机工作负载的 EDR 智能体；实测推翻了快照结论（`policy_mode=block` → `edr_silent_observed`，门控翻转为 bypassed） |
| **M7 自动化补救闭环** | S7 | — | `v0.5.0` | `✅ 4/4 (100%)` | MCP `wallfacer_get_remediation_brief` 工具、良性对照闭环回归护栏（拦截破坏正常请求的过宽修复），以及可直接贴进 PR 的 `pr_proof_block` 全部交付 |
| **M8 多语言静态提取器** | S8 | — | `v0.5.0` | `✅ 4/4 (100%)` | 在 Python 与 TypeScript/Express 之外，新增 **Go**（`net/http`、Gin、Echo、Chi）与 **Java Spring**（Spring Boot / Spring MVC）的零依赖路由、认证中间件与调用图提取，统一挂在共享的 `CodeStructureExtractor` 协议之下 |
| **M9 真实公网蓝队试点与登录态闭环** | S9 | — | `v0.6.0` | `✅ 4/4 (100%)` | 在远端云主机完成端到端蓝队试点（`usememos/memos v0.18.2` + 公网 HTTPS ModSecurity OWASP CRS + SSH 直连隧道 + 远端 `wazuh-agent` → 本地 Manager），交付 `AuthSessionProvider` + `verify_tls`、Go 跨文件路由组传播、`${ENV_VAR}` 占位符豁免与自建 Nginx/宿主机缓解建议（[docs/MEMOS_CLOUD_PILOT_REPORT.md](MEMOS_CLOUD_PILOT_REPORT.md)） |
| **M10 Coding Agent 接入、访问控制审计与 CVE 验证** | S10 | — | `v0.6.0` | `✅ 4/4 (100%)` | 带 `disabled_layers` 的 MCP 引导式冷启动接入、带差分探针的多角色 IDOR/BOLA 与鉴权绕过审计、带升级闭环的系统/组件 CVE 可达性验证，以及非破坏性 P1–P3 CVE 动态运行时验证（PR `#68`–`#71`，详见 [docs/TASKS.md](TASKS.md) §4.7） |
| **M11 确定性 APT 逆推核心与全局咽喉点收敛** | S11 | — | `v0.6.0` | `✅ 5/5 (100%)` | `PrimitiveType` + 控制面适用性矩阵（严禁基于盲区控制面执行 P1 早剪枝）、正交 `detection_coverage`、`deduce_from_crown_jewels()` + `Assume Breach`、跨链贪心 Choke Point 排序，以及 `benchmarks/eval/` 0-Token 回归用例 |
| **M12 双图探索谱系、可复核证据收据与 ModelPool 路由** | S12 | — | `v0.6.5` | `✅ 7/7 (100%)` | 纯 stdlib `ExplorationGraph`（追加写 `exploration.jsonl` + `TRACE_REF` + `audit_anchors`，Neo4j 保持冻结）、指纹失效 `--resume-run`、`CodeAuditAgent` ↔ `ConfigReconAgent` 线索回流与 `agent_engine.py` 预算透传、`TerminationReason`、`HttpReceipt` + 逐字引用校验（保留 `raw_ref`），以及 `ModelPool` 路由（优先级列表、429/500/超时自动冷却切换、Planner/Worker 分级路由） |
| **M13 意图驱动闭环、只读防御 Worker、技能契约与刹车** | S13 | [#84](https://github.com/kentzjh-cmd/cyber-wallfacer/issues/84) | `v0.7.0` | `✅ 7/7 (100%)` | `AuditIntent` / `WorkerReceipt` + 意图租约与 0-intent 完成语义、首批 Trivy/Semgrep 只读 Worker（argv 前缀白名单 + nonce 隔离，排除红队进攻性二进制工具）、内部 `playbooks/` + 机器可校验技能契约（`test_skill_contract.py`）、有界 `select_many` 非破坏性探针、Coverage Delta 停滞刹车，以及实弹沙箱与逆推引擎的按需拆解 |
| **M14 高级 APT 平面、MCP 扩充与轻量可视化** | S14 | — | `v0.8.0` | `✅ 4/4 (100%)` | M14-1（PR `#95`）、M14-2（PR `#96`）、M14-3（PR `#98`）与 M14-4（PR `#99`）已全部交付：正交 `HOST`/`CLOUD` P2 适用性 + Identity Pivot + 局部 Gate/Edge 级 `requires_all` AND 前置条件、K8s RBAC/NetworkPolicy/AWS IAM/CI Runner 离线快照采集器与 `examples/k8s-iam-ci-lab/`、MCP 暴露 Assume Breach / Choke Point / 增量恢复（`M14-3`），以及 `web/` 轻量 SVG/Mermaid 覆盖率与谱系面板（`M14-4`） |

---

### 7. 风险与对策

| 风险 | 概率/影响 | 对策 |
| --- | --- | --- |
| 评测集样本本身存在偏差或过拟合靶桩 | 中/中 | 样本必须包含真实代码/配置/WAF 规则快照的负样本与改写样本；至少在 2 个不同 LLM 上跑对比 |
| `VerificationContext` 编译丢失边界情况导致误拦合法探测 | 中/高 | Pre-flight 校验只拦截“确定性冲突”（如路由不存在/Method 绝对不匹配），不确定时放行并在评测集跟踪 Recall 变化 |
| `aligner.align` 与 `collaboration.run` 拆解引入隐蔽回归 | 中/高 | 先落 S2-1~S2-3 评测基线再重构；单 PR ≤ 400 行，用 `orders-benchmark` 12 条对齐边 + 评测集双保险 |
| 覆盖率门禁上线后因冻结目录波动拉红 CI | 中/中 | 门禁作用域明确限定为核心引擎包（`models/graph/deduction/agentcore/sandbox/closure/service`），不与 `lab/` 绑定 |
| 外部 Agent 通过 MCP 绕过证据守卫 | 低/高 | MCP 服务端强制复用 `agentcore.enforce_verdict_evidence` 与红线校验，配套负向回归测试 |
| 跨 `run_id` 复用已证伪 `Intent` 在代码或配置变更后掩盖新引入风险 | 中/高 | 将探索图证伪缓存键绑定到关联资产/文件内容指纹（复用 `paths.py` 与 `attributes.py` staleness 机制），任何变更自动失效旧证伪 |
| M13 一次性封装过多外部安全 CLI 导致子进程安全边界与 CI 矩阵膨胀 | 高/中 | M13 首批收敛为 **Trivy**（SCA/SBOM + IaC）与 **Semgrep**（定向 SAST）两个只读 Worker，统一走 `WorkerReceipt` 契约；Grype/OSV-Scanner/Checkov/OPA 预留协议扩展点 |
| 通用 AND-OR 超图遍历引发路径爆炸并破坏 `AttackChain` / SARIF / MCP 消费端 | 中/高 | M14 将合取条件限定为局部 Gate/Edge 级 `requires_all` 前置条件而非完整超图枚举，保持 `AttackChain` 数据契约平滑兼容 |
| 自主 Planner 循环在无新发现时持续空转烧 Token | 高/中 | `ModelPool` 分级路由/冷却已在 M12 落地（Planner 走强推理档，检索/提取 Worker 走低成本或本地档）；并在 M13 将 Coverage Delta 停滞刹车内置进 `CollaborationBudget` |

---

### 8. 明确不做与冻结清单（本轮）

- ❄️ **冻结靶场形态扩展**：KVM 模式（`templates/juice-shop-node.yaml`、`dev/vm/`）标记只读维护，**不新增靶场模板**，不做 `lab/builder.py` / `lab/target.py` 的低 ROI 覆盖率补测；
- ❄️ **冻结 Neo4j 新特性开发**：保持 `GraphStore` 接口兼容与现有 CI 集成，不再为单机分析新增重型 Cypher 逻辑，默认走 `SecurityGraph`；
- ❌ **不引入新的运行时第三方依赖**：保持 `models.py` 及核心路径纯 Python stdlib 可移植性；
- ❌ **不做全面降 CC 运动**：除 `aligner.align` 与 `collaboration.run` 外，其余高 CC 函数仅登记 [docs/TECHDEBT.md](TECHDEBT.md) 按需重构；
- ❌ **延后低杠杆功能**：Web 工作台 UI 深度美化、AWS/阿里云/Defender 在线连接器、多租户与审批流。（Go/Java AST 抽取器与 Web SSE 实时推送通道原列于此，二者已分别作为 **M8** 与 `#54` 只读仪表盘工作交付，不再属于延后范围。）
- ❌ **明确放弃核心流程之外的重型平台基建（ARTEX 对标收敛）**：跨 run 持久化记忆库 / 通用 Agent Memory DB、OpenAPI 契约、进程级 worker 并发重写、独立 ADR 目录与贡献者扩展手册，均不纳入本轮 Sprint，确保单人迭代聚焦在 M2 重构与 M3 静态-运行时上下文对齐。（Web SSE 实时推送通道原列于此，已随 `#54` 只读仪表盘工作交付，不再属于放弃范围。）

---

### 9. M10 之后防御侧演进路线图（`M11–M14`，`v0.6.0` ~ `v0.8.0`）

> **演进定位**：严格保持 Cyber Wallfacer 的蓝队白盒防御与**非利用式验证（Non-Exploitative Verification）**定位——不引入主动漏洞利用载荷或自动化进攻执行，而是围绕两条主线升级：（1）**Agent 编排与双图数据交换**（`ExplorationGraph` + `AuditIntent` + 只读防御 Worker + `ModelPool`）；（2）**APT 级攻击链逆推核心**（`PrimitiveType` 控制面适用性矩阵 + Crown-Jewel 双向逆推 + Identity Pivot / 局部 AND 条件 + 跨链 Choke Point 收敛）。
> **排期原则**：按“最低风险、最快见效”排序——先落地纯 0-Token 确定性引擎修复与全局咽喉点排序（`M11`），再铺平双图谱系底座与多模型容错（`M12`），随后开放带收敛刹车的 `AuditIntent` 编排与只读工具层（`M13`），最后补齐高级 APT 平面采集、MCP 暴露与轻量工作台可视化（`M14`）。

#### 9.1 `M11–M14` 三条不可妥协护栏

1. **0-Token 确定性快路径不可退化**：基础同步、跨层对齐、确定性 P1–P3 剪枝、`cve_verifier.py` 静态初筛与 `wallfacer-core-eval-v1`（20/20）回归基线持续零 LLM 可运行。
2. **证据强绑定与防注入隔离**：所有结论保留 `evidence_refs` / 源码行号校验与 `enforce_verdict_evidence`；外部扫描器输出与代码注释文本进入 Planner 前统一做 Schema 归一化与 Prompt-Injection Framing。
3. **轻量自研内核与冻结边界**：继续基于 `src/wallfacer/agentcore/` 演进，不引入新的运行时 Python 第三方依赖；**Neo4j 保持冻结**（`ExplorationGraph` 与 `audit_anchors` 采用纯 stdlib 落盘在 `runs/<run_id>/`）。

#### 9.2 阶段总览

| 里程碑 | 目标版本 | 主题 | 核心解决的痛点 | 关键产出 |
| --- | --- | --- | --- | --- |
| **M11** | `v0.6.0` | 确定性 APT 逆推核心与全局咽喉点收敛 | 应用层越权（`IDOR`/`AUTH_BYPASS`）被 EDR 盲区误剪枝、单 `CODE_SINK` 锚点局限、单链点状修复杠杆低 | `PrimitiveType` 控制面适用性矩阵、正交 `detection_coverage`、`deduce_from_crown_jewels()` + `Assume Breach`、跨链贪心 Choke Point 排序、0-Token 回归用例 |
| **M12** | `v0.6.5` | 双图谱系底座、可复核证据收据与 `ModelPool` | 阶段间丢失线索；预算耗尽与正常完成无法区分；`chains.json` 丢弃 `raw_ref`；单模型 429/500 中断任务 | 纯 stdlib `ExplorationGraph`（`exploration.jsonl` + `TRACE_REF`）+ `audit_anchors`、指纹失效 `--resume-run`、`agent_engine.py` 预算透传、`TerminationReason`、`HttpReceipt` + 逐字引用校验、`ModelPool` 冷却与分级路由 |
| **M13** | `v0.7.0` | 意图驱动闭环、只读 Worker、技能契约与刹车 | 单向瀑布流僵化；缺少 SCA/SAST/IaC Worker 与深度 CVE 剧本；技能与模型静默漂移；单探针局限 | `AuditIntent` / `WorkerReceipt` + 租约与 0-intent 完成、Trivy/Semgrep Worker（argv 白名单 + nonce 隔离，排除红队二进制工具）、内部 `playbooks/` + `test_skill_contract.py`、有界 `select_many` 非破坏探针、Coverage Delta 刹车 |
| **M14** | `v0.8.0` | 高级 APT 平面、MCP 暴露与轻量可视化 | P2 主机/出向门控未按原语隔离导致误判应用层漏洞、缺少身份切换与合取前置条件、CI/K8s/IAM 真实快照采集偏薄、工作台覆盖率与收敛视图缺失 | 正交 P2 适用性（`HOST`/`CLOUD`）+ Identity Pivot + 局部 Gate/Edge `requires_all` 前置条件、ControlPlane/CI 与 K8s RBAC/NetworkPolicy/IAM 快照夹具、MCP 暴露（`Assume Breach` / Choke Point / 增量恢复）、轻量 SVG/Mermaid 工作台面板 |

---
