# 技术债台账（实测真值版）

> **基线**：@ `650154e` / `v0.13.0`（`main`，2026-12-30；N7 与 Stage 6 收口后）。
> **实测范围**：`src/wallfacer/` **`72,579 / 72,603 LOC`**，共 **`188` 个模块**（`>500 LOC`：`51` 个文件）；`tests/` **`61,360 LOC`**，共 `151` 个文件。
> **配套文档**：[PRD](PRD.md) · [系统架构](ARCHITECTURE.md) · [迭代计划](ITERATION_PLAN.md) · [实时任务看板](TASKS.md) · [已交付里程碑](DELIVERED_MILESTONES.md)

本台账取代已过时的 `v0.8.1` 快照（该快照仍列举已拆分的 `models.py` (1,758 LOC)、已瘦身的 `config_tools.py` (1,562 LOC) / `session_tools.py` (1,350 LOC)、已迁入 `guardrails/` 的 `agentcore/confinement.py` (855 LOC)，并存在关于 `legacy/` 是否删除的自相矛盾表述）。`src/wallfacer/legacy/` 与 `src/wallfacer/web/` 均已从仓库**移除**。

---

## 1. 代码库体量与棘轮摘要（`scripts/budget_report.py`）

| 指标 | 当前（`main` @ `650154e`） | 预算 / 状态 |
| --- | --- | --- |
| `src/wallfacer` 总行数 | `72,579` | 上限 `72,603`（`-24`，OK） |
| `src/wallfacer` 模块数 | `188` | `51` 个文件 `>500 LOC` |
| `tests/` 总行数 | `61,360` | `151` 个测试文件 |
| 圈复杂度 CC `>= 15` 函数数 | `307` | AST 实测 |
| 圈复杂度 CC `>= 30` 函数数 | `94` | AST 实测 |
| 圈复杂度 CC `>= 50` 函数数 | `26` | AST 实测 |
| 压缩超长单行（`>= 160` 字符） | `109` | `107` 行处于 `160–490` 字符；`2` 行 `>490` 字符（最长 `621`） |

子包告警（位于 `+150` 缺陷修复缓冲内）：`service`（`10,329 / 10,322`，`+7`）、`deduction`（`9,098 / 9,060`，`+38`）、`workspace`（`3,980 / 3,960`，`+20`）。可收紧棘轮的子包：`collectors`（`-10`）、`sandbox`（`-24`）、`agentcore`（`-5`）、`cli`（`-21`）、`guardrails`（`-14`）、`(root)`（`-8`）。

---

## 2. 最大源码模块（`main` 上 `>1,000 LOC`）

| 排名 | 模块 | 行数 | 主要债务 / 处置建议 |
| --- | --- | --- | --- |
| 1 | `src/wallfacer/deduction/code_audit.py` | `1,325` | 下次修改时拆出 prompt/解析辅助函数 |
| 2 | `src/wallfacer/closure/planner.py` | `1,317` | 分离成本/排序逻辑与修复选项构造 |
| 3 | `src/wallfacer/collectors/code_go.py` | `1,296` | 已冻结的预热提取器，仅做缺陷修复 |
| 4 | `src/wallfacer/graph/aligner.py` | `1,189` | 若需新增对齐规则则拆分规则辅助函数 |
| 5 | `src/wallfacer/deduction/engine.py` | `1,188` | 门面模块，继续向内聚辅助模块委托 |
| 6 | `src/wallfacer/service/pipeline.py` | `1,162` | 拆出增量/推演编排辅助函数 |
| 7 | `src/wallfacer/cli/commands/run.py` | `1,139` | 拆分 `handle_pipeline`（`847` 行，CC `216`） |
| 8 | `src/wallfacer/graph/neo4j_store.py` | `1,095` | 增量开发冻结，仅保留最小一致性修复 |
| 9 | `src/wallfacer/workspace/runs.py` | `1,071` | 分离产物写入器与摘要构建器 |
| 10 | `src/wallfacer/agentcore/llm.py` | `1,034` | 将 HTTP 传输/SSE 解析与 `ModelPool` 解耦 |
| 11 | `src/wallfacer/graph/config_recon.py` | `1,033` | 分离 recon prompt/工具接线与主循环 |
| 12 | `src/wallfacer/sandbox/live.py` | `1,019` | 保持向 `live_*.py` 协作者委托 |

---

## 3. 实测函数热点（按圈复杂度 Top 25）

| 位置 | 函数 | CC | 行数 |
| --- | --- | --- | --- |
| `cli/commands/run.py:260` | `handle_pipeline` | 216 | 847 |
| `cli/render.py:268` | `render_report` | 130 | 422 |
| `service/actions/session_finding_actions.py:110` | `action_record_stateful_finding` | 110 | 281 |
| `collectors/cloud.py:343` | `_parse_k8s` | 109 | 276 |
| `deduction/code_audit.py:443` | `audit` | 102 | 421 |
| `graph/config_recon.py:303` | `recon` | 88 | 433 |
| `service/actions/graph_write_actions.py:324` | `action_record_code_finding` | 84 | 186 |
| `service/actions/verify_actions.py:155` | `action_record_gate_verdict` | 84 | 161 |
| `agentcore/harness.py:516` | `run` | 81 | 400 |
| `workspace/runs.py:794` | `_build_run_record` | 81 | 114 |
| `service/actions/verify_actions.py:333` | `action_run_pipeline` | 77 | 177 |
| `workspace/discovery.py:259` | `discover_workspace` | 67 | 291 |
| `deduction/engine_p3.py:50` | `evaluate_p3_gates` | 65 | 347 |
| `agentcore/exploration_fsm.py:227` | `observe_step` | 65 | 253 |
| `service/onboarding.py:478` | `check_workspace_readiness` | 64 | 248 |
| `sandbox/probe_profile.py:572` | `load_probe_profile` | 62 | 166 |
| `collectors/standards/iac_ir.py:201` | `_handle_k8s_doc` | 57 | 63 |
| `agentcore/llm.py:383` | `complete` | 55 | 213 |
| `closure/brief.py:90` | `build_remediation_brief` | 55 | 163 |
| `service/actions/config_write_actions.py:238` | `action_record_config_finding` | 55 | 160 |
| `service/gaps.py:130` | `analyze_workspace_gaps` | 54 | 366 |
| `closure/planner.py:618` | `_extract_chain_context` | 54 | 92 |
| `workspace/manifest.py:319` | `build_asset_manifest` | 52 | 61 |
| `collectors/cloud.py:196` | `_parse_terraform` | 51 | 146 |
| `workspace/schema.py:354` | `validate_workspace_manifest` | 50 | 251 |

---

## 4. 新增可读性债：为满足行数软上限而压缩的超长单行

在近期特性与修复迭代中，为满足 `budget_report.py` 500 行软上限，部分多参数调用与条件分支被压缩至超长单行（`160–490` 字符，另有 2 行超过 `490` 字符）：

- **规模**：**`109` 行 `>= 160` 字符**（`107` 行处于 `160–490` 字符，`2` 行 `>490` 字符；最长 **`621` 字符**）。
- **主要位置**：
  - `src/wallfacer/service/actions/graph_write_actions.py:504`（`621` 字符）、`:495`（`570` 字符）、`:487`（`338` 字符）
  - `src/wallfacer/collectors/standards/iac_ir.py:241`（`324` 字符）
  - `src/wallfacer/service/pipeline.py:912`（`316` 字符）
  - `src/wallfacer/deduction/code_audit.py:616`（`313` 字符）
- **偿还规则**：**禁止**仅为规避 500 行软上限而将多参数调用或分支压缩到同一行。下次触碰上述文件时，应展开压缩行并拆出内聚辅助函数（同时保持子包总 LOC 在预算内）。

---

## 5. 已偿还 / 已移除的历史债务

- `models.py`（1,758 LOC）→ 已拆分为纯 stdlib 包 `src/wallfacer/models/{enums,graph,chain,runtime}.py`。
- `agentcore/confinement.py`（855 LOC）、`framing.py`、`layered_anchors.py`、`layer_freshness.py` → 已统一迁入纯一层包 `src/wallfacer/guardrails/`。
- `cli/mcp_server.py`（2,525 LOC）→ 已拆解为 `src/wallfacer/cli/mcp/` 下 10 个标准正交原语（`cli/mcp_server.py` 现仅作轻量兼容壳）。
- `agentcore/config_tools.py` 与 `session_tools.py` → 已收口瘦身至 `service/actions/` 后方。
- `src/wallfacer/legacy/`（双 Agent 黑板）→ 已**删除**，并由 `tests/test_architecture_guard.py::test_legacy_package_does_not_exist` 机械锁定。
- `src/wallfacer/web/`（本地 `127.0.0.1` Web 工作台与 `serve` 子命令）→ 已在 N7 交互面收敛中**删除**。

---

## 6. 偿还纪律

1. **触碰即偿还**——不发起全局重构运动；仅在任务已触碰某热点时做局部拆分。
2. **保持行为与护栏不变**——`wallfacer-core-eval-v1`（20/20）、`make docs-guard` 与 `tests/test_architecture_guard.py` 必须保持全绿。
3. **预算诚实性**——严格执行 `python3 scripts/budget_report.py --strict`，不得通过压缩超长单行掩盖复杂度。
