# 技术债登记册

> 本登记册列出 `src/wallfacer/` 中**实测**出来的、已知体积偏大或复杂度偏高的结构性热点。
> 它是一份**登记册，而不是任务看板**：其中的条目只在**按需偿还**时被处理 —— 即当某次改动触碰到该函数，
> 或者某个缺陷被追溯到该函数时。本仓库**刻意不发起**`把每个数字都降下来`的运动。
>
> 下表的行号与复杂度分数在 `kentzjh-cmd/mullet` @ `v0.7.0`（M13 完成，`synthesize_live_probe`
> 已从 CC 103 拆降至 CC 39）代码树上，通过 `radon cc src/wallfacer -s -j` 实测得到。复测命令：
>
> ```bash
> python3 -m radon cc src/wallfacer -s -j
> ```
>
> **门禁策略**（见 [AGENTS.md](../../AGENTS.md) 第 4 节，以及 [docs/ITERATION_PLAN.md](ITERATION_PLAN.md)
> 中 Sprint 2 的决策）：只有两个 rank F 热点 `aligner.align` 和 `collaboration.run` 是作为
> **定向战役**被清理的；其余条目一律**按需偿还**。在该决策之后交付的 M3/M4/M5–M8 里程碑引入了新的函数，
> 因此本登记册的规模大于最初的 10 条快照。

## 1. 复杂度热点（173 个 CC >= 15 函数中复杂度最高的 20 个）

| 位置 | 函数 | 圈复杂度 | 行数 |
| --- | --- | --- | --- |
| `cli/mcp_server.py:466` | `call_tool` | 125 | 396 |
| `cli/commands/run.py:58` | `handle_pipeline` | 85 | 455 |
| `lab/template.py:499` | `validate_document` | 67 | 186 |
| `sandbox/probe_profile.py:499` | `load_probe_profile` | 63 | 165 |
| `deduction/engine_p3.py:37` | `evaluate_p3_gates` | 62 | 298 |
| `agentcore/config_tools.py:969` | `execute` | 60 | 218 |
| `workspace/runs.py:595` | `_build_run_record` | 60 | 91 |
| `agentcore/code_write_tools.py:132` | `execute` | 59 | 222 |
| `workspace/discovery.py:74` | `discover_workspace` | 56 | 237 |
| `service/onboarding.py:410` | `check_workspace_readiness` | 56 | 229 |
| `closure/brief.py:78` | `build_remediation_brief` | 56 | 162 |
| `collectors/cloud.py:185` | `_parse_terraform` | 54 | 146 |
| `closure/planner.py:231` | `_extract_chain_context` | 54 | 92 |
| `cli/render.py:328` | `_render_report` | 53 | 224 |
| `deduction/code_audit.py:176` | `audit` | 53 | 199 |
| `closure/planner.py:424` | `plan_remediations` | 51 | 284 |
| `agentcore/strategist_tools.py:284` | `validate_dispatch_preflight` | 50 | 166 |
| `workspace/schema.py:324` | `validate_workspace_manifest` | 49 | 245 |
| `sandbox/live_execution.py:56` | `execute_probe` | 46 | 286 |
| `agentcore/config_tools.py:194` | `_parse_yaml_sections` | 46 | 131 |

**CC >= 15 的函数总数：** `src/wallfacer/` 中共 173 个。

> 上表列出的是这 173 个函数中复杂度最高的 20 个。有多个函数的复杂度分数相同（有两项并列 53 分，
> 两项并列 46 分），因此复测时可能在截断处发生行次互换，但这并不影响表格成立：每一行的位置、
> 函数名、复杂度数值与行数都是 `radon` 的直接实测值。

## 2. 按行数排列的最大模块（850 行及以上）

| 模块 | 行数 | 说明 |
| --- | --- | --- |
| `web/server.py` | 1422 | 回环工作台；只读仪表盘已拆出（`#54`） |
| `agentcore/config_tools.py` | 1274 | 受控配置侦察；下一个拆分候选 |
| `deduction/blackboard.py` | 1273 | 共享探索黑板与意图登记册（`M12`、`M13-1`、`M13-5`） |
| `deduction/collaboration.py` | 1180 | 共享黑板 + 异步双 Agent 协作引擎 + 意图闭环（`M13-1`、`M13-5`） |
| `models.py` | 1095 | 核心领域模型 |
| `collectors/code_go.py` | 1072 | Go 提取器（`M8`） |
| `sandbox/live.py` | 1052 | Live HTTP 沙箱；已拆分为 `live_transport` / `live_verdict` / `live_probe` / `live_evidence` / `live_execution` / `live_observation`（`#82`、`M13-4`） |
| `cli/mcp_server.py` | 971 | 面向外部 Coding Agent 的纯标准库 JSON-RPC MCP 服务器 |
| `agentcore/strategist_tools.py` | 949 | Pre-flight 校验位于此处（`S3-4`） |
| `collectors/code.py` | 934 | Python / SARIF 采集器 |
| `lab/builder.py` | 931 | 实验环境生命周期；测试扩充被刻意冻结 |
| `graph/aligner.py` | 911 | 确定性对齐规则表（`S2-4`） |
| `sandbox/probe_synthesis.py` | 883 | 受控探针合成；`synthesize_live_probe` 已从 CC 103 拆降至 CC 39（`M13-4`） |
| `graph/neo4j_store.py` | 871 | Neo4j 适配器 |
| `web/dashboard.py` | 865 | 只读进度仪表盘 |
| `lab/render.py` | 860 | 验证环境渲染 |

`src/wallfacer/` 总体积：**52 304 行**（不含 `__pycache__`）。

## 3. 偿还规则

1. **不做全面战役。** 不要为`压低本表上的数字`这一目标单独开一个重构。
2. **接触即偿还。** 当某次改动修改了表中登记的函数时，保持改动聚焦；只有在拆分之后改动更容易评审时才拆分。
3. **不得回退评测基线。** 每次偿还都必须让 `make eval` 保持 20/20 且指标零漂移，
   并且不得削弱 `enforce_verdict_evidence`。
4. **冻结范围保持冻结。** `lab/builder.py` 与 `lab/target.py` 已被明确冻结，不追加补充测试
   （见 [docs/TASKS.md](../TASKS.md) 第 6 节）；它们在此登记仅为可见性考虑。
5. **更新实测值，而不是政策。** 当某个函数被拆分后，重新运行上面的 `radon` 命令并刷新本表，
   使登记册始终描述当前的代码树。

## 4. 相关文档

- [docs/ITERATION_PLAN.md](ITERATION_PLAN.md) — 战略路线图与冻结边界
- [docs/TASKS.md](../TASKS.md) — 实时任务看板与冻结 / 放弃清单
- [docs/RETROSPECTIVE.md](RETROSPECTIVE.md) — 引入本登记册的阶段性复盘
- [AGENTS.md](../../AGENTS.md) — 工程与代码质量标准
