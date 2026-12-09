# 技术债登记册

> 本登记册列出 `src/wallfacer/` 中**实测**出来的、已知体积偏大或复杂度偏高的结构性热点。
> 它是一份**登记册，而不是任务看板**：其中的条目只在**按需偿还**时被处理 —— 即当某次改动触碰到该函数，
> 或者某个缺陷被追溯到该函数时。本仓库**刻意不发起**`把每个数字都降下来`的运动。
>
> 下表的行号与复杂度分数在 `main` @ `v0.5.0`
> （`a9c3767`）上通过 `radon cc src/wallfacer -s -j` 实测得到。复测命令：
>
> ```bash
> python3 -m radon cc src/wallfacer -s -j
> ```
>
> **门禁策略**（见 [AGENTS.md](../../AGENTS.md) 第 4 节，以及 [docs/ITERATION_PLAN.md](ITERATION_PLAN.md)
> 中 Sprint 2 的决策）：只有两个 rank F 热点 `aligner.align` 和 `collaboration.run` 是作为
> **定向战役**被清理的；其余条目一律**按需偿还**。在该决策之后交付的 M3/M4/M5–M8 里程碑引入了新的函数，
> 因此本登记册的规模大于最初的 10 条快照。

## 1. 复杂度热点（76 个 CC >= 15 函数中复杂度最高的 20 个）

| 位置 | 函数 | 圈复杂度 | 行数 |
| --- | --- | --- | --- |
| `sandbox/probe_synthesis.py:440` | `synthesize_live_probe` | 103 | 290 |
| `cli/commands/run.py:54` | `handle_pipeline` | 79 | 382 |
| `lab/template.py:499` | `validate_document` | 67 | 186 |
| `workspace/runs.py:482` | `_build_run_record` | 60 | 91 |
| `sandbox/probe_profile.py:447` | `load_probe_profile` | 60 | 162 |
| `closure/brief.py:77` | `build_remediation_brief` | 56 | 162 |
| `workspace/discovery.py:74` | `discover_workspace` | 56 | 237 |
| `agentcore/strategist_tools.py:280` | `validate_dispatch_preflight` | 50 | 166 |
| `closure/planner.py:49` | `_extract_chain_context` | 47 | 84 |
| `agentcore/config_tools.py:190` | `_parse_yaml_sections` | 46 | 131 |
| `workspace/schema.py:111` | `validate_workspace_manifest` | 42 | 206 |
| `cli/render.py:287` | `_render_report` | 39 | 182 |
| `sandbox/factory.py:182` | `build_workspace_sandbox` | 39 | 137 |
| `lab/waf.py:115` | `ensure_protection_app` | 35 | 101 |
| `deduction/policies.py:210` | `evaluate_edr_posture` | 34 | 108 |
| `collectors/code_ts.py:592` | `collect_express_endpoints` | 31 | 126 |
| `collectors/code_extractors.py:107` | `find_brace_block_end` | 31 | 83 |
| `cli/commands/lab.py:28` | `handle_lab` | 30 | 143 |
| `collectors/code_java.py:362` | `_extract_spring_route_records` | 29 | 120 |
| `sandbox/probe_profile.py:701` | `evaluate_sink` | 26 | 61 |

**CC >= 15 的函数总数：** `src/wallfacer/` 中共 76 个。

> 上表列出的是这 76 个函数中复杂度最高的 20 个。有多个函数的复杂度分数相同（其中有 6 个都是 26 分），
> 因此复测时可能在截断处发生行次互换，但这并不影响表格成立：每一行的位置、函数名、复杂度数值与
> 行数都是 `radon` 的直接实测值。

## 2. 按行数排列的最大模块

| 模块 | 行数 | 说明 |
| --- | --- | --- |
| `sandbox/live.py` | 1587 | Live HTTP 沙箱；`replay_task` / `_resolve_probe` 已拆分（`#50`） |
| `web/server.py` | 1319 | 回环工作台；只读仪表盘已拆出（`#54`） |
| `agentcore/config_tools.py` | 1262 | 受控配置侦察；下一个拆分候选 |
| `agentcore/strategist_tools.py` | 936 | Pre-flight 校验位于此处（`S3-4`） |
| `lab/builder.py` | 931 | 实验环境生命周期；测试扩充被刻意冻结 |
| `deduction/collaboration.py` | 925 | 共享黑板 + 异步双 Agent 协作引擎 |
| `graph/aligner.py` | 911 | 确定性对齐规则表（`S2-4`） |
| `collectors/code.py` | 903 | Python / SARIF 采集器 |
| `collectors/code_go.py` | 884 | Go 提取器（`M8`） |
| `graph/neo4j_store.py` | 871 | Neo4j 适配器 |
| `web/dashboard.py` | 865 | 只读进度仪表盘 |
| `lab/render.py` | 860 | 验证环境渲染 |
| `models.py` | 849 | 核心领域模型 |

`src/wallfacer/` 总体积：**40 281 行**（不含 `__pycache__`）。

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
