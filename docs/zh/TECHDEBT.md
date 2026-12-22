# 技术债登记册

> 本登记册列出 `src/wallfacer/` 中**实测**出来的、已知体积偏大或复杂度偏高的结构性热点。
> 它是一份**登记册，而不是任务看板**：其中的条目只在**按需偿还**时被处理 —— 即当某次改动触碰到该函数，
> 或者某个缺陷被追溯到该函数时。本仓库**刻意不发起**`把每个数字都降下来`的运动。
>
> 下表的行号与复杂度分数在 `kentzjh-cmd/cyber-wallfacer` `v0.8.1` + Gogs 靶场缺陷修复（`779a22f` 之后）代码树上，通过 `radon cc src/wallfacer -s -j` 实测得到。复测命令：
>
> ```bash
> python3 -m radon cc src/wallfacer -s -j
> ```
>
> **门禁策略**（见 [AGENTS.md](../../AGENTS.md) 第 4 节，以及 [docs/ITERATION_PLAN.md](ITERATION_PLAN.md)
> 中 Sprint 2 的决策）：只有两个 rank F 热点 `aligner.align` 和 `collaboration.run` 是作为
> **定向战役**被清理的；其余条目一律**按需偿还**。在该决策之后交付的 M3/M4/M5–M16-A 里程碑引入了新的函数，
> 因此本登记册的规模大于最初的 10 条快照。

## 1. 复杂度热点（228 个 CC >= 15 函数中复杂度最高的 20 个）

| 位置 | 函数 | 圈复杂度 | 行数 |
| --- | --- | --- | --- |
| `cli/mcp_server.py:1192` | `_dispatch_tool` | 132 | 420 |
| `collectors/cloud.py:348` | `_parse_k8s` | 111 | 276 |
| `cli/commands/run.py:58` | `handle_pipeline` | 90 | 482 |
| `workspace/runs.py:636` | `_build_run_record` | 75 | 99 |
| `lab/template.py:515` | `validate_document` | 73 | 197 |
| `agentcore/code_write_tools.py:132` | `execute` | 68 | 244 |
| `service/onboarding.py:476` | `check_workspace_readiness` | 66 | 247 |
| `cli/render.py:343` | `_render_report` | 64 | 261 |
| `deduction/engine_p3.py:38` | `evaluate_p3_gates` | 63 | 316 |
| `sandbox/probe_profile.py:534` | `load_probe_profile` | 63 | 165 |
| `agentcore/config_tools.py:969` | `execute` | 62 | 221 |
| `closure/planner.py:454` | `plan_remediations` | 59 | 318 |
| `closure/brief.py:78` | `build_remediation_brief` | 57 | 163 |
| `workspace/discovery.py:104` | `discover_workspace` | 56 | 237 |
| `deduction/code_audit.py:283` | `audit` | 55 | 214 |
| `cli/mcp_server.py:1791` | `_handle_run_pipeline` | 54 | 216 |
| `collectors/cloud.py:201` | `_parse_terraform` | 54 | 146 |
| `closure/planner.py:242` | `_extract_chain_context` | 54 | 92 |
| `workspace/schema.py:341` | `validate_workspace_manifest` | 52 | 251 |
| `agentcore/session_tools.py:367` | `execute` | 52 | 178 |

**CC >= 15 的函数总数：** `src/wallfacer/` 中共 228 个。

> 上表列出的是这 228 个函数中复杂度最高的 20 个。有多个函数的复杂度分数相同（在 63、54、52 处存在并列），
> 因此复测时可能在并列或截断处发生行次互换，但这并不影响表格成立：每一行的位置、
> 函数名、复杂度数值与行数都是 `radon` 的直接实测值。

## 2. 按行数排列的最大模块（850 行及以上）

| 模块 | 行数 | 说明 |
| --- | --- | --- |
| `cli/mcp_server.py` | 2203 | 面向外部 Coding Agent 的纯标准库 JSON-RPC MCP 服务器（`M14-3`、`M15`、`M16-A`）；下一个注册表分发拆分候选 |
| `web/server.py` | 1588 | 回环工作台（`M14-4` 覆盖率/谱系/咽喉点接口）；只读仪表盘已拆出（`#54`） |
| `deduction/blackboard.py` | 1407 | 共享探索黑板与意图登记册（`M12`、`M13-1`、`M13-5`） |
| `collectors/code_go.py` | 1373 | Go 提取器（`M8`，跨包调用解析、Macaron 路由组与处理器内鉴权守卫） |
| `web/dashboard.py` | 1316 | 只读进度、覆盖率、Choke Point 与 SVG/Mermaid 谱系仪表盘（`M14-4`） |
| `deduction/collaboration.py` | 1307 | 共享黑板 + 异步双 Agent 协作引擎 + 意图闭环（`M13-1`、`M13-5`） |
| `agentcore/config_tools.py` | 1277 | 受控配置侦察；拆分候选 |
| `graph/aligner.py` | 1189 | 确定性对齐规则表（`S2-4`、`M14-2`） |
| `models.py` | 1136 | 核心领域模型（`M15`、`M16-A`） |
| `sandbox/live.py` | 1073 | Live HTTP 沙箱；已拆分为 `live_transport` / `live_verdict` / `live_probe` / `live_evidence` / `live_execution` / `live_observation`（`#82`、`M13-4`） |
| `agentcore/session_tools.py` | 1060 | 交互式有状态沙箱与运行时观测代码锚定工具（`M15`、`M16-A`） |
| `collectors/code_java.py` | 1035 | Java Spring 提取器（`M8`，`JAVA-8` 多跳 BFS 与权限注解保留） |
| `agentcore/strategist_tools.py` | 987 | Pre-flight 校验位于此处（`S3-4`） |
| `lab/builder.py` | 963 | 实验环境生命周期；测试扩充被刻意冻结 |
| `service/pipeline.py` | 951 | 共享工作区流水线服务（`M14-3` 探索谱系与增量恢复） |
| `collectors/code.py` | 946 | Python / SARIF 采集器 |
| `collectors/cloud.py` | 939 | 只读云配置、IAM、Terraform 与 K8s IaC 采集器（`M14-2`） |
| `deduction/code_audit.py` | 931 | 按图风险排序的有界本地源码审计智能体 |
| `graph/neo4j_store.py` | 910 | Neo4j 适配器 |
| `sandbox/probe_synthesis.py` | 897 | 受控探针合成；`synthesize_live_probe` 已从 CC 103 拆降至 CC 39（`M13-4`） |
| `sandbox/probe_profile.py` | 875 | 实时探针画像契约与有界候选选择（`M13-4`） |
| `lab/render.py` | 866 | 验证环境渲染 |
| `workspace/manager.py` | 854 | 本地工作区生命周期、密钥隔离与来源同步 |
| `collectors/live/wazuh.py` | 853 | 只读 Wazuh 管理端适配器与分页告警查询 |
| `sandbox/runtime_cve.py` | 852 | 非破坏性 P1–P3 动态 CVE 运行时验证器（`M10`） |

`src/wallfacer/` 总体积：**61 699 行**（不含 `__pycache__`）。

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
