# 技术债登记册

> 本登记册列出 `src/wallfacer/` 中**实测**出来的、已知体积偏大或复杂度偏高的结构性热点。
> 它是一份**登记册，而不是任务看板**：其中的条目只在**按需偿还**时被处理 —— 即当某次改动触碰到该函数，
> 或者某个缺陷被追溯到该函数时。本仓库**刻意不发起**“把每个数字都降下来”的运动。
>
> 下表的行号与复杂度分数在 `kentzjh-cmd/cyber-wallfacer` `v0.8.1` + Phase 4（`P4-A`..`P4-D` + PR #151，`2ce8b94` 之后）代码树上，通过 `radon cc src/wallfacer -s -j` 实测得到。复测命令：
>
> ```bash
> python3 -m radon cc src/wallfacer -s -j
> ```
>
> **门禁策略**（见 [AGENTS.md](../../AGENTS.md) 第 4 节，以及 [docs/ITERATION_PLAN.md](ITERATION_PLAN.md)
> 中 Sprint 2 的决策）：仅最初的两个 rank F 热点 `aligner.align` 和 `collaboration.run` 作为定向战役清理，
> 并在 Phase 4（`P4-B` / `P4-D`）拆解了原 `cli/mcp_server.py` 巨石文件（`2,525` 行 -> `cli/mcp/` 下全员 `<700` 行）并将冻结旧双 Agent 黑板整体隔离至 `legacy/`；其余条目一律**按需偿还**。

## 1. 复杂度热点（325 个 CC >= 15 函数中复杂度最高的 20 个）

| 位置 | 函数 | 圈复杂度 | 行数 |
| --- | --- | --- | --- |
| `cli/commands/run.py:260` | `handle_pipeline` | 165 | 980 |
| `collectors/cloud.py:348` | `_parse_k8s` | 111 | 276 |
| `cli/render.py:374` | `_render_report` | 87 | 341 |
| `deduction/code_audit.py:441` | `audit` | 82 | 405 |
| `workspace/runs.py:861` | `_build_run_record` | 82 | 114 |
| `agentcore/harness.py:515` | `run` | 80 | 402 |
| `agentcore/graph_tools.py:523` | `execute` | 80 | 281 |
| `agentcore/code_write_tools.py:193` | `execute` | 76 | 280 |
| `lab/template.py:515` | `validate_document` | 73 | 197 |
| `workspace/discovery.py:239` | `discover_workspace` | 72 | 290 |
| `deduction/engine_p3.py:38` | `evaluate_p3_gates` | 67 | 322 |
| `service/onboarding.py:478` | `check_workspace_readiness` | 66 | 247 |
| `agentcore/config_tools.py:1079` | `execute` | 63 | 241 |
| `sandbox/probe_profile.py:570` | `load_probe_profile` | 63 | 165 |
| `closure/brief.py:90` | `build_remediation_brief` | 57 | 163 |
| `service/gaps.py:126` | `analyze_workspace_gaps` | 56 | 365 |
| `cli/mcp/pipeline_tools.py:213` | `handle_run_pipeline` | 55 | 229 |
| `agentcore/llm.py:389` | `complete` | 54 | 211 |
| `agentcore/session_tools.py:637` | `execute` | 54 | 182 |
| `collectors/cloud.py:201` | `_parse_terraform` | 54 | 146 |

**CC >= 15 的函数总数：** `src/wallfacer/` 中共 325 个。

> 上表列出的是这 325 个函数中复杂度最高的 20 个。多个函数的复杂度分数相同（在 82、80、63 与 54 处存在并列——其中
> `closure/planner.py:572` 的 `_extract_chain_context` 同样为 CC 54），因此复测时可能在并列或截断处发生行次互换，
> 但并不影响表格成立：每一行的位置、函数名、复杂度数值与行数均为 `radon` 直接实测值。原头号热点
> `cli/mcp_server.py:_dispatch_tool`（CC 132）已在 `P4-B` 中彻底消解。

## 2. 按行数排列的最大模块（850 行及以上）

| 模块 | 行数 | 说明 |
| --- | --- | --- |
| `models.py` | 1758 | 核心领域模型（`N1`–`N6`、`P4-A` 前沿咽喉点字段） |
| `web/server.py` | 1648 | 回环工作台（`M14-4` 覆盖率/谱系/咽喉点接口）；只读仪表盘已拆出（`#54`） |
| `agentcore/config_tools.py` | 1562 | 受控配置侦察；拆分候选 |
| `agentcore/code_tools.py` | 1480 | 受限工作区代码导航、检索与上下文窗口切片 |
| `legacy/blackboard.py` | 1410 | **已冻结/隔离（`P4-D`）** — 仅作 `--collaborate` 显式回退黑板；由架构守卫锁定零主干新依赖 |
| `web/dashboard.py` | 1409 | 只读进度、覆盖率、Choke Point 与 SVG/Mermaid 谱系仪表盘（`M14-4`） |
| `collectors/code_go.py` | 1373 | Go 提取器（`M8`，跨包调用解析、Macaron 路由组与处理器内鉴权守卫） |
| `agentcore/session_tools.py` | 1350 | 交互式有状态沙箱、多角色差分请求与运行时观测代码锚定工具（`M15`、`M16-A`、`N6`） |
| `legacy/collaboration.py` | 1320 | **已冻结/隔离（`P4-D`）** — 仅作 `--collaborate` 双 Agent 协作回退；仅在 `service/pipeline.py` 保留单一懒加载入口 |
| `deduction/code_audit.py` | 1315 | 按图风险排序的有界本地源码审计智能体（`N6` 对称性违背提示） |
| `cli/commands/run.py` | 1272 | CLI `run` 入口，编排流水线、前沿咽喉点、验证与审计归档 |
| `closure/planner.py` | 1271 | 最小代价修复与前沿加权咽喉点规划器（`P4-A`） |
| `service/pipeline.py` | 1233 | 共享工作区流水线服务（`M14-3` 探索谱系与增量恢复；`legacy/` 唯一懒加载入口） |
| `graph/aligner.py` | 1189 | 确定性对齐规则表（`S2-4`、`M14-2`） |
| `workspace/runs.py` | 1137 | 脱敏审计包、检查点与实时进度持久化（`runs/<run_id>/`） |
| `deduction/engine.py` | 1104 | `WallbreakerDeductionEngine` 门面：确定性 P1->P2->P3 逆向推导 |
| `graph/neo4j_store.py` | 1092 | Neo4j `GraphStore` 适配器（含来源感知的属性归属合并） |
| `sandbox/live.py` | 1075 | Live HTTP 沙箱门面；已拆分为 `live_transport` / `live_verdict` / `live_probe` / `live_evidence` / `live_execution` / `live_observation` |
| `agentcore/llm.py` | 1039 | 纯标准库 OpenAI 兼容 HTTP 客户端、SSE 流式解析、`ModelPool` 与故障切换 |
| `collectors/code_java.py` | 1035 | Java Spring 提取器（`M8`，`JAVA-8` 多跳 BFS 与权限注解保留） |
| `collectors/code.py` | 1001 | Python / SARIF 采集器 |
| `legacy/strategist_tools.py` | 987 | **已冻结/隔离（`P4-D`）** — 仅作旧黑板策略师工具回退 |
| `lab/builder.py` | 963 | 实验环境生命周期；测试扩充被刻意冻结 |
| `agentcore/graph_tools.py` | 940 | 图查询、WAF 检查、沙箱回放与受控同源门禁批量传播（`P4-C`） |
| `collectors/cloud.py` | 939 | 只读云配置、IAM、Terraform 与 K8s IaC 采集器（`M14-2`） |
| `graph/config_recon.py` | 932 | 多轮自主配置侦察 |
| `service/onboarding.py` | 926 | Coding Agent 引导式接入、就绪检查与可选防护层 |
| `agentcore/harness.py` | 919 | 可审计工具调用内核（脱敏、预算控制与上下文压缩） |
| `sandbox/probe_profile.py` | 912 | 实时探针画像契约与有界候选选择（`M13-4`） |
| `workspace/manager.py` | 898 | 本地工作区生命周期、密钥隔离与来源同步 |
| `sandbox/probe_synthesis.py` | 897 | 受控探针合成；`synthesize_live_probe` 已从 CC 103 拆降至 CC 39（`M13-4`） |
| `deduction/engine_gates.py` | 894 | 横向移动、EDR、P2 与非汇点 P2 控制门禁评估 |
| `lab/render.py` | 866 | 验证环境渲染 |
| `agentcore/confinement.py` | 855 | 工作区路径隔离、密钥文件过滤与代码锚点校验 |
| `collectors/live/wazuh.py` | 853 | 只读 Wazuh 管理端适配器与分页告警查询 |
| `sandbox/runtime_cve.py` | 852 | 非破坏性 P1–P3 动态 CVE 运行时验证器（`M10`） |

> `P4-B` 退场说明：原 `cli/mcp_server.py`（2,525 行）已缩减为 28 行薄兼容壳并委托至 `cli/mcp/` 子包，全部子模块均保持 `< 700` 行（由 `tests/test_p4b_mcp_modular_n6.py` 强制门禁锁定）。

`src/wallfacer/` 总体积：**80 152 行**（不含 `__pycache__`；其中 `4 185` 行位于已隔离的 `legacy/` 包内）。

## 3. 偿还规则

1. **不做全面战役。** 不要为“压低本表上的数字”这一目标单独开一个重构。
2. **接触即偿还。** 当某次改动修改了表中登记的函数时，保持改动聚焦；只有在拆分之后改动更容易评审时才拆分。
3. **不得回退评测基线。** 每次偿还都必须让 `make eval` 保持 20/20 且指标零漂移，
   并且不得削弱 `enforce_verdict_evidence`。
4. **冻结范围保持冻结。** `lab/builder.py`、`lab/target.py` 与 `legacy/` 已被明确冻结
   （见 [docs/TASKS.md](TASKS.md) 第 8 节）；它们在此登记仅为可见性考虑，且 `tests/test_architecture_guard.py` 强制锁定 `service/pipeline.py::collaborate()` 之外对 `wallfacer.legacy` 的零新依赖。
5. **更新实测值，而不是政策。** 当某个函数被拆分后，重新运行上面的 `radon` 命令并刷新本表，
   使登记册始终描述当前的代码树。

## 4. 相关文档

- [docs/ITERATION_PLAN.md](ITERATION_PLAN.md) — 战略路线图与冻结边界
- [docs/TASKS.md](TASKS.md) — 实时任务看板与冻结 / 放弃清单
- [docs/RETROSPECTIVE.md](RETROSPECTIVE.md) — 引入本登记册的阶段性复盘
- [AGENTS.md](../../AGENTS.md) — 工程与代码质量标准
