# 下一步迭代规划（Sprint 路线图）

> 基线：`main` @ `4c54ca9`（PR #7 已 squash 合入，CI + Security 双绿）
> 上游依据：`docs/RETROSPECTIVE.md`（阶段复盘）
> 本文档只写**可执行动作**：每项都有文件定位、验收命令、依赖与工时估算。

---

## 0. 已完成的收敛（Stage A）

| 动作 | 结果 |
| --- | --- |
| PR #6 `fix/p0-impact-gate-and-web-security` | CLOSED（被 #7 取代） |
| PR #7 `feat/lab-container-env` | MERGED → squash `4c54ca9` |
| 远端特性分支 | 两条全部删除，`origin/` 仅剩 `main` |
| P0 语义 | `ImpactLevel` 与 gate 解耦；`gate-p1-lateral` 不再因"无 crown jewel"被判 `BLOCKED` |
| Web 加固 | `innerHTML` 零残留；`Origin`/`Sec-Fetch-Site` 校验 + CSP/X-Frame-Options/X-Content-Type-Options |
| 回归 | 189 单测通过；`chain_counts_by_status == {'mitigated':1,'closed':2}` 未变 |

---

## 1. 实测基线（本次新测，替代估算）

| 指标 | 实测值 | 采集命令 |
| --- | --- | --- |
| 行覆盖率 | **81%**（9497 stmts / 1844 miss） | `pytest -q --cov=wallfacer --cov-report=term-missing` |
| 用例 | 185 passed / 4 skipped / 15 subtests | 同上 |
| ruff | **All checks passed**（0 issue） | `ruff check src tests` |
| mypy（现行配置） | Success, 63 files | `mypy src` |
| **mypy --strict** | **19 errors / 10 files** | `mypy --strict src` |
| **radon 圈复杂度** | 785 blocks，平均 CC 6.36；CC≥11 **115** 个、CC≥16 **66** 个、CC≥21 **40** 个 | `radon cc src/wallfacer -s` |

### 复杂度 Top 10（radon rank F/E）

| CC | 文件:行 | 函数 |
| --- | --- | --- |
| **192/191** | `graph/aligner.py:173/176` | `DeterministicEntityAligner` / `.align`（449 行 / 40 if / 72 BoolOp） |
| 78 | `deduction/collaboration.py:1144` | `AsyncCollaborationCoordinator.run` |
| 61 | `collectors/code.py:264` | `_detect_call_vuln` |
| 59 | `agentcore/config_tools.py:965` | `RecordConfigFindingTool.execute` |
| 48 | `deduction/engine.py:429` | `WallbreakerDeductionEngine._evaluate_p3_gates` |
| 47 | `agentcore/code_tools.py:742` | `RecordCodeFindingTool.execute` |
| 46 | `agentcore/config_tools.py:190` | `_parse_yaml_sections` |
| 43 | `cli/commands/run.py:17` | `handle_pipeline` |
| 42 | `collectors/code.py:707` | `CodeCollector.collect` |
| 38 | `deduction/code_audit.py:247` / `collectors/cloud.py:174` / `collectors/nginx.py:259` | — |

### 覆盖洼地（按未覆盖行数排序，Top 12）

| 模块 | 覆盖率 | 未覆盖 | 性质 |
| --- | --- | --- | --- |
| `lab/waf.py` | **0%** | 29 | ⚠️ **全仓唯一允许变更控制面的模块，零测试** |
| `lab/builder.py` | 31% | 303 | 靶场 build/up/down/destroy 生命周期 |
| `lab/target.py` | 33% | 93 | KVM/容器运行时生命周期 |
| `cli/commands/workspace.py` | 31% | 62 | CLI 生命周期命令 |
| `cli/commands/lab.py` | 39% | 64 | CLI 靶场命令 |
| `cli/commands/common.py` | 45% | 30 | CLI 公共层 |
| `agentcore/llm.py` | 48% | 26 | LLM 适配层 |
| `collectors/live/wazuh.py` | 53% | 97 | 在线只读适配器 |
| `cli/commands/source.py` | 60% | 48 | CLI 源管理 |
| `collectors/live/safeline.py` | 67% | 73 | 在线只读适配器 |
| `cli/render.py` | 68% | 29 | 渲染层 |
| `_yaml_fallback.py` / `lab/template.py` | 72% | 74 / 72 | YAML 兜底解析 / 模板校验 |

### 本地环境注意（影响复现）

- pip 默认指向 `http://mirrors.tencentyun.com/pypi/simple`，该镜像代理被重置 → **必须显式换源**；
- 系统无 `ensurepip` → **无法创建带 pip 的 venv**，只能用 `--user --break-system-packages`；
- pypi.org 与 files.pythonhosted.org 直连可达。

```bash
python3 -m pip install --user --break-system-packages \
  --index-url https://pypi.org/simple pytest pytest-cov ruff mypy radon
```

---

## 2. Sprint 1 — 质量门禁上锁（3 天）

> 目标：把"靠人自觉"改成"CI 不变量"。本 Sprint 不加任何新功能。

| ID | 任务 | 文件 | 验收 | 工时 |
| --- | --- | --- | --- | --- |
| **S1-1** | CI 覆盖率门禁 | `.github/workflows/ci.yml` | 追加 `--cov-fail-under=80`；覆盖率回落即红 | 0.5h |
| **S1-2** | 覆盖率棘轮（ratchet） | `pyproject.toml` + CI | 记录当前 81%，后续只许升不许降（`--cov-fail-under` 由文件读取） | 0.5h |
| **S1-3** | mypy 严格化收敛 19 处 | `deduction/collaboration.py`(5)、`workspace/manager.py`(3)、`cli/commands/workspace.py`(3)、`lab/template.py`(2)、其余 5 文件各 1 | `mypy --strict src` → 0 error | 1d |
| **S1-4** | 严格化分批开关 | `pyproject.toml` | 依次开 `disallow_any_generics` → `warn_return_any` → `no_implicit_reexport` → `strict`，每批单独 PR | 含 S1-3 |
| **S1-5** | Ruff 口径归一 | `pyproject.toml:49` / `AGENTS.md` §4 | 明确 `S` 由 `security.yml` 独立执行；本地 `ruff check` 与 CI 一致（加 `ruff check --select S` 到 dev 脚本） | 0.5h |
| **S1-6** | 复杂度门禁（先警告） | `dev/` 或 `scripts/` 新增 `check_complexity.py` | 阈值 CC>25 或 函数>120 行 → 输出 `docs/TECHDEBT.md` 清单并让 CI **告警不失败** | 1d |
| **S1-7** | `lab/waf.py` 零覆盖补齐 | 新增 `tests/test_lab_waf.py` | 覆盖"仅可变更项目自声明保护应用"的边界：非声明应用必须拒绝、越权目标必须拒绝、只读路径不产生写操作 | 1d |
| **S1-8** | 复盘文档纠错 | `docs/RETROSPECTIVE.md` | 已完成：`lab/render.py` 实为 87%，真正 0% 是 `lab/waf.py` | ✅ |

**Sprint 1 出口条件**：CI 增加 3 条新门禁且全绿；`mypy --strict src` 0 error；`lab/waf.py` 覆盖率 > 60%。

---

## 3. Sprint 2 — 复杂度与结构清偿（2 周）

> 目标：把 rank F/E 的 18 个热点降到 rank C 以下，**同时**补齐靶场生命周期测试。
> 拆分原则（AGENTS.md 增补）：**单 PR ≤ 400 行变更、单一职责**。

| ID | 任务 | 现状 | 目标形态 | 工时 |
| --- | --- | --- | --- | --- |
| **S2-1** | `aligner.align` 规则表化 | 449 行 / 40 if / 72 BoolOp / CC 191 | 抽出 `AlignmentRule` 数据类（predicate + relation + confidence + reason + evidence source），`align` 退化为规则表遍历（目标 CC < 25） | 3d |
| **S2-2** | 对齐规则边界用例 | 规则隐含在代码里 | 每条规则 ≥2 个用例（命中/不命中/证据缺失） | 2d |
| **S2-3** | 协作状态机显式化 | `collaboration.run` CC 78；CHANGELOG 逐条修并发 bug | 抽出阶段枚举 + 转移表 + 不变量断言；把"过期观察""同优先级取消"等写成显式不变量 | 3d |
| **S2-4** | 协作不变量属性测试 | 靠人工回归 | 用 hypothesis 或表驱动测试覆盖并发交错序列 | 2d |
| **S2-5** | 检测/规则函数拆分 | `_detect_call_vuln` CC 61、`config_tools.execute` CC 59、`code_tools.execute` CC 47、`_parse_yaml_sections` CC 46 | 每项拆成规则表/多函数（各目标 CC < 25） | 3d |
| **S2-6** | P3 门评估拆分 | `engine._evaluate_p3_gates` CC 48 | 按 WAF / Perimeter / Exploitability 拆为独立门函数 | 1d |
| **S2-7** | 靶场生命周期测试 | `lab/builder.py` 31%、`lab/target.py` 33% | 用 fake/monkeypatch 覆盖 build/up/down/status/destroy 的关键路径与失败分支 | 3d |
| **S2-8** | CLI 命令层测试 | `cli/commands/{workspace,lab,common,source}.py` 31%~60% | 补齐参数解析与错误提示路径 | 2d |

**Sprint 2 出口条件**：radon `CC≥21` 的 block 数从 40 降到 ≤ 15；整体覆盖率 ≥ 85%；`docs/TECHDEBT.md` 中 rank F 全部清零。

---

## 4. Sprint 3 — 入口归零：让用户不必手写 YAML（3 周）

> 目标：消除"配置摩擦"这一最大产品短板。**用户不应需要读 AGENTS.md 才知道怎么接一个源。**

| ID | 任务 | 说明 | 验收 | 工时 |
| --- | --- | --- | --- | --- |
| **S3-1** | manifest JSON Schema | 为 `wallfacer.yaml` 定义 schema（stdlib 手写校验器即可，零新增依赖）；`options` 按 provider 校验未知键 → 明确报错 | 错误 manifest 给出精确定位（路径 + 期望 + 实际） | 2d |
| **S3-2** | `source add` 走同一 schema | 消除 CLI 与手写 YAML 的校验分叉 | `wallfacer source add` 与 YAML 校验结果一致 | 1d |
| **S3-3** | `wallfacer discover` | 扫描工作目录（源码仓 / IaC / 代理配置 / compose / k8s），产出候选 `sources[]` + `DeploymentBinding` + crown jewel 候选 | 默认**只输出 diff，不写盘**；`--write` 才落盘 | 4d |
| **S3-4** | `wallfacer gaps` | 结构化缺口清单：{缺口类型, 证据, 影响链, 建议下一步}，支持 `--json` | 输出可被外部 Agent 直接消费（稳定 schema + 版本号） | 3d |
| **S3-5** | 缺口→动作映射 | `gaps` 每条缺口绑定一个可执行动作（补采/补绑定/补 crown jewel/切沙箱） | 动作与 `agentcore` 工具一一对应 | 2d |
| **S3-6** | 引导式初始化 | `wallfacer init` 交互式生成首份 manifest | 新用户 3 条命令内跑通 `wallfacer run` | 2d |

**Sprint 3 出口条件**：`wallfacer init && wallfacer discover && wallfacer run` 在 orders-benchmark 上零手工编辑可跑通；`gaps --json` schema 冻结并入 `docs/`。

---

## 5. Sprint 4 — 外部 Agent 编排（3 周）

| ID | 任务 | 验收 | 工时 |
| --- | --- | --- | --- |
| **S4-1** | `wallfacer mcp`（stdio MCP Server，零依赖） | 暴露 `record_gate_verdict` / `query_graph` / `replay_in_sandbox` / `read_code_context`；**全部复用 `agentcore` 现有证据与权限护栏，不另写一套** | 4d |
| **S4-2** | MCP 越权测试 | 外部 Agent 无法绕过 `enforce_verdict_evidence` 直接写 `CLOSED`（负向测试必须存在） | 1d |
| **S4-3** | `skills/wallfacer/SKILL.md` | 面向 Claude Code / Codex 的剧本：发现 → 补缺 → 逆推 → 沙箱 → 出 PR | 1d |
| **S4-4** | 本仓库 CI 内置 Agent | `wallfacer run --format sarif` 产出 SARIF 上传代码扫描平台 | 2d |
| **S4-5** | 周期性回归监控 | 同一 workspace 重跑，diff 链状态变化并告警 | 2d |
| **S4-6** | Web 工作台产品化 | 链列表 → 链详情 → 证据面板 → 修复建议的完整导航；作业历史可视化；SARIF/审计包下载；安全基线不可降级 | 4d |

**Sprint 4 出口条件**：外部 Coding Agent 能独立完成"发现→补缺→验证→出 PR"闭环，且无法产出无证据的结论。

---

## 6. 里程碑与发布

| 里程碑 | 覆盖 Sprint | 版本 | 发布判据 |
| --- | --- | --- | --- |
| M1 工程门禁 | S1 | `v0.3.0` | 3 条新门禁生效；mypy strict 0 error；CHANGELOG 补段并打 tag 触发 release |
| M2 结构清偿 | S2 | `v0.3.1` | 覆盖率 ≥ 85%；rank F 清零；TECHDEBT 清单归零到只剩 D 级 |
| M3 入口归零 | S3 | `v0.4.0` | 零手工 manifest 可跑通全流程；`gaps` schema 冻结 |
| M4 Agent 编排 | S4 | `v0.5.0` | MCP + SKILL + CI Agent 三件套可用 |

> 版本策略：`pyproject.toml` 版本号当前为 `0.2.0`，而 CHANGELOG 已含 v0.3 级内容 —— **M1 必须同时修正版本号口径**，否则 tag 与包版本会错位。

---

## 7. 风险与对策

| 风险 | 概率/影响 | 对策 |
| --- | --- | --- |
| 覆盖率门禁上线后立刻被存量低覆盖模块拉红 | 中/中 | 先取 `--cov-fail-under=80`（实测 81%），只许升不许降；**禁止一上来就设 90** |
| mypy strict 收敛时暴露真实类型缺陷 | 中/高 | 19 处多为 `unused-ignore` 与 `Any` 泄漏，逐条人工判定"修类型"还是"加 `cast`"，**不允许 blanket ignore** |
| `aligner.align` 规则表化改坏跨层对齐 | 中/高 | 规则表化与"用例补齐"必须同一 PR；用 orders-benchmark 的 12 条跨层对齐边做快照断言 |
| 靶场测试需要真 KVM/Docker | 高/中 | 一律用 fake/monkeypatch，真机验证留给 `dev/` 手工流程 |
| 单人项目在 Sprint 3/4 遇到能力天花板 | 中/中 | S4-1~S4-3（协议/文档层）可独立交付，不依赖真机 |
| 拆分 PR 过大、再次出现"长期分叉" | 中/高 | 单 PR ≤ 400 行；每 Sprint 末必合一次，禁止跨 Sprint 挂起 |

---

## 8. 明确不做（本轮）

- ❌ 不引入新的运行时第三方依赖（保持零依赖可移植性这一核心优势）；
- ❌ 不做 Go/Java AST 抽取器（等 Sprint 4 结束后按真实需求排期）；
- ❌ 不接 AWS/阿里云/Defender 在线连接器（Sprint 3/4 稳定后再启动，避免同时开三条战线）；
- ❌ 不做多租户与审批流（在 manifest schema 冻结前做会返工）；
- ❌ 不改 `models.py` 的 stdlib-only 契约与架构守卫规则。

---

## 9. 本周可立即执行的 10 项（与 Sprint 1 对齐）

1. CI 加 `--cov-fail-under=80`（S1-1）
2. 覆盖率数值写入 `pyproject.toml` 并由 CI 读取（S1-2）
3. `mypy --strict src` 的 19 处逐条分类：能修的修，需 `cast` 的标注（S1-3）
4. `pyproject.toml` 补 `disallow_any_generics`，跑 CI（S1-4 第一批）
5. `AGENTS.md` 与 `pyproject.toml` 的 Ruff 口径对齐（S1-5）
6. `scripts/check_complexity.py`：radon CC>25 / 长度>120 → 输出债务清单（S1-6）
7. `tests/test_lab_waf.py`：补齐唯一写路径的边界用例（S1-7）
8. `docs/TECHDEBT.md` 初始清单（40 个 CC≥21 的 block 全量登记）
9. `docs/RETROSPECTIVE.md` 提交（本次已修正两处不准确断言）
10. 版本号 `0.2.0 → 0.3.0` + `CHANGELOG.md` 补 `[0.3.0]` 段（待门禁落地后打 tag）
