# 阶段性复盘报告（v0.2 → v0.3 过渡期）

> **历史基线归档**：本文为不可变的 `v0.2 → v0.3` 阶段复盘归档，指标与交互面反映当时基线（`main` @ `7652ec7`），不代表当前 `main` 状态。
> 复盘基线：`main` @ `7652ec7`（2026-12-02）、PR #6 / #7 未合并分支、CI 全绿。
> 统计口径：`src/wallfacer` 21,920 LOC / 55 模块；`tests/` 9,017 LOC / 19 文件 / 176 用例（4 skip）。

---

## 0. 一句话结论

工程底座（分层、护栏、证据闭环、零依赖可移植性）已经**扎实且罕见地成熟**；
真正的短板不在代码风格，而在于两处：**① main 分支当前携带一个 P0 判定逻辑缺陷（未合并修复）；② 产品入口仍然是"人填 YAML"，与 v0.4 规划的 Coding-Agent-First 调度之间存在明显断层。**
下一阶段应从"继续加能力"切换为"**合并止血 → 质量门禁 → 入口归零**"三段式收敛。

---

## 1. 基线事实

| 维度 | 数据 | 评价 |
| --- | --- | --- |
| 提交 | 45 commits / 2 个自然日 / 1 名人类作者 + Dependabot | 节奏激进，缺少时间沉淀 |
| 代码量 | src 21,920 LOC，tests 9,017 LOC（测试/源码 ≈ 0.41） | 单测比例良好 |
| 用例 | 176 passed / 4 skipped（5.1s，纯 stdlib） | 快速反馈闭环优秀 |
| CI | `ci.yml`（lint + mypy + 架构守卫 + py3.10–3.12 矩阵 + live Neo4j 5）+ `security.yml`（CodeQL / Ruff S / Gitleaks / `.env.local` 追踪） | **当前全绿，质量门禁是完整的** |
| 架构守卫 | `tests/test_architecture_guard.py` 机械强制 `models.py` 与各 `__init__.py` 零第三方顶层导入 | 依赖分层是被 CI 强制的，不是口头约定 ✅ |
| 文档 | PRD / ARCHITECTURE / TABLETOP / AGENTS / dev-README / CHANGELOG（Keep-a-Changelog） | 文档密度高于同类开源项目 |
| CLI 表面 | 12 个命令族（workspace / graph / source / binding / align / audit / deduce / verify / close / run / lab / serve） | 功能面完整 |
| Web 表面 | `127.0.0.1` 工作台，28 个 JSON 响应点 + 内嵌 SPA | 可用但体量与安全需加强 |
| 交付格式 | Markdown / JSON / **SARIF 2.1.0** / 脱敏运行审计包 | 已具备企业流水线对接能力 |
| 分支 | main 落后 **2 个未合并 PR**，共享同一基座 commit `587bd61` | **流程风险最高的单点** |

---

## 2. 代码质量复盘

### 2.1 做得好的地方（应固化为不可回退的资产）

1. **证据强制机制是真正有效的**。`enforce_verdict_evidence()`（`agentcore/__init__.py:141`）在机制上禁止"纯 LLM 判定 WAF 绕过/拦截"，`AttackChain.mark_closed()` 强制要求携带 `Evidence` 才能进入 `CLOSED`。这不是文档约定，而是**代码路径上的硬拦截**——这是本项目最有价值的工程决策，应写进 README 首屏。
2. **零依赖可移植性**。核心链路（`models` / `graph` / `collectors` / `agentcore` / `deduction` / `sandbox` / `closure`）只用 stdlib，`neo4j` 与 `pyyaml` 均为可选 extras，且带 `_yaml_fallback.py` 兜底。在受限内网/安全设备上部署几乎无阻力。
3. **分层是机械可验证的**。`collectors` 只做归一化、`graph` 只做持久化与对齐、`deduction` 只做判定、`sandbox` 只做重放、`closure` 只做排序与回归、`cli`/`web` 只做 UX——并且由架构守卫测试守住。
4. **只读安全边界贯彻到位**。采集器仅 GET + 一次登录握手；唯一允许改动控制面的 `lab/waf.py` 被限制在"项目自己声明的保护应用"内；`sandbox/live.py` 默认只允许 loopback/RFC1918 目标（`allow_remote` 显式开闸）。
5. **回归契约写得实**。CI 断言 `chain_counts_by_status == {'mitigated': 1, 'closed': 2}`，并断言 `git diff --exit-code examples/orders-benchmark/wallfacer.yaml`（"运行不得污染 manifest"）——这种"行为快照式断言"比单纯断言函数返回值强得多。
6. **可观测性有抓手**：`--save-run` 审计包、`ToolCallRecord` 工具调用轨迹、`CollaborationBlackboard` 观察记录、Neo4j `AttackChain-[:TARGETS]->SecurityNode` 可视化链接。

### 2.2 必须修的问题（按严重度）

| 级别 | 问题 | 位置 | 影响 |
| --- | --- | --- | --- |
| **P0** | `gate-p1-lateral` 在"无 crown jewel"时判定为 **BLOCKED**，并据此做 P1 早剪枝 | `src/wallfacer/deduction/engine.py:100-124`（main） | **语义错误**："没有高价值目标"被当成"控制已阻断"。既制造假 `mitigated` 链，又会误剪枝掉真正低影响但需验证的链路。修复已在 PR #6/#7（`ImpactLevel` 解耦 impact 与 gate） |
| **P0** | Web 工作台存在 **DOM XSS + CSRF/DNS-Rebinding** 面：`innerHTML` 直接拼接后端数据，无 `Host`/`Origin`/`Sec-Fetch-Site` 校验，无安全响应头 | `src/wallfacer/web/server.py:842-1054`（main） | 浏览器打开恶意页面即可对 `127.0.0.1` 工作台发起跨站写操作（`/collaborate`、`/close`）。修复已在 PR #6/#7（改 `textContent` DOM 构造 + 请求来源校验 + 安全头） |
| **P1** | **分支分叉**：main 缺失 ~4.8k 行已写好的 P0 修复；PR #6 与 #7 共享基座 `587bd61`，#7 = #6 + 1 commit | git 历史 | 修复处于"已写未合"状态，随时可能被后续改动覆盖；两 PR 并行合并必然冲突 |
| **P1** | **`lab/waf.py` 零测试覆盖**（29 stmts，覆盖率 **0%**）——该模块是**全仓唯一允许变更控制面**的代码 | `src/wallfacer/lab/waf.py:12-84` | 唯一写路径完全无测试触达，风险等级高于此前判断 |
| **P1** | 靶场执行链覆盖不足：`lab/builder.py` 31%（303 行未覆盖）、`lab/target.py` 33%、`cli/commands/workspace.py` 31%、`cli/commands/lab.py` 39% | `src/wallfacer/lab/*` | 靶场生命周期（build/up/down/destroy）几乎未被测试 |
| **P1** | **复杂度热点**（radon 实测 CC）：`aligner.align` **CC 191**（449 行 / 40 个 if / 72 个复合布尔）、`collaboration.run` **CC 78**、`code._detect_call_vuln` **CC 61**、`config_tools.execute` **CC 59**、`engine._evaluate_p3_gates` **CC 48** | `graph/aligner.py:176`、`deduction/collaboration.py:1144` | 回归风险集中区；`aligner.align` 的 CC 191 说明"对齐规则"已是事实上的 DSL，却以硬编码条件形式存在——**应转为规则表** |
| **P1** | **CI 无覆盖率门禁**：`pytest --cov` 会跑但不 fail | `.github/workflows/ci.yml` | 覆盖率可无声下滑；`lab/render.py` 这种整模块失守正是该门禁缺失的产物 |
| **P1** | **mypy 非严格模式**：仅 `disallow_untyped_defs` + `check_untyped_defs`，未开 `strict`/`warn_return_any`/`disallow_any_generics`；仓库现存 13 处 `# type: ignore` | `pyproject.toml:60-66` | `Any` 在 `dict[str, Any]` 载荷里自由流动，类型系统目前只在签名层提供约束 |
| **P2** | 治理口径不一致：`AGENTS.md` 声称 Ruff 规则集为 `E,F,I,B,UP,S`，但 `pyproject.toml` 只选 `E,F,I,B,UP`（S 靠 `security.yml` 单独跑） | `pyproject.toml:49` | 文档与配置漂移，新贡献者本地跑 `ruff check` 得不到 S 结果 |
| **P2** | 文档字符串缺口：479 个公开定义中 28 个缺失（集中在工具类 `execute` 与 HTTP handler 覆写） | `agentcore/tools.py`、`config_tools.py`、`web/server.py` | 工具契约是外部可见面，缺 docstring 会直接抬高 LLM 误用概率 |
| **P2** | 双份编排逻辑：CLI `main()` 与 Web `WorkbenchState` 各自实现 sync→align→deduce→verify→close，行为漂移风险 | `cli/app.py:1011`、`web/server.py:319` | PR #6/#7 已引入 `service/pipeline.py` 收敛，需验收其真正成为唯一真源 |
| **P2** | `src/wallfacer/agentcore/__init__.py` 尾部"延迟导入 + `noqa: E402`"模式 | `agentcore/__init__.py:163-193` | 循环依赖的权宜之计，长期会诱导继续扩大 `__init__` 职责 |

### 2.3 静态度量小结

| 指标 | 数值 | 判读 |
| --- | --- | --- |
| 测试/源码 LOC 比 | 0.41 | 健康 |
| **行覆盖率（pytest --cov=wallfacer 实测）** | **81%**（9497 stmts / 1844 miss）；185 passed + 4 skipped + 15 subtests | 良好；门禁可设 `--cov-fail-under=80` |
| **mypy --strict 错误数** | **19 处 / 10 文件** | 极低，严格化可在 1 个 PR 内收敛 |
| **圈复杂度（radon，785 blocks）** | 平均 CC 6.36；CC≥11 共 **115** 个、CC≥16 共 **66** 个、CC≥21 共 **40** 个；rank F 仅 10 个 | 需立阈值门禁 + 债务清单 |
| 公开函数 docstring 覆盖率 | 451/479 = **94.2%** | 良好，缺口集中在工具契约层 |
| 单函数最大长度 / 圈复杂度 | `aligner.align` 449 行 / **CC 191**（全仓 785 blocks 中 rank F 仅 10 个，此项独占其一） | 远超可维护阈值，应规则表化 |
| `# type: ignore` 数量 | 13 | 可接受，但需登记在"待收敛"清单 |
| 裸 `except:` | **0** | 优秀 ✅ |
| 第三方顶层导入违规（架构守卫） | **0** | 优秀 ✅ |

> **基线可复现命令**（本机默认 pip 指向失效的腾讯云镜像，需显式换源；且 `ensurepip` 缺失，无法建 venv）：
> ```bash
> python3 -m pip install --user --break-system-packages \
>   --index-url https://pypi.org/simple pytest pytest-cov ruff mypy radon
> pytest -q --cov=wallfacer --cov-report=term-missing   # 81%
> python3 -m mypy --strict src                          # 19 errors / 10 files
> python3 -m radon cc src/wallfacer -s                  # 785 blocks, avg CC 6.36
> ```

---

## 3. 产品与架构复盘

### 3.1 价值链闭环度

```
采集(5层) → 实体对齐(跨层) → 尾部优先逆推(P1→P3) → 沙箱实证 → 最小代价修复 → 闭环回归
   ✅          ✅                 ✅                  ✅          ✅           ✅
```

**这是本项目当前最强的部分**：不是"又一个扫描器"，而是把五层快照拼成一张图，再从"影响半径"反向推出路径，最后用沙箱重放给出**可回归的修复证明**。`orders-benchmark` 的端到端结果（1 条 mitigated + 2 条 closed，带 proof-of-closure）已经是可演示的产品闭环。

### 3.2 架构层面的健康度

| 层面 | 评价 | 说明 |
| --- | --- | --- |
| 分层与依赖方向 | **优秀** | 架构守卫把它从"约定"变成"CI 不变量" |
| 领域模型 | **优秀** | `models.py` 纯 stdlib + frozen dataclass + `slots` + `__post_init__` 不变量校验（confidence 区间、priority ≥1、round_index ≥1） |
| 引擎确定性 | **优秀** | `WallbreakerDeductionEngine` 全程无 LLM 参与；LLM 仅作为**受约束的补充对齐/审计角色**，且被证据守卫与预算熔断约束 |
| 双 Agent 协作 | **良好但复杂** | `CollaborationBlackboard` + `AsyncCollaborationCoordinator` + 预算/并发/取消语义完整，但 `collaboration.run` 502 行/123 分支已是需要拆分的状态机；CHANGELOG 中大量条目是在修"过期观察覆盖新观察""同优先级兄弟任务误取消"等并发边界——说明该状态机的**不变量尚未被显式建模** |
| 存储抽象 | **优秀** | `GraphStore` Protocol + `SecurityGraph`（内存）+ `Neo4jGraphStore`（Cypher），二者语义对齐由 `test_neo4j_store.py` 守护 |
| 沙箱分层 | **优秀** | `LocalRuleSandbox`（确定性，CI 可跑）+ `LiveHttpSandbox`（真实 HTTP 双探针对照 WAF 入口 vs 直连），且 `probe_executed` 明确区分"没打探针"与"打了没发现"——**这是非常容易被做错而此处做对了的细节** |
| 配置体验 | **薄弱（最大产品短板）** | 用户仍需手写 `wallfacer.yaml`（manifest → sources[] → 每源 layer/provider/mode/location/options）。`options` 的键随 provider 变化且无 schema 校验，`wallfacer source add` 之外无引导 |
| 入口形态 | **落后于自身规划** | PRD 第 9 节已写明 `wallfacer discover` / `wallfacer gaps` / `wallfacer mcp` / `SKILL.md`，**当前全部未实现**；"AI Agent 平台"目前仍以"人操作 CLI/Web"为主形态 |
| 多租户/企业治理 | **未启动** | `project_id` 隔离已就绪，但缺：审批流、周期性回归监控、自动 PR 产出、审计导出（已有 `save_run` 但非合规报告） |

### 3.3 与 v0.4 规划的差距（Roadmap Reality Check）

| 规划项（PRD §9 / ARCHITECTURE 演进） | 状态 | 差距 |
| --- | --- | --- |
| 受控在线按需只读补采（`resolve_network_endpoint` 等语义化探针） | **未实现** | 需先有 `CollectorRegistry` 的按需路由语义，目前只有离线快照 + 2 个固定 live adapter |
| `wallfacer discover`（零配置目录嗅探 + 候选 `DeploymentBinding` 生成） | **未实现** | 已有 `DeploymentBinding` 数据模型与 `wallfacer binding add`，缺"自动生成候选"这一步 |
| `wallfacer gaps`（面向 Agent 的结构化缺口清单） | **未实现** | 现有 `unaligned_node_ids` 是原始输出，未形成"缺口 → 下一步行动"的建议结构 |
| `wallfacer mcp`（stdio MCP Server） | **未实现** | `agentcore` 工具已具备带证据/权限护栏的形态，是最自然的暴露面 |
| `skills/wallfacer/SKILL.md` | **未实现** | — |
| 多语言 AST（Go/Java/TS） | 部分（TS 已有 `code_ts.py`） | Go / Java 缺失 |
| 云 / EDR / 基线 在线只读连接器 | 仅 SafeLine CE + Wazuh | AWS/阿里云、Defender/Qualys 未接 |

---

## 4. 流程与治理复盘

**做对的**：
- Conventional Commits + Keep-a-Changelog + SemVer tag 触发发布，治理规范齐全。
- PR 模板 / Issue 模板 / Dependabot / CodeQL / Gitleaks 齐备。
- AGENTS.md 把"不得攻击生产""只读采集""证据强制"写成硬规则，且大部分被代码机制兑现。

**需要改进的**：
1. **分支策略执行失效**：AGENTS.md 要求"特性走 `feat/<scope>` 分支 + PR 合并"，但当前存在两个共享基座、超出 `main` 数千行的长期分支，且 PR #6/#7 内容重叠。**根因**：一次提交（`587bd61`）同时承载了 P0 修复 + 架构重构 + 模块拆分三类变更，规模过大。**对策**：单 PR ≤ 400 行变更、单一职责。
2. **无覆盖率门禁 / 无复杂度门禁 / 无严格类型门禁**，导致"质量靠人自觉"。
3. **文档与配置漂移**（Ruff 规则集、版本号 `pyproject=0.2.0` vs CHANGELOG 已含 v0.3 级内容）。
4. **单人项目缺少"第二双眼睛"**：建议对核心判定引擎（`deduction/`、`agentcore/`、`closure/`）强制要求至少 1 名外部 Reviewer，或至少强制 `CODEOWNERS` + 架构守卫用例扩展。

---

## 5. 后续迭代规划

> **注（规划修订）**：后续迭代已结合靶场成本、Neo4j ROI 边界、量化评测基准前置及静态/运行时上下文对齐四项战略评估完成重排，最新执行路线以 [docs/ITERATION_PLAN.md](ITERATION_PLAN.md) 为准。

### 5.1 三阶段路线

```
Stage A｜合并止血（1–2 天）  ──►  Stage B｜质量门禁（1–2 周）  ──►  Stage C｜入口归零（3–6 周）
   P0 正确性 & 安全            覆盖率/复杂度/严格类型           discover · gaps · mcp · SKILL
```

### 5.2 Stage A：合并止血（P0，必须先做）

| # | 任务 | 验收标准 |
| --- | --- | --- |
| A1 | 以 `feat/lab-container-env`（= PR #6 基座 + `f7b648c`）为准，**关闭 PR #6**，PR #7 rebase 到最新 main 后合并 | main 包含 `ImpactLevel` 解耦；`grep -n "ImpactLevel" src/wallfacer/models.py` 命中 |
| A2 | 复核 impact/gate 解耦后的判定矩阵：缺失 crown jewel **不得**产生 `BLOCKED` 门 | 新增单测：`test_no_crown_jewel_is_not_a_blocked_gate`，且 P1 早剪枝仅在 `impact=LOW and EDR=blocked` 时触发 |
| A3 | Web 工作台安全基线验收 | 存在 Host/Origin/Sec-Fetch-Site 校验与安全响应头；页面渲染不含 `innerHTML` 拼接后端数据（仅静态常量） |
| A4 | 重新锚定 CI 的行为快照断言 | `chain_counts_by_status` 期望值随语义修正更新（**并写明为何变**，防止"改断言凑绿"） |
| A5 | CHANGELOG 补 `[0.3.0]` 段，版本号 `pyproject` 升到 `0.3.0` | `wallfacer --version` 与 CHANGELOG 一致 |

> ⚠️ **A2 是本轮最重要的动作**。它把"缺配置"与"被控制阻断"这两个语义彻底分开——这直接决定报告是否可信，也决定这套产品能否被真实甲方采信。

### 5.3 Stage B：质量门禁（工程债清偿）

| # | 任务 | 验收标准 |
| --- | --- | --- |
| B1 | CI 加覆盖率门禁 | `pytest --cov=wallfacer --cov-fail-under=<当前实测值>`，并在 README 公布当前值；后续只许升不许降 |
| B2 | 补 `lab/render.py` 测试 | 覆盖 cloud-init seed / in-guest bootstrap / container provisioning / env file 四类渲染的黄金样例；断言产物中**不出现明文密钥**、端口只绑 `127.0.0.1`/网关 |
| B3 | 引入复杂度门禁 | 自定义 ruff 插件或 `radon` 阈值：函数 ≤80 行、分支 ≤25；超限文件进 `docs/TECHDEBT.md` 清单并限期偿还 |
| B4 | mypy 渐进严格化 | 依次开 `disallow_any_generics` → `warn_return_any` → `no_implicit_reexport`；先在 `models/` `agentcore/` `deduction/` 开，再全量；每次开一个开关跑一次 CI |
| B5 | Ruff 口径归一 | `pyproject.toml` 增补 `S`（或明确文档"S 由 security.yml 独立执行"），`AGENTS.md` 与配置一致 |
| B6 | 拆分三大热点 | `aligner.align` → 规则表（`AlignmentRule` 数据类 + 注册表）；`collaboration.run` → 显式状态机（阶段枚举 + 转移表 + 不变量断言）；`cli.app.main` → 已被 PR #7 拆为 `cli/commands/*`，验收拆分后**无行为回退** |
| B7 | 工具契约文档化 | 28 处缺失 docstring 补齐（优先 `agentcore/*` 的 `execute`），并在 `agentcore` 增加"工具 schema 与 docstring 一致性"守卫测试 |
| B8 | 并发不变量显式化 | 为 `CollaborationBlackboard` 写"不变量清单"文档 + 属性测试（状态转移表驱动），取代当前靠 CHANGELOG 逐条修 bug 的模式 |

### 5.4 Stage C：入口归零（产品化主线）

这是本项目从"优秀工程样例"走向"可被真实团队日常使用"的关键一步——**当前 80% 的用户摩擦集中在"配置"而不是"分析"**。

| # | 任务 | 验收标准 |
| --- | --- | --- |
| C1 | **`wallfacer discover`** | 扫描工作目录（源码仓 + IaC + 代理配置 + compose/k8s），自动生成候选 `wallfacer.yaml`（sources + bindings + crown jewels 候选）并输出 diff 供人确认；**不自动写盘**，需 `--write` |
| C2 | **manifest schema 化** | 为 `wallfacer.yaml` 定义 JSON Schema（stdlib 实现的轻量校验即可），`options` 按 provider 校验未知键 → 明确报错；`wallfacer source add` 走同一 schema |
| C3 | **`wallfacer gaps`** | 输出结构化缺口清单：每条含 {缺口类型, 证据, 影响哪条链, 建议下一步动作}；支持 `--json` 供外部 Agent 消费；这是 `mcp` 与 `SKILL.md` 的数据底座 |
| C4 | **`wallfacer mcp`（stdio MCP Server）** | 零依赖实现；暴露 `record_gate_verdict` / `query_graph` / `replay_in_sandbox` / `read_code_context` 等**带证据与权限护栏**的工具；外部 Agent 无法绕过 `enforce_verdict_evidence` |
| C5 | **`skills/wallfacer/SKILL.md`** | 面向 Claude Code / Codex 等的剧本：发现 → 补缺 → 逆推 → 沙箱 → 出 PR 的标准动作序列 |
| C6 | **CI 内置 Agent 无人值守** | 在项目自身仓库接入 `wallfacer run --format sarif` 产出 SARIF → 上传代码扫描平台；周期性回归监控（同一 workspace 重跑，diff 链状态变化） |
| C7 | **Web 工作台产品化** | 链列表 → 链详情 → 证据面板 → 修复建议的完整导航；作业历史可视化；SARIF/审计包下载；**默认开启安全基线（不提供降级开关，只提供显式 `--allow-remote` 之类同等级别的显式声明）** |
| C8 | **多语言 AST** | Go / Java 抽取器，与 `code_ts.py` 同构（route → handler → sink + 行号区间） |

### 5.5 Stage D：差异化与企业化（P2，需在 C 完成后启动）

- **云连接器**：AWS / 阿里云只读（`SecurityAudit` / `Describe*` / `Get*`），补齐 "Cloud & IaC" 的在线侧。
- **EDR / 基线在线连接器**：Defender for Cloud / Qualys / CrowdStrike（只读 inventory + policy）。
- **修复 PR 自动化**：`closure/planner` 的 `patch_preview` 已是可执行片段；升级为"生成 diff → 开 PR → CI 回归 → 回写图谱状态"的闭环。
- **合规映射**：MITRE ATT&CK / NIST CSF / 等保 2.0 三套映射表，作为报告的第二投影。
- **多工作空间编排**：一个团队 N 个 project 的资产级视图与风险聚合。

---

## 6. 风险登记

| 风险 | 概率 | 影响 | 对策 |
| --- | --- | --- | --- |
| PR #6/#7 合并冲突或修复丢失 | 中 | 高 | Stage A1 立即收敛为单分支 |
| 语义修正后基准断言变化，被误读为"退化" | 中 | 中 | A4 要求断言变更附带语义说明 |
| `CollaborationBlackboard` 状态机继续出并发缺陷 | 中 | 中 | B6 显式状态机 + B8 不变量属性测试 |
| 单人项目出现"作者休假即停摆" | 中 | 中 | CODEOWNERS + 关键模块必须外部 Review |
| 配置摩擦导致用户流失 | 高 | 高 | Stage C 优先做 C1/C2/C3（投入产出比最高） |
| 外部 Agent 绕过证据守卫直接下结论 | 低 | 高 | MCP 工具层强制复用 `agentcore` 现有护栏，不另写一套 |

---

## 7. 立即可执行的 10 件事（本周）

1. `git checkout feat/lab-container-env && git rebase main`，关闭 PR #6，PR #7 走合并。
2. 新增 `test_no_crown_jewel_is_not_a_blocked_gate`，锁死 A2 语义。
3. 复核并更新 CI 的 `chain_counts_by_status` 期望值（附语义说明）。
4. 补 `lab/render.py` 黄金样例测试（B2 最小集：4 个渲染入口 + 密钥不外泄断言）。
5. CI 加 `--cov-fail-under`（取实测值，建议先按 60% 起步并公布）。
6. 写 `wallfacer.yaml` JSON Schema + `options` 未知键校验（C2 最小集）。
7. 实现 `wallfacer discover --dry-run`：输出候选 manifest diff，不写盘（C1 最小集）。
8. `radon`/自研阈值脚本接入 CI，产出 `docs/TECHDEBT.md` 清单。
9. ruff 配置补 `S`，同步修正 `AGENTS.md` 表述（B5）。
10. 版本号升 `0.3.0`，写 `[0.3.0]` CHANGELOG 段并打 tag 触发发布流水线。
