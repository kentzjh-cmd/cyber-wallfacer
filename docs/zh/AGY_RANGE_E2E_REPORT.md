# Antigravity（`agy`）整合与腾讯云靶场实测验证报告

> 验证日期：2026-12-14 | 代码基线：`fix/java-lab-followups` @ `9251f82` | 靶场节点：腾讯云 `<range-host>`（Ubuntu，2 vCPU / 3.6 GiB RAM）| 目标应用：`yangzongzhuan/RuoYi-Vue v3.9.3`（前置 Nginx + ModSecurity OWASP CRS `3.3.8` + `wazuh-agent 4.14.11` + Neo4j `5.26.2`）| 工作空间：[`examples/java-lab`](../../examples/java-lab)

> 运维安全说明：本报告中的靶场主机别名、公网 IP、本地操作机目录路径与凭据均已使用占位符脱敏（`<range-host>`、`<repo-root>`）；仓库中未提交任何真实 IP 或密钥。

---

## 1. 测试目标

在本地 **Antigravity（`agy`）** 环境中完成 Cyber Wallfacer（面壁者）原生整合（stdio MCP Server + 工作流技能），并对本机免密 SSH 连通的腾讯云 Java 靶场（`<range-host>`）执行真实端到端验证，系统性暴露当前流程缺口：

1. **Antigravity（`agy`）整合**：将 `wallfacer mcp` 接入 `~/.gemini/config/mcp_config.json`，并将 `skills/wallfacer/SKILL.md` 注册至 `~/.gemini/config/skills/wallfacer`。
2. **MCP 工具链实测**：通过 stdio JSON-RPC 2.0 实测全部 11 个 MCP 工具对接 [`examples/java-lab`](../../examples/java-lab)（经免密 SSH 隧道连接真实靶场）。
3. **CLI 与 Neo4j 真实闭环验证**：执行 `source check`、`graph check`、`deduce --store neo4j --include-crown-jewels --assume-breach` 与 `verify --store neo4j --sandbox live`，直连真实 Nginx/ModSecurity WAF、RuoYi-Vue 后端与 Wazuh EDR Indexer。
4. **截图可视化验证**：使用无头 Chrome 对本地只读 Web 工作台（`wallfacer serve`）进行真实渲染截图与指标核验。

---

## 2. Antigravity（`agy`）整合配置

Antigravity 从 `~/.gemini/config/mcp_config.json`（全局）或 `plugins/<name>/mcp_config.json` 加载 MCP Server，并从 `.agents/skills/*/SKILL.md`（工作区）或 `~/.gemini/config/skills/`（全局）发现技能。

```json
{
  "mcpServers": {
    "wallfacer": {
      "command": "python3",
      "args": [
        "-m",
        "wallfacer.cli",
        "mcp",
        "--allow-root",
        "<repo-root>"
      ],
      "env": {
        "PYTHONPATH": "<repo-root>/src"
      }
    }
  }
}
```

```bash
ln -sfn <repo-root>/skills/wallfacer ~/.gemini/config/skills/wallfacer
```

### Stdio JSON-RPC 2.0 握手验证

直接读取 `~/.gemini/config/mcp_config.json` 启动服务进程，完成 `initialize` + `notifications/initialized` + `tools/list` 握手，成功暴露全部 **11** 个工具：

`wallfacer_workspace_status`、`wallfacer_discover_workspace`、`wallfacer_init_workspace`、`wallfacer_configure_source`、`wallfacer_check_readiness`、`wallfacer_list_gaps`、`wallfacer_run_pipeline`、`wallfacer_verify_gate`、`wallfacer_get_remediation_brief`、`wallfacer_close_chain`、`wallfacer_verify_cve_runtime`。

---

## 3. 腾讯云靶场实测结果（`<range-host>`）

### 3.1 隧道与控制面连通性

| 通道 / 组件 | 本地端点 | 实测状态 |
| --- | --- | --- |
| WAF 入口（Nginx + ModSecurity CRS `3.3.8`） | `https://127.0.0.1:15085` | `GET /v3/api-docs` -> **HTTP 200**；`GET /druid/login.html` -> **HTTP 200**；`GET /login?id=1' OR 1=1--` -> **HTTP 403**（拦截生效） |
| 靶机直连通道（`RuoYi-Vue v3.9.3`） | `http://127.0.0.1:18095` | `GET /v3/api-docs` -> **HTTP 200** |
| EDR 控制面（`wazuh-manager` + Indexer） | `https://127.0.0.1:55000` / `:9200` | `src-edr=connected`，实时告警时间窗可查询 |
| 图谱存储（`Neo4j 5.26.2`） | `bolt://127.0.0.1:7688` | `ok=true`，**1001 节点 / 1433 边 / 18 条攻击链** |
| 5 层数据源（`wallfacer source check`） | `examples/java-lab` | `src-code`、`src-waf`、`src-edr`、`src-baseline`、`src-cloud` 全部 `connected` |

### 3.2 MCP 工具链实测（`examples/java-lab`）

| 步骤 | MCP 工具 | 耗时 | 结果 | 关键观测 |
| --- | --- | --- | --- | --- |
| 1 | `wallfacer_workspace_status` | `0.03 s` | `ok` | Manifest 校验通过（`0` 错误），5 个数据源连通，声明 8 个 `required_env_keys` |
| 2 | `wallfacer_check_readiness(store="memory", test_auth_profiles=true)` | `0.01 s` | `ready=false` | `.env.local` 全部 8 个密钥就绪，但 3 个 `auth_profiles` 均报 `"auth login requires a base_url"`（**缺口 G2**） |
| 3 | `wallfacer_check_readiness(store="neo4j", test_auth_profiles=true)` | `0.13 s` | `ready=false` | Neo4j 连通正常（`ready=true`），同样受 `auth_profiles` 缺少 `base_url` 影响（**缺口 G2**） |
| 4 | `wallfacer_list_gaps(sync=true)` | `1.30 s` | `ok` | 5 层可见性完整，`total_gaps=0` |
| 5 | `wallfacer_run_pipeline(verify=true, include_cves=true)` | `1.32 s` | `ok` | 返回 **16** 条链路（`13 mitigated`，`3 exploitable` CVE：`CVE-2023-27025`、`CVE-2023-49371`、`CVE-2024-57436`）；无法读取 Neo4j 中经 LLM 审计沉淀的 IDOR 链路（**缺口 G4**） |
| 6 | `wallfacer_get_remediation_brief(chain_id="...CVE-2023-27025:cve")` | `1.23 s` | **`isError=true`** | 报错 `Chain '...' not found in workspace 'java-lab'`，因工具 Schema 未暴露 `include_cves` 参数（**缺口 G3**） |

### 3.3 Neo4j 实时沙箱验证（`wallfacer verify --store neo4j --sandbox live`）

对 `<range-host>` 执行 `verify --store neo4j --sandbox live`，在 **2.86 s** 内完成全部 **18** 条攻击链验证（实时探测阶段 `1.08 s`，`0` Token）：**14 条已缓解**（在 `gate-p1-edr` 早剪枝），**4 条确认可利用（`sandbox_confirmed`）**：

| 攻击链 ID | 路由 | 实时 WAF + 直连 + 多角色差分证据 | 实时 Wazuh EDR 时间窗 |
| --- | --- | --- | --- |
| `java-lab:sink:3d1b07ff8899866f:auth_bypass:1` | `GET /test/user/{userId}` | `waf_blocked=False`、`sink_triggered=True`；`baseline=admin-console (HTTP 200)` 对比 `attacker=operator-console (HTTP 200)`，`bypass_confirmed=True`；响应体凭据自动脱敏（`[REDACTED_SECRET]`） | `edr_silent_observed`（4.5 s 时间窗内 `0` 告警） |
| `java-lab:sink:3fe6ad9e309bc689:idor:1` | `GET /test/user/{userId}` | `waf_blocked=False`、`sink_triggered=True`；`bypass_confirmed=True` | `edr_silent_observed`（`0` 告警） |
| `java-lab:sink:d3e8ecb58bc8cf4f:idor:1` | `GET /system/menu/roleMenuTreeselect/{roleId}` | `waf_blocked=False`、`sink_triggered=True`；`bypass_confirmed=True` | `edr_silent_observed`（`0` 告警） |
| `java-lab:sink:f119c6975bc2e1a5:idor:1` | `GET /system/notice/{noticeId}` | `waf_blocked=False`、`sink_triggered=True`；`bypass_confirmed=True` | `edr_silent_observed`（`0` 告警） |

### 3.4 M11 Assume Breach 逆推验证（`deduce --store neo4j --include-crown-jewels --assume-breach host-range-ruoyi`）

从 `host-range-ruoyi` 推演出通往两个核心资产（`ruoyi-session-store` 与 `ry-vue-db`）的 **2** 条 Assume Breach 链路，均在 `gate-p1-edr` 被确定性剪枝（`agent_status=online`、`policy_mode=block`、`detection_coverage=alerting`）。

---

## 4. 截图可视化验证

### 4.1 真实 `java-lab` 实时沙箱验证工作台（`SANDBOX: LIVE`）

截取自 `wallfacer serve --workspace examples/java-lab` 的实测运行记录 `20261214T060937Z-aa55d8`（`1001` 节点 / `1433` 边 / `0` 未对齐，`18` 条链，`4` 条可利用，`78%` 已缓解，`0` Token，5 层数据源全绿 `synced`）：

![Cyber Wallfacer Web 工作台真实 java-lab 实时验证视图](../assets/java-lab-live-verify.png)

### 4.2 `sandbox_confirmed` IDOR 链路展开与 P1 EDR 剪枝对比

同屏对比在 P1 被 EDR 阻断剪枝的 `path_traversal` 链路（`mitigated`、`broken@edr_evasion`）与两条实时验证确认的 `IDOR` 链路（`d3e8ecb58bc8cf4f:idor:1` 与 `f119c6975bc2e1a5:idor:1`），并展开 M11 `identity_abuse` 门控适用性矩阵详情：

![展开的 sandbox_confirmed IDOR 证据与 P1 EDR 剪枝对比](../assets/java-lab-live-evidence.png)

### 4.3 M11 Assume Breach 运行与仪表盘指标缺陷（`800%`）

通过截图核验 `20261214T061052Z-7d2c48`（`deduce --assume-breach`）直接发现了 **缺口 G7**：仪表盘将本次运行的链路数（`ATTACK CHAINS: 2`）与 Neo4j 全库统计（`Mitigated: 16`、`Exploitable: 4`）混算，导致 `CLOSURE / MITIGATED` 异常显示为 **`800%`**：

![M11 Assume Breach 运行截图暴露 800% 闭环率计算缺陷](../assets/java-lab-assume-breach-gap.png)

---

## 5. 发现的流程缺口与修复闭环（附代码与实测证据）

| 编号 | 领域 | 实测现象 | 当前状态 | 代码 / 回归测试锚点 |
| --- | --- | --- | --- | --- |
| **G1** | `agy` 整合发现 | 在 Antigravity 中直接打开仓库时，无法自动发现仓库根目录的 `skills/wallfacer/SKILL.md`（`agy` 默认扫描 `.agents/skills/*/SKILL.md` 或 `~/.gemini/config/skills/`），且文档仅列出 `.mcp.json` 而缺少 `~/.gemini/config/mcp_config.json`。 | 已补齐文档 | `README.md`、`docs/zh/README.md`（后续可补充 `.agents/skills/`） |
| **G2** | 引导就绪检查 | `wallfacer_check_readiness(test_auth_profiles=true)` 对全部 3 个 RuoYi `auth_profiles` 返回 `"auth login requires a base_url"` 并判定 `ready=false`，但实际 `verify` 登录完全成功。 | **已修复并实测通过**（`ready=true`，3/3 角色登录 `ok=true`） | [`src/wallfacer/service/onboarding.py#L523-L547`](../../src/wallfacer/service/onboarding.py#L523-L547)、[`tests/test_agy_range_gap_fixes.py`](../../tests/test_agy_range_gap_fixes.py) |
| **G3** | MCP CVE 闭环衔接 | `wallfacer_run_pipeline(include_cves=true)` 产出 3 条可利用 CVE 链路，但紧接着调用 `wallfacer_get_remediation_brief` 报错 `Chain '...' not found`。 | **已修复并实测通过**（`CVE-2023-27025` 返回 `isError=false`） | [`src/wallfacer/cli/mcp_server.py`](../../src/wallfacer/cli/mcp_server.py)、[`skills/wallfacer/SKILL.md#L67`](../../skills/wallfacer/SKILL.md#L67)、[`tests/test_agy_range_gap_fixes.py`](../../tests/test_agy_range_gap_fixes.py) |
| **G4** | MCP 与 CLI 存储/M11–M14 对齐 | `wallfacer_check_readiness` 支持 `store="neo4j"`，但此前 MCP 流水线工具未暴露 M11 `assume_breach` / `choke_points`、M12 `--resume-run` 以及可选 `store="neo4j"`。 | **M14-3 已部分闭环（PR #98）**（已交付 `assume_breach_node_id`、`include_crown_jewels`、`save_run`/`resume_run_id`、`wallfacer_plan_choke_points`、`wallfacer_get_coverage`；MCP 流水线工具的 `store="neo4j"` 作为可选后续） | [`src/wallfacer/cli/mcp_server.py`](../../src/wallfacer/cli/mcp_server.py)、[`tests/test_mcp_m14.py`](../../tests/test_mcp_m14.py) |
| **G5** | 实时门控归因 | 对 `IDOR` / `AUTH_BYPASS` 链路执行 `verify --sandbox live` 时，`live-target-probe:role-diff` 被挂载到了 `gate-p3-waf`，而 `gate-p3-auth` 仍停留在 `static_analysis`。 | **已修复并实测通过**（4/4 条链 `gate-p3-auth = bypassed (sandbox_confirmed)`） | [`src/wallfacer/service/pipeline.py#L736-L756`](../../src/wallfacer/service/pipeline.py#L736-L756)、[`tests/test_agy_range_gap_fixes.py`](../../tests/test_agy_range_gap_fixes.py) |
| **G6** | Neo4j M14-1 兼容告警 | 查询已存在的 Neo4j 图谱时，stderr 刷出约 58 KB 的 `GqlStatusObject` `01N52` 警告（`property 'requires_all_json' does not exist`）。 | **已修复并实测通过**（stderr `0` 字节） | [`src/wallfacer/graph/neo4j_store.py#L680-L706`](../../src/wallfacer/graph/neo4j_store.py#L680-L706)、[`tests/test_agy_range_gap_fixes.py`](../../tests/test_agy_range_gap_fixes.py) |
| **G7** | Web 工作台指标计算 | 当单次运行仅推演子集链路（如 `--assume-breach` 产出 `2` 条链）而 Neo4j 存有 `20` 条总链时，仪表盘误将全库 `Mitigated: 16` 除以本次 `2`，显示 `CLOSURE / MITIGATED: 800%`。 | **已修复并补齐单测**（严格按当前选中运行的 `chains` 列表统计） | [`src/wallfacer/web/dashboard.py#L613-L634`](../../src/wallfacer/web/dashboard.py#L613-L634)、[`tests/test_agy_range_gap_fixes.py`](../../tests/test_agy_range_gap_fixes.py) |
| **G8** | LLM 工具参数解析 | 在真实 `--use-llm --collaborate` 运行中，`ThreatStrategistAgent` 偶发将 JSON 编码字符串或纯字符串列表作为 `evidences` 传给 `record_verified_gate_verdict`，触发 `Invalid ControlGate argument: string indices must be integers`。 | **已修复并实测通过**（`errors=[]`） | [`src/wallfacer/agentcore/graph_tools.py`](../../src/wallfacer/agentcore/graph_tools.py)、[`src/wallfacer/agentcore/strategist_tools.py`](../../src/wallfacer/agentcore/strategist_tools.py)、[`tests/test_agy_range_gap_fixes.py`](../../tests/test_agy_range_gap_fixes.py) |
| **G9** | 带探针链路协同优先调度 | 在包含数百条无探针静态链路的大型靶标上，`seed_chains` 将带实时探针的 SSRF 链路淹没在静态误报之后，且 `CollaborationBlackboard` 阻止对静态阻断的 P3 门禁执行实证复核（`probes_sent=0`、`unexecuted_probes=8`）。 | **已修复并实测通过**（`probes_sent=2`、`waf_triggered=2`、`unexecuted_probes=0`） | [`src/wallfacer/deduction/collaboration.py`](../../src/wallfacer/deduction/collaboration.py)、[`src/wallfacer/deduction/collab_agents.py`](../../src/wallfacer/deduction/collab_agents.py)、[`src/wallfacer/deduction/blackboard.py`](../../src/wallfacer/deduction/blackboard.py)、[`tests/test_agy_range_gap_fixes.py`](../../tests/test_agy_range_gap_fixes.py) |
| **G10** | MCP 真实 LLM 协同参数对齐 | `wallfacer_run_pipeline` 缺少可选的 `target`、`use_llm`、`audit_code` 与 `collaborate` 参数，导致 Coding Agent 无法经由 MCP 发起定向实时 LLM 协同验证。 | **已修复并补齐单测** | [`src/wallfacer/cli/mcp_server.py`](../../src/wallfacer/cli/mcp_server.py)、[`tests/test_agy_range_gap_fixes.py`](../../tests/test_agy_range_gap_fixes.py) |

---

## 6. 双靶场真实 LLM 实弹验证与 Playbook 消融实验

修复 G2–G3 与 G5–G10 后，我们在两个腾讯云真实靶场节点（Java `RuoYi-Vue v3.9.3` 靶场与前置雷池 SafeLine CE + Wazuh 的 Go `usememos/memos v0.18.2` 靶场）执行了真实 LLM 端到端链路（`--use-llm --audit-code --collaborate --verify --sandbox live`），并对内层防御 playbook（通过 `WALLFACER_PLAYBOOKS` 控制）开展了严格消融实验。

### 6.1 `ThreatStrategistAgent` Live WAF 消融实验（Go `memos` SSRF `sink:2d18701804e64a3b:ssrf`）

| 实验组（`WALLFACER_PLAYBOOKS`） | 端到端耗时 | `probes_sent` | `preflight_rejections` | 门禁收敛行为 | 结论 |
| --- | :---: | :---: | :---: | --- | --- |
| 基线（`none`） | `120.1 s` | `3` | `1` | 未调用 `record_verified_gate_verdict` | 基线 |
| **`strategist_waf_differential`** | **`92.0 s`（-23.3%）** | **`2`** | **`0`** | 对两个门禁均主动调用 `record_verified_gate_verdict`（`errors=[]`） | **保留** |

### 6.2 `CodeAuditAgent` 消融与内层上下文治理（Go `memos` 与 Java `RuoYi-Vue`）

| 靶标与阶段 | 实验组 | 批次完成 | 新发现 Sink | 总研判数 | Token / 耗时 | 关键发现 |
| --- | --- | :---: | :---: | :---: | :---: | --- |
| Go `memos`（R1，64K，未过滤 `existing_sinks`） | `none` / `code_audit_core` / `code_audit_go` | `1/4`（3 批撞 64K） | `0` | `0` / `0` / `1` | 18k–40k / 96–130 s | 暴露结构性上下文膨胀（85 条 sink 每轮重复注入）与 protobuf 生成桩代码污染 |
| Java `RuoYi-Vue`（R1–R2，64K） | `none` 对比 `code_audit_java` | `1/4` 对比 `1/4` | `7` 对比 `4` | `14` 对比 `8` | 62k/191.6 s 对比 50.8k/174.8 s | 两组 `batch-1` 均触及 64K 上限；额外 checklist 未胜出基线 |
| **Go `memos`（R3，128K + 分批过滤 `existing_sinks` + 测试/生成文件过滤）** | **`none`（内层补足后）** | **`4/4`（`0` 错误）** | **`4`（含真实 `memo_relation.go` IDOR）** | **`6`（+2 FP 抑制）** | 140.4k / 165.8 s | **内层结构修复彻底打通 Go 审计吞吐** |
| Go `memos`（R3，128K） | `code_audit_go` | `3/4` | `2` | `4` | 154.6k / 183.0 s | 额外 checklist 增加步数且未胜出基线（**裁剪**） |

### 6.3 基于消融数据的最终落盘项

1. **保留**：[`strategist_waf_differential.json`](../../src/wallfacer/playbooks/strategist_waf_differential.json) 与 [`agent_playbooks.py`](../../src/wallfacer/playbooks/agent_playbooks.py)（受 `PlaybookContract` 机械校验，通过 `WALLFACER_PLAYBOOKS` 按需加载）。
2. **保留**：内层 Agent 结构性补足——默认 `AgentBudget.max_tokens` 从 `64_000` 提升至 **`128_000`**（[`agentcore/__init__.py`](../../src/wallfacer/agentcore/__init__.py)）、按批次文件/目录过滤 `existing_sinks`（上限 15 条，单批 token 开销降 62%），以及在 [`code_audit.py`](../../src/wallfacer/deduction/code_audit.py) 中默认过滤测试与生成文件（`*_test.go`、`*Test.java`、`*.pb.go`、`*.pb.gw.go`、`*_gen.go`）。
3. **裁剪**：`code_audit_core`、`code_audit_go`、`code_audit_java`、`code_audit_python_ts` 在解决内层结构瓶颈后未能稳定胜出简洁基线，已从默认加载中移除。
4. **外层 Skill 增强**：[`skills/wallfacer/SKILL.md`](../../skills/wallfacer/SKILL.md) 补充了流水线深度与成本选择指南及无害 `probes/*.probes.json` 编写规范。

---

## 7. 空白客户端安装与纯 MCP 闭环验证（2026-12-22）

为验证外部用户脱离本地源码仓库与 `PYTHONPATH` 时的真实接入体验，我们执行了一轮完整的空白客户端安装与纯 MCP 端到端测试：

1. **隔离 wheel 安装**：在全新 Python 3.12 虚拟环境中构建并安装 `cyber-wallfacer==0.8.0`（`env -u PYTHONPATH wallfacer --help` 正常运行）。
2. **标准 `agy` 接入**：通过 `agy mcp add wallfacer-fresh -- <venv>/bin/wallfacer mcp --allow-root <blank-project>` 注册已安装的命令行入口，并通过 `wallfacer skill install` 安装随包分发的技能文件。
3. **纯 MCP 驱动闭环**：在无 `wallfacer.yaml` 的空白 FastAPI 项目（`app/main.py` SQL 注入 + `sast.sarif` + `waf/rules.conf`）中启动 `agy --no-server -p`，全程仅调用 MCP 工具完成 7 步闭环（`discover` → `init` → `check_readiness` → `list_gaps` → `run_pipeline` → `get_remediation_brief` → 源码修复 → `close_chain`），一次通过（`closed=true`，耗时 `1m28s`，零 CLI 回退）。

### 空白客户端实测发现的问题与修复

| 编号 | 领域 | 空白客户端观察现象 | 修复与验证 |
| --- | --- | --- | --- |
| **B1** | Wheel 打包 | 在含本地 Docker 生成的 Wazuh SSL 证书的工作目录构建安装包时触发 `Permission denied`（`include-package-data` 默认为 `true`）。 | 在 [`pyproject.toml`](../../pyproject.toml) 显式设置 `include-package-data = false` 并补全 `**/*.pem`/`**/*.key` 排除规则；脏目录直接构建安装通过（`818 ms`）。 |
| **B2** | Skill 随包分发 | `SKILL.md` 未打入 wheel，纯 `pip install` 用户无法获取 Agent 工作流技能。 | 将 `SKILL.md` 纳入 `wallfacer.playbooks` 包数据（[`tests/test_skill_contract.py`](../../tests/test_skill_contract.py) 强制字节一致），并新增 `wallfacer skill show\|install` 命令。 |
| **B3** | 冷启动 `repo_paths` 发现 | 仅含 `app/main.py` + `sast.sarif` 的空白项目生成 `repo_paths: []`，导致 AST 路由提取被跳过、`entry.route` 退化为 Semgrep 规则 ID。 | 扩展 [`src/wallfacer/workspace/discovery.py`](../../src/wallfacer/workspace/discovery.py) 的 `_detect_repo_paths`，支持 Java 工程标记、常见源码子目录（`app/`、`cmd/`、`pkg/`、`api/`、`backend/`、`server/`）与散落源码文件；[`tests/test_blank_client_onboarding.py`](../../tests/test_blank_client_onboarding.py) 验证已可准确提取 `/api/orders/search`。 |
| **B4** | 文档与对照反馈 | `README.md` 仍停留在 11 个 MCP 工具与手动 `PYTHONPATH` 配置；`local_rule` 闭环返回 `control_passed=null` 缺少说明。 | 同步更新 [`README.md`](../../README.md)、[`docs/zh/README.md`](README.md) 与 [`skills/wallfacer/SKILL.md`](../../skills/wallfacer/SKILL.md) 为 19 工具 + `agy mcp add` + `wallfacer skill install`；`wallfacer_close_chain` 在 `control_passed is None` 时附带 `control_note`。 |
