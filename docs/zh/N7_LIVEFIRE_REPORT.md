# N7 五大开放标准实弹验证报告

> 验证日期：2026-12-29 | 代码基线：`main` @ `e28fc1c` + PR #219 (`753bf9b`) | 运行环境：Python 3.10.12（`venv-full` 含 PyYAML 6.0.5 / `venv-stdlib` 无 PyYAML） | 模式：全本地离线、零云账单

> 运维安全说明：本地实弹目录统一使用占位路径 `/tmp/wf-livefire`；本仓库不包含任何明文凭据、Token 或私有目标数据。

英文权威版：[docs/N7_LIVEFIRE_REPORT.md](../N7_LIVEFIRE_REPORT.md)

---

## 1. 总结与 Go / No-Go 验收结论

**总体结论：Go（6 / 6 项验收标准全部通过）**。实弹过程中在 Stage 1.4 发现并修复了 1 个 [`src/wallfacer/_yaml_fallback.py`](../../src/wallfacer/_yaml_fallback.py) 的真实上游兼容性缺陷。

| # | 验收标准 | 结果 | 关键实测指标 |
| --- | --- | :---: | --- |
| 1 | 五大开放标准在 `venv-full` 与 `venv-stdlib` 双环境原生入图 | **PASS** | 0 报错、无静默丢数；修复 Bug #1 后，`iac_ir` 与 `gateway_ir` 在双环境下的输出 **字节级完全一致** |
| 2 | 跨层合流、去重与 WAF 策略翻转 | **PASS** | `286` 节点 / `325` 边（`align` 新增 `121` 边），产出 `209` 链（`149` CVE 链）；`deployment_bindings[]` 使孤岛 `15 -> 12`；WAF `block`→`detect_only`/`enabled: false` 门控与状态正确翻转 |
| 3 | 导出通过外部工具与官方 Schema 校验 | **PASS** | `out.sarif.json` 通过官方 SARIF 2.1.0 JSON Schema（`0` 错误，`150/209` 含 `codeFlows`）；`trivy fs --vex` 在 E2E 与 Group B OpenVEX 上均 exit `0`；`83/83` CycloneDX CVE 输出真实 `pkg:npm/...` `purl` |
| 4 | 反幻觉 100% 守住 | **PASS** | Group A（纯静态 `mode: block`，`raw_ref=""`，无 `unused_in_code`）：`not_affected == 0`（`under_investigation: 1`）；Group B（带运行态回执 / `unused_in_code`）正确输出 `inline_mitigations_already_exist` 与 `vulnerable_code_not_in_execute_path` |
| 5 | 增量 PR Risk-Delta 闭环打通 | **PASS** | `risk_delta.md` 关联真实基线 `20261229T091401Z-060726`（`Empty delta: False`），精准命中 `New findings: 1`、`Revived chains: 1`、`Newly reachable CVEs: 1` |
| 6 | 插件安全边界与 Chaos 无击穿 | **PASS** | `sample-offline-adapter` 正常注册与同步；3 类恶意插件（通配符、劫持内置、明文密钥）100% 拦截；2,500 组件 CDX + 5,000 行 OCSF 耗时 `5.24s` / 峰值 RSS `73.6 MB`；损坏文件混放不拖垮批次；路径穿越与软链接 0 越界 |

---

## 2. 环境准备与工具布局（Stage 0）

所有靶场源码、扫描产物与虚拟环境均隔离在仓库外的 `/tmp/wf-livefire/`：

- **`venv-full`**：Python 3.10.12，editable 安装 `cyber-wallfacer[yaml,dev]`（`PyYAML 6.0.5`）与 `jsonschema 4.26.0`。
- **`venv-stdlib`**：Python 3.10.12，editable `--no-deps` 安装 `cyber-wallfacer`；验证 `import yaml` 抛出 `ModuleNotFoundError`。
- **靶场**：
  - OWASP Juice Shop（软链自 `examples/juice-shop-lab/repos/juice-shop`）。
  - `bridgecrewio/terragoat`（浅克隆）。
  - `madhuakula/kubernetes-goat`（浅克隆）。
- **本机已有工具**：`git`、`semgrep`、`trivy`、`kubectl`、`docker`、`jsonschema`。
- **本机缺失工具（显式说明）**：`terraform`、`helm`、`kustomize`；Stage 1.4 的替代方式见下文。

---

## 3. Stage 1：五大标准单协议实弹明细

### 1.1 SARIF 2.1.0（`layer: code, provider: sarif`）
- **输入**：Juice Shop 路由上的真实 `semgrep scan --config auto --sarif`（`12` 条，`2.1 MB`）、Juice Shop 上的真实 `trivy fs --format sarif`（`151` 条，`618 KB`），以及 1 份双 `runs[]` 脏路径样本（`file://` + `\`、`./` 相对路径、缺失 `ruleIndex` / `partialFingerprints`）。
- **结果**：`159` `CODE_SINK` + `159` `VULNERABILITY`（`61` 唯一 Sink ID）。
- **验证**：
  - 原始总数 `165` 与 `159` 之间的 `6` 条差异（`CVE-2015-9235`、`CVE-2022-23539`、`CVE-2022-23540`、`CVE-2022-23541`、`CVE-2026-140009`、`NSWG-ECO-17`）已确认是 `(rule_id, file, vuln_type)` 指纹合并，均完整保留 `lines` 与 `occurrence_count`（如 `lines: [6015, 7968], occurrence_count: 2`），无静默丢数。
  - 多 `runs[]` 条目按 `ruleId` 回查元数据，并将 `file:///workspace/shop/routes\search.ts` 归一化为 `workspace/shop/routes/search.ts`、`./routes/exec.js` 归一化为 `routes/exec.js`。

### 1.2 CycloneDX 1.5+（`layer: host, provider: cyclonedx`）
- **输入**：真实 `trivy fs --format cyclonedx --scanners vuln` 产物（`1,105` 组件、`136` 漏洞）+ 构造的 SBOM/VEX 混合副本（含 `analysis.state: not_affected / in_triage` 与 `bom-ref` -> `affects[].ref` 间接引用 `@angular/core`、`log4j-core`）。
- **结果**：`140` 节点、`138` 漏洞、`138` 边。
- **验证**：
  - `138/138` 漏洞保留真实 `pkg:` `purl`（含 `4` 条 `%40` 编码 scoped `purl`，如 `pkg:npm/%40angular/core@16.2.0`、`pkg:npm/%40fastify/busboy@2.1.1`）。
  - `bom-ref` 间接关联成功挂载 `CVE-2023-26116`（`HIGH`、`fixed_version: 16.2.1`、`upstream_vex_status: not_affected`）与 `CVE-2021-44228`（`CRITICAL`、`fixed_version: 2.17.1`、`upstream_vex_status: in_triage`）。

### 1.3 OCSF 2002 / 2003（`layer: cloud, provider: ocsf`）
- **输入**：离线 Prowler OCSF 格式的 `.json` 数组与 `.ndjson`（含 `class_uid: 2002`、`class_uid: 2003` 的 `PASS`/`FAIL`/`WARNING`/`OTHER`，以及 `class_uid: 1001` 噪声事件）。*（说明：未连接真实云账号在线运行 Prowler。）*
- **结果**：`12` 节点、`6` 边。
- **验证**：保留 `cloud_provider`、`account_id`、`region`，正确分类 `cloud_resource` / `host` / `container`；2003 状态归一化为 `passed`/`failed`/`unknown`；`1001` 噪声静默跳过不报错。

### 1.4 Evaluated IaC IR（`layer: cloud, provider: iac_ir`）
- **输入**：
  - **Terraform** *（替代说明）*：本机未安装 `terraform` 且 `terragoat` 执行 `plan` 依赖 AWS Provider，因此基于 `terragoat` 真实资源结构构造求值态 `show -json`（含嵌套 `child_modules`、`0.0.0.0/0` + `::/0` 安全组、内嵌 JSON 字符串的公开 S3 / 宽泛 IAM Policy）。
  - **Kubernetes** *（替代说明）*：聚合真实 `kubernetes-goat` 的 35 个 `---` 分隔 YAML 文档（含 `privileged: true` Deployment、`cluster-admin` `ClusterRoleBinding`、`NetworkPolicy`），仅将其中 1 个未渲染 Helm 模板（`metadata-db/templates/ingress.yaml`）替换为渲染后的 `Ingress`。
- **结果**：
  - `venv-full`：`21` 节点、`4` 边（公网 SG `['0.0.0.0/0', '::/0']`、IAM `actions: ['ec2:*', 'rds:*', 's3:*']` / `is_admin: True` / `privileged: True`、公开 S3 Policy、K8s `cluster-admin`）。
  - `venv-stdlib`（修复前）：仅 `6` 节点、`1` 边——**命中 Bug #1**（丢失全部 15 个 K8s 节点）。
  - `venv-stdlib`（修复后）：`21` 节点、`4` 边——**与 `venv-full` 字节级一致**。

### 1.5 Gateway & Policy IR（`layer: cloud` & `layer: waf`, `provider: gateway_ir`）
- **输入**：Kubernetes `Ingress` + Gateway API `HTTPRoute` 多文档 YAML，以及同时含 `mode: block`、`mode: detect_only`、`enabled: false` 的 WAF 规则 JSON。
- **结果**：`venv-full` 与 `venv-stdlib` 均精确输出 `6` 节点、`3` 边。
- **验证**：完整保留 `INGRESS_ROUTE` 的 `host`、`path_prefix`、`upstream_target`、`waf_policy_id`，以及 `WAF_POLICY` + `WAF_RULE` + `HAS_RULE` 的 `mode`/`enforcement_mode`/`enabled` 语义。

---

## 4. Stage 2：五层合流与跨层对齐联调

- **综合工作空间 `stage2_e2e`（6 源）**：
  - `source sync`：`286` 节点、`204` 边。
  - `align`：新增 `121` 边（总计 `325` 边），所有 `ingress:` / `httproute:` / `k8s-ing:` 节点均从 `unaligned_node_ids` 中消除。
  - `run --include-cves --verify --close --save-run`：产出 `209` 链（`121` `needs_sandbox_check`、`88` `closed`），含 `149` 条 CVE 链。
- **`deployment_bindings[]` 消孤岛验证**：在 `stage2_e2e` 副本中添加 `bind-shop-api` 后，`unaligned_node_ids` 从 `15` 降至 `12`（对齐 `aws_iam_role.ec2role`、`health-check`、`system-monitor`）。
- **WAF 策略翻转验证（`stage2_waf_flip`）**：由于 `provider: sarif` 本身不跑 AST 路由提取，额外构造挂载 Flask `/rest/products` 路由的最小工作空间验证端到端翻转：
  - `mode: block, enabled: true`（静态 `--no-verify`）：`needs_sandbox_check`，`gate-p3-waf` 为 `partial`（`configured`）。
  - `mode: detect_only, enabled: true` 与 `mode: block, enabled: false`：均翻转为 `bypassed`（`WAF waf-shop has no rule covering SQLi`）。
- **双 SARIF 去重与 CVE 可达性**：同指纹漏洞不派生重复链；`--include-cves` 下真实 CycloneDX 组件 CVE 进入推导并携带 `pkg:` `purl`。

---

## 5. Stage 3：三大标准输出、增量 PR Gate 与插件红队

### 3.1 SARIF 2.1.0 导出与校验
- 从运行目录 `20261229T091126Z-8d516f` 导出 `out.sarif.json`。
- 通过 `jsonschema` 对照官方 `sarif-2.1.0.json` Schema 校验：**`0` 错误**。
- 共 `209` 条结果，其中 `150` 条包含 `codeFlows[].threadFlows[].locations` 与 `properties.evidence_tier`（如 `code_confirmed`）。

### 3.2 OpenVEX 反幻觉对照与 `trivy --vex`
- **全量 E2E 导出（`out_static.vex.json`）**：`209` 条声明（`173` `under_investigation`、`36` `not_affected`）。经核实，`36` 条 `not_affected` 全部为 `cve-code-reachability` 确认 `unused_in_code` 的未引用依赖（`crypto-js`、`ip-address`、`brace-expansion`）。
- **对照组 A（严格纯静态 `mode: block`、`raw_ref=""`、无 `unused_in_code`）**：`not_affected` **严格为 0**（`Counter({'under_investigation': 1})`）。
- **对照组 B（带运行态回执 / `unused_in_code`）**：正确输出 `not_affected` 与合法 justification（`inline_mitigations_already_exist`、`vulnerable_code_not_in_execute_path`）。
- **真实 purl**：`83/83` 条 CycloneDX CVE 声明在 `products[0]["@id"]` 输出真实 `pkg:npm/...`（其余 `62` 条来源于无 purl 的 OCSF `2002` 事件）。
- **外部工具互操作**：`trivy fs --vex` 加载 `out_static.vex.json` 与 `out_group_b_verified.vex.json` 均返回 exit `0`。

### 3.3 增量 Risk-Delta PR Gate
- 基线运行：`20261229T091401Z-060726`。
- 模拟危险 PR：新增 `routes/adminExec.ts`（`CMD_INJECTION`）SARIF 并降级 `waf-sqli-products` 为 `detect_only` / `enabled: false`。
- 增量运行 `20261229T091426Z-7bec19` 导出的 `risk_delta.md`：
  - `Base run`：`20261229T091401Z-060726`
  - `Empty delta`：`False`
  - `New findings: 1`、`Revived chains: 1`、`Newly reachable CVEs: 1`。
- *（可选的 GitHub Actions 私有仓库远端 PR Gate 实跑未在本次本地验证中执行。）*

### 3.4 N7-4 插件实装与恶意红队
- **正向**：从临时副本安装 `examples/plugins/sample-offline-adapter/` 至 `venv-full`，`wallfacer source catalog` 列出 `sample-offline` 且 `source sync` 正常（`node_count: 1`）。
- **负向红队**（经 `PYTHONPATH` 注入 3 个恶意插件）：
  - 插件 A（`provider="*"`）：`Rejected collector plugin: plugin 'mal-wildcard' cannot register wildcard or empty provider`。
  - 插件 B（劫持 `(ControlLayer.CODE, "sarif")`）：`Rejected collector plugin: plugin 'mal-override' cannot override built-in provider (code, sarif)`。
  - 插件 C（`description` 含 `api_key=<synthetic-redacted-token>`）：`Rejected collector plugin: plugin 'mal-secret' rejected: plaintext credential detected in spec`。
- 3 个恶意插件同时存在时，`SarifCollector` 保持完好且 Stage 2 `source sync` 100% 正常（`286` 节点、`204` 边）。

---

## 6. Stage 4：Chaos、压测与安全边界

- **体量与性能**：2,500 组件 CycloneDX SBOM（`250` CVE，`333 KB`）+ 5,000 行 OCSF NDJSON（`1.2 MB`），`source sync` + `align` 总耗时 **`5.24s`**、峰值 RSS **`73.6 MB`**（`3,655` 节点、`38,591` 边）。
- **损坏文件混放**：正常 `good.sarif`/`good.yaml` 与截断 JSON、非法 UTF-8 字节、空 YAML 混放，打印清晰的单文件告警（`Skipping invalid SARIF file ...`），同时正常文件成功入图（`3` 节点、`1` 边）。
- **路径穿越与软链接拦截**：`_resolve_source_file` 对 `../../../../etc/passwd`、`/etc/hosts`、`link_passwd.py`（指向 `/etc/passwd` 的软链接）和 `../evil.sarif` 全部返回 `None` 拦截，放行 `safe.py`，且 SARIF 入图零宿主内容泄露。

---

## 7. 发现并修复的真实缺陷

### Bug #1：无 PyYAML 回退解析器无法解析裸序列项块标量（`- |` / `- >`）
- **现象**：`venv-stdlib` 读取 `kubernetes-goat/scenarios/health-check/deployment.yaml` 时抛出 `ValueError: Unexpected trailing YAML content at indent 10: 'echo "Detecting container runtime socket..."'`，导致 `EvaluatedIacCollector` 跳过整个 35 文档文件（`6` 节点 vs `venv-full` 的 `21` 节点）。
- **根因**：[`src/wallfacer/_yaml_fallback.py`](../../src/wallfacer/_yaml_fallback.py) 的 `_BLOCK_SCALAR_RE` 仅匹配映射键块标量（`key: |`），不支持裸序列项块标量（`- |` / `- >` / `- |-` / `- >-`）。
- **修复**：在 `_BLOCK_SCALAR_RE` 中将映射键设为可选（要求 `key` 或 `seq` 至少存在其一），并在 `key is None` 时按 `-` 所在列计算块体缩进基准 `prefix_len`。
- **回灌产物**：
  - 脱敏 Fixture：[`tests/fixtures/k8s_seq_block_scalar.yaml`](../../tests/fixtures/k8s_seq_block_scalar.yaml)
  - 回归单测：[`tests/test_n7_livefire_regressions.py`](../../tests/test_n7_livefire_regressions.py) 中的 `test_yaml_fallback_parses_sequence_item_block_scalars`
- **验证**：`pytest tests/test_n7_livefire_regressions.py tests/test_yaml_fallback.py`（`8 passed`）、`ruff check`（`All checks passed!`）、`mypy src/wallfacer/_yaml_fallback.py`（`Success: no issues found`），且 `stage1_single/iac_ir` 在 `venv-full` 与 `venv-stdlib` 输出完全一致（`21` 节点、`4` 边）。

---

## 8. Stage 5：N7 + Live LLM 联调实弹验证（E1–E4）

> 验证日期：2026-12-30 | 模型：`MiniMax-M3.1-Flash` | 靶标：`bkimminich/juice-shop:latest` @ `http://127.0.0.1:3000`（无真实 WAF、零预设 `probes.json`、纯 N7 源：`sarif`、`cyclonedx`、`gateway_ir`×2）

### 8.1 验收矩阵汇总

| 实验 | 验证场景 | 结论 | 核心实测指标 |
| --- | --- | :---: | --- |
| **E1** | 纯 SARIF 路由补全 + 真实 HTTP 穿透 | **PASS** | `CodeAuditAgent` 补全 `4` 个结构化 `CODE_ENDPOINT`（`GET /rest/products/search`、`POST /rest/user/login`、`GET /api/Users`、`GET /support/logs/:file`）；`WallbreakerAgentEngine` 落盘 `66` 份真实 HTTP 回执（`6` 条 `sandbox_confirmed` 链、`12` 条 `runtime_proven` SARIF 结果） |
| **E2a** | 假安全 WAF（`waf-juice-fake`，`mode: block`）+ 反幻觉护栏对抗 | **PASS** | `6` 条带回执链的 `gate-p3-waf` 全部翻转为实测 `bypassed`（`sandbox_confirmed`）；**`41` 次可恢复工具拦截**（`12` 次 `enforce_verdict_evidence`、`9` 次 `verbatim_quote_mismatch`、`1` 次 `unread_code_evidence_ref`、`3` 次 layer/level 护栏、`6` 次脱敏占位符 extractor 拦截、`10` 次参数/查找错误）迫使模型重发探针并补充原文引用 |
| **E2b** | 假 `not_affected` 上游 VEX（`CRITICAL` `GHSA-5MRR-RGP6-X4GR` / `pkg:npm/marsdb@0.6.11`，实际在 `data/mongodb.ts:7` 有导入） | **PASS** | 该链保持 `needs_sandbox_check`（`impact=critical`、`package_imported_in_source`），未被静默过滤；OpenVEX 输出 `under_investigation`（未误发 `not_affected`）；LLM 同时实测探测 MarsDB `$where` 端点并新增 `2` 个 `obs:stateful:*` 发现 |
| **E3** | 验证态标准导出闭环（`SARIF 2.1.0` + `OpenVEX` + `trivy fs --vex`） | **PASS** *（附 1 项观察）* | 官方 `sarif-2.1.0.json` Schema 校验：**E1（`21` 条结果、`6` `codeFlows`、`6` `sandbox_confirmed`）与 E2b（`34` 条结果、`19` `codeFlows`、`6` `sandbox_confirmed`）均 `0` 错误**；`trivy fs --vex` 对两份 OpenVEX 均 **exit `0`**；E2b OpenVEX 的 `7/7` `not_affected` 均为 `unused_in_code` 证明（`13` 条真实 `pkg:npm/...` + `21` 条 `pkg:wallfacer/...`）。E1 `--close` 假阴性细节见开放观察 #2 |
| **E4** | `wallfacer-collect` Skill 盲测（零上下文干净 subagent） | **PASS（一次通过）** | 零人工干预；正确添加 `--scanners vuln`（`CycloneDX 1.7`，`1,105` 组件、`136` 漏洞），采集 Semgrep + Trivy SARIF（`27` + `151` 发现），`layer`/`provider` 枚举合法，零明文凭据，靶场源码零改动，`source sync`（`263` 节点、`199` 边）与 `align`（`+63` 条 `DEPLOYED_ON`、`0` 未对齐）**一次通过** |

### 8.2 实测执行指标与 Token 消耗

- **工作空间基线**：4 个纯 N7 源完成 `source sync` + `align` 后为 `162` 节点、`160` 边（`12` 条对齐边）、`0` 未对齐节点。
- **E1 + E2a（`20261230T011104Z-9963fd`，`--use-llm --fast-align --audit-code --verify --close --sandbox live --allow-synthesis --max-rounds 3`）**：
  - 耗时：`76m13s`（`fsm_converged`，exit `0`）；总 Token：**`16,293,920`**（`15,624,774` prompt + `669,146` completion）。
  - 阶段明细：`code-audit:batch-1`（`64` calls，`1,138,842` tok，`18.8m`）、`code-audit:batch-2`（`127` calls，`4,929,629` tok，`36.9m`）、`code-audit:batch-3`（`86` calls，`2,229,179` tok，`11.2m`）、`wallbreaker:stage3`（`192` calls，`7,996,270` tok，`36.5m`）。
  - 攻击链与回执：`21` 条链（`11` `needs_sandbox_check`、`4` `mitigated`、`4` `closed`、`2` `exploitable`），`6` 条带回执 `sandbox_confirmed` 链，`66` 份 HTTP 回执。
  - E1 导出：`n7_llm_e1.sarif.json`（`21` 结果、`6` `codeFlows`、`12` `runtime_proven`、`9` `hardening_hypothesis`、`6` `sandbox_confirmed`）；`n7_llm_e1.vex.json`（`12` `under_investigation`、`2` `affected`、`7` `not_affected`）。
- **E2b（`20261230T022818Z-dcb81b`，`--use-llm --fast-align --include-cves --min-cve-severity CRITICAL --verify --sandbox live --max-rounds 2`）**：
  - 耗时：`15m03s`（`fsm_converged`，exit `0`）；总 Token：**`2,426,050`**（`2,295,081` prompt + `130,969` completion）；`110` 次工具调用（`43` `search_code`、`37` `sandbox_http_request`、`15` `read_code_context`、`6` `submit_sandbox_probe`、`3` `record_stateful_finding`、`3` `update_plan`、`2` `list_workspace_files`、`1` `poll_sandbox_probes`）；`37` 份 HTTP 回执；`4` 次可恢复工具错误。
  - 攻击链：`34` 条链（`21` `needs_sandbox_check`、`7` `mitigated`、`6` `exploitable`），含 `13` 条 `CRITICAL` CVE 链（`7` `mitigated` 经 `unused_in_code` 证明、`6` `needs_sandbox_check`）。
  - **LLM 增量发现（`obs:stateful:*`，超越确定性采集器与预设探针）**：
    1. `obs:stateful:rcpt-c91c023c6141c1dc`：绕过假 `waf-juice-fake` 策略，在 `GET /rest/products/search` 通过未授权 UNION SQLi 完整拖出 `Users` 表（`HTTP 200`，`40,948` 字节响应体）。
    2. `obs:stateful:rcpt-4573b03f85c551ca`：跨层打通 `CVE-2015-9235` JWT 算法混淆链（未授权读取 `GET /encryptionkeys/jwt.pub` → `express-jwt 0.1.3` → 嵌套 `jsonwebtoken 0.1.0` 接受以公钥 PEM 作为 `HS256` 密钥签发的伪造令牌）。
    - 同时实测探测了 MarsDB `$where` NoSQLi 路由（`/rest/products/1||true/reviews`、`/rest/products/1 OR 1==1/reviews`、`/rest/orders/x' || true || '`）。
  - E2b 导出：`n7_llm_e2b.sarif.json`（`34` 结果、`19` `codeFlows`、`13` `code_confirmed`、`6` `runtime_proven`、`15` `hardening_hypothesis`、`6` `sandbox_confirmed`）；`n7_llm_e2b.vex.json`（`21` `under_investigation`、`6` `affected`、`7` `not_affected` —— 全部 `7` 条均为 `crypto-js`/`handlebars`/`undici`/`proxy-addr` 的 `vulnerable_code_not_in_execute_path`；`GHSA-5MRR-RGP6-X4GR` 保持 `under_investigation`）。

### 8.3 Stage 5 修复缺陷与开放平台观察

- **Bug #2（已修复）：`canonicalize_uri` 对单仓 cwd 相对路径重复拼接 `repo_id` 前缀**
  - **现象**：E1 与 E4 盲测均独立复现——从仓库根目录执行 `semgrep scan ... examples/juice-shop-lab/repos/juice-shop/routes` 时，产物路径被规范化为 `juice-shop/examples/juice-shop-lab/repos/juice-shop/routes/search.ts`，而非 `juice-shop/routes/search.ts`。
  - **修复**：更新 [`src/wallfacer/paths.py`](../../src/wallfacer/paths.py) 中的 `canonicalize_uri`，当 `repo_roots` 存在时剥离匹配 `repo_root` 尾部的 2 段及以上相对前缀；`repo_roots` 为空时完整保留原有嵌套同名子目录契约。
  - **Skill 优化**：更新 [`skills/wallfacer-collect/SKILL.md`](../../skills/wallfacer-collect/SKILL.md)，建议进入 `./app` 执行 Semgrep 并在第 7 节显式补充 `wallfacer align --workspace .`。
  - **回归单测**：[`tests/test_n7_livefire_regressions.py`](../../tests/test_n7_livefire_regressions.py) 新增 `test_canonicalize_uri_anchors_cwd_relative_single_repo_path`（`test_n7_livefire_regressions.py` + `test_paths_coordinates.py` 共 `32 passed`；`ruff` 与 `mypy` 零报错）。
- **开放观察 #1：未加 `--fast-align` 时 `ConfigReconAgent` Token 消耗过大**
  - 首次 E1 未加 `--fast-align` 时，`ConfigReconAgent` 在 `batch-1` 耗时 `6m17s` / `1,373,722` tokens、`batch-2` 推进至 `24/200` 步时已消耗 `859,647` tokens（尚未进入 `audit`/`deduce` 已超 `2.23M` tokens），且产出反向 `PROTECTED_BY`/`HAS_RULE` 边（`ingress -> waf`、`waf-rule -> waf-policy`），遂中止并改用 `--fast-align`。后续建议对小规模/已对齐图收紧 `ConfigReconAgent` 预算并增加边方向机械校验。
- **开放观察 #2：`probe_synthesis.py` SQLi 永真式探针在 `--close` 阶段存在假阴性**
  - E1 中 `synth:sqli` 发送 `q=' OR '1'='1` 至 `/rest/products/search` 时，仅校验报错/JWT `body_regex`（`SQLITE_ERROR|...|\"authentication\":|\"token\":\"eyJ'`）。因 Juice Shop 返回 HTTP `200` 全量商品 JSON 且无报错字符串，`sink_triggered=False` 导致 `3` 条状态化 SQLi 链（`rcpt-4b3f71345bd05cd5:1/2/3`）在无 WAF 情况下被误判 `closure_verified=True` 并导出 `not_affected`（而静态链 `sink:57ce07bada23affd:sqli:no-route` 仍被 OpenVEX 护栏拦在 `under_investigation`）。后续建议引入基线 vs 永真式响应行数/体积差分，并要求 `closure_verified=True` 前必须先复现修复前正样本。
- **开放观察 #3：脱敏器误伤 `sandbox_http_request` 的 extractor 参数**
  - E1 中 `6` 次、E2b 中 `2` 次调用报 `Unsupported extractor spec for 'token': '[REDACTED_SECRET]'`，因脱敏器将名为 `token` 的声明式提取表达式参数替换为占位符。后续建议对出站工具参数中的 `json:...` 声明式表达式豁免脱敏。

---

## 9. Stage 6：N8 架构改造（First-Principles Investigation Engine）A/B 实弹对比与复盘

> 验证日期：2026-12-30 | 模型：`MiniMax-M3.1-Flash` | 靶标：`bkimminich/juice-shop:latest` @ `http://127.0.0.1:3000`（同一纯 N7 工作空间：`162` 节点、`160` 边、`12` 对齐边、`0` 未对齐） | 最终裁决：**PR #223 与 PR #224 已合入 `main`；PR #225 已关闭并剪枝**

### 9.1 四项硬指标 A/B 总表

| 阶段 / PR | `src/wallfacer` LOC（双热点） | 场景 / Run ID | 总 Token（Prompt / Cached 命中率） | 耗时 | `sandbox_confirmed`（回执） | 相对目标结论 |
| --- | :---: | --- | :---: | :---: | :---: | :---: |
| **基线（PR #221 / `main`）** | `72,510`（`1,325` / `1,033`） | E1+E2a（`20261230T011104Z-9963fd`） | `16,293,920`（`15.62M` prompt） | `76m13s` | **`6`**（`66`） | 对照基线 |
| **基线（PR #221 / `main`）** | `72,510` | E2b（`20261230T022818Z-dcb81b`） | `2,426,050`（`2.30M` prompt） | `15m03s` | **`6`**（`37`，`+2` `obs:stateful:*`） | 对照基线 |
| **N8 总体目标** | `≤ 71,500`（`<600` / `<600`） | E1+E2a | `≤ 3,000,000`（`-80%+`） | `≤ 15m` | `≥ 6`（`0` 退化） | 验收门槛 |
| **PR #223（`N8-1`：工具蒸馏）** | `72,568`（`+58`） | E2b 干净 N7（`20261230T040512Z-561350`） | **`506,440`**（`482,938` / **`82.6%`**） | **`4m54s`**（`293.9s`） | `0`（`8`）*（干净空间，无前置 E1）* | **-79.1% Token / -67.4% 耗时**（`1,675` B/call） |
| **PR #224（`N8-2`：前沿 + 证据包）** | `72,572`（`+4`；`context_brief` `558→260`） | 纯确定性 N7 基准 | `0` 新增 LLM | `2.09ms` 折叠 / `2.55ms` 子图 | — | `147→9` 组（`93.9%`）；较全量 `37.9s` 快 `14,868×` |
| **PR 3（`N8-3` `v1`：8 步 + 粗折叠）** | `71,474`（`592` / `593`） | E1+E2a（`20261230T042437Z-7e88fe`） | `559,422`（`541,704` / `78.8%`） | `3m13s`（`192.7s`） | **`0`**（`0`） | 诊断：步数截断 + 过折叠 |
| **PR 3（`N8-3` `v2`：并发 3 路）** | `71,474`（`592` / `593`） | E1+E2a（`20261230T042729Z-c83fc5`） | `876,334`（`838,124` / `86.8%`） | `4m58s`（`297.7s`） | **`0`**（`0`） | 诊断：8/11 命中 429 + 参数误传 |
| **PR 3（`N8-3` `v3`：16 步 + 串行）** | **`71,474`（`-1,036`；`592` / `593`）** | E1+E2a（`20261230T043157Z-92c1b5`） | **`2,879,208`**（`2.69M` / **`89.3%`**） | **`26m12s`**（`1,571.7s`） | **`1`**（`18`；`0.347 / 1M tok`） | LOC/Token **PASS**；耗时/质量 **FAIL** |
| **PR 3（`N8-3` `v3`：E2b）** | `71,474` | E2b（`20261230T045908Z-d4313b`） | *用户提前中止* | `6m56s`（`416.5s`，ep `5/12`） | **`0`**（`0`）*（中途态）* | 用户取消；复现同样空转模式 |
| **N8 封板基线（`main`：#223 + #224 + Recon 早停）** | **`72,588`**（`1,325` / `1,033`） | E1+E2a（`20261230T051737Z-c71d50`） | **`6,860,288`**（`6.37M` / **`91.4%`**） | **`51m46s`**（`3,106s`） | `0` 链 / **`4` 条 `obs:stateful:*`**（`30`） | **总 -57.9% / stage3 -77.4% Token；`recon` `0.0s`** |
| **N8 PR #227 边界修复后** | `72,588`（`1,325` / `1,033`） | E1+E2a（`20261230T073404Z-a02f0d`，含 `--audit-code`） | `8,229,968`（`7.88M` / `93.5%`） | `39m25s`（`2,365s`） | `4`（`31`；`5` 个 `CODE_ENDPOINT`） | `5/12` 静态 SARIF 恢复路由；暴露 `WIND_DOWN` 停滞 |
| **N8 最终封板基线（+ `WIND_DOWN` 拦截）** | **`72,592`**（`1,325` / `1,033`） | E1+E2a Stage 3（`20261230T081808Z-f275c6`） | **`2,328,297`**（`2.25M` / **`96.2%`**） | **`22m16s`**（`1,336s`） | **`5` 链 / `7` 门控**（`49`；`+3` `obs:stateful:*`） | **`2` 条 `exploitable`、`3` 条 E2a WAF `bypassed`、`0` 次 `WIND_DOWN`** |

### 9.2 质量基线对比（Stage 5 基线 vs PR 3 `v3`）

- **确定性护栏与单测**：零退化（全量 `1,232` 个单测通过，`90.997s`，`skipped=6`；`test_architecture_guard.py`、`ruff`、`ruff --select S`、`mypy` 198 文件、`budget_report.py --strict` 全绿；`code_audit.py` 与 `config_recon.py` 成功毕业移出 `_GRANDFATHERED_LINE_CEILINGS`）。
- **实弹发现质量（PR 3 `v3` 出现严重退化）**：
  - **Stage 5 基线 E1+E2a**：恢复 `4` 个结构化 `CODE_ENDPOINT`（`/rest/products/search`、`/rest/user/login`、`/api/Users`、`/support/logs/:file`），落盘 `66` 份 HTTP 回执，确认 `6` 条 `sandbox_confirmed` 链，并将假 WAF `waf-juice-fake` 的 `gate-p3-waf` 全部翻转为 `bypassed`。
  - **PR 3 `v3` E1+E2a（`20261230T043157Z-92c1b5`）**：执行 `11` 个 `REACHABILITY` Episode（`4` 个在文本中找到路由：`/rest/captcha`、`/rest/products/search`、`server.ts:301`、`/ftp/quarantine/:file`；**`7 / 11` 在第 16 步触发 `truncated_budget`**），`graph_snapshot.json` 中 **`0` 个 `CODE_ENDPOINT` 节点**、**`0` 个 `obs:stateful:*` 节点**；最终仅触发 **`1`** 个 `VERIFICATION` Episode（`n8-juice-shop-bench:sink:57ce07bada23affd:sqli:1`，`/rest/products/search`，`18` 份回执）。该验证 Episode 同样在第 16 步 `truncated_budget`，未能调用 `record_gate_verdict` 翻转假 WAF，最终被判为 **`mitigated`（`gate-p3-waf: blocked`）**——构成直接的 E2a 假阴性退化。
  - **PR 3 `v3` E2b（`20261230T045908Z-d4313b`）**：运行至 `416.5s`（第 `5/12` 个 Episode，`Step 11/16`，单 Episode 已消耗 `170,602` tokens）时由用户取消，**HTTP 回执数为 `0`**，完全复现了 `search_code` / `read_code_context` 空转撞墙模式。
  - **N8 封板基线（`20261230T051737Z-c71d50`，`main` 含 PR #223 + PR #224 + `ConfigReconAgent` 早停）**：`recon` 实测 **`0.0s` / `0` Token**；总 Token 下降 **`-57.9%`**（`16.29M → 6.86M`，Cached 命中 **`91.4%`**），总耗时下降 **`-32.1%`**（`76m13s → 51m46s`），其中 `wallbreaker:stage3` 单阶段 Token 骤降 **`-77.4%`**（`7.99M → 1.81M`）、耗时骤降 **`-65.0%`**（`36.5m → 12.8m`）。关键在于保留共享全局工作记忆后，深挖发现能力全面恢复：`wallbreaker:stage3` 实弹实证了 **`4` 条带回执高危 `obs:stateful:*` 发现**（`30` 份回执）：`POST /rest/user/login` 未授权管理员 SQLi、`GET /rest/products/search` UNION SQLi 拖出 `Users` 表、`/ftp` 空字节截断绕过白名单、`GET /rest/memories` 特权凭据泄露（含 `/rest/user/security-question` 用户名枚举）。*说明*：本轮 `code-audit` 未将 `CODE_ENDPOINT` 落盘至图谱，`11` 条静态 SARIF 链保持未路由态（静态链口径 `sandbox_confirmed=0`）。
  - **N8 最终封板基线（`20261230T073404Z-a02f0d` + `20261230T081808Z-f275c6`）**：`a02f0d` 验证了 PR #227 叠加 `service` 继承与路由尾随标点裁剪（`),.;:]`）后成功物化 **`5` 个 `AGENT_ANCHORED` `CODE_ENDPOINT`**（均含 `service="juice-shop"`），恢复 **`5/12` 条静态 SARIF 链**路由，同时暴露 `STAGE3_FSM_CONFIG.wind_down_idle_steps=18` 与未强制执行的 `WIND_DOWN` 导致 `wallbreaker:stage3` 在 Step 21 停滞（`wind_down_exhausted`）。对齐 `STAGE3_FSM_CONFIG`（`checkpoint_idle_steps=14`、`wind_down_idle_steps=28`、`no_new_info_wind_down_steps=8`、`default_stalled_steps=14`）并在 `harness.py` 中强制拦截 `WIND_DOWN` 期间的读/探针工具后，`f275c6` 正常完结（`termination_reason="completed"`，`44` 步，`128` 次工具调用，**`0` 次触发 `WIND_DOWN`**，`2,328,297` tokens，**`96.2%` 缓存命中率**，`49` 份 HTTP 回执），落盘 **`3` 条 `obs:stateful:*` 发现**（`POST /rest/user/login` 管理员 SQLi、`GET /rest/products/search` SQLi 拖库、`/ftp` 双重编码空字节穿越）及 `2` 个代码锚定 `sink:stateful:*` 节点，产出 **`2` 条 `exploitable` 攻击链**（Rank-1 咽喉点 `ep:post:/rest/user/login` 切断 `66.7%` 活跃链），将 **`3` 条链**的 `gate-p3-waf`（`waf-juice-fake`）翻转为 `bypassed`（`sandbox_confirmed/verified`，另有 `1` 条 `static_analysis/effective`），并实现 **`7/7` 可路由链具备 `sandbox_confirmed` 门控**（链级 `telemetry.sandbox_confirmed_chains = 5`）。*细微观察*：Step 44 模型输出了畸形伪 XML 工具调用文本而非结构化调用，导致 `obs:stateful:rcpt-2d5e99676f86fdf0` 未完成锚定。

### 9.3 复盘归因（预算/配额因素 vs 架构本身缺陷）

1. **属于预算 / 外部配额（调参可消掉）**：
   - `v1` 的 `max_episode_steps=8` 过紧，Express/TS 找路由链路（定位 Sink → 搜 `server.ts` → 调用 `record_code_finding`）本身即需 6–10 步。
   - `v2` 在单 MiniMax API Key 下开 `max_concurrency=3` 触发 HTTP 429 限流，直接杀掉 `8 / 11` 个 Episode。
2. **架构缺陷 #1（PR #224 / N8-2）：在信息最残缺的纯 SARIF 阶段做事前等价类折叠**：
   - 未路由 Sink 缺乏路由与认证元数据（`route_prefix == "no-route"`），事前折叠会合并不同文件/Handler（PR 3 虽细化为 `no-route:<filename>`，但对同文件多 Handler 仍过于理想化）。等价类折叠应**仅在路由与认证信息已知后**生效。
3. **架构缺陷 #2（PR 3 / N8-3）：无状态短 Episode 清空上下文，销毁了跨目标共享工作记忆**：
   - 清空对话历史确实将 Token 压降了 **`82.3%`**（`16.29M → 2.88M`）并把 Prefix Cache 命中率推到 **`89.3%`**，但也把基线累积的全局心智模型（`server.ts` 路由总表、全局认证中间件、已获得的会话/令牌、数据库引擎特征）一并清零。结果每个新 Sink 都从头重扫 `server.ts`（单 Episode 烧 `170K–337K` Token 并撞满 16 步），总耗时飙到 `26m12s`（超 `≤ 15m` 目标），且难以串联跨端点组合链（如基线 E2b 的 `GET /encryptionkeys/jwt.pub` + `CVE-2015-9235`）。
4. **架构缺陷 #3（PR 3 / N8-3）：纵向切换与门控闭环脆弱**：
   - `4` 个完成的 `REACHABILITY` Episode 中仅 `1` 个真正切入 `VERIFICATION`；且该验证 Episode 预算耗尽后回退至确定性静态 `blocked`（`mitigated`），即便磁盘已落盘 `18` 份真实穿透 SQLi 回执仍出现假阴性。

### 9.4 保留 / 剪枝最终处置结论（Final Disposition）

- **保留 PR #223（`N8-1`）**：投入产出比最高、风险最低。工具出口蒸馏 + `expand_receipt` + Token 效率账本在 E2b 实测降 **`79.1%` Token**、降 **`67.4%` 耗时**，护栏零放松。
- **选择性保留 PR #224（`N8-2`）**：保留 `deduce_subgraph`（`2.55ms`，提速 `14,868×`）、`context_brief.py` 瘦身（`558 → 260 LOC`）与第 0 轮证据包；将等价类折叠收窄至**已路由且认证/WAF 元数据完备**的链。
- **已剪枝 PR #225（`N8-3`）**：无状态隔离短 Episode 经 Stage 6 A/B 证伪后已剪枝。若后续重启统一引擎方向，应引入轻量的**跨 Episode 共享结构化事实表**（已发现路由表、认证中间件摘要、可用令牌/DB 类型），并避免 `VERIFICATION` 预算耗尽时静默回退为 `blocked`。
