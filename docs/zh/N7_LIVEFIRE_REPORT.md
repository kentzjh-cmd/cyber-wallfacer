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
