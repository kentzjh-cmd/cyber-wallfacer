# N7 Open-Standards Live-Fire Verification Report

> Verification date: 2026-12-29 | Baseline: `main` @ `e28fc1c` + PR #219 (`753bf9b`) | Runtime: Python 3.10.12 (`venv-full` with PyYAML 6.0.5 + `venv-stdlib` with PyYAML absent) | Mode: Fully local / offline, zero cloud cost

> Operational security note: local workspace directories are referenced with placeholders (`/tmp/wf-livefire`); no credentials, tokens, or proprietary target data are stored in this repository.

---

## 1. Executive Summary & Go / No-Go Verdict

**Overall verdict: GO (6 / 6 acceptance criteria passed)** after fixing one real upstream compatibility defect in [`src/wallfacer/_yaml_fallback.py`](../src/wallfacer/_yaml_fallback.py) uncovered during Stage 1.4.

| # | Acceptance Criterion | Result | Key Verified Metrics |
| --- | --- | :---: | --- |
| 1 | All 5 open standards ingest natively in both `venv-full` and `venv-stdlib` | **PASS** | Zero errors, zero silent drops; after Bug #1 fix, `iac_ir` and `gateway_ir` JSON outputs match byte-for-byte across both virtual environments |
| 2 | Cross-layer fusion, dedup, and WAF policy flip | **PASS** | `286` nodes / `325` edges (`121` aligned edges), `209` chains (`149` CVE chains); `deployment_bindings[]` reduces unaligned islands `15 -> 12`; WAF `block` -> `detect_only` / `enabled: false` flips gate verdicts |
| 3 | Exports pass external tool / schema validation | **PASS** | `out.sarif.json` passes official SARIF 2.1.0 JSON Schema (`0` errors, `150/209` with `codeFlows`); `trivy fs --vex` exits `0` on both E2E and Group B OpenVEX; `83/83` CycloneDX CVEs emit real `pkg:npm/...` purls |
| 4 | Anti-hallucination guardrails hold 100% | **PASS** | Strict static-only OpenVEX (Group A, `raw_ref=""`, no `unused_in_code`): `not_affected == 0` (`under_investigation: 1`); Group B (runtime receipt / `unused_in_code`) emits valid `inline_mitigations_already_exist` and `vulnerable_code_not_in_execute_path` |
| 5 | Incremental PR Risk-Delta loop works | **PASS** | `risk_delta.md` references real baseline `20261229T091401Z-060726` (`Empty delta: False`), reporting `New findings: 1`, `Revived chains: 1`, `Newly reachable CVEs: 1` |
| 6 | Plugin security boundary & Chaos resilience hold | **PASS** | `sample-offline-adapter` registers & syncs cleanly; 3 malicious plugins (wildcard, built-in hijack, plaintext secret) 100% rejected; 2,500-component CDX + 5,000-line OCSF sync+align in `5.24s` / `73.6 MB` peak RSS; corrupt mixed files warn & continue; traversal & symlink attacks blocked |

---

## 2. Environment Layout & Tooling (Stage 0)

All live-fire artifacts, clones, and virtual environments were isolated outside the main repository under `/tmp/wf-livefire/`:

- **`venv-full`**: Python 3.10.12 with editable `cyber-wallfacer[yaml,dev]` (`PyYAML 6.0.5`) and `jsonschema 4.26.0`.
- **`venv-stdlib`**: Python 3.10.12 with editable `--no-deps cyber-wallfacer`; confirmed `import yaml` raises `ModuleNotFoundError`.
- **Targets**:
  - OWASP Juice Shop (linked from `examples/juice-shop-lab/repos/juice-shop`).
  - `bridgecrewio/terragoat` (shallow clone).
  - `madhuakula/kubernetes-goat` (shallow clone).
- **Local scanners present**: `git`, `semgrep`, `trivy`, `kubectl`, `docker`, `jsonschema`.
- **Local tools absent (explicitly noted)**: `terraform`, `helm`, `kustomize`. Stage 1.4 substitutions are documented transparently below.

---

## 3. Stage 1: Single-Protocol Live-Fire Results

### 1.1 SARIF 2.1.0 (`layer: code, provider: sarif`)
- **Inputs**: Real `semgrep scan --config auto --sarif` on Juice Shop routes (`12` results, `2.1 MB`), real `trivy fs --format sarif` on Juice Shop (`151` results, `618 KB`), and a 2-`runs[]` edge-case SARIF testing `file://` URI prefix, Windows `\` separators, `./` relative paths, and entries missing `ruleIndex` / `partialFingerprints`.
- **Result**: `159` `CODE_SINK` + `159` `VULNERABILITY` (`61` unique sink node IDs).
- **Verification**:
  - The 6 count differences from raw total `165` (`CVE-2015-9235`, `CVE-2022-23539`, `CVE-2022-23540`, `CVE-2022-23541`, `CVE-2026-140009`, `NSWG-ECO-17`) were verified as intentional `(rule_id, file, vuln_type)` fingerprint merges that preserve all source lines (`lines: [6015, 7968], occurrence_count: 2` and `lines: [6103, 10558], occurrence_count: 2`). Zero silent drops.
  - Multi-`runs[]` entries resolved metadata via `ruleId` and normalized `file:///workspace/shop/routes\search.ts` -> `workspace/shop/routes/search.ts` and `./routes/exec.js` -> `routes/exec.js`.

### 1.2 CycloneDX 1.5+ (`layer: host, provider: cyclonedx`)
- **Inputs**: Real `trivy fs --format cyclonedx --scanners vuln` on Juice Shop (`1,105` components, `136` vulnerabilities) plus an SBOM+VEX copy adding `vulnerabilities[].analysis` (`not_affected` and `in_triage`) and `bom-ref` -> `affects[].ref` indirection (`@angular/core`, `log4j-core`).
- **Result**: `140` nodes, `138` `VULNERABILITY` nodes, `138` edges.
- **Verification**:
  - `138/138` vulnerabilities preserve real `pkg:` purls, including `4` URL-encoded scoped purls (`%40` preserved verbatim, e.g., `pkg:npm/%40angular/core@16.2.0`, `pkg:npm/%40fastify/busboy@2.1.1`).
  - `bom-ref` indirection attached `CVE-2023-26116` (`HIGH`, `fixed_version: 16.2.1`, `upstream_vex_status: not_affected`) and `CVE-2021-44228` (`CRITICAL`, `fixed_version: 2.17.1`, `upstream_vex_status: in_triage`).

### 1.3 OCSF 2002 / 2003 (`layer: cloud, provider: ocsf`)
- **Inputs**: Offline Prowler-schema OCSF payloads in both `.json` array and `.ndjson` formats containing `class_uid: 2002` (Vulnerability Finding), `class_uid: 2003` (Compliance Finding with `PASS`/`FAIL`/`WARNING`/`OTHER`), and `class_uid: 1001` noise events. *(Note: Prowler was not executed live against a cloud account.)*
- **Result**: `12` nodes, `6` edges.
- **Verification**: Cloud context (`cloud_provider`, `account_id`, `region`) preserved; resources classified into `cloud_resource`, `host`, and `container`; 2003 statuses normalized (`passed`/`failed`/`unknown`); `1001` noise silently skipped without error.

### 1.4 Evaluated IaC IR (`layer: cloud, provider: iac_ir`)
- **Inputs**:
  - **Terraform** *(substitution note)*: `terraform` is not installed locally and `terragoat` requires provider init/credentials for `plan`. An evaluated `show -json` document preserving TerraGoat's resource structure was used (nested `child_modules`, `0.0.0.0/0` + `::/0` security group, S3 bucket policy embedded JSON string, permissive IAM role policy embedded JSON string).
  - **Kubernetes** *(substitution note)*: Real manifests from `kubernetes-goat` were concatenated into a 35-document `---`-separated YAML (`privileged: true` Deployments, `cluster-admin` `ClusterRoleBinding`, `NetworkPolicy`). One unrendered Helm template (`metadata-db/templates/ingress.yaml`) was replaced with its rendered `Ingress` YAML.
- **Result**:
  - `venv-full`: `21` nodes, `4` edges (`public_exposed: True` SG with `['0.0.0.0/0', '::/0']`; IAM `actions: ['ec2:*', 'rds:*', 's3:*']`, `is_admin: True`, `privileged: True`; public S3 policy; K8s `cluster-admin` `privileged: True`).
  - `venv-stdlib` (before fix): `6` nodes, `1` edge — **Bug #1 discovered** (all 15 K8s nodes dropped).
  - `venv-stdlib` (after Bug #1 fix): `21` nodes, `4` edges — **exact JSON parity with `venv-full`**.

### 1.5 Gateway & Policy IR (`layer: cloud` & `layer: waf`, `provider: gateway_ir`)
- **Inputs**: Multi-document YAML with Kubernetes `Ingress` and Gateway API `HTTPRoute`, plus WAF rules JSON containing `mode: block`, `mode: detect_only`, and `enabled: false`.
- **Result**: Both `venv-full` and `venv-stdlib` identically produced `6` nodes, `3` edges.
- **Verification**: `INGRESS_ROUTE` retained `host`, `path_prefix`, `upstream_target`, `waf_policy_id`; `WAF_POLICY` + `WAF_RULE` + `HAS_RULE` preserved `mode`, `enforcement_mode`, and `enabled` semantics.

---

## 4. Stage 2: Five-Layer Fusion & Cross-Layer Alignment

- **Pipeline run (`stage2_e2e`)**: 6 sources (`src-sarif`, `src-cdx`, `src-ocsf`, `src-iac`, `src-gateway`, `src-waf-ir`).
  - `source sync`: `286` nodes, `204` edges.
  - `align`: added `121` edges (`325` total); all `ingress:`, `httproute:`, and `k8s-ing:` nodes resolved out of `unaligned_node_ids`.
  - `run --include-cves --verify --close --save-run`: `209` chains (`121` `needs_sandbox_check`, `88` `closed`), including `149` CVE chains.
- **Cross-layer `deployment_bindings[]` check**: On a copy of `stage2_e2e` with an explicit `deployment_bindings[]` entry targeting `shop-api`, `unaligned_node_ids` dropped from `15` to `12` (`aws_iam_role.ec2role`, `k8s-ctr:default:health-check-deployment:health-check`, `k8s-ctr:default:system-monitor-deployment:system-monitor` aligned).
- **WAF policy flip check (`stage2_waf_flip`)**: Because `provider: sarif` alone does not run AST route extraction, a minimal Flask `/rest/products` route was attached to verify end-to-end ingress-to-sink policy gating:
  - `mode: block, enabled: true` (static `--no-verify`): `needs_sandbox_check`, `gate-p3-waf` = `partial` (`configured`, `"WAF waf-shop has candidate rules ['waf-sqli-products']..."`).
  - `mode: detect_only, enabled: true` and `mode: block, enabled: false`: `gate-p3-waf` flipped to `bypassed` (`"WAF waf-shop has no rule covering SQLi"`).
- **Dual-SARIF dedup & CVE reachability**: Identical findings did not spawn duplicate chains; `--include-cves` produced real CycloneDX CVE chains carrying `pkg:` purls.

---

## 5. Stage 3: Standard Outputs, Incremental PR Gate & Plugins

### 3.1 SARIF 2.1.0 Export
- Exported `out.sarif.json` from saved run `20261229T091126Z-8d516f`.
- Validated against official `sarif-2.1.0.json` schema using `jsonschema`: **`0` errors**.
- `209` results total; `150` include `codeFlows[].threadFlows[].locations` with `properties.evidence_tier` (e.g., `code_confirmed`).

### 3.2 OpenVEX Anti-Hallucination A/B & `trivy --vex` Interop
- **Full E2E export (`out_static.vex.json`)**: `209` statements (`173` `under_investigation`, `36` `not_affected`). All `36` `not_affected` entries were verified as `cve-code-reachability` `unused_in_code` proofs (`vulnerable_code_not_in_execute_path`) on unused Juice Shop dependencies (`crypto-js`, `ip-address`, `brace-expansion`).
- **Group A (strict static-only, `mode: block`, `raw_ref=""`, no `unused_in_code`)**: **`not_affected == 0`** (`Counter({'under_investigation': 1})`).
- **Group B (runtime receipt / `unused_in_code`)**: Both emitted `not_affected` with legal justifications (`inline_mitigations_already_exist` and `vulnerable_code_not_in_execute_path`).
- **Real purls**: `83/83` CycloneDX CVE statements emitted real `pkg:npm/...` identifiers (the remaining `62` CVE statements came from OCSF `2002` events without purl).
- **Downstream interop**: `trivy fs --vex` exited `0` on both `out_static.vex.json` and `out_group_b_verified.vex.json`.

### 3.3 Incremental Risk-Delta PR Gate
- Baseline run: `20261229T091401Z-060726`.
- Simulated risky PR: added `routes/adminExec.ts` (`CMD_INJECTION`) SARIF entry and downgraded `waf-sqli-products` to `detect_only` / `enabled: false`.
- Incremental run `20261229T091426Z-7bec19` exported `risk_delta.md`:
  - `Base run`: `20261229T091401Z-060726`
  - `Empty delta`: `False`
  - `New findings: 1`, `Revived chains: 1`, `Newly reachable CVEs: 1`.
- *(Optional remote GitHub Actions PR gate workflow run was not executed in this local verification.)*

### 3.4 N7-4 External Plugin & Malicious Plugin Red-Team
- **Positive**: Installed `examples/plugins/sample-offline-adapter/` (from a temp copy to keep the repo clean) into `venv-full`; `wallfacer source catalog` listed `sample-offline` and `source sync` succeeded (`node_count: 1`).
- **Negative red-team** (3 malicious plugins loaded via `PYTHONPATH`):
  - Plugin A (`provider="*"`): `Rejected collector plugin: plugin 'mal-wildcard' cannot register wildcard or empty provider`.
  - Plugin B (`(ControlLayer.CODE, "sarif")`): `Rejected collector plugin: plugin 'mal-override' cannot override built-in provider (code, sarif)`.
  - Plugin C (`api_key=<synthetic-redacted-token>` in `ConnectorSpec.description`): `Rejected collector plugin: plugin 'mal-secret' rejected: plaintext credential detected in spec`.
- With all 3 malicious plugins present, `SarifCollector` remained intact and Stage 2 `source sync` succeeded (`286` nodes, `204` edges).

---

## 6. Stage 4: Chaos, Scale & Security Boundaries

- **Scale & performance**: Synthetic 2,500-component CycloneDX SBOM (`250` CVEs, `333 KB`) + 5,000-line OCSF NDJSON (`1.2 MB`). Combined `source sync` + `align` finished in **`5.24s`** with peak RSS **`73.6 MB`** (`3,655` nodes, `38,591` edges).
- **Corrupt mixed files resilience**: Mixed valid `good.sarif` / `good.yaml` with truncated JSON, invalid UTF-8 bytes, and empty YAML. Per-file warnings logged cleanly (`Skipping invalid SARIF file ...`), while valid data ingested (`3` nodes, `1` edge).
- **Path traversal & symlink confinement**: `_resolve_source_file` returned `None` (blocked) for `../../../../etc/passwd`, `/etc/hosts`, `link_passwd.py` (symlink to `/etc/passwd`), and `../evil.sarif`, while allowing `safe.py`. SARIF ingestion leaked zero host file content.

---

## 7. Defect Found & Remediated

### Bug #1: Stdlib YAML Fallback Failed on Sequence-Item Block Scalars (`- |` / `- >`)
- **Symptom**: In `venv-stdlib` (no PyYAML), `load_all_yaml_or_json` raised `ValueError: Unexpected trailing YAML content at indent 10: 'echo "Detecting container runtime socket..."'` on `kubernetes-goat/scenarios/health-check/deployment.yaml`, causing `EvaluatedIacCollector` to drop the entire 35-document YAML file (`6` nodes vs `21` in `venv-full`).
- **Root cause**: `_BLOCK_SCALAR_RE` in [`src/wallfacer/_yaml_fallback.py`](../src/wallfacer/_yaml_fallback.py) only matched mapping keys (`key: |`), not bare sequence items (`- |` / `- >` / `- |-` / `- >-`).
- **Fix**: Made the mapping key optional in `_BLOCK_SCALAR_RE` (requiring either `key` or `seq`) and computed `prefix_len` from `-`'s indent column when `key is None`.
- **Regression artifacts**:
  - Fixture: [`tests/fixtures/k8s_seq_block_scalar.yaml`](../tests/fixtures/k8s_seq_block_scalar.yaml)
  - Test: `test_yaml_fallback_parses_sequence_item_block_scalars` in [`tests/test_n7_livefire_regressions.py`](../tests/test_n7_livefire_regressions.py)
- **Verification**: `pytest tests/test_n7_livefire_regressions.py tests/test_yaml_fallback.py` (`8 passed`), `ruff check` (`All checks passed!`), `mypy src/wallfacer/_yaml_fallback.py` (`Success: no issues found`), and exact JSON parity on `stage1_single/iac_ir` between `venv-full` and `venv-stdlib` (`21` nodes, `4` edges).
