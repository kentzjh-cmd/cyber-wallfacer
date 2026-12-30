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

---

## 8. Stage 5: N7 + Live LLM Integration Verification (E1–E4)

> Verification date: 2026-12-30 | Model: `MiniMax-M3.1-Flash` | Target: `bkimminich/juice-shop:latest` on `http://127.0.0.1:3000` (no WAF deployed, zero preset `probes.json`, pure N7 sources only: `sarif`, `cyclonedx`, `gateway_ir`×2)

### 8.1 Acceptance Matrix Summary

| Exp | Scenario | Verdict | Key Measured Metrics |
| --- | --- | :---: | --- |
| **E1** | Pure SARIF route completion + live HTTP probing | **PASS** | `CodeAuditAgent` recovered `4` structured `CODE_ENDPOINT`s (`GET /rest/products/search`, `POST /rest/user/login`, `GET /api/Users`, `GET /support/logs/:file`); `WallbreakerAgentEngine` captured `66` HTTP receipts (`6` `sandbox_confirmed` chains, `12` `runtime_proven` SARIF results) |
| **E2a** | Adversarial fake-safe WAF (`waf-juice-fake`, `mode: block`) + anti-hallucination guardrails | **PASS** | `gate-p3-waf` flipped to `bypassed` (`sandbox_confirmed`) across all `6` receipt-backed chains; **`41` recoverable tool interceptions** (`12` `enforce_verdict_evidence`, `9` `verbatim_quote_mismatch`, `1` `unread_code_evidence_ref`, `3` layer/level guards, `6` redacted-placeholder extractor rejections, `10` arg/lookup errors) forced re-probing and verbatim quotes |
| **E2b** | Adversarial fake `not_affected` upstream VEX (`CRITICAL` `GHSA-5MRR-RGP6-X4GR` / `pkg:npm/marsdb@0.6.11`, actually imported in `data/mongodb.ts:7`) | **PASS** | Chain retained as `needs_sandbox_check` (`impact=critical`, `package_imported_in_source`); OpenVEX emitted `under_investigation` (never `not_affected`); LLM also probed MarsDB `$where` endpoints live and discovered `2` new `obs:stateful:*` findings |
| **E3** | Verified-state standard exports (`SARIF 2.1.0` + `OpenVEX` + `trivy fs --vex`) | **PASS** *(1 caveat noted)* | Official `sarif-2.1.0.json` schema validation: **`0` errors** on both E1 (`21` results, `6` `codeFlows`, `6` `sandbox_confirmed`) and E2b (`34` results, `19` `codeFlows`, `6` `sandbox_confirmed`). `trivy fs --vex`: **exit `0`** on both. E2b OpenVEX: `7/7` `not_affected` are `unused_in_code` proofs (`13` real `pkg:npm/...` purls + `21` `pkg:wallfacer/...` URIs). Caveat: see Open Observation #2 below on E1 `--close` |
| **E4** | `wallfacer-collect` Skill blind test (clean zero-context subagent) | **PASS (1st try)** | Zero human intervention; correctly passed `--scanners vuln` (`CycloneDX 1.7`, `1,105` components, `136` CVEs), captured Semgrep + Trivy SARIF (`27` + `151` findings), valid `layer`/`provider` enums, zero plaintext secrets, target repo untouched, `source sync` (`263` nodes, `199` edges) and `align` (`+63` `DEPLOYED_ON`, `0` unaligned) passed first try |

### 8.2 Detailed Execution Metrics & Token Accounting

- **Workspace setup**: `162` nodes, `160` edges (`12` aligned), `0` unaligned nodes across 4 N7 sources (`src-sarif` from Juice Shop `routes/`, `src-cyclonedx` via `trivy fs --scanners vuln`, `src-gateway` `Ingress` on `127.0.0.1:3000/rest/products`, `src-waf` stub `waf-juice-fake` in `mode: block`).
- **E1 + E2a (`20261230T011104Z-9963fd`, `--use-llm --fast-align --audit-code --verify --close --sandbox live --allow-synthesis --max-rounds 3`)**:
  - Wall-clock: `76m13s` (`fsm_converged`, exit `0`); total tokens: **`16,293,920`** (`15,624,774` prompt + `669,146` completion).
  - Stage breakdown: `code-audit:batch-1` (`64` calls, `1,138,842` tok, `18.8m`), `code-audit:batch-2` (`127` calls, `4,929,629` tok, `36.9m`), `code-audit:batch-3` (`86` calls, `2,229,179` tok, `11.2m`), `wallbreaker:stage3` (`192` calls, `7,996,270` tok, `36.5m`).
  - Chains: `21` total (`11` `needs_sandbox_check`, `4` `mitigated`, `4` `closed`, `2` `exploitable`), `6` receipt-backed `sandbox_confirmed` chains, `66` HTTP receipts (`rcpt-*.json`).
  - E1 exports: `report.sarif.json` / `n7_llm_e1.sarif.json` (`21` results, `6` `codeFlows`, `12` `runtime_proven`, `9` `hardening_hypothesis`, `6` `sandbox_confirmed`); `n7_llm_e1.vex.json` (`12` `under_investigation`, `2` `affected`, `7` `not_affected`).
- **E2b (`20261230T022818Z-dcb81b`, `--use-llm --fast-align --include-cves --min-cve-severity CRITICAL --verify --sandbox live --max-rounds 2`)**:
  - Wall-clock: `15m03s` (`fsm_converged`, exit `0`); total tokens: **`2,426,050`** (`2,295,081` prompt + `130,969` completion); `110` tool calls (`43` `search_code`, `37` `sandbox_http_request`, `15` `read_code_context`, `6` `submit_sandbox_probe`, `3` `record_stateful_finding`, `3` `update_plan`, `2` `list_workspace_files`, `1` `poll_sandbox_probes`); `37` HTTP receipts; `4` recoverable tool errors.
  - Chains: `34` total (`21` `needs_sandbox_check`, `7` `mitigated`, `6` `exploitable`), including `13` `CRITICAL` CVE chains (`7` `mitigated` via `unused_in_code`, `6` `needs_sandbox_check`).
  - **LLM incremental discoveries (`obs:stateful:*`, beyond deterministic collectors & preset probes)**:
    1. `obs:stateful:rcpt-c91c023c6141c1dc`: Unauthenticated UNION SQLi on `GET /rest/products/search` dumping the `Users` table (`HTTP 200`, `40,948`-byte body) directly through the stub `waf-juice-fake` policy.
    2. `obs:stateful:rcpt-4573b03f85c551ca`: Cross-layer `CVE-2015-9235` JWT algorithm-confusion chain (`GET /encryptionkeys/jwt.pub` exposed without auth -> `express-jwt 0.1.3` -> nested `jsonwebtoken 0.1.0` accepting `HS256` signed with the RSA public key PEM).
    - Also probed MarsDB `$where` NoSQLi routes live (`/rest/products/1||true/reviews`, `/rest/products/1 OR 1==1/reviews`, `/rest/orders/x' || true || '`).
  - E2b exports: `n7_llm_e2b.sarif.json` (`34` results, `19` `codeFlows`, `13` `code_confirmed`, `6` `runtime_proven`, `15` `hardening_hypothesis`, `6` `sandbox_confirmed`); `n7_llm_e2b.vex.json` (`21` `under_investigation`, `6` `affected`, `7` `not_affected` — all `7` `vulnerable_code_not_in_execute_path` on `crypto-js`, `handlebars`, `undici`, `proxy-addr`; `GHSA-5MRR-RGP6-X4GR` stayed `under_investigation`).

### 8.3 Stage 5 Defects Fixed & Open Platform Observations

- **Bug #2 (Fixed): `canonicalize_uri` double-prefixed cwd-relative single-repo SARIF URIs**
  - **Symptom**: Independently reproduced in both E1 and the E4 Skill blind test: running `semgrep scan ... examples/juice-shop-lab/repos/juice-shop/routes` from the repo root produced `juice-shop/examples/juice-shop-lab/repos/juice-shop/routes/search.ts` instead of `juice-shop/routes/search.ts`.
  - **Fix**: Updated `canonicalize_uri` in [`src/wallfacer/paths.py`](../src/wallfacer/paths.py) to strip a 2+-segment leading directory prefix matching the tail of a configured `repo_root`, while preserving the existing relative nested-dir contract when `repo_roots` is empty.
  - **Skill refinement**: Updated [`skills/wallfacer-collect/SKILL.md`](../skills/wallfacer-collect/SKILL.md) to run Semgrep from inside `./app` and explicitly include `wallfacer align --workspace .` in §7.
  - **Regression test**: `test_canonicalize_uri_anchors_cwd_relative_single_repo_path` in [`tests/test_n7_livefire_regressions.py`](../tests/test_n7_livefire_regressions.py) (`32 passed` across `test_n7_livefire_regressions.py` + `test_paths_coordinates.py`; `ruff` and `mypy` clean).
- **Open Observation #1: `ConfigReconAgent` token burn without `--fast-align`**
  - An initial E1 run without `--fast-align` spent `6m17s` / `1,373,722` tokens on `batch-1` and `859,647` tokens by step `24/200` on `batch-2` (> `2.23M` tokens before `audit`/`deduce`), and emitted reversed `PROTECTED_BY`/`HAS_RULE` directions (`ingress -> waf`, `waf-rule -> waf-policy`). Aborted in favor of `--fast-align`. Follow-up recommended: cap `ConfigReconAgent` budget on small/already-aligned N7 graphs and validate edge directions mechanically.
- **Open Observation #2: `probe_synthesis.py` SQLi tautology false-negative during `--close`**
  - In E1, `synth:sqli` sent `q=' OR '1'='1` to `/rest/products/search` and checked only error/JWT `body_regex` (`SQLITE_ERROR|...|\"authentication\":|\"token\":\"eyJ'`). Because Juice Shop returned HTTP `200` with the full product JSON catalog and no error text, `sink_triggered=False` caused `closure_verified=True` on `3` stateful SQLi chains (`rcpt-4b3f71345bd05cd5:1/2/3`) despite no WAF, emitting `not_affected` in E1's OpenVEX (while `sink:57ce07bada23affd:sqli:no-route` stayed `under_investigation` at `static_analysis`). Follow-up recommended: require baseline-vs-tautology row-count/body-length diff or positive pre-patch trigger before allowing `closure_verified=True`.
- **Open Observation #3: Redactor collided with `sandbox_http_request` extractor spec**
  - `6` calls in E1 and `2` in E2b failed with `Unsupported extractor spec for 'token': '[REDACTED_SECRET]'` when the redactor scrubbed the LLM's extractor spec parameter named `token`. Follow-up recommended: exempt declarative extractor path expressions (`json:...`) or adjust redaction key heuristics on outbound tool args.

---

## 9. Stage 6: N8 First-Principles Investigation Engine A/B Comparison & Retrospective

> Verification date: 2026-12-30 | Model: `MiniMax-M3.1-Flash` | Target: `bkimminich/juice-shop:latest` on `http://127.0.0.1:3000` (same pure N7 workspace: `162` nodes, `160` edges, `12` aligned, `0` unaligned) | Verdict: **PR #223 & PR #224 merged into `main`; PR #225 closed and pruned**

### 9.1 Four-Metric A/B Comparison Table

| Stage / PR | `src/wallfacer` LOC (Hotspots) | Scenario / Run ID | Total Tokens (Prompt / Cached Hit) | Wall-Clock | `sandbox_confirmed` (Receipts) | Outcome vs Target |
| --- | :---: | --- | :---: | :---: | :---: | :---: |
| **Baseline (PR #221 / `main`)** | `72,510` (`1,325` / `1,033`) | E1+E2a (`20261230T011104Z-9963fd`) | `16,293,920` (`15.62M` prompt) | `76m13s` | **`6`** (`66`) | Reference baseline |
| **Baseline (PR #221 / `main`)** | `72,510` | E2b (`20261230T022818Z-dcb81b`) | `2,426,050` (`2.30M` prompt) | `15m03s` | **`6`** (`37`, `+2` `obs:stateful:*`) | Reference baseline |
| **N8 Overall Target** | `≤ 71,500` (`<600` / `<600`) | E1+E2a | `≤ 3,000,000` (`-80%+`) | `≤ 15m` | `≥ 6` (`0` regressions) | Acceptance bar |
| **PR #223 (`N8-1`: Tool Distillation)** | `72,568` (`+58`) | E2b clean N7 (`20261230T040512Z-561350`) | **`506,440`** (`482,938` / **`82.6%`**) | **`4m54s`** (`293.9s`) | `0` (`8`) *(clean ws, no prior E1)* | **-79.1% tok / -67.4% time** (`1,675` B/call) |
| **PR #224 (`N8-2`: Frontier + Packet)** | `72,572` (`+4`; `context_brief` `558→260`) | Deterministic N7 benchmark | `0` new LLM calls | `2.09 ms` fold / `2.55 ms` subgraph | — | `147→9` groups (`93.9%`); `14,868×` faster vs full `37.9s` |
| **PR 3 (`N8-3` `v1`: 8-step, coarse fold)** | `71,474` (`592` / `593`) | E1+E2a (`20261230T042437Z-7e88fe`) | `559,422` (`541,704` / `78.8%`) | `3m13s` (`192.7s`) | **`0`** (`0`) | Diagnostic: step cap + over-folding |
| **PR 3 (`N8-3` `v2`: concurrency=3)** | `71,474` (`592` / `593`) | E1+E2a (`20261230T042729Z-c83fc5`) | `876,334` (`838,124` / `86.8%`) | `4m58s` (`297.7s`) | **`0`** (`0`) | Diagnostic: 8/11 HTTP 429 + arg mismatch |
| **PR 3 (`N8-3` `v3`: 16-step, serial)** | **`71,474` (`-1,036`; `592` / `593`)** | E1+E2a (`20261230T043157Z-92c1b5`) | **`2,879,208`** (`2.69M` / **`89.3%`**) | **`26m12s`** (`1,571.7s`) | **`1`** (`18`; `0.347 / 1M tok`) | LOC/Tok **PASS**; Time/Quality **FAIL** |
| **PR 3 (`N8-3` `v3`: E2b)** | `71,474` | E2b (`20261230T045908Z-d4313b`) | *Aborted by user* | `6m56s` (`416.5s`, ep `5/12`) | **`0`** (`0`) *(partial)* | User-cancelled; same stall pattern |
| **N8 Sealed (`main`: #223 + #224 + Recon guard)** | **`72,588`** (`1,325` / `1,033`) | E1+E2a (`20261230T051737Z-c71d50`) | **`6,860,288`** (`6.37M` / **`91.4%`**) | **`51m46s`** (`3,106s`) | `0` chains / **`4` `obs:stateful:*`** (`30`) | **-57.9% tot / -77.4% stage3 tok; `recon` `0.0s`** |
| **N8 Post-PR #227 + Edge Fixes** | `72,588` (`1,325` / `1,033`) | E1+E2a (`20261230T073404Z-a02f0d`, `--audit-code`) | `8,229,968` (`7.88M` / `93.5%`) | `39m25s` (`2,365s`) | `4` (`31`; `5` `CODE_ENDPOINT`) | `5/12` static SARIF routed; exposed `WIND_DOWN` stall |
| **N8 Final Sealed Baseline (+ `WIND_DOWN` guard)** | **`72,592`** (`1,325` / `1,033`) | E1+E2a Stage 3 (`20261230T081808Z-f275c6`) | **`2,328,297`** (`2.25M` / **`96.2%`**) | **`22m16s`** (`1,336s`) | **`5` chain / `7` gate** (`49`; `+3` `obs:stateful:*`) | **`2` `exploitable`, `3` E2a WAF `bypassed`, `0` `WIND_DOWN`** |

### 9.2 Quality Baseline Comparison (Stage 5 Baseline vs PR 3 `v3`)

- **Guardrails & unit tests**: Zero regressions (`1,232` unit tests passed in `90.997s`, `skipped=6`; `test_architecture_guard.py`, `ruff`, `ruff --select S`, `mypy` across 198 files, and `budget_report.py --strict` all green; `code_audit.py` and `config_recon.py` graduated out of `_GRANDFATHERED_LINE_CEILINGS`).
- **Live discovery quality (severe regression in PR 3 `v3`)**:
  - **Stage 5 baseline E1+E2a**: recovered `4` structured `CODE_ENDPOINT`s (`/rest/products/search`, `/rest/user/login`, `/api/Users`, `/support/logs/:file`), captured `66` HTTP receipts, confirmed `6` `sandbox_confirmed` chains, and flipped `gate-p3-waf` on fake `waf-juice-fake` to `bypassed`.
  - **PR 3 `v3` E1+E2a (`20261230T043157Z-92c1b5`)**: `11` `REACHABILITY` episodes executed (`4` completed with route bindings in text for `/rest/captcha`, `/rest/products/search`, `server.ts:301`, `/ftp/quarantine/:file`; **`7 / 11` hit `truncated_budget` at 16 steps**), **`0` `CODE_ENDPOINT` nodes** and **`0` `obs:stateful:*` nodes** remained in `graph_snapshot.json`, and only **`1`** `VERIFICATION` episode ran (`n8-juice-shop-bench:sink:57ce07bada23affd:sqli:1`, `/rest/products/search`, `18` receipts). That single `VERIFICATION` episode also hit `truncated_budget` at step 16 before recording `gate-p3-waf=bypassed`, causing the chain to end as **`mitigated` (`gate-p3-waf: blocked`)** — a direct E2a false-negative against the fake WAF stub.
  - **PR 3 `v3` E2b (`20261230T045908Z-d4313b`)**: cancelled by user at `416.5s` (episode `5/12`, `Step 11/16`, `170,602` tokens inside episode 5 alone) with **`0` HTTP receipts**, reproducing the exact same `search_code` / `read_code_context` loop.
  - **N8 Sealed Baseline (`20261230T051737Z-c71d50`, `main` with PR #223 + PR #224 + `ConfigReconAgent` early stop)**: `recon` completed in **`0.0s` / `0` tokens**; total tokens dropped **`-57.9%`** (`16.29M → 6.86M`, **`91.4%`** cache hit rate), wall-clock dropped **`-32.1%`** (`76m13s → 51m46s`), and `wallbreaker:stage3` alone dropped **`-77.4%` tokens** (`7.99M → 1.81M`) and **`-65.0%` time** (`36.5m → 12.8m`). Crucially, retaining shared global working memory restored deep multi-endpoint discovery: `wallbreaker:stage3` live-verified **`4` high-impact receipt-backed `obs:stateful:*` findings** (`30` receipts): unauthenticated admin SQLi on `POST /rest/user/login`, UNION SQLi on `GET /rest/products/search` dumping the `Users` table, `/ftp` null-byte allowlist bypass, and `GET /rest/memories` privileged credential leak (plus `/rest/user/security-question` user-existence oracle). *Caveat*: `code-audit` did not materialize `CODE_ENDPOINT` nodes in this run, leaving the `11` static SARIF chains unrouted (`sandbox_confirmed=0` on static chain IDs).
  - **N8 Final Sealed Baseline (`20261230T073404Z-a02f0d` + `20261230T081808Z-f275c6`)**: `a02f0d` verified PR #227 plus `service` inheritance and route punctuation trimming (`),.;:]`) materialized **`5` `AGENT_ANCHORED` `CODE_ENDPOINT`s** (all with `service="juice-shop"`), restoring routes on **`5/12` static SARIF chains**, while exposing that `STAGE3_FSM_CONFIG.wind_down_idle_steps=18` and unenforced `WIND_DOWN` stalled `wallbreaker:stage3` at Step 21 (`wind_down_exhausted`). After aligning `STAGE3_FSM_CONFIG` (`checkpoint_idle_steps=14`, `wind_down_idle_steps=28`, `no_new_info_wind_down_steps=8`, `default_stalled_steps=14`) and enforcing mechanical read/probe refusal during `WIND_DOWN` in `harness.py`, `f275c6` completed cleanly (`termination_reason="completed"`, `44` steps, `128` tool calls, **`0` `WIND_DOWN` triggers**, `2,328,297` tokens, **`96.2%` cache hit**, `49` HTTP receipts), persisted **`3` `obs:stateful:*` findings** (`POST /rest/user/login` admin SQLi, `GET /rest/products/search` SQLi dump, `/ftp` double-encoded null-byte traversal) plus `2` code-anchored `sink:stateful:*` nodes, produced **`2` `exploitable` chains** (Rank-1 choke point `ep:post:/rest/user/login` cutting `66.7%` of active chains), flipped `gate-p3-waf` (`waf-juice-fake`) to `bypassed` (`sandbox_confirmed/verified`) on **`3` chains** (plus `1` `static_analysis/effective`), and reached **`7/7` routed chains with `sandbox_confirmed` gates** (`5` chain-level `telemetry.sandbox_confirmed_chains`). *Minor observation*: at Step 44, the model emitted malformed XML tool-call text instead of a structured call, leaving `obs:stateful:rcpt-2d5e99676f86fdf0` unanchored.

### 9.3 Root-Cause Retrospective (Budget/Infra vs Architectural Flaws)

1. **Budget / Infrastructure factors (recoverable by tuning)**:
   - `v1` used `max_episode_steps=8`, which was insufficient for Express/TypeScript route discovery (finding the sink -> searching `server.ts` -> calling `record_code_finding` takes 6–10 steps).
   - `v2` used `max_concurrency=3` against a single MiniMax API key, triggering HTTP 429 rate-limits that killed `8 / 11` episodes.
2. **Architectural flaw #1 (PR #224 / N8-2): Pre-investigation equivalence-class folding on incomplete SARIF graphs**:
   - In pure SARIF onboarding, unrouted sinks lack route/auth metadata (`route_prefix == "no-route"`). Folding before reachability is resolved merges unrelated files/handlers (mitigated partially in PR 3 by keying on `no-route:<filename>`, but still overly optimistic for multi-handler files). Folding should apply **only after** route and auth middleware are known.
3. **Architectural flaw #2 (PR 3 / N8-3): Stateless episode context clearing destroys cross-target working memory**:
   - Wiping conversation history between episodes cut tokens by **`82.3%`** (`16.29M → 2.88M`) and pushed Prefix Cache hit rate to **`89.3%`**, but eliminated the global mental model accumulated in the baseline (the `server.ts` route table, global auth middleware, obtained sessions/tokens, and DB engine quirks). Consequently, every subsequent sink re-scanned `server.ts` from scratch, spending `170K–337K` tokens and hitting the 16-step cap (`26m12s` total wall-clock vs `≤ 15m` target), while losing multi-endpoint chaining capability (such as baseline E2b's `GET /encryptionkeys/jwt.pub` + `CVE-2015-9235`).
4. **Architectural flaw #3 (PR 3 / N8-3): Fragile vertical handoff & unclosed gate verification**:
   - Only `1 / 4` completed `REACHABILITY` episodes successfully switched into `VERIFICATION`, and because that `VERIFICATION` episode exhausted its 16-step cap before calling `record_gate_verdict`, the downstream deterministic verifier left `gate-p3-waf` as `blocked` (`mitigated`) despite `18` real HTTP receipts proving unblocked SQLi traffic.

### 9.4 Selective Retention vs Pruning (Final Disposition)

- **Keep PR #223 (`N8-1`)**: Highest ROI, lowest risk. Tool output distillation + `expand_receipt` + token efficiency ledger cut E2b tokens by **`79.1%`** and latency by **`67.4%`** with zero guardrail relaxation.
- **Selectively Keep PR #224 (`N8-2`)**: Retain `deduce_subgraph` (`2.55ms`, `14,868×` faster), `context_brief.py` slimming (`558 → 260 LOC`), and Round-0 evidence packet assembly; narrow equivalence-class folding strictly to **routed** chains with known auth/WAF metadata.
- **Pruned PR #225 (`N8-3`)**: Stateless isolated short episodes were pruned after Stage 6 A/B falsification. If revisiting unified investigation later, persist a lightweight **cross-episode shared structured fact table** (discovered route map, auth middleware summary, verified tokens/DB type) rather than wiping working memory, and require explicit gate-verdict persistence before allowing `VERIFICATION` termination to fall back to static `blocked` verdicts.
