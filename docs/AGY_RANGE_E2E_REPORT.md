# Antigravity (`agy`) Integration & Tencent Cloud Range Live E2E Verification Report

> Verification date: 2026-12-14 | Code baseline: `fix/java-lab-followups` @ `9251f82` | Range node: Tencent Cloud `<range-host>` (Ubuntu, 2 vCPU / 3.6 GiB RAM) | Target: `yangzongzhuan/RuoYi-Vue v3.9.3` behind Nginx + ModSecurity OWASP CRS `3.3.8` + `wazuh-agent 4.14.11` + Neo4j `5.26.2` | Workspace: [`examples/java-lab`](../examples/java-lab)

> Operational security note: the range host alias, public IP address, local operator home directory, and credentials are anonymized with placeholders (`<range-host>`, `<repo-root>`); no secret or real IP is committed to this repository.

---

## 1. Objective

Validate Cyber Wallfacer as a native **Antigravity (`agy`)** integration (stdio MCP server + playbook skill) against the live Tencent Cloud Java range node (`<range-host>`), and systematically record every workflow gap exposed across:

1. **Antigravity (`agy`) integration**: wiring `wallfacer mcp` into `~/.gemini/config/mcp_config.json` and registering `skills/wallfacer/SKILL.md` under `~/.gemini/config/skills/wallfacer`.
2. **Live MCP tool-chain execution**: driving the 11 exposed MCP tools against [`examples/java-lab`](../examples/java-lab) (connected to the live range over passwordless SSH tunnels).
3. **Live CLI & Neo4j verification**: exercising `source check`, `graph check`, `deduce --store neo4j --include-crown-jewels --assume-breach`, and `verify --store neo4j --sandbox live` against live Nginx/ModSecurity WAF, direct RuoYi-Vue, and Wazuh EDR indexer.
4. **Visual verification**: inspecting the rendered local loopback Web Workbench (`wallfacer serve`) via headless Chrome screenshots.

---

## 2. Antigravity (`agy`) Integration Setup

Antigravity discovers MCP servers from `~/.gemini/config/mcp_config.json` (global) or `plugins/<name>/mcp_config.json`, and discovers skills from `.agents/skills/*/SKILL.md` (workspace) or `~/.gemini/config/skills/` (global).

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

### Stdio JSON-RPC 2.0 Handshake Result

Spawning the configured server directly from `~/.gemini/config/mcp_config.json` completed `initialize` + `notifications/initialized` + `tools/list` cleanly and exposed all **11** declared tools:

`wallfacer_workspace_status`, `wallfacer_discover_workspace`, `wallfacer_init_workspace`, `wallfacer_configure_source`, `wallfacer_check_readiness`, `wallfacer_list_gaps`, `wallfacer_run_pipeline`, `wallfacer_verify_gate`, `wallfacer_get_remediation_brief`, `wallfacer_close_chain`, `wallfacer_verify_cve_runtime`.

---

## 3. Live Range Verification Results (`<range-host>`)

### 3.1 Tunnel & Control-Plane Health

| Channel / Component | Local Endpoint | Measured Status |
| --- | --- | --- |
| WAF entry (Nginx + ModSecurity CRS `3.3.8`) | `https://127.0.0.1:15085` | `GET /v3/api-docs` -> **HTTP 200**; `GET /druid/login.html` -> **HTTP 200**; `GET /login?id=1' OR 1=1--` -> **HTTP 403** (enforcing) |
| Direct target (`RuoYi-Vue v3.9.3`) | `http://127.0.0.1:18095` | `GET /v3/api-docs` -> **HTTP 200** |
| EDR control plane (`wazuh-manager` + indexer) | `https://127.0.0.1:55000` / `:9200` | `src-edr=connected`, live alert-window queryable |
| Graph store (`Neo4j 5.26.2`) | `bolt://127.0.0.1:7688` | `ok=true`, **1001 nodes / 1433 edges / 18 chains** |
| Five-layer sources (`wallfacer source check`) | `examples/java-lab` | `src-code`, `src-waf`, `src-edr`, `src-baseline`, `src-cloud` all `connected` |

### 3.2 MCP Tool-Chain Execution (`examples/java-lab`)

| Step | MCP Tool | Elapsed | Outcome | Key Observation |
| --- | --- | --- | --- | --- |
| 1 | `wallfacer_workspace_status` | `0.03 s` | `ok` | Manifest valid (`0` errors), 5 sources connected, 8 `required_env_keys` declared |
| 2 | `wallfacer_check_readiness(store="memory", test_auth_profiles=true)` | `0.01 s` | `ready=false` | All 8 `.env.local` keys present, but all 3 `auth_profiles` failed with `"auth login requires a base_url"` (**Gap 2**) |
| 3 | `wallfacer_check_readiness(store="neo4j", test_auth_profiles=true)` | `0.13 s` | `ready=false` | Connected to Neo4j (`ready=true`), same `auth_profiles` `base_url` failure (**Gap 2**) |
| 4 | `wallfacer_list_gaps(sync=true)` | `1.30 s` | `ok` | `total_gaps=0` across all 5 layers |
| 5 | `wallfacer_run_pipeline(verify=true, include_cves=true)` | `1.32 s` | `ok` | Returned **16** chains (`13 mitigated`, `3 exploitable` CVEs: `CVE-2023-27025`, `CVE-2023-49371`, `CVE-2024-57436`); did not see Neo4j LLM-audited IDOR chains (**Gap 4**) |
| 6 | `wallfacer_get_remediation_brief(chain_id="...CVE-2023-27025:cve")` | `1.23 s` | **`isError=true`** | `Chain '...' not found in workspace 'java-lab'` because `include_cves` is absent from the tool schema (**Gap 3**) |

### 3.3 Live Neo4j Sandbox Verification (`wallfacer verify --store neo4j --sandbox live`)

Executing `verify --store neo4j --sandbox live` against `<range-host>` verified all **18** chains in **2.86 s** (`1.08 s` live probe phase, `0` tokens): **14 mitigated** (pruned at `gate-p1-edr`) and **4 exploitable (`sandbox_confirmed`)**:

| Chain ID | Route | Live WAF + Direct + Role-Diff Evidence | Live Wazuh EDR Window |
| --- | --- | --- | --- |
| `java-lab:sink:3d1b07ff8899866f:auth_bypass:1` | `GET /test/user/{userId}` | `waf_blocked=False`, `sink_triggered=True`; `baseline=admin-console (HTTP 200)` vs `attacker=operator-console (HTTP 200)`, `bypass_confirmed=True`; credentials auto-redacted (`[REDACTED_SECRET]`) | `edr_silent_observed` (`0` alerts in 4.5 s window) |
| `java-lab:sink:3fe6ad9e309bc689:idor:1` | `GET /test/user/{userId}` | `waf_blocked=False`, `sink_triggered=True`; `bypass_confirmed=True` | `edr_silent_observed` (`0` alerts) |
| `java-lab:sink:d3e8ecb58bc8cf4f:idor:1` | `GET /system/menu/roleMenuTreeselect/{roleId}` | `waf_blocked=False`, `sink_triggered=True`; `bypass_confirmed=True` | `edr_silent_observed` (`0` alerts) |
| `java-lab:sink:f119c6975bc2e1a5:idor:1` | `GET /system/notice/{noticeId}` | `waf_blocked=False`, `sink_triggered=True`; `bypass_confirmed=True` | `edr_silent_observed` (`0` alerts) |

### 3.4 M11 Assume Breach Deduction (`deduce --store neo4j --include-crown-jewels --assume-breach host-range-ruoyi`)

Produced **2** Assume Breach chains from `host-range-ruoyi` to both declared crown jewels (`ruoyi-session-store` and `ry-vue-db`), both deterministically pruned at `gate-p1-edr` (`agent_status=online`, `policy_mode=block`, `detection_coverage=alerting`).

---

## 4. Visual Screenshot Verification

### 4.1 Live `java-lab` Verification Dashboard (`SANDBOX: LIVE`)

Captured from `wallfacer serve --workspace examples/java-lab` on run `20261214T060937Z-aa55d8` (`1001` nodes / `1433` edges / `0` unaligned, `18` chains, `4` exploitable, `78%` mitigated, `0` tokens, all 5 layers `synced`):

![Live java-lab verification in Cyber Wallfacer Web Workbench](assets/java-lab-live-verify.png)

### 4.2 Expanded `sandbox_confirmed` IDOR vs. P1 EDR-Pruned Chain

Comparing a P1 EDR-pruned `path_traversal` chain (`mitigated`, `broken@edr_evasion`) against two live `sandbox_confirmed` IDOR chains (`d3e8ecb58bc8cf4f:idor:1` and `f119c6975bc2e1a5:idor:1`), with the M11 `identity_abuse` Gate Applicability Matrix expanded:

![Expanded sandbox_confirmed IDOR chain and P1 EDR pruning](assets/java-lab-live-evidence.png)

### 4.3 M11 Assume Breach Run & Dashboard Metric Defect (`800%`)

Visual inspection of run `20261214T061052Z-7d2c48` (`deduce --assume-breach`) exposed **Gap 7**: `ATTACK CHAINS: 2` (`Exploitable: 4`) paired with `CLOSURE / MITIGATED: 800%` (`Mitigated: 16`) due to mixing per-run chain totals (`2`) with full-store counts (`16` mitigated / `4` exploitable):

![M11 Assume Breach run exposing 800% closure percentage bug](assets/java-lab-assume-breach-gap.png)

---

## 5. Discovered Workflow Gaps & Fixes (Evidence-Backed)

| ID | Area | Observed Symptom | Status | Code / Test Anchor |
| --- | --- | --- | --- | --- |
| **G1** | `agy` Integration | Opening the repo in Antigravity does not auto-discover `skills/wallfacer/SKILL.md` (expects `.agents/skills/*/SKILL.md` or `~/.gemini/config/skills/`) or MCP config (expects `~/.gemini/config/mcp_config.json`, not `.mcp.json`). | Documented | `README.md`, `docs/zh/README.md` (optional `.agents/skills/` follow-up) |
| **G2** | Onboarding Readiness | `wallfacer_check_readiness(test_auth_profiles=true)` returned `ready=false` with `"auth login requires a base_url"` for all 3 RuoYi `auth_profiles`, even though live login succeeded during `verify`. | **Fixed & Live Re-Verified** (`ready=true`, 3/3 profiles `ok=true`) | [`src/wallfacer/service/onboarding.py#L523-L547`](../src/wallfacer/service/onboarding.py#L523-L547), [`tests/test_agy_range_gap_fixes.py`](../tests/test_agy_range_gap_fixes.py) |
| **G3** | MCP CVE Closure Loop | `wallfacer_run_pipeline(include_cves=true)` emitted exploitable CVE chains, but calling `wallfacer_get_remediation_brief` on them failed with `Chain '...' not found`. | **Fixed & Live Re-Verified** (`isError=false` on `CVE-2023-27025`) | [`src/wallfacer/cli/mcp_server.py`](../src/wallfacer/cli/mcp_server.py), [`skills/wallfacer/SKILL.md#L67`](../skills/wallfacer/SKILL.md#L67), [`tests/test_agy_range_gap_fixes.py`](../tests/test_agy_range_gap_fixes.py) |
| **G4** | MCP vs. CLI Store & M11–M14 Parity | `wallfacer_check_readiness` supports `store="neo4j"`, while MCP pipeline tools originally lacked M11 `assume_breach` / `choke_points`, M12 `--resume-run`, and optional `store="neo4j"`. | **Partially Closed in M14-3 (PR #98)** (`assume_breach_node_id`, `include_crown_jewels`, `save_run`/`resume_run_id`, `wallfacer_plan_choke_points`, `wallfacer_get_coverage` delivered; `store="neo4j"` on MCP pipeline tools remains optional follow-up) | [`src/wallfacer/cli/mcp_server.py`](../src/wallfacer/cli/mcp_server.py), [`tests/test_mcp_m14.py`](../tests/test_mcp_m14.py) |
| **G5** | Live Gate Attribution | On `IDOR` / `AUTH_BYPASS` chains, `wallfacer verify --sandbox live` attached `live-target-probe:role-diff` to `gate-p3-waf`, leaving `gate-p3-auth` at `static_analysis`. | **Fixed & Live Re-Verified** (`gate-p3-auth = bypassed (sandbox_confirmed)` on 4/4 chains) | [`src/wallfacer/service/pipeline.py#L736-L756`](../src/wallfacer/service/pipeline.py#L736-L756), [`tests/test_agy_range_gap_fixes.py`](../tests/test_agy_range_gap_fixes.py) |
| **G6** | Neo4j M14-1 Backward Compatibility | Querying an existing Neo4j graph emitted ~58 KB of `GqlStatusObject` `01N52` warnings (`property 'requires_all_json' does not exist`) on stderr. | **Fixed & Live Re-Verified** (`0` bytes stderr) | [`src/wallfacer/graph/neo4j_store.py#L680-L706`](../src/wallfacer/graph/neo4j_store.py#L680-L706), [`tests/test_agy_range_gap_fixes.py`](../tests/test_agy_range_gap_fixes.py) |
| **G7** | Web Workbench Metric Calculation | When a run deduced a subset of chains (e.g. `--assume-breach` producing `2` chains) against a Neo4j store holding `20` total chains, the dashboard computed `CLOSURE / MITIGATED = 16 / 2 = 800%`. | **Fixed & Unit-Tested** (computes KPI counts strictly from the selected run's `chains`) | [`src/wallfacer/web/dashboard.py#L613-L634`](../src/wallfacer/web/dashboard.py#L613-L634), [`tests/test_agy_range_gap_fixes.py`](../tests/test_agy_range_gap_fixes.py) |
| **G8** | LLM Tool Argument Parsing | In live `--use-llm --collaborate` runs, `ThreatStrategistAgent` occasionally passed JSON-encoded strings or plain-string lists as `evidences` to `record_verified_gate_verdict`, triggering `Invalid ControlGate argument: string indices must be integers`. | **Fixed & Live Re-Verified** (`errors=[]`) | [`src/wallfacer/agentcore/graph_tools.py`](../src/wallfacer/agentcore/graph_tools.py), [`src/wallfacer/agentcore/strategist_tools.py`](../src/wallfacer/agentcore/strategist_tools.py), [`tests/test_agy_range_gap_fixes.py`](../tests/test_agy_range_gap_fixes.py) |
| **G9** | Probe-Backed Collaborative Verification | On large targets with hundreds of unprobed static chains, `seed_chains` buried probe-backed SSRF chains behind static FPs and `CollaborationBlackboard` blocked empirical confirmation of statically-blocked P3 gates (`probes_sent=0`, `unexecuted_probes=8`). | **Fixed & Live Re-Verified** (`probes_sent=2`, `waf_triggered=2`, `unexecuted_probes=0`) | [`src/wallfacer/deduction/collaboration.py`](../src/wallfacer/deduction/collaboration.py), [`src/wallfacer/deduction/collab_agents.py`](../src/wallfacer/deduction/collab_agents.py), [`src/wallfacer/deduction/blackboard.py`](../src/wallfacer/deduction/blackboard.py), [`tests/test_agy_range_gap_fixes.py`](../tests/test_agy_range_gap_fixes.py) |
| **G10** | MCP Live-LLM Collaboration Parity | `wallfacer_run_pipeline` lacked optional `target`, `use_llm`, `audit_code`, and `collaborate` parameters, preventing Coding Agents from invoking targeted live-LLM verification over MCP. | **Fixed & Unit-Tested** | [`src/wallfacer/cli/mcp_server.py`](../src/wallfacer/cli/mcp_server.py), [`tests/test_agy_range_gap_fixes.py`](../tests/test_agy_range_gap_fixes.py) |

---

## 6. Dual-Range Live-LLM E2E Validation & Playbook Ablation Study

After fixing G2–G3 and G5–G10, we ran live-LLM E2E pipelines (`--use-llm --audit-code --collaborate --verify --sandbox live`) across both Tencent Cloud range nodes (the Java `RuoYi-Vue v3.9.3` range and the Go `usememos/memos v0.18.2` range behind SafeLine CE + Wazuh) and conducted controlled ablation experiments on inner defensive playbooks (`WALLFACER_PLAYBOOKS`).

### 6.1 `ThreatStrategistAgent` Live WAF Ablation (Go `memos` SSRF `sink:2d18701804e64a3b:ssrf`)

| Arm (`WALLFACER_PLAYBOOKS`) | Wall-Clock Elapsed | `probes_sent` | `preflight_rejections` | Gate Closure Behavior | Verdict |
| --- | :---: | :---: | :---: | --- | --- |
| Baseline (`none`) | `120.1 s` | `3` | `1` | Never called `record_verified_gate_verdict` | Baseline |
| **`strategist_waf_differential`** | **`92.0 s` (-23.3%)** | **`2`** | **`0`** | Called `record_verified_gate_verdict` on both gates (`errors=[]`) | **Kept** |

### 6.2 `CodeAuditAgent` Ablation & Inner Context-Hygiene Fixes (Go `memos` & Java `RuoYi-Vue`)

| Target & Stage | Arm | Batches Completed | New Sinks | Total Adjudications | Tokens / Elapsed | Finding |
| --- | --- | :---: | :---: | :---: | :---: | --- |
| Go `memos` (R1, 64K, unscoped `existing_sinks`) | `none` / `code_audit_core` / `code_audit_go` | `1/4` (3 hit 64K) | `0` | `0` / `0` / `1` | 18k–40k / 96–130 s | Exposed structural context bloat (`85` sinks repeated every turn) and protobuf stub pollution |
| Java `RuoYi-Vue` (R1–R2, 64K) | `none` vs `code_audit_java` | `1/4` vs `1/4` | `7` vs `4` | `14` vs `8` | 62k/191.6 s vs 50.8k/174.8 s | Both hit 64K on `batch-1`; extra checklist did not beat clean baseline |
| **Go `memos` (R3, 128K + batch-scoped `existing_sinks` + test/generated-file filter)** | **`none` (after inner fixes)** | **`4/4` (`0` errors)** | **`4` (incl. `memo_relation.go` IDOR)** | **`6` (+2 FP suppressed)** | 140.4k / 165.8 s | **Structural fixes unlocked full Go audit throughput** |
| Go `memos` (R3, 128K) | `code_audit_go` | `3/4` | `2` | `4` | 154.6k / 183.0 s | Prompt checklist added steps without beating baseline (**Pruned**) |

### 6.3 Evidence-Driven Outcomes Kept in Codebase

1. **Kept**: [`strategist_waf_differential.json`](../src/wallfacer/playbooks/strategist_waf_differential.json) + [`agent_playbooks.py`](../src/wallfacer/playbooks/agent_playbooks.py) (contract-checked, on-demand loaded via `WALLFACER_PLAYBOOKS`).
2. **Kept**: Inner-agent structural improvements — default `AgentBudget.max_tokens` raised from `64_000` to **`128_000`** ([`agentcore/__init__.py`](../src/wallfacer/agentcore/__init__.py)), batch-scoped `existing_sinks` filtering (cap 15, `-62%` per-batch token overhead), and default filtering of test & generated files (`*_test.go`, `*Test.java`, `*.pb.go`, `*.pb.gw.go`, `*_gen.go`) in [`code_audit.py`](../src/wallfacer/deduction/code_audit.py).
3. **Pruned**: `code_audit_core`, `code_audit_go`, `code_audit_java`, and `code_audit_python_ts` prompt checklists were removed after ablation showed they did not outperform the clean baseline once structural bottlenecks were resolved.
4. **Outer Skill Enhanced**: [`skills/wallfacer/SKILL.md`](../skills/wallfacer/SKILL.md) updated with pipeline depth/cost selection guidance and non-destructive `probes/*.probes.json` authoring rules.

---

## 7. Blank-Client Installation & Pure-MCP E2E Validation (2026-12-22)

To validate the real external-user experience without relying on a local source checkout or `PYTHONPATH`, we ran a fresh blank-client installation and pure-MCP end-to-end test:

1. **Isolated wheel install**: built and installed `cyber-wallfacer==0.8.0` into a brand-new Python 3.12 virtual environment (`env -u PYTHONPATH wallfacer --help`).
2. **Standard `agy` onboarding**: registered the installed console script via `agy mcp add wallfacer-fresh -- <venv>/bin/wallfacer mcp --allow-root <blank-project>` and installed the packaged skill via `wallfacer skill install`.
3. **Pure-MCP `agy` loop**: ran `agy --no-server -p` against a blank FastAPI app (`app/main.py` SQLi + `sast.sarif` + `waf/rules.conf`, no `wallfacer.yaml`). All **7** MCP tool calls (`discover` -> `init` -> `check_readiness` -> `list_gaps` -> `run_pipeline` -> `get_remediation_brief` -> code patch -> `close_chain`) succeeded on the first attempt (`closed=true`, `1m28s`, zero CLI fallback).

### Blank-Client Friction Discovered & Fixed

| ID | Area | Observed Blank-Client Symptom | Fix & Verification |
| --- | --- | --- | --- |
| **B1** | Wheel Packaging | Building from a working tree containing locally generated root-owned Wazuh SSL certs failed with `Permission denied` (`include-package-data` defaulted to `true`). | Set `include-package-data = false` and `**/*.pem`/`**/*.key` exclusions in [`pyproject.toml`](../pyproject.toml); verified clean build directly from dirty tree (`818 ms`). |
| **B2** | Packaged Skill Distribution | `SKILL.md` was not bundled inside the wheel, leaving `pip install` users without the agent playbook. | Bundled `SKILL.md` in `wallfacer.playbooks` (byte-parity tested in [`tests/test_skill_contract.py`](../tests/test_skill_contract.py)) and added `wallfacer skill show\|install` CLI. |
| **B3** | Cold-Start `repo_paths` Discovery | Workspaces with `app/main.py` + `sast.sarif` left `repo_paths: []`, causing route extraction to be skipped and `entry.route` to fall back to the Semgrep rule ID. | Extended `_detect_repo_paths` in [`src/wallfacer/workspace/discovery.py`](../src/wallfacer/workspace/discovery.py) to detect Java markers, common source subdirs (`app/`, `cmd/`, `pkg/`, `api/`, `backend/`, `server/`), and workspace source files; verified `/api/orders/search` extraction in [`tests/test_blank_client_onboarding.py`](../tests/test_blank_client_onboarding.py). |
| **B4** | Docs & Control Feedback | `README.md` still documented 11 MCP tools + manual `PYTHONPATH` JSON editing, and `local_rule` closure returned `control_passed=null` without explanation. | Updated [`README.md`](../README.md), [`docs/zh/README.md`](zh/README.md), and [`skills/wallfacer/SKILL.md`](../skills/wallfacer/SKILL.md) to 19 tools + `agy mcp add` + `wallfacer skill install`; added `control_note` in `wallfacer_close_chain` when `control_passed is None`. |
