---
name: wallfacer
description: Blue-team white-box security onboarding, Kill Chain reverse deduction, isolated verification, and proof-of-closure using Cyber Wallfacer CLI and stdio MCP server.
---

# Cyber Wallfacer (面壁者) — Blue-Team Agent Playbook

Use this skill when onboarding a project repository into Cyber Wallfacer, auditing reachable vulnerabilities with full blue-team context, verifying whether WAF/EDR/auth controls actually block exploitation inside an isolated sandbox, and closing exploitable attack chains with minimal-cost remediation + proof-of-closure.

## Non-Negotiable Safety Guardrails

1. **Never attack production directly.** All collectors are read-only; active probes run strictly inside isolated sandboxes (`local_rule`, `twin`, or authorized staging/lab `live` targets).
2. **Evidence-backed verdicts only.** Never mark a gate `BLOCKED`/`BYPASSED` or a chain `CLOSED` without verifiable `Evidence` and deterministic sandbox proof.
3. **Never ask for plaintext secrets in chat.** Never ask the user to paste passwords, API tokens, or cookies into the conversation, and never write plaintext secrets into `wallfacer.yaml`. Only write `UPPER_SNAKE_CASE` env var names (`secret_env_keys`, `auth_headers_env`, or `${ENV_VAR}` placeholders in `auth_profiles`), generate `.env.local.example`, and instruct the user to fill `.env.local` (`chmod 600`) locally.

---

## Guided Onboarding Flow (Cold Start via MCP)

Start the zero-dependency stdio JSON-RPC 2.0 MCP server confined to your workspace root:

```bash
wallfacer mcp --allow-root /path/to/workspace
```

When onboarding a new project, walk the user through these 6 steps in order:

### Step 1 — Knowledge Graph Backend (Zero-Config Default)
- **Default (`store="memory"`)**: Cyber Wallfacer runs an in-memory `SecurityGraph` with zero external services. Start here for fast cold-start audits without requiring Docker or Neo4j.
- **Optional (`store="neo4j"`)**: Only recommend Neo4j if the user wants persistent multi-run graph storage or Cypher visualization (`docker compose up -d neo4j`, then pass `store="neo4j"` to `wallfacer_check_readiness`).

### Step 2 — Code Repository Binding (Required Layer)
- Call `wallfacer_discover_workspace(directory=...)` first (read-only dry-run) to inspect local code repos (Python/Go/TS/Java), existing SARIF files, and IaC/proxy configs.
- If the user provides a remote GitHub URL instead of a local directory, clone it into `<workspace>/repos/<repo>` using their local SSH key or `gh auth` (never ask for a PAT in chat).
- Optionally run a local SAST tool (e.g. Semgrep) to emit SARIF under `sources/code/` for richer sink coverage.

### Step 3 — Optional Defense Planes (WAF, EDR, Host, Cloud)
Only `code` is required. Ask the user concisely which optional layers exist in their target environment:

| Layer | Not deployed / Skip | Offline snapshot / local rules | Online read-only API pull |
| :--- | :--- | :--- | :--- |
| **WAF** (optional) | Add `"waf"` to `disabled_layers` | Point `location` to local Nginx/ModSecurity rules | `mode="online_readonly"`, `secret_env_keys=["SAFELINE_PASSWORD"]`, `pull=true` |
| **EDR** (optional) | Add `"edr"` to `disabled_layers` | Point `location` to local policy/alert JSON | `mode="online_readonly"`, `secret_env_keys=["WAZUH_API_PASSWORD"]`, `pull=true` |
| **Host / Cloud** (optional) | Add `"host"` / `"cloud"` to `disabled_layers` | Reuse discovered Trivy JSON / K8s / Terraform | Export read-only snapshots locally |

- Call `wallfacer_init_workspace(...)` to persist `wallfacer.yaml` + `.env.local.example`, passing any skipped layers in `disabled_layers`.
- To add/update a source or toggle a layer later, call `wallfacer_configure_source(workspace=..., action="upsert"|"remove"|"disable_layer"|"enable_layer", ...)`.
- Disabling an absent layer suppresses false `missing_layer` noise in `wallfacer_list_gaps` while keeping deduction honest (chains will still report lack of WAF/EDR defense and prioritize `code_patch`).

### Step 4 — Application Login State & Verification Target (Optional)
- Skip if running static-only analysis (`sandbox="local_rule"`).
- For isolated/staging live verification (`sandbox="live"`), ask whether target endpoints require authentication:
  - **Unauthenticated**: proceed with anonymous probes.
  - **Authenticated**: ask for login endpoint path, request format (JSON/form), credential extraction (Cookie or JSON JWT path), and role names (e.g. `user`, `admin`). Pass declarative `auth_profiles` using `${ENV_VAR}` placeholders (e.g. `"password": "${APP_USER_PASSWORD}"`) to `wallfacer_init_workspace`.

### Step 5 — Secret-Safe Credential Population & Readiness Check
Whenever `required_env_keys` is non-empty:
1. Tell the user which keys were written to `.env.local.example` and ask them to copy it to `.env.local` (`chmod 600`) and populate the values locally — **never in chat**.
2. Once the user confirms, call `wallfacer_check_readiness(workspace=..., store="memory"|"neo4j", test_auth_profiles=true)`.
3. Inspect the returned `ready`, `env_keys` (boolean presence only — values are never echoed), `sources`, `auth_profiles`, and `next_steps`. Only proceed when `ready == true`.

### Step 6 — Deduction, Verification & Automated Remediation Closure Loop
Once ready, run the standard blue-team verification and closure loop:

1. **Discover gaps & run pipeline**: Call `wallfacer_list_gaps(workspace=..., sync=true)` and `wallfacer_run_pipeline(workspace=..., verify=true, include_cves=true, save_run=true)` to identify reachable code and system/component CVE chains with bypassed gates, cross-chain Choke Points, and asset coverage. For post-compromise / internal blast-radius analysis, pass `assume_breach_node_id="<node-id>"` (or `include_crown_jewels=true`). On subsequent runs, pass `resume_run_id="<run-id>"` (or inspect via `wallfacer_get_coverage(workspace=..., run_id="<run-id>")`) to reuse unchanged refuted gates while automatically invalidating changed assets.
2. **Prioritize cross-chain Choke Points & Least-Resistance Frontier**: Call `wallfacer_get_priority_frontier(workspace=..., limit=10)` to pull the N6 least-resistance greedy frontier (with Tier 0/1/2 role classification and resistance tags) and `wallfacer_plan_choke_points(workspace=..., top_n=5)` (optionally with `assume_breach_node_id` or `include_crown_jewels=true`) to rank single-point mitigations by `frontier_risk_reduction` and `top_frontier_chains_cut`.
3. **Dynamic CVE & APT P1–P3 runtime verification (when a sandbox container is declared)**: Call `wallfacer_verify_cve_runtime(workspace=..., container="<sandbox-container>")` to run non-destructive P1 (EDR shell canary + alert window), P2 (`Uid`/`CapEff`/`NoNewPrivs`/read-only rootfs), and P3 (live installed package version) checks inside the isolated sandbox container.
4. **Fetch structured remediation context**: Call `wallfacer_get_remediation_brief(workspace=..., chain_id=..., preferred_action="code_patch")` (pass `include_cves=true` for CVE chains, or rely on `:cve:` auto-detection) to obtain exact `file:start-end`, parameter carrier, failed gates, ranked remediations (including `dependency_upgrade` / `package_upgrade` / `edr_policy_harden`), and regression contract.
5. **Apply minimal fix locally & run multi-role differential check**: Edit the target source code (or upgrade the vulnerable dependency / harden container & EDR policy) on a feature branch, run project unit tests, reload the isolated sandbox target if running a live lab, and call `wallfacer_sandbox_diff_request(workspace=..., path=..., profiles=[...])` to verify Tier 0/1/2 authorization isolation after patching. Never "fix" a route by deleting it or returning unconditional 403/500 responses.
6. **Verify Proof-of-Closure & open PR**: Call `wallfacer_close_chain(workspace=..., chain_id=..., action_type="code_patch", apply_sandbox=true)` (or `include_cves=true, action_type="dependency_upgrade", container="<sandbox-container>"` for CVE chains). Only open the remediation PR once `closed == true` (and `control_passed != false`), and paste the returned `closure_proof_markdown` verbatim into the PR description.

---

## Choosing Pipeline Depth vs. Cost

Select the lightest mode that answers the current blue-team question:

- **Fast deterministic verification (default, zero LLM tokens)**: `wallfacer_run_pipeline(workspace=..., verify=true)` — syncs all layers, aligns routes/WAF/EDR, deduces P1->P3 chains, and replays declared probes in the isolated sandbox.
- **Targeted LLM deduction (low cost, ~1–2 min)**: pass `target="<sink-id>"`, `use_llm=true`, `verify=true` to `wallfacer_run_pipeline` for `ConfigReconAgent` + deterministic sandbox verification over MCP; for full single-agent `WallbreakerAgentEngine` (`AgentHarness`) deduction, run CLI `wallfacer run --use-llm --target <sink-id>` (or drive MCP stateful/verification tools directly; legacy `collaborate=true` dual-agent blackboard is frozen/deprecated and opt-in only).
- **Full white-box semantic audit (deep, higher cost)**: add `audit_code=true` (and optionally `target_files`) when static SARIF/AST misses business-logic flaws such as IDOR/BOLA or `AUTH_BYPASS`.

## Authoring Non-Destructive Live Probes (`probes/*.probes.json`)

When `CodeAuditAgent` discovers a new `IDOR`, `AUTH_BYPASS`, `SSRF`, or `PATH_TRAVERSAL` finding that has no probe yet, author a non-destructive probe profile before claiming `sandbox_confirmed`:

1. **Always include a benign `control` request** alongside the probe so the sandbox proves the route is alive and distinguishes a real fix from a broken endpoint.
2. **Use `auth_profiles` with `${ENV_VAR}` placeholders only** (never plaintext cookies/tokens) for multi-role IDOR/BOLA checks (e.g., logging in as `user` and requesting another user's resource ID).
3. **Keep payloads strictly non-destructive** (read-only `GET`/canary URLs like `WALLFACER-INTERNAL-CANARY-OK` or benign file-existence indicators; never destructive SQL/shell commands).

---

## Agent-First Organic Fusion Workflow (N5: Orient → Inspect → Assert/Refute → Converge)

The LLM/Agent defines the discovery capability ceiling for external intrusion beachheads—especially application code flaws and **arbitrary web proxy/server configs** (Apache `httpd.conf`/`apache2.conf`, Caddy `Caddyfile`, Envoy `envoy.yaml`, Traefik, HAProxy, Nginx). Do not rely solely on built-in warmup parsers:

1. **Orient (anti-laziness)**: Call `wallfacer_get_review_queue(workspace=...)` alongside `wallfacer_list_gaps` and `wallfacer_discover_workspace` to list every unreviewed web proxy config file (discovered via path-only patterns), public entrypoint, `unconsumed_signal`, and stale layer.
2. **Inspect**: Read the flagged config and application files under the confined workspace root; query `wallfacer_layer_signals`, `wallfacer_exposure_corridors`, `wallfacer_context_query`, and `wallfacer_verify_layered_anchor` as needed.
3. **Assert / Refute (anti-hallucination)**: Persist every finding via `wallfacer_assert_finding`, every cross-layer route/control edge via `wallfacer_assert_link`, and every justified dismissal via `wallfacer_refute_item`. Every write **must** include a mechanically verifiable `LayeredAnchor` (`code_quote` / `config_quote` / `cloud_receipt` / `runtime_window`); fabricated or quote-mismatched writes are rejected before persistence.
4. **Converge**: Run `wallfacer_run_pipeline` and `wallfacer_plan_choke_points` on the fused persistent graph (`collector` warmup + `agent_anchored` findings/links) to emit ranked attack chains and advisory Choke Points. Editing a referenced file automatically reverts `confirmed`/`refuted` items back to `unreviewed` on the next queue/graph load.

---

## Real-World Onboarding & Multi-Role Auth Notes

- **Manifest hygiene (do not ask users to hand-edit YAML)**: Always run `wallfacer_discover_workspace` → `wallfacer_init_workspace`. Every source entry requires `source_id` (not `id`). Keep `secret_env_keys` on the source entry itself (never inside `verification.options`), and use `${ENV_VAR}` placeholders inside `auth_profiles`.
- **Pluggable / multiple proxy configs**: Keep **only the currently active** proxy config under `sources/waf/proxy/` (store inactive templates outside `sources/`, e.g. `proxy-profiles/`). Moving or editing a previously anchored config automatically reverts its `confirmed`/`refuted` items to `unreviewed` in `wallfacer_get_review_queue`.
- **HTTP 200 authz traps & CSRF tokens**: Enterprise 2B apps (e.g., Dolibarr, ERP/CRM systems) frequently return **HTTP 200** with a refusal banner on unauthorized pages and require a CSRF `token` field on login. Verify login state and IDOR/RBAC outcomes using **body markers** (positive canary + denied phrases), never HTTP status codes alone.
- **Multi-root workspaces**: Register nested repo/config sub-roots **inside** the workspace root in `wallfacer.yaml` so `wallfacer_get_review_queue` and `invalidate_stale_reviews` validate anchors against the full confined root set without false reversion; paths outside the workspace root are rejected by workspace confinement.

---

## Exposed MCP Tools Reference

- `wallfacer_discover_workspace` — read-only dry-run source discovery.
- `wallfacer_init_workspace` — persist `wallfacer.yaml` + `.env.local.example` with optional `disabled_layers` and `auth_profiles` (rejects plaintext secrets).
- `wallfacer_configure_source` — add/update/remove a data source, pull online read-only snapshots, or disable/enable optional layers (`waf`/`edr`/`host`/`cloud`).
- `wallfacer_check_readiness` — check graph backend (`memory`/`neo4j`), `.env.local` key presence (no secret echo), source health, and optional `auth_profiles` login test.
- `wallfacer_workspace_status` — validate `wallfacer.yaml` schema/secret hygiene, `disabled_layers`, `required_env_keys`, and source statuses.
- `wallfacer_list_gaps` — emit `wallfacer.gaps.v1` action queue (respecting `disabled_layers`).
- `wallfacer_run_pipeline` — sync, align, deduce (including `assume_breach_node_id` and `include_crown_jewels`), rank Choke Points, resume incrementally via `resume_run_id` / `save_run`, and optionally verify chains.
- `wallfacer_plan_choke_points` — compute global cross-chain Top-N Choke Point convergence recommendations (weighted by least-resistance `frontier_risk_reduction` and `top_frontier_chains_cut`) and asset coverage (supports `assume_breach_node_id` and `include_crown_jewels`).
- `wallfacer_get_priority_frontier` — pull the dynamically ranked N6 least-resistance greedy frontier (`Impact * Evidence / Resistance`) with Tier 0/1/2 auth-profile classification, resistance tags, dead-end pruning, and foothold-unlock counts.
- `wallfacer_get_coverage` — return workspace asset coverage summary (`covered_assets` / `total_assets` / `coverage_ratio`, per-layer counts) and optional `run_id` incremental resume diff.
- `wallfacer_layer_signals` — enumerate and rank all-layer `RiskSignal`s (exposure/identity/baseline/CVE/EDR/WAF/auth/code-sink) by reachability to a high-value target plus impact level, applying per-layer caps as a volume safeguard.
- `wallfacer_exposure_corridors` — return potential exposure corridors (reverse paths from entries to terminal/high-value targets) without claiming exploitability; `confluent_only` keeps corridors carrying an exposure/defect primitive.
- `wallfacer_unconsumed_signals` — report the `unconsumed_signals` summary (total/consumed/unconsumed counts, per-layer totals and caps, capped-out signal IDs).
- `wallfacer_context_query` — answer a per-layer context query in one view: configured layer sources, per-layer signal totals/caps, `unconsumed_signals`, and coverage.
- `wallfacer_get_review_queue` — return the prioritized anti-laziness review queue (`wallfacer.review_queue.v1`) of unreviewed web proxy configs (path-only enumeration), public entrypoints, `unconsumed_signals`, and stale layers, re-checking file fingerprints on load.
- `wallfacer_assert_finding` — persist an `agent_anchored` node (`review_status='confirmed'`) into the workspace graph snapshot; mechanically runs `verify_layered_anchor()` before admission.
- `wallfacer_assert_link` — persist an `agent_anchored` directed edge (`origin='agent_anchored'`, `review_status='confirmed'`) into the workspace graph snapshot; mechanically runs `verify_layered_anchor()` before admission.
- `wallfacer_refute_item` — refute an existing node or edge (`review_status='refuted'`) with a verified `LayeredAnchor` and rationale; automatically reverts to `unreviewed` if the referenced file changes.
- `wallfacer_verify_layered_anchor` — mechanically verify layer-typed evidence anchors: `code_quote`/`config_quote` (file + line range + verbatim quote + content fingerprint), `cloud_receipt` (read-only call + digest), `runtime_window` (ordered ISO-8601 timestamps); returns `wallfacer.layered_anchor.v1`.
- `wallfacer_verify_gate` — verify a specific chain/gate in sandbox (`enforce_verdict_evidence` enforced).
- `wallfacer_verify_cve_runtime` — run non-destructive P1 (EDR shell canary), P2 (UID/CapEff/read-only rootfs), and P3 (live package version) dynamic verification against a declared sandbox container.
- `wallfacer_get_remediation_brief` — emit a redacted `wallfacer.remediation_brief.v1` package.
- `wallfacer_close_chain` — verify proof-of-closure in an isolated sandbox and emit PR-ready `closure_proof_markdown`.
- `wallfacer_sandbox_request` — execute a guarded stateful HTTP request inside an isolated sandbox session with content-addressed receipts.
- `wallfacer_sandbox_diff_request` — execute the same HTTP request across multiple Tier 0/1/2 `auth_profiles` (`anonymous`, `low_priv`, `privileged`) in one call and return status/body/length divergence and receipt IDs.
- `wallfacer_sandbox_session_reset` — clear cached cookies/headers for an isolated stateful sandbox session.
- `wallfacer_record_stateful_finding` — persist a receipt-backed multi-step stateful vulnerability finding into the workspace graph.
- `wallfacer_anchor_runtime_observation` — anchor a runtime observation to exact source coordinates (`file:start-end`) in the workspace.
- `wallfacer_refute_runtime_observation` — record deterministic refutation evidence for a runtime observation.
- `wallfacer_replay_stateful_closure` — replay a recorded stateful exploit + benign control sequence to prove closure.
- `wallfacer_submit_sandbox_probe` — submit an async sandbox probe for a chain/gate via `AsyncProbeDispatcher`; returns a `job_id` (sandbox_confirmed verdicts stay gated until the probe completes).
- `wallfacer_poll_sandbox_probes` — poll completed sandbox probe observations (optionally persisting them to the workspace graph).
- `wallfacer_cancel_chain_probes` — cancel outstanding probes for a mitigated chain.

## Equivalent CLI Quick Reference

```bash
wallfacer doctor --workspace <workspace-dir> --json
wallfacer discover <target-dir> --dry-run --json
wallfacer skill install --target agy
wallfacer gaps --workspace <workspace-dir> --json
wallfacer source check --workspace <workspace-dir>
wallfacer source catalog
wallfacer run --workspace <workspace-dir> --sandbox twin --verify --save-run --format markdown
wallfacer run --workspace <workspace-dir> --verify --close --save-run --format markdown
wallfacer run --workspace <workspace-dir> --verify --format sarif > wallfacer.sarif
wallfacer lab status --workspace <workspace-dir>
wallfacer serve --workspace <workspace-dir> --port 8765
```

<!-- wallfacer-contract: {
  "name": "wallfacer_blue_team_skill",
  "covers_vuln_types": [
    "SQLi",
    "CMD_INJECTION",
    "CODE_EXEC",
    "SSRF",
    "PATH_TRAVERSAL",
    "XSS",
    "SSTI",
    "XXE",
    "DESERIALIZATION",
    "OPEN_REDIRECT",
    "IDOR",
    "AUTH_BYPASS"
  ],
  "touches_gates": [
    "objective_impact",
    "lateral_movement",
    "edr_evasion",
    "persistence",
    "privilege_escalation",
    "initial_access",
    "waf_bypass",
    "perimeter_exposure"
  ],
  "verification_ceiling": "live",
  "mcp_tools": [
    "wallfacer_workspace_status",
    "wallfacer_discover_workspace",
    "wallfacer_init_workspace",
    "wallfacer_configure_source",
    "wallfacer_check_readiness",
    "wallfacer_list_gaps",
    "wallfacer_run_pipeline",
    "wallfacer_plan_choke_points",
    "wallfacer_get_priority_frontier",
    "wallfacer_get_coverage",
    "wallfacer_verify_gate",
    "wallfacer_verify_cve_runtime",
    "wallfacer_get_remediation_brief",
    "wallfacer_close_chain",
    "wallfacer_sandbox_request",
    "wallfacer_sandbox_diff_request",
    "wallfacer_sandbox_session_reset",
    "wallfacer_record_stateful_finding",
    "wallfacer_anchor_runtime_observation",
    "wallfacer_refute_runtime_observation",
    "wallfacer_replay_stateful_closure",
    "wallfacer_layer_signals",
    "wallfacer_exposure_corridors",
    "wallfacer_unconsumed_signals",
    "wallfacer_context_query",
    "wallfacer_verify_layered_anchor",
    "wallfacer_get_review_queue",
    "wallfacer_assert_finding",
    "wallfacer_assert_link",
    "wallfacer_refute_item",
    "wallfacer_submit_sandbox_probe",
    "wallfacer_poll_sandbox_probes",
    "wallfacer_cancel_chain_probes"
  ],
  "non_destructive_only": true
} -->
