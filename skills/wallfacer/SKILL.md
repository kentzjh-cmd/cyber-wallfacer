---
name: wallfacer
description: Blue-team white-box security verification, Kill Chain reverse deduction, and proof-of-closure using Cyber Wallfacer CLI and stdio MCP server.
---

# Cyber Wallfacer (面壁者) — Blue-Team Agent Playbook

Use this skill when auditing a repository/project workspace for reachable vulnerabilities, verifying whether WAF/EDR/auth controls actually block exploitation inside an isolated sandbox, and closing exploitable attack chains with minimal-cost remediation + proof-of-closure.

## Non-Negotiable Safety Guardrails

1. **Never attack production directly.** All collectors are read-only; active probes run strictly inside isolated sandboxes (`local_rule`, `twin`, or loopback/RFC1918 `live` lab targets).
2. **Evidence-backed verdicts only.** Never mark a gate `BLOCKED`/`BYPASSED` or a chain `CLOSED` without verifiable `Evidence` and deterministic sandbox proof.
3. **Zero plaintext secrets.** Never place API keys, Bearer tokens, or passwords in `wallfacer.yaml`. Store them in `.env.local` and reference environment variable names via `secret_env_keys` or `verification.options.auth_headers_env`.

## Recommended Blue-Team Workflow

### 1. Discover & Validate Workspace (Dry-Run First)

```bash
wallfacer discover <target-dir> --dry-run --json
# If the discovered sources look right, persist wallfacer.yaml:
wallfacer discover <target-dir> --write
```

### 2. Inspect Visibility & Verification Gaps

```bash
wallfacer gaps --workspace <workspace-dir> --json
```

The output uses `schema_version: "wallfacer.gaps.v1"` and lists every missing security plane (`code`/`waf`/`host`/`edr`/`cloud`), manifest issue, unverified chain, missing auth credential mapping, and unclosed exploitable chain with a 1-to-1 `recommended_tool` and `recommended_command`.

### 3. Run End-to-End Deduction, Isolated Verification & Closure

```bash
# Deterministic L0/L1/L2/L3 pipeline with actionable blue-team Markdown or SARIF output:
wallfacer run --workspace <workspace-dir> --verify --close --save-run --format markdown
wallfacer run --workspace <workspace-dir> --verify --format sarif > wallfacer.sarif
```

- Use `--sandbox twin` for zero-Docker L1 contract + rule-snapshot verification.
- Use `--sandbox live --allow-synthesis` against an authorized loopback/RFC1918 staging/lab target.

### 4. MCP Server Integration (Zero Dependencies)

Start the pure-stdlib stdio JSON-RPC 2.0 MCP server confined to your project root:

```bash
wallfacer mcp --allow-root /path/to/workspace
```

Exposed tools:
- `wallfacer_workspace_status` — validate `wallfacer.yaml` schema/secret hygiene & source health.
- `wallfacer_discover_workspace` — read-only dry-run source discovery.
- `wallfacer_list_gaps` — emit `wallfacer.gaps.v1` action queue.
- `wallfacer_run_pipeline` — sync, align, deduce, and optionally verify chains.
- `wallfacer_verify_gate` — verify a specific chain/gate in sandbox (`enforce_verdict_evidence` enforced).
- `wallfacer_close_chain` — rank minimal-cost remediations and verify proof-of-closure (refuses evidence-less `CLOSED` transitions).
