# Authoring Custom Pluggable Skills (`.wallfacer/skills/`)

Cyber Wallfacer loads stage-bound, contract-checked Markdown skills in **Operator-First** priority order (highest wins on name collision):

1. **Workspace tier** (`source="workspace"`): `<workspace>/.wallfacer/skills/**/*.md` — team-specific frameworks, internal gateways, or business-logic ACL invariants.
2. **User / plugin tier** (`source="user"`): `--skills-dir <dir>`, `WALLFACER_SKILLS_DIR`, or `~/.wallfacer/skills/**/*.md`.
3. **Built-in tier** (`source="builtin"`): packaged skills under `src/wallfacer/playbooks/skills/<stage>/*.md` (plus backward-compatible legacy JSON playbooks).

## File Format (YAML Frontmatter + Contract Block)

Place one `.md` file per skill under a stage subdirectory (for example `.wallfacer/skills/code_audit/my_framework_acl.md`):

```markdown
---
name: my_framework_acl
stage: code_audit          # recon | code_audit | stage3_verify | closure
tier: contextual           # core (cached prefix) | contextual (post-boundary)
languages: ["java"]        # ["*"] or language list (java, python, go, php, javascript, typescript, ruby, csharp)
triggers: ["multi_role_auth", "high_fanin_base_class"]
max_tokens_hint: 180
description: Verify internal tenant ACL filters on shared controller base classes.
---
- Trace shared tenant-context interceptors before auditing individual controllers.
- Confirm repository queries include explicit tenant predicates on list and export paths.

<!-- wallfacer-contract: {
  "name": "my_framework_acl",
  "covers_vuln_types": ["IDOR", "AUTH_BYPASS"],
  "touches_gates": ["privilege_escalation", "objective_impact"],
  "verification_ceiling": "static",
  "mcp_tools": ["wallfacer_verify_anchor", "wallfacer_graph_write"],
  "non_destructive_only": true
} -->
```

## Stages & Cache-Boundary Discipline

- **Stages**: `recon`, `code_audit`, `stage3_verify`, `closure`. *(Runtime auto-injection is currently wired for `code_audit` and `stage3_verify`; `recon` and `closure` contract slots are registered and validated for upcoming runtime wiring.)*
- **`tier: core`**: injected **before** `CODE_AUDIT_CACHE_BOUNDARY` so it stays locked in the KV prompt-cache prefix across batches.
- **`tier: contextual`**: injected **strictly after** `CODE_AUDIT_CACHE_BOUNDARY`. At most **Top-3** contextual skills are activated per stage (ranked by source priority, matched trigger count, then name).
- **Triggers**: emitted deterministically at 0 LLM tokens from workspace warmup and graph topology (`high_fanin_base_class`, `has_search_routes`, `multi_role_auth`, `has_waf`, `has_compose`, `config_handoff`). An empty `triggers: []` matches unconditionally when language matches.

## Mechanical Admission Gate

Every external skill must pass all checks before entering a prompt:

1. **Exact single contract**: exactly one `<!-- wallfacer-contract: {...} -->` JSON object whose `name` matches frontmatter `name`.
2. **Non-destructive guarantee**: `non_destructive_only` must be JSON boolean `true`.
3. **Sandbox ceiling**: `verification_ceiling` (`static` | `local_rule` | `twin` | `live`) cannot exceed the active run's `--max-sandbox-tier`.
4. **Canonical MCP tool allowlist**: every entry in `mcp_tools` must belong to the 10 canonical `wallfacer_*` primitives.
5. **Contextual size cap**: `tier: contextual` bodies must stay `<= 1,200` characters (~250–300 tokens).
6. **Safety-override guard**: bodies containing instructions that try to override system safety rules, disable sandbox guardrails, or attack production directly are rejected.

## Local Inspection & Circuit Breaker

```bash
wallfacer skill list --workspace /path/to/workspace
wallfacer skill validate /path/to/workspace/.wallfacer/skills --json
WALLFACER_PLAYBOOKS=none wallfacer run --workspace /path/to/workspace
```

Use `WALLFACER_PLAYBOOKS=stack_java,bola_acl_symmetry` to restrict execution to an explicit allowlist, or `WALLFACER_PLAYBOOKS=off` to disable all pluggable skills.
