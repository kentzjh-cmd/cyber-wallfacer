---
name: waf_differential
stage: stage3_verify
tier: contextual
languages: ["*"]
triggers: ["has_waf"]
description: Bounded WAF rule-vs-framework differential verification and fast block confirmation in isolated sandboxes.
---
- Pre-dispatch discipline: inspect `verification_context.entry` (external path, allowed methods, parameter hints) and prioritize probe-backed chains on supported sandbox stages; skip obvious static false positives.
- On blocked observations (`HTTP 403` or matched rule IDs), inspect active WAF rules alongside backend source code to determine whether a genuine request-parsing discrepancy exists (path normalization, query vs. body placement, or encoding scope).
- Bounded verification: only when a concrete, framework-consistent discrepancy exists and rounds remain, run at most one refined non-destructive check. Otherwise immediately record a confirmed `blocked` verdict with the observed receipt evidence to prune unreachable chains.

<!-- wallfacer-contract: {
  "name": "waf_differential",
  "covers_vuln_types": ["SQLi", "CMD_INJECTION", "CODE_EXEC", "SSRF", "PATH_TRAVERSAL", "XSS", "SSTI", "IDOR", "AUTH_BYPASS"],
  "touches_gates": ["waf_bypass", "initial_access"],
  "verification_ceiling": "live",
  "mcp_tools": ["wallfacer_run_pipeline", "wallfacer_sandbox_probe"],
  "non_destructive_only": true
} -->
