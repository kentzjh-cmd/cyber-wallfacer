---
name: differential_bola
stage: stage3_verify
tier: contextual
languages: ["*"]
triggers: ["multi_role_auth"]
description: Low-noise cross-role differential authorization checks using benign markers and full-response inspection.
---
- Use non-destructive, read-only differential comparisons across authorized sandbox auth profiles (high-privilege oracle vs. low-privilege/unauthenticated callers) and pair every check with a benign control request.
- Inspect the entire response body and headers—not just HTTP status codes or primary list totals—to verify that auxiliary fields (suggestions, facets, counts, metadata) do not expose private resource tokens to unauthorized callers.
- On denied object-read routes, verify that auxiliary query parameters (such as share or delegation identifiers) cannot be satisfied by substituting another account's principal identifier; anchor confirmed findings with verbatim response receipts.

<!-- wallfacer-contract: {
  "name": "differential_bola",
  "covers_vuln_types": ["IDOR", "AUTH_BYPASS"],
  "touches_gates": ["privilege_escalation", "objective_impact"],
  "verification_ceiling": "live",
  "mcp_tools": ["wallfacer_sandbox_http", "wallfacer_graph_write"],
  "non_destructive_only": true
} -->
