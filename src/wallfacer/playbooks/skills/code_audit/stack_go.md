---
name: stack_go
stage: code_audit
tier: contextual
languages: ["go"]
triggers: []
description: Go defensive source audit for HTTP middleware chains, context auth claims, and database/filesystem/network sinks.
---
- Trace HTTP middleware chains for missing `return` statements after writing error responses, and verify authenticated principal claims are propagated consistently via `context.Context`.
- Check handlers reading path/query parameters to confirm resource ownership and role checks are enforced uniformly across sibling endpoints.
- Audit `database/sql` string concatenation, `filepath.Join` / archive extraction against root confinement, `os/exec` argument construction, and outbound `http.Client` URL validation.

<!-- wallfacer-contract: {
  "name": "stack_go",
  "covers_vuln_types": ["SQLi", "SSRF", "CMD_INJECTION", "PATH_TRAVERSAL", "IDOR", "AUTH_BYPASS"],
  "touches_gates": ["initial_access", "privilege_escalation", "objective_impact"],
  "verification_ceiling": "static",
  "mcp_tools": ["wallfacer_verify_anchor", "wallfacer_graph_write"],
  "non_destructive_only": true
} -->
