---
name: stack_python
stage: code_audit
tier: contextual
languages: ["python"]
triggers: []
description: Python defensive source audit for view decorators, ORM access predicates, and unsafe execution or parsing sinks.
---
- Audit view decorators, ASGI/WSGI middleware ordering, and dependency overrides for unprotected routes or early-return authentication bypasses.
- Inspect ORM queries and serializer/model bindings for missing caller-ownership filters or unguarded writable fields.
- Verify raw SQL formatting, template rendering, `subprocess` calls, file path joins, outbound HTTP helpers, and `pickle`/`yaml` loaders against actual user-controlled inputs before confirming or refuting findings.

<!-- wallfacer-contract: {
  "name": "stack_python",
  "covers_vuln_types": ["SQLi", "SSRF", "CMD_INJECTION", "PATH_TRAVERSAL", "SSTI", "DESERIALIZATION", "IDOR", "AUTH_BYPASS"],
  "touches_gates": ["initial_access", "privilege_escalation", "objective_impact"],
  "verification_ceiling": "static",
  "mcp_tools": ["wallfacer_verify_anchor", "wallfacer_graph_write"],
  "non_destructive_only": true
} -->
