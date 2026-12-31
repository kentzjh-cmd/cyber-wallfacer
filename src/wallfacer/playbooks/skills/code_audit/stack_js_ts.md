---
name: stack_js_ts
stage: code_audit
tier: contextual
languages: ["javascript", "typescript"]
triggers: []
description: Node.js/TypeScript defensive source audit for router middleware ordering, object binding, and server-side sinks.
---
- Compare router-level versus handler-level middleware registration to catch routes mounted before authentication or authorization checks.
- Review request-body merging and ORM update helpers for unvalidated property assignment or missing tenant/owner scoping.
- Verify SQL/NoSQL query builders, path resolution, template engines, outbound HTTP clients, and child-process calls against concrete request parameters; downgrade defense-in-depth gaps already blocked upstream.

<!-- wallfacer-contract: {
  "name": "stack_js_ts",
  "covers_vuln_types": ["SQLi", "SSRF", "CMD_INJECTION", "PATH_TRAVERSAL", "XSS", "IDOR", "AUTH_BYPASS"],
  "touches_gates": ["initial_access", "privilege_escalation", "objective_impact"],
  "verification_ceiling": "static",
  "mcp_tools": ["wallfacer_verify_anchor", "wallfacer_graph_write"],
  "non_destructive_only": true
} -->
