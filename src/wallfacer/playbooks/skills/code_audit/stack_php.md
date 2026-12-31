---
name: stack_php
stage: code_audit
tier: contextual
languages: ["php"]
triggers: []
description: PHP defensive source audit for entry-script auth guards, comparison semantics, and legacy SQL/file/exec sinks.
---
- Verify direct-access entry scripts and action dispatchers enforce session authentication and permission checks consistently, without relying solely on UI navigation guards.
- Check authorization comparisons for loose typing pitfalls (`==` vs. `===`) and missing object-level ownership checks on CRUD or export actions.
- Inspect raw SQL queries, file include/path operations, `exec`/`shell_exec` wrappers, and `unserialize` calls with exact read-line anchors; refute findings protected by strict allowlists or prepared statements.

<!-- wallfacer-contract: {
  "name": "stack_php",
  "covers_vuln_types": ["SQLi", "CMD_INJECTION", "PATH_TRAVERSAL", "DESERIALIZATION", "IDOR", "AUTH_BYPASS"],
  "touches_gates": ["initial_access", "privilege_escalation", "objective_impact"],
  "verification_ceiling": "static",
  "mcp_tools": ["wallfacer_verify_anchor", "wallfacer_graph_write"],
  "non_destructive_only": true
} -->
