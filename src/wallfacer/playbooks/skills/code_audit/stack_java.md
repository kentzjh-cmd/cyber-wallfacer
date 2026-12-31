---
name: stack_java
stage: code_audit
tier: contextual
languages: ["java"]
triggers: []
description: Java/Kotlin defensive source audit for shared base resources, filters, parameter bindings, and high-risk sinks.
---
- Trace shared base resource classes, servlet/security filters, and interceptors inherited or invoked across controllers before auditing leaf endpoints.
- Verify JAX-RS and Spring parameter bindings (`@QueryParam`, `@PathParam`, `@RequestParam`) to confirm caller-supplied identifiers are validated against caller ownership and expected entity types before DAO or ACL lookups.
- Inspect native/JPQL/HQL query construction, outbound HTTP/JNDI fetchers, `ProcessBuilder` invocations, and deserialization entrypoints with exact source-line anchors; refute static alerts where inputs are constant or safely parameterized.

<!-- wallfacer-contract: {
  "name": "stack_java",
  "covers_vuln_types": ["SQLi", "SSRF", "CMD_INJECTION", "DESERIALIZATION", "IDOR", "AUTH_BYPASS"],
  "touches_gates": ["initial_access", "privilege_escalation", "objective_impact"],
  "verification_ceiling": "static",
  "mcp_tools": ["wallfacer_verify_anchor", "wallfacer_graph_write"],
  "non_destructive_only": true
} -->
