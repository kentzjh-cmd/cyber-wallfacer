---
name: bola_acl_symmetry
stage: code_audit
tier: contextual
languages: ["*"]
triggers: ["multi_role_auth", "high_fanin_base_class"]
description: Audit shared ACL helpers for identifier domain conflation and secondary read-channel authorization symmetry.
---
- Inspect high fan-in authorization helpers and base classes for identifier domain conflation—for example, accepting a caller-supplied share, invite, or token parameter into the same principal/ACL list without verifying its record type and scope.
- Check authorization symmetry across all read channels for the same protected resource: primary detail/list endpoints AND derived channels (search suggestions, autocomplete indexes, counts, facets, exports, and error metadata).
- Evidence discipline: if a check depends on runtime configuration or external policy outside the repository, record it as requiring Stage 3 verification rather than asserting a confirmed flaw; downgrade gaps already blocked by an active upstream guard as hardening notes.

<!-- wallfacer-contract: {
  "name": "bola_acl_symmetry",
  "covers_vuln_types": ["IDOR", "AUTH_BYPASS"],
  "touches_gates": ["privilege_escalation", "objective_impact"],
  "verification_ceiling": "static",
  "mcp_tools": ["wallfacer_verify_anchor", "wallfacer_graph_write"],
  "non_destructive_only": true
} -->
