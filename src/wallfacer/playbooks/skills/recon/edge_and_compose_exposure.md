---
name: edge_and_compose_exposure
stage: recon
tier: contextual
languages: ["*"]
triggers: ["has_compose", "has_waf"]
description: Audit container topology, reverse-proxy routing, and bootstrap configuration for perimeter-to-origin exposure gaps.
---
- Compare reverse-proxy / WAF upstream definitions against container port bindings to identify origin services exposed directly on host interfaces (`0.0.0.0`) outside edge enforcement.
- Check compose files, startup scripts, and environment templates for hardcoded bootstrap credentials, permissive default roles, or disabled security filters.
- Distinguish active runtime configurations from unused sample manifests before raising a finding; mark unconfirmed runtime bindings as needing verification rather than assuming exposure.

<!-- wallfacer-contract: {
  "name": "edge_and_compose_exposure",
  "covers_vuln_types": ["AUTH_BYPASS"],
  "touches_gates": ["perimeter_exposure", "waf_bypass", "initial_access"],
  "verification_ceiling": "live",
  "mcp_tools": ["wallfacer_verify_anchor", "wallfacer_graph_write"],
  "non_destructive_only": true
} -->
