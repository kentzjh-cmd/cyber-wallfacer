---
name: choke_point_and_vex
stage: closure
tier: contextual
languages: ["*"]
triggers: ["has_cves", "has_active_chains"]
description: Minimal-cost Choke Point prioritization, bidirectional closure proof, and source-verified OpenVEX triage.
---
- Prioritize remediation Choke Points that sever the largest share of active attack chains with the smallest operational blast radius (e.g., closing an origin bypass or fixing a shared ACL helper before patching individual leaf routes).
- Require bidirectional verification before marking any chain closed: confirm both that the vulnerable path is blocked/fixed AND that benign control traffic continues to succeed without regression.
- For supply-chain CVEs, emit `not_affected` OpenVEX statements only when source reachability or runtime container preconditions (unimported package, inactive code path, or enforced OS/container restriction) are explicitly verified.

<!-- wallfacer-contract: {
  "name": "choke_point_and_vex",
  "covers_vuln_types": ["SQLi", "CMD_INJECTION", "CODE_EXEC", "SSRF", "PATH_TRAVERSAL", "IDOR", "AUTH_BYPASS"],
  "touches_gates": ["perimeter_exposure", "waf_bypass", "privilege_escalation", "objective_impact"],
  "verification_ceiling": "live",
  "mcp_tools": ["wallfacer_plan_choke_points", "wallfacer_closure"],
  "non_destructive_only": true
} -->
