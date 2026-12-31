# Multi-Role Differential BOLA/IDOR & Canary Verification Playbook

This reference supplements `skills/wallfacer/SKILL.md` with step-by-step blue-team verification discipline for authorization boundaries inside authorized, isolated sandboxes.

## 1. Three-Tier Role Oracle

Always compare authorization outcomes across ordered privilege tiers rather than relying on a single session:

- **Tier 0 (`anonymous`)**: unauthenticated baseline caller.
- **Tier 1 (`low_priv`)**: self-registered or least-privilege authenticated account (primary horizontal/vertical foothold check).
- **Tier 2 (`privileged` oracle)**: high-privilege reference account used strictly to discover expected object identifiers and response shapes.

Treat any endpoint that returns privileged-tier resource tokens or private state to a lower tier as a candidate authorization boundary gap requiring receipt-backed verification.

## 2. Full-Response & Secondary-Field Inspection

HTTP status codes and primary list counts hide partial data leaks. For every protected list, search, detail, count, or export route:

1. Compare the **full response body and headers** between the privileged oracle and lower-privilege callers.
2. Check **derived/secondary channels** built from shared indexes, caches, or aggregations: autocomplete suggestions, facets, totals, tag clouds, recent-activity feeds, and error metadata.
3. Confirm that identical caller-ACL predicates are applied to both primary object reads and every sibling/secondary response field.

## 3. Identifier Domain Conflation Checks

Shared base classes and high fan-in ACL helpers sometimes accept multiple identifier types through one parameter:

- Verify whether auxiliary query, header, or path parameters (such as share IDs, invite codes, or delegation tokens) are validated for **record type and ownership scope**.
- On denied object-read routes, confirm that substituting another account's principal identifier into an auxiliary token parameter does not satisfy the ACL guard.
- When behavior depends on runtime policy or external configuration outside the repository, record it as needing Stage 3 verification instead of asserting a static flaw.

## 4. Benign Control Pairing & Receipt Anchoring

Every differential check executed via `wallfacer_sandbox_http(action="diff")` or `wallfacer_sandbox_http(action="request")` must:

1. Remain **read-only and non-destructive** inside an authorized isolated sandbox.
2. Pair the authorization check with a **benign control request** confirming the service and session remain healthy (for example, the privileged oracle still accesses its own resource with HTTP 200).
3. Persist confirmed findings via `wallfacer_graph_write(action="record_stateful_finding")` using real `HttpReceipt` IDs and exact `verbatim_quotes` from the recorded responses.
4. Keep unconfirmed hypotheses out of `CLOSED` or `verified` states; mark upstream-blocked defense-in-depth gaps as hardening notes.
