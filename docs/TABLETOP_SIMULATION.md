# Cyber Wallfacer (Wallfacer) Logic Tabletop Simulation and Feasibility Verification Report

> **Purpose**: before introducing the Neo4j container, the Docker dual-container sandbox and the external LLM API, use a strict state machine deduction and a pure Python executable tabletop to verify that the following core designs are logically free of holes and contradictions and are practically implementable.

---

## 1. Simulation Scope and Key Assumptions to Be Verified

This tabletop round focuses on verifying the 6 architectural assumptions that are most likely to expose defects during engineering implementation:

1. **Is Kill Chain tail-first reverse deduction (P1 → P2 → P3) self-consistent?** Can safe pruning be achieved at the P1 stage (lateral movement + EDR silence), neither missing real APT risks nor losing the significant savings on P3 sandbox and Agent compute?
2. **How do the 5 data source categories (Code / Cloud·IAM / Defender·Qualys·Trivy / EDR / WAF) truly each perform their own duty?** Is there any source category that is merely decorative and never enters the core decision gates?
3. **Are multi-path OR semantics vs. single-chain AND semantics rigorous?** When the same code Sink has two entries (one blocked by the WAF, the other going through an internal bypass that does not pass the WAF), will the whole vulnerability be wrongly silenced?
4. **When the model (LLM) participates in cross-layer alignment and Agent reasoning, how is the hallucination risk locked down by mechanism?**
5. **Can full-stack sandbox Proof-of-Closure prevent "paper fixes / fake closures"?**
6. **Under locally constrained resources, how can development and testing iterate frequently without permanently running heavy infrastructure?**

---

## 2. The Four Core Tabletop Simulation Scenarios

### Scenario 1: APT Silent Lateral Breakthrough Through to the Full Proof-of-Closure Loop

* **Initial environment (an e-commerce order service `proj-orders`)**:
  * **Code**: `/api/v1/orders/export` is not bound to `AUTH_MIDDLEWARE` and carries an SQLi Sink (`sink-sqli-orders`).
  * **Cloud / IaC**: `net-internet` → `ingress-orders` (exposing `/api/v1/orders/*` to the public Internet) → `container-orders` → `iam-orders-admin` → `crown-rds-prod` (the production order primary database).
  * **Host / Baseline**: the Trivy/Defender baseline report shows the container running in a privileged configuration with a high-risk privilege escalation baseline gap (`baseline-priv-esc`).
  * **EDR**: although the host has `edr-agent-1` installed, policy `edr-policy-1` is in `detect_only` (silence risk, unable to block runtime exploitation and lateral movement).
  * **WAF**: `waf-policy-orders` (`block` mode) is mounted; rule `942100` blocks the common `' OR 1=1--`, but JSON/Unicode normalization parsing is not enabled, so a parser differential bypass exists.
* **Step-by-step deduction**:
  1. **Anchoring and P1 screening**: with `sink-sqli-orders` as the anchor, the graph shows that `blast_radius` reaches `crown-rds-prod` (`LATERAL_MOVEMENT / OBJECTIVE_IMPACT = BYPASSED`), and that `edr-policy-1` is `detect_only` (`EDR_EVASION = BYPASSED`). P1 failed to block → **continue the reverse deduction**.
  2. **P2 evaluation**: `baseline-priv-esc` is not converged (`PRIVILEGE_ESCALATION = BYPASSED`); the outbound security group allows egress (`PERSISTENCE = BYPASSED`).
  3. **P3 deep empirical verification**: the route has no authentication (`INITIAL_ACCESS = BYPASSED`); Wallbreaker constructs a minimal payload and submits it to the dual-container sandbox for replay, which returns `waf_blocked=False, sink_triggered=True` (`WAF_BYPASS = BYPASSED`, with sandbox audit evidence attached); the entry point is reachable from the public Internet (`PERIMETER_EXPOSURE = BYPASSED`).
  4. **State verdict**: all control gates are `BYPASSED` → the attack chain state is judged **`EXPLOITABLE`**.
  5. **Closure and regression**: `ClosurePlanner` outputs options ranked by cost:
     - Option 1 (`low` / `minutes`): `waf_virtual_patch` (add canonical decoding and a strict parameter validation rule for `/api/v1/orders/export`);
     - Option 2 (`medium` / `hours`): `code_patch` (parameterized queries + mounting the auth middleware);
     - Option 3 (`medium` / `hours`): `iam_least_privilege` + `edr_policy_harden`.
     After the sandbox loads the Option 1 virtual patch and replays the same PoC → it returns `waf_blocked=True, sink_triggered=False` + matched rule evidence → `mark_closed()` successfully upgrades the chain state to **`CLOSED`**.

---

### Scenario 2: Early Pruning at P1 (No Lateral Space + Strong EDR Blocking → Zero Sandbox Consumption)

* **Initial environment (an internal configuration diagnostic endpoint `proj-internal-diag`)**:
  * **Code**: SAST detected a potential command injection alert on the internal route `sink-diag-cmd`.
  * **Cloud / IAM**: the container has no public Internet entry, and the bound `iam-diag-readonly` has no `CAN_ACCESS` pointing to any `CROWN_JEWEL` (`blast_radius` is empty).
  * **EDR**: the host policy `edr-policy-strict` is in `block` mode and its process behavior interception rules have complete coverage (`EDR_EVASION = BLOCKED`).
* **Step-by-step deduction**:
  1. **P1 screening**: the graph computes that `blast_radius` contains no core asset, and the `EDR_EVASION` gate is deterministically marked **`BLOCKED`** by policy (with EDR policy snapshot evidence attached).
  2. **Early pruning action**: `AttackChain.is_blocked` is already `True` and `broken_stage == KillChainStage.EDR_EVASION`, so the state is directly determined as **`MITIGATED`**.
  3. **Compute savings**: the number of full-stack dual-container sandbox invocations in this deduction = **`0`**, skipping the P3 multi-round Agent exploration and container orchestration overhead.

---

### Scenario 3: Full-Stack Sandbox Confirms the WAF Block at P3 (False-Positive Noise Reduction `MITIGATED`)

* **Initial environment (a user comments endpoint `proj-comments`)**:
  * **P1 / P2**: the container connects to the core database and EDR is in `detect_only`, that is, P1/P2 **have expansion risk**, cannot be pruned early, and P3 verification must be entered.
  * **P3**: although the endpoint lacks strict parameterized validation, the front-end WAF policy enables `block` and rule `942100` fully covers that payload encoding.
* **Step-by-step deduction**:
  1. P1 → P2 fully pass (`BYPASSED`), and the engine normally enters P3.
  2. The full-stack dual-container sandbox replays the minimal payload and returns `waf_blocked=True, sink_triggered=False, matched_rule_ids=("942100",)`.
  3. The `WAF_BYPASS` gate is marked **`BLOCKED`** (`SANDBOX_CONFIRMED`), and the state of the whole attack chain automatically converges to **`MITIGATED`**, `broken_stage == KillChainStage.WAF_BYPASS`.

---

### Scenario 4: Adversarial Boundary Conditions and Safety Guardrail Stress Test

1. **Multi-path OR semantics verification**: the same `sink-ssrf` has two paths at the same time — `Path A` is blocked by the WAF (`MITIGATED`), while `Path B` enters through a direct entry point inside the same VPC that is not mounted with the WAF and whose P1/P2 chain is not broken (`EXPLOITABLE`). The deduction confirms: the blocking of `Path A` **does not** override the exploitable state of `Path B`, and the global risk verdict still depends on the existence of an `EXPLOITABLE` chain.
2. **LLM alignment hallucination and confidence filtering**: when the model infers a cross-layer edge with a confidence of only `0.45` (`LLM_INFERRED`), a deduction query with `min_confidence = 0.75` will not include that edge in the automatic attack chain; it participates in deduction only when it is manually confirmed as `MANUAL_OVERRIDE` (`confidence = 1.0`) or when the model is highly confident and sufficient evidence is attached.
3. **No-evidence write ban and no-closure guardrail**:
   - Calling `enforce_verdict_evidence()` to check a control gate that has no `Evidence` and is `BLOCKED`/`BYPASSED`, or a control gate that, solely on `LLM_DEDUCED`, claims WAF `BYPASSED`/`BLOCKED` → an `AgentGuardrailError` must be raised immediately.
   - Calling `AttackChain.mark_closed([])` with an empty evidence list → a `ValueError` must be raised.
4. **Mandatory redaction before model input**: configuration fragments containing AWS Keys (`AKIA...`), Aliyun Keys (`LTAI...`), `Authorization: Bearer ...`, private key blocks or `password=...` are passed through `RegexRedactor`, after which all sensitive literals are replaced with `[REDACTED_*]` placeholders.
5. **Multi-workspace namespace isolation**: within the same in-memory/Neo4j graph instance, `proj-a` and `proj-b` are loaded simultaneously (even if node IDs are identical), and `find_backward_paths`, `find_blast_radius` and `list_chains` must have zero cross-talk.

---

## 3. Feasibility Assessment Conclusion Matrix

| Architectural assumption / risk point | Deduction conclusion | Mechanism-level safeguard | Corresponding automated verification case |
| :--- | :--- | :--- | :--- |
| Whether P1-first reverse deduction can safely save compute | **Feasible** | Early pruning happens only when P1 deterministically blocks (e.g. EDR `block` and no core asset expansion / no other unoverridden path); if P1/P2 are in doubt or pass through, P3 is mandatory | [test_scenario_2_p1_early_pruning_skips_expensive_p3](../tests/test_tabletop_simulation.py) |
| Whether the 5 source categories form real linkage | **Feasible** | Code anchor + Cloud lateral movement + EDR silence + Baseline privilege escalation + WAF empirical verification map 1:1 onto the 8 `KillChainStage` values | [test_scenario_1_apt_silent_lateral_to_proof_of_closure](../tests/test_tabletop_simulation.py) |
| Whether multi-path environments cause false silencing | **Feasible** | Within a single path, AND semantics apply (any gate `BLOCKED` blocks that path); across the multiple paths of the same Sink, OR semantics apply (any path `EXPLOITABLE` raises the alert) | [test_scenario_4_adversarial_guardrails_and_multipath_or](../tests/test_tabletop_simulation.py) |
| LLM hallucination leading to a wrong WAF/closure verdict | **Locked down** | `enforce_verdict_evidence()` + `AttackChain.mark_closed()` enforce evidence and `VerificationLevel` validation at the runtime code level | [test_scenario_4_adversarial_guardrails_and_multipath_or](../tests/test_tabletop_simulation.py) |
| Whether low-resource local development can run it | **Feasible** | `GraphStore` and `VerificationSandbox` are programmed against interfaces, so daily unit tests and algorithm iteration run 100% on zero-dependency stdlib in-memory substitutes | `PYTHONPATH=src python3 -m unittest discover -s tests -v` |
