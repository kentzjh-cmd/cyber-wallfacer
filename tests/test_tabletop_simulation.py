"""Executable logic tabletop simulation validating Cyber Kill Chain reverse deduction."""

from __future__ import annotations

import unittest
from dataclasses import dataclass, field

from wallfacer.agentcore import AgentGuardrailError, RegexRedactor, enforce_verdict_evidence
from wallfacer.graph import GraphStore, SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    EdgeOrigin,
    Evidence,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    NodeType,
    ProofOfClosureResult,
    RelationType,
    RemediationOption,
    SandboxReplayResult,
    SecurityEdge,
    SecurityNode,
    VerificationLevel,
)


@dataclass
class TabletopSandbox:
    """In-memory deterministic stand-in for the isolated WAF + Target App dual-container sandbox."""

    blocked_rule_by_path: dict[str, str] = field(default_factory=dict)
    virtual_patches: dict[str, str] = field(default_factory=dict)
    replay_calls: int = 0

    def verify_gate(self, chain: AttackChain, gate: ControlGate) -> ControlGate:
        result = self.replay_chain(chain)
        gate.verification_level = VerificationLevel.SANDBOX_CONFIRMED
        if result.waf_blocked or not result.sink_triggered:
            gate.verdict = GateVerdict.BLOCKED
        else:
            gate.verdict = GateVerdict.BYPASSED
        gate.evidences.extend(result.evidences)
        enforce_verdict_evidence(gate)
        return gate

    def replay_chain(self, chain: AttackChain) -> SandboxReplayResult:
        self.replay_calls += 1
        entry_point = chain.exploit_hypothesis.entry_point if chain.exploit_hypothesis else "/"
        patch_rule = self.virtual_patches.get(entry_point)
        if patch_rule is not None:
            return SandboxReplayResult(
                chain_id=chain.chain_id,
                gate_id="gate-waf",
                waf_blocked=True,
                sink_triggered=False,
                http_status=403,
                matched_rule_ids=(patch_rule,),
                evidences=(
                    Evidence(
                        source="dual-container-sandbox",
                        location=f"coraza/virtual_patches.conf:{patch_rule}",
                        summary=f"Virtual patch {patch_rule} blocked probe on {entry_point}",
                    ),
                ),
            )

        rule_id = self.blocked_rule_by_path.get(entry_point)
        if rule_id is not None:
            return SandboxReplayResult(
                chain_id=chain.chain_id,
                gate_id="gate-waf",
                waf_blocked=True,
                sink_triggered=False,
                http_status=403,
                matched_rule_ids=(rule_id,),
                evidences=(
                    Evidence(
                        source="dual-container-sandbox",
                        location=f"coraza/rules.conf:{rule_id}",
                        summary=f"Existing WAF rule {rule_id} blocked payload on {entry_point}",
                    ),
                ),
            )

        return SandboxReplayResult(
            chain_id=chain.chain_id,
            gate_id="gate-waf",
            waf_blocked=False,
            sink_triggered=True,
            http_status=200,
            matched_rule_ids=(),
            evidences=(
                Evidence(
                    source="dual-container-sandbox",
                    location=f"target-app:{entry_point}",
                    summary=f"WAF bypassed and target sink triggered on {entry_point}",
                ),
            ),
        )

    def verify_closure(
        self,
        chain: AttackChain,
        remediation: RemediationOption,
    ) -> ProofOfClosureResult:
        if remediation.action_type == "waf_virtual_patch" and chain.exploit_hypothesis is not None:
            self.virtual_patches[chain.exploit_hypothesis.entry_point] = "VP-99001"
        replay = self.replay_chain(chain)
        closed = replay.waf_blocked or not replay.sink_triggered
        return ProofOfClosureResult(
            chain_id=chain.chain_id,
            remediation=remediation,
            closed=closed,
            replay_result=replay,
            evidences=replay.evidences,
        )


class TabletopDeductionEngine:
    """Reference P1->P2->P3 Cyber Kill Chain reverse-deduction engine for logic verification."""

    def __init__(self, sandbox: TabletopSandbox, min_confidence: float = 0.75) -> None:
        self.sandbox = sandbox
        self.min_confidence = min_confidence

    def deduce_chains(
        self,
        store: GraphStore,
        anchor_node_id: str,
        project_id: str = "default",
    ) -> list[AttackChain]:
        anchor = store.get_node(anchor_node_id, project_id=project_id)
        if anchor is None:
            return []

        blast_nodes = store.find_blast_radius(
            anchor_node_id,
            project_id=project_id,
            min_confidence=self.min_confidence,
        )
        crown_jewels = [n.node_id for n in blast_nodes if n.node_type == NodeType.CROWN_JEWEL]

        # P1-B: evaluate EDR monitoring across deployed workload/hosts
        edr_gate = self._evaluate_edr_gate(store, anchor_node_id, blast_nodes, project_id)
        lateral_gate = ControlGate(
            gate_id="gate-p1-lateral",
            layer=ControlLayer.IDENTITY,
            stage=KillChainStage.LATERAL_MOVEMENT,
            description=(
                f"Reachable crown jewels: {crown_jewels}"
                if crown_jewels
                else "No crown jewel reachable along IAM/network blast radius"
            ),
            verdict=GateVerdict.BYPASSED if crown_jewels else GateVerdict.BLOCKED,
            evidences=[
                Evidence(
                    source="graph-p1-blast-radius",
                    location=f"project:{project_id}/anchor:{anchor_node_id}",
                    summary=f"Blast radius crown_jewels={crown_jewels}",
                )
            ],
        )

        # P1 early-pruning rule: if no crown jewel is reachable AND EDR enforces block mode, prune before P3
        if not crown_jewels and edr_gate.verdict == GateVerdict.BLOCKED:
            chain = AttackChain(
                chain_id=f"{project_id}:{anchor_node_id}:pruned-p1",
                target_node_id=anchor_node_id,
                anchor_node_id=anchor_node_id,
                path_node_ids=[anchor_node_id],
                gates=[lateral_gate, edr_gate],
                project_id=project_id,
                blast_radius_node_ids=[n.node_id for n in blast_nodes],
            )
            chain.refresh_status()
            store.save_chain(chain)
            return [chain]

        # Otherwise trace entry paths and evaluate P2 + P3 per candidate path (OR across paths)
        backward_paths = store.find_backward_paths(
            anchor_node_id,
            project_id=project_id,
            min_confidence=self.min_confidence,
        )
        if not backward_paths:
            backward_paths = [[anchor_node_id]]

        chains: list[AttackChain] = []
        for idx, path in enumerate(backward_paths, start=1):
            p2_gates = self._evaluate_p2_gates(store, blast_nodes, project_id)
            p3_gates, hypothesis = self._evaluate_p3_gates(
                store, path, anchor, project_id, f"{project_id}:{anchor_node_id}:{idx}"
            )
            chain = AttackChain(
                chain_id=f"{project_id}:{anchor_node_id}:{idx}",
                target_node_id=anchor_node_id,
                anchor_node_id=anchor_node_id,
                path_node_ids=path,
                gates=[lateral_gate, edr_gate, *p2_gates, *p3_gates],
                project_id=project_id,
                exploit_hypothesis=hypothesis,
                blast_radius_node_ids=[n.node_id for n in blast_nodes],
            )
            # Replay WAF gate inside isolated dual-container sandbox only when a WAF policy guards this path
            for gate in chain.gates:
                if gate.stage == KillChainStage.WAF_BYPASS and gate.verdict == GateVerdict.UNKNOWN:
                    self.sandbox.verify_gate(chain, gate)
                    chain.verification_level = VerificationLevel.SANDBOX_CONFIRMED
            chain.refresh_status()
            store.save_chain(chain)
            chains.append(chain)
        return chains

    def _evaluate_edr_gate(
        self,
        store: GraphStore,
        anchor_node_id: str,
        blast_nodes: list[SecurityNode],
        project_id: str,
    ) -> ControlGate:
        edr_policies = [n for n in blast_nodes if n.node_type == NodeType.EDR_POLICY]
        if not edr_policies:
            return ControlGate(
                gate_id="gate-p1-edr",
                layer=ControlLayer.EDR,
                stage=KillChainStage.EDR_EVASION,
                description="No EDR agent/policy monitors target runtime (blind spot)",
                verdict=GateVerdict.BYPASSED,
                evidences=[
                    Evidence("edr-snapshot", f"project:{project_id}/{anchor_node_id}", "No EDR policy attached")
                ],
            )
        blocking = [p for p in edr_policies if p.attributes.get("policy_mode") == "block"]
        if blocking:
            policy = blocking[0]
            return ControlGate(
                gate_id="gate-p1-edr",
                layer=ControlLayer.EDR,
                stage=KillChainStage.EDR_EVASION,
                node_id=policy.node_id,
                description=f"EDR policy {policy.name} enforces block mode",
                verdict=GateVerdict.BLOCKED,
                evidences=[Evidence("edr-snapshot", policy.node_id, "policy_mode=block")],
            )
        policy = edr_policies[0]
        return ControlGate(
            gate_id="gate-p1-edr",
            layer=ControlLayer.EDR,
            stage=KillChainStage.EDR_EVASION,
            node_id=policy.node_id,
            description=f"EDR policy {policy.name} is detect_only/silent",
            verdict=GateVerdict.BYPASSED,
            evidences=[
                Evidence(
                    "edr-snapshot",
                    policy.node_id,
                    f"policy_mode={policy.attributes.get('policy_mode', 'unknown')}",
                )
            ],
        )

    def _evaluate_p2_gates(
        self,
        store: GraphStore,
        blast_nodes: list[SecurityNode],
        project_id: str,
    ) -> list[ControlGate]:
        baselines = [n for n in blast_nodes if n.node_type == NodeType.BASELINE_CONTROL]
        priv_blocked = any(b.attributes.get("status") == "hardened" for b in baselines)
        return [
            ControlGate(
                gate_id="gate-p2-priv",
                layer=ControlLayer.HOST,
                stage=KillChainStage.PRIVILEGE_ESCALATION,
                description="Host/container privilege escalation baseline",
                verdict=GateVerdict.BLOCKED if priv_blocked else GateVerdict.BYPASSED,
                evidences=[
                    Evidence(
                        "baseline-snapshot",
                        f"project:{project_id}",
                        "Hardened baseline" if priv_blocked else "Unremediated privilege escalation baseline",
                    )
                ],
            )
        ]

    def _evaluate_p3_gates(
        self,
        store: GraphStore,
        path: list[str],
        anchor: SecurityNode,
        project_id: str,
        chain_id: str,
    ) -> tuple[list[ControlGate], ExploitHypothesis]:
        nodes = [store.get_node(nid, project_id=project_id) for nid in path]
        valid_nodes = [n for n in nodes if n is not None]
        endpoint = next((n for n in valid_nodes if n.node_type == NodeType.CODE_ENDPOINT), anchor)
        entry_path = endpoint.attributes.get("path", endpoint.name)

        has_auth = any(
            edge.relation in (RelationType.GUARDED_BY_AUTH, RelationType.GUARDED_BY_AUTH.value)
            for nid in path
            for edge in store.outgoing(nid, project_id=project_id)
        )
        auth_gate = ControlGate(
            gate_id="gate-p3-auth",
            layer=ControlLayer.CODE,
            stage=KillChainStage.INITIAL_ACCESS,
            node_id=endpoint.node_id,
            description="Endpoint authentication middleware check",
            verdict=GateVerdict.BLOCKED if has_auth else GateVerdict.BYPASSED,
            evidences=[
                Evidence(
                    "code-route-extractor",
                    endpoint.node_id,
                    "Auth middleware enforced" if has_auth else "No auth middleware on route",
                )
            ],
        )

        waf_nodes = [n for n in valid_nodes if n.node_type == NodeType.WAF_POLICY]
        gates = [auth_gate]
        if waf_nodes:
            gates.append(
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    node_id=waf_nodes[0].node_id,
                    description=f"WAF gate for {entry_path}",
                    verdict=GateVerdict.UNKNOWN,
                )
            )
        else:
            gates.append(
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    description=f"Path {entry_path} bypasses WAF completely",
                    verdict=GateVerdict.BYPASSED,
                    verification_level=VerificationLevel.STATIC_ANALYSIS,
                    evidences=[
                        Evidence("iac-topology", chain_id, f"No WAF_POLICY attached on path {path}")
                    ],
                )
            )

        hypothesis = ExploitHypothesis(
            vuln_type=anchor.attributes.get("vuln_type", "SQLi"),
            vector="HTTP JSON Unicode payload",
            entry_point=entry_path,
            minimal_payload="{\"id\":\"1\\u0027 OR 1=1--\"}",
            expected_indicator="canary_row_leak",
        )
        return gates, hypothesis


class TabletopClosurePlanner:
    """Cost-ranked remediation planner verified via sandbox proof-of-closure."""

    _COST_RANK = {"low": 0, "medium": 1, "high": 2}

    def plan_remediations(self, chain: AttackChain) -> list[RemediationOption]:
        options = [
            RemediationOption(
                layer=ControlLayer.CODE,
                title="Add parameterized query and auth middleware",
                action_type="code_patch",
                estimated_cost="medium",
                patch_preview="cursor.execute('SELECT * FROM orders WHERE id = %s', (order_id,))",
                target_stage=KillChainStage.INITIAL_ACCESS,
                time_to_apply="hours",
            ),
            RemediationOption(
                layer=ControlLayer.WAF,
                title="Deploy virtual patch SecRule with Unicode normalization",
                action_type="waf_virtual_patch",
                estimated_cost="low",
                patch_preview='SecRule REQUEST_URI "@beginsWith /api/v1/orders" "id:99001,deny,t:urlDecodeUni"',
                target_stage=KillChainStage.WAF_BYPASS,
                time_to_apply="minutes",
            ),
            RemediationOption(
                layer=ControlLayer.EDR,
                title="Switch EDR policy from detect_only to block",
                action_type="edr_policy_harden",
                estimated_cost="medium",
                patch_preview='{"policy_mode": "block"}',
                target_stage=KillChainStage.EDR_EVASION,
                time_to_apply="minutes",
            ),
        ]
        return sorted(options, key=lambda opt: self._COST_RANK.get(opt.estimated_cost, 99))

    def close_chain(
        self,
        chain: AttackChain,
        remediation: RemediationOption,
        sandbox: TabletopSandbox,
    ) -> ProofOfClosureResult:
        proof = sandbox.verify_closure(chain, remediation)
        if proof.closed:
            chain.mark_closed(list(proof.evidences))
        return proof


def _build_orders_project(graph: SecurityGraph, project_id: str, edr_mode: str = "detect_only") -> None:
    nodes = [
        SecurityNode("net-inet", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, "0.0.0.0/0", project_id=project_id),
        SecurityNode("waf-pol", NodeType.WAF_POLICY, ControlLayer.WAF, "waf-orders", project_id=project_id),
        SecurityNode("ing-orders", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, "/api/v1/orders", project_id=project_id),
        SecurityNode(
            "ep-orders",
            NodeType.CODE_ENDPOINT,
            ControlLayer.CODE,
            "/api/v1/orders/export",
            attributes={"path": "/api/v1/orders/export"},
            project_id=project_id,
        ),
        SecurityNode(
            "sink-sqli",
            NodeType.CODE_SINK,
            ControlLayer.CODE,
            "cursor.execute",
            attributes={"vuln_type": "SQLi"},
            project_id=project_id,
        ),
        SecurityNode("ctr-orders", NodeType.CONTAINER, ControlLayer.HOST, "orders-api:1.4", project_id=project_id),
        SecurityNode(
            "base-priv",
            NodeType.BASELINE_CONTROL,
            ControlLayer.HOST,
            "defender-priv-esc",
            attributes={"status": "failed"},
            project_id=project_id,
        ),
        SecurityNode("edr-agent", NodeType.EDR_AGENT, ControlLayer.EDR, "edr-host-1", project_id=project_id),
        SecurityNode(
            "edr-pol",
            NodeType.EDR_POLICY,
            ControlLayer.EDR,
            "edr-runtime-policy",
            attributes={"policy_mode": edr_mode},
            project_id=project_id,
        ),
        SecurityNode("iam-admin", NodeType.IAM_ROLE, ControlLayer.IDENTITY, "OrdersReadWriteRole", project_id=project_id),
        SecurityNode("rds-prod", NodeType.CROWN_JEWEL, ControlLayer.CLOUD, "prod-orders-rds", project_id=project_id),
    ]
    for node in nodes:
        graph.upsert_node(node)

    edges = [
        SecurityEdge("net-inet", "waf-pol", RelationType.ALLOWS_TRAFFIC, project_id=project_id),
        SecurityEdge("waf-pol", "ing-orders", RelationType.PROTECTED_BY, project_id=project_id),
        SecurityEdge("ing-orders", "ep-orders", RelationType.EXPOSES, project_id=project_id),
        SecurityEdge("ep-orders", "sink-sqli", RelationType.CALLS, project_id=project_id),
        # Forward blast-radius & runtime context anchored at code sink/endpoint
        SecurityEdge("sink-sqli", "ctr-orders", RelationType.DEPLOYED_ON, project_id=project_id),
        SecurityEdge("ctr-orders", "base-priv", RelationType.HAS_BASELINE, project_id=project_id),
        SecurityEdge("ctr-orders", "edr-agent", RelationType.MONITORED_BY, project_id=project_id),
        SecurityEdge("edr-agent", "edr-pol", RelationType.DETECTED_BY, project_id=project_id),
        SecurityEdge("ctr-orders", "iam-admin", RelationType.ASSUMES_ROLE, project_id=project_id),
        SecurityEdge("iam-admin", "rds-prod", RelationType.CAN_ACCESS, project_id=project_id),
    ]
    for edge in edges:
        graph.upsert_edge(edge)


class LogicTabletopSimulationTests(unittest.TestCase):
    def test_scenario_1_apt_silent_lateral_to_proof_of_closure(self) -> None:
        graph = SecurityGraph()
        _build_orders_project(graph, "proj-orders", edr_mode="detect_only")
        sandbox = TabletopSandbox()
        engine = TabletopDeductionEngine(sandbox)

        chains = engine.deduce_chains(graph, "sink-sqli", project_id="proj-orders")
        self.assertEqual(len(chains), 1)
        chain = chains[0]

        # Verify P1 gates appear before P2 and P3 gates
        priorities = [gate.priority for gate in chain.ordered_gates()]
        self.assertEqual(priorities, sorted(priorities))
        self.assertEqual(priorities[0], 1)
        self.assertIn("rds-prod", chain.blast_radius_node_ids)
        self.assertEqual(chain.status, ChainStatus.EXPLOITABLE)
        self.assertEqual(sandbox.replay_calls, 1)

        planner = TabletopClosurePlanner()
        options = planner.plan_remediations(chain)
        self.assertEqual(options[0].action_type, "waf_virtual_patch")

        proof = planner.close_chain(chain, options[0], sandbox)
        self.assertTrue(proof.closed)
        self.assertIsNotNone(proof.replay_result)
        assert proof.replay_result is not None
        self.assertTrue(proof.replay_result.waf_blocked)
        self.assertFalse(proof.replay_result.sink_triggered)
        self.assertEqual(chain.status, ChainStatus.CLOSED)
        self.assertGreaterEqual(len(chain.closure_evidences), 1)

    def test_scenario_2_p1_early_pruning_skips_expensive_p3(self) -> None:
        graph = SecurityGraph()
        for node in [
            SecurityNode("sink-diag", NodeType.CODE_SINK, ControlLayer.CODE, "diag.exec", project_id="proj-diag"),
            SecurityNode("ctr-diag", NodeType.CONTAINER, ControlLayer.HOST, "diag-pod", project_id="proj-diag"),
            SecurityNode("edr-a", NodeType.EDR_AGENT, ControlLayer.EDR, "edr-strict", project_id="proj-diag"),
            SecurityNode(
                "edr-p",
                NodeType.EDR_POLICY,
                ControlLayer.EDR,
                "strict-block",
                attributes={"policy_mode": "block"},
                project_id="proj-diag",
            ),
            SecurityNode("iam-ro", NodeType.IAM_ROLE, ControlLayer.IDENTITY, "ReadOnlyNoCJ", project_id="proj-diag"),
        ]:
            graph.upsert_node(node)

        for edge in [
            SecurityEdge("sink-diag", "ctr-diag", RelationType.DEPLOYED_ON, project_id="proj-diag"),
            SecurityEdge("ctr-diag", "edr-a", RelationType.MONITORED_BY, project_id="proj-diag"),
            SecurityEdge("edr-a", "edr-p", RelationType.DETECTED_BY, project_id="proj-diag"),
            SecurityEdge("ctr-diag", "iam-ro", RelationType.ASSUMES_ROLE, project_id="proj-diag"),
        ]:
            graph.upsert_edge(edge)

        sandbox = TabletopSandbox()
        engine = TabletopDeductionEngine(sandbox)
        chains = engine.deduce_chains(graph, "sink-diag", project_id="proj-diag")

        self.assertEqual(len(chains), 1)
        self.assertEqual(sandbox.replay_calls, 0)
        self.assertEqual(chains[0].status, ChainStatus.MITIGATED)
        self.assertEqual(chains[0].broken_stage, KillChainStage.LATERAL_MOVEMENT)
        self.assertTrue(
            any(
                g.stage == KillChainStage.EDR_EVASION and g.verdict == GateVerdict.BLOCKED
                for g in chains[0].gates
            )
        )

    def test_scenario_3_p3_waf_sandbox_blocks_false_positive(self) -> None:
        graph = SecurityGraph()
        _build_orders_project(graph, "proj-comments", edr_mode="detect_only")
        sandbox = TabletopSandbox(blocked_rule_by_path={"/api/v1/orders/export": "942100"})
        engine = TabletopDeductionEngine(sandbox)

        chains = engine.deduce_chains(graph, "sink-sqli", project_id="proj-comments")
        self.assertEqual(len(chains), 1)
        chain = chains[0]
        self.assertEqual(sandbox.replay_calls, 1)
        self.assertEqual(chain.status, ChainStatus.MITIGATED)
        self.assertEqual(chain.broken_stage, KillChainStage.WAF_BYPASS)
        self.assertEqual(chain.verification_level, VerificationLevel.SANDBOX_CONFIRMED)

    def test_scenario_4_adversarial_guardrails_and_multipath_or(self) -> None:
        graph = SecurityGraph()
        _build_orders_project(graph, "proj-multi", edr_mode="detect_only")
        # Add a second direct VPC bypass path skipping WAF completely
        graph.upsert_node(
            SecurityNode("vpc-bypass", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, "10.0.0.0/8", project_id="proj-multi")
        )
        graph.upsert_edge(SecurityEdge("vpc-bypass", "ep-orders", RelationType.EXPOSES, project_id="proj-multi"))
        # Add a low-confidence LLM inferred edge that must be filtered out when min_confidence=0.75
        graph.upsert_node(
            SecurityNode("ghost-node", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, "ghost", project_id="proj-multi")
        )
        graph.upsert_edge(
            SecurityEdge(
                "ghost-node",
                "ep-orders",
                RelationType.EXPOSES,
                origin=EdgeOrigin.LLM_INFERRED,
                confidence=0.45,
                project_id="proj-multi",
            )
        )

        # Public WAF path blocks payload, yet VPC bypass path has no WAF and remains EXPLOITABLE
        sandbox = TabletopSandbox(blocked_rule_by_path={"/api/v1/orders/export": "942100"})
        engine = TabletopDeductionEngine(sandbox, min_confidence=0.75)
        chains = engine.deduce_chains(graph, "sink-sqli", project_id="proj-multi")

        # Low-confidence ghost-node must not produce a 3rd chain
        self.assertEqual(len(chains), 2)
        statuses = {tuple(chain.path_node_ids): chain.status for chain in chains}
        self.assertEqual(statuses[("net-inet", "waf-pol", "ing-orders", "ep-orders", "sink-sqli")], ChainStatus.MITIGATED)
        self.assertEqual(statuses[("vpc-bypass", "ep-orders", "sink-sqli")], ChainStatus.EXPLOITABLE)

        # Workspace isolation check: unrelated project sees zero chains from proj-multi
        self.assertEqual(graph.list_chains("proj-other"), [])

        # Redaction check before LLM prompt assembly
        redactor = RegexRedactor()
        prompt_payload = redactor.redact_mapping({"aws_key": "AKIA1234567890ABCDEF", "note": "safe"})
        self.assertEqual(prompt_payload["aws_key"], "[REDACTED_AWS_ACCESS_KEY]")

        # Evidence guardrail check
        with self.assertRaises(AgentGuardrailError):
            enforce_verdict_evidence(
                ControlGate(
                    gate_id="bad-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    description="LLM hallucinated bypass",
                    verdict=GateVerdict.BYPASSED,
                    verification_level=VerificationLevel.LLM_DEDUCED,
                    evidences=[Evidence("llm", "memory", "guessed")],
                )
            )


if __name__ == "__main__":
    unittest.main()
