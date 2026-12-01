"""Unit tests for core domain models, security graph primitives, and agent guardrails."""

from __future__ import annotations

import unittest

from wallfacer.agentcore import AgentGuardrailError, RegexRedactor, enforce_verdict_evidence
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    EdgeOrigin,
    Evidence,
    GateVerdict,
    KillChainStage,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
    VerificationLevel,
)


class CoreModelTests(unittest.TestCase):
    def test_chain_status_blocked_when_any_gate_blocks(self) -> None:
        chain = AttackChain(
            chain_id="chain-1",
            target_node_id="sink-sqli",
            path_node_ids=["waf-1", "ep-orders", "sink-sqli"],
            gates=[
                ControlGate(
                    gate_id="gate-waf",
                    layer=ControlLayer.WAF,
                    description="Coraza SecRule 942100 blocks SQLi payload",
                    verdict=GateVerdict.BLOCKED,
                    evidences=[
                        Evidence(
                            source="coraza-sandbox",
                            location="rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf:100",
                            summary="Matched SQLi anomaly score >= threshold",
                        )
                    ],
                ),
                ControlGate(
                    gate_id="gate-auth",
                    layer=ControlLayer.CODE,
                    description="Endpoint allows unauthenticated access",
                    verdict=GateVerdict.BYPASSED,
                ),
            ],
        )
        self.assertTrue(chain.is_blocked)
        self.assertEqual(chain.refresh_status(), ChainStatus.MITIGATED)

    def test_chain_status_exploitable_when_all_gates_bypassed(self) -> None:
        chain = AttackChain(
            chain_id="chain-2",
            target_node_id="sink-ssrf",
            path_node_ids=["waf-1", "ep-fetch", "sink-ssrf"],
            gates=[
                ControlGate(
                    gate_id="gate-waf",
                    layer=ControlLayer.WAF,
                    description="WAF has no rule for internal metadata IPv6 representation",
                    verdict=GateVerdict.BYPASSED,
                ),
                ControlGate(
                    gate_id="gate-cloud",
                    layer=ControlLayer.CLOUD,
                    description="IMDSv1 enabled on host",
                    verdict=GateVerdict.BYPASSED,
                ),
            ],
        )
        self.assertFalse(chain.is_blocked)
        self.assertEqual(chain.refresh_status(), ChainStatus.EXPLOITABLE)

    def test_graph_backward_and_forward_edges(self) -> None:
        graph = SecurityGraph()
        graph.add_node(SecurityNode("ep", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "/api/fetch"))
        graph.add_node(SecurityNode("sink", NodeType.CODE_SINK, ControlLayer.CODE, "requests.get"))
        graph.add_edge(SecurityEdge("ep", "sink", "CALLS"))

        self.assertEqual(len(graph.incoming("sink")), 1)
        self.assertEqual(len(graph.outgoing("ep")), 1)

    def test_kill_chain_stage_priority_ordering_and_broken_stage(self) -> None:
        self.assertEqual(KillChainStage.LATERAL_MOVEMENT.default_priority, 1)
        self.assertEqual(KillChainStage.EDR_EVASION.default_priority, 1)
        self.assertEqual(KillChainStage.PRIVILEGE_ESCALATION.default_priority, 2)
        self.assertEqual(KillChainStage.WAF_BYPASS.default_priority, 3)

        chain = AttackChain(
            chain_id="chain-kc",
            target_node_id="sink-rce",
            path_node_ids=["net", "waf", "ep", "sink-rce"],
            gates=[
                ControlGate(
                    gate_id="g-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    description="WAF blocks payload",
                    verdict=GateVerdict.BLOCKED,
                ),
                ControlGate(
                    gate_id="g-edr",
                    layer=ControlLayer.EDR,
                    stage=KillChainStage.EDR_EVASION,
                    description="EDR blocks process spawn",
                    verdict=GateVerdict.BLOCKED,
                ),
                ControlGate(
                    gate_id="g-lat",
                    layer=ControlLayer.IDENTITY,
                    stage=KillChainStage.LATERAL_MOVEMENT,
                    description="IAM reaches RDS",
                    verdict=GateVerdict.BYPASSED,
                ),
            ],
        )
        ordered = chain.ordered_gates()
        self.assertEqual(
            [gate.stage for gate in ordered],
            [
                KillChainStage.LATERAL_MOVEMENT,
                KillChainStage.EDR_EVASION,
                KillChainStage.WAF_BYPASS,
            ],
        )
        self.assertEqual(chain.broken_stage, KillChainStage.EDR_EVASION)

    def test_confidence_validation_on_edge_and_gate(self) -> None:
        with self.assertRaises(ValueError):
            SecurityEdge("a", "b", RelationType.CALLS, confidence=1.2)
        with self.assertRaises(ValueError):
            SecurityEdge("a", "b", RelationType.CALLS, confidence=-0.1)
        with self.assertRaises(ValueError):
            ControlGate("g1", ControlLayer.CODE, "invalid", confidence=1.5)

    def test_mark_closed_requires_evidence(self) -> None:
        chain = AttackChain(
            chain_id="chain-close",
            target_node_id="sink-1",
            path_node_ids=["ep-1", "sink-1"],
        )
        with self.assertRaises(ValueError):
            chain.mark_closed([])

        ev = Evidence("coraza-sandbox", "rules/virtual-patch.conf:1", "Blocked regression probe")
        status = chain.mark_closed([ev])
        self.assertEqual(status, ChainStatus.CLOSED)
        self.assertEqual(chain.verification_level, VerificationLevel.SANDBOX_CONFIRMED)
        self.assertEqual(chain.refresh_status(), ChainStatus.CLOSED)

    def test_graph_multipath_cycle_safety_blast_radius_and_project_isolation(self) -> None:
        graph = SecurityGraph()
        # Project A graph with cycle and confidence-filtered edge
        for node in [
            SecurityNode("entry", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, "0.0.0.0/0", project_id="proj-a"),
            SecurityNode("ep", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "/orders", project_id="proj-a"),
            SecurityNode("sink", NodeType.CODE_SINK, ControlLayer.CODE, "cursor.execute", project_id="proj-a"),
            SecurityNode("ctr", NodeType.CONTAINER, ControlLayer.HOST, "orders-pod", project_id="proj-a"),
            SecurityNode("role", NodeType.IAM_ROLE, ControlLayer.IDENTITY, "orders-role", project_id="proj-a"),
            SecurityNode("rds", NodeType.CROWN_JEWEL, ControlLayer.CLOUD, "prod-rds", project_id="proj-a"),
        ]:
            graph.upsert_node(node)

        graph.upsert_edge(SecurityEdge("entry", "ep", RelationType.EXPOSES, project_id="proj-a"))
        graph.upsert_edge(SecurityEdge("ep", "sink", RelationType.CALLS, project_id="proj-a"))
        # Cycle ep <-> entry should not cause infinite recursion
        graph.upsert_edge(SecurityEdge("ep", "entry", RelationType.CALLS, project_id="proj-a"))
        # Low-confidence LLM inferred edge
        graph.upsert_edge(
            SecurityEdge(
                "ctr",
                "sink",
                RelationType.CALLS,
                origin=EdgeOrigin.LLM_INFERRED,
                confidence=0.4,
                project_id="proj-a",
            )
        )
        graph.upsert_edge(SecurityEdge("ep", "ctr", RelationType.DEPLOYED_ON, project_id="proj-a"))
        graph.upsert_edge(SecurityEdge("ctr", "role", RelationType.ASSUMES_ROLE, project_id="proj-a"))
        graph.upsert_edge(SecurityEdge("role", "rds", RelationType.CAN_ACCESS, project_id="proj-a"))

        # Project B with colliding node IDs
        graph.upsert_node(SecurityNode("ep", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "/other", project_id="proj-b"))
        graph.upsert_node(SecurityNode("sink", NodeType.CODE_SINK, ControlLayer.CODE, "other.sink", project_id="proj-b"))
        graph.upsert_edge(SecurityEdge("ep", "sink", RelationType.CALLS, project_id="proj-b"))

        paths_high = graph.find_backward_paths("sink", project_id="proj-a", min_confidence=0.75)
        self.assertEqual(paths_high, [["entry", "ep", "sink"]])

        paths_b = graph.find_backward_paths("sink", project_id="proj-b")
        self.assertEqual(paths_b, [["ep", "sink"]])

        blast = graph.find_blast_radius("ep", project_id="proj-a")
        blast_ids = {node.node_id for node in blast}
        self.assertIn("rds", blast_ids)
        self.assertIn("role", blast_ids)
        self.assertNotIn("ep", blast_ids)

        chain = AttackChain("c1", "sink", ["entry", "ep", "sink"], project_id="proj-a")
        graph.save_chain(chain)
        self.assertIsNotNone(graph.get_chain("c1", project_id="proj-a"))
        self.assertIsNone(graph.get_chain("c1", project_id="proj-b"))
        self.assertEqual(len(graph.list_chains("proj-a")), 1)
        self.assertEqual(len(graph.list_chains("proj-b")), 0)

    def test_redactor_and_verdict_evidence_guardrails(self) -> None:
        redactor = RegexRedactor()
        raw = (
            "AWS_ACCESS_KEY=AKIAIOSFODNN7EXAMPLE "
            "ALIYUN=LTAI5tB1234567890abc "
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig "
            "db_password='SuperSecretValue!' "
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAK\n-----END RSA PRIVATE KEY-----"
        )
        cleaned = redactor.redact_text(raw)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", cleaned)
        self.assertNotIn("LTAI5tB1234567890abc", cleaned)
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", cleaned)
        self.assertNotIn("SuperSecretValue!", cleaned)
        self.assertNotIn("MIIEowIBAAK", cleaned)

        nested = redactor.redact_mapping({"token": "secret-123", "nested": ["Bearer abc.def"]})
        self.assertEqual(nested["nested"], ["Bearer [REDACTED_TOKEN]"])

        no_ev_gate = ControlGate(
            gate_id="g-no-ev",
            layer=ControlLayer.CODE,
            description="Claimed blocked without evidence",
            verdict=GateVerdict.BLOCKED,
        )
        with self.assertRaises(AgentGuardrailError):
            enforce_verdict_evidence(no_ev_gate)

        llm_waf_gate = ControlGate(
            gate_id="g-llm-waf",
            layer=ControlLayer.WAF,
            stage=KillChainStage.WAF_BYPASS,
            description="LLM guessed WAF bypass",
            verdict=GateVerdict.BYPASSED,
            verification_level=VerificationLevel.LLM_DEDUCED,
            evidences=[Evidence("llm", "prompt", "looks bypassable")],
        )
        with self.assertRaises(AgentGuardrailError):
            enforce_verdict_evidence(llm_waf_gate)


if __name__ == "__main__":
    unittest.main()
