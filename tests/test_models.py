"""Unit tests for core domain models, security graph primitives, and agent guardrails."""

from __future__ import annotations

import unittest

from wallfacer import models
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
    SandboxTier,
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
                    evidences=[Evidence(source="waf", location="waf-1", summary="rule blocks payload")],
                ),
                ControlGate(
                    gate_id="g-edr",
                    layer=ControlLayer.EDR,
                    stage=KillChainStage.EDR_EVASION,
                    description="EDR blocks process spawn",
                    verdict=GateVerdict.BLOCKED,
                    evidences=[Evidence(source="edr", location="edr-1", summary="policy blocks spawn")],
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


class ImpactDecouplingTests(unittest.TestCase):
    def test_unannotated_public_sqli_without_crown_jewel_is_exploitable(self) -> None:
        from wallfacer.deduction import WallbreakerDeductionEngine
        from wallfacer.models import ImpactLevel

        graph = SecurityGraph()
        for node in [
            SecurityNode("net-pub", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, "Internet", {"public_exposed": True}),
            SecurityNode("ep-search", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "/api/search", {"path": "/api/search", "auth_required": False}),
            SecurityNode(
                "sink-sqli",
                NodeType.CODE_SINK,
                ControlLayer.CODE,
                "cursor.execute",
                {"vuln_type": "sqli", "file_path": "app.py", "line": 42},
            ),
            SecurityNode("ctr-app", NodeType.CONTAINER, ControlLayer.HOST, "app-pod"),
        ]:
            graph.upsert_node(node)

        for edge in [
            SecurityEdge("net-pub", "ep-search", RelationType.EXPOSES),
            SecurityEdge("ep-search", "sink-sqli", RelationType.CALLS),
            SecurityEdge("sink-sqli", "ctr-app", RelationType.DEPLOYED_ON),
        ]:
            graph.upsert_edge(edge)

        chains = WallbreakerDeductionEngine().deduce_all_sinks(graph)
        self.assertEqual(len(chains), 1)
        chain = chains[0]
        self.assertEqual(chain.status, ChainStatus.EXPLOITABLE)
        self.assertEqual(chain.impact_level, ImpactLevel.LOW)
        self.assertEqual(chain.crown_jewel_ids, [])
        self.assertFalse(
            any(
                g.stage == KillChainStage.LATERAL_MOVEMENT and g.verdict == GateVerdict.BLOCKED
                for g in chain.gates
            )
        )

    def test_high_impact_without_crown_jewel_does_not_early_prune(self) -> None:
        from wallfacer.deduction import WallbreakerDeductionEngine
        from wallfacer.models import ImpactLevel

        graph = SecurityGraph()
        for node in [
            SecurityNode("net-pub", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, "Internet", {"public_exposed": True}),
            SecurityNode("ep-admin", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "/api/admin", {"path": "/api/admin", "auth_required": False}),
            SecurityNode(
                "sink-cmd",
                NodeType.CODE_SINK,
                ControlLayer.CODE,
                "subprocess.run",
                {"vuln_type": "command_injection", "file_path": "app.py", "line": 88},
            ),
            SecurityNode("ctr-app", NodeType.CONTAINER, ControlLayer.HOST, "app-pod"),
            SecurityNode("edr-a", NodeType.EDR_AGENT, ControlLayer.EDR, "edr-agent", {"agent_status": "online"}),
            SecurityNode("edr-p", NodeType.EDR_POLICY, ControlLayer.EDR, "edr-block", {"policy_mode": "block"}),
            SecurityNode(
                "iam-admin",
                NodeType.IAM_ROLE,
                ControlLayer.IDENTITY,
                "AdminRole",
                {"permissions": ["*"]},
            ),
        ]:
            graph.upsert_node(node)

        for edge in [
            SecurityEdge("net-pub", "ep-admin", RelationType.EXPOSES),
            SecurityEdge("ep-admin", "sink-cmd", RelationType.CALLS),
            SecurityEdge("sink-cmd", "ctr-app", RelationType.DEPLOYED_ON),
            SecurityEdge("ctr-app", "edr-a", RelationType.MONITORED_BY),
            SecurityEdge("edr-a", "edr-p", RelationType.DETECTED_BY),
            SecurityEdge("ctr-app", "iam-admin", RelationType.ASSUMES_ROLE),
        ]:
            graph.upsert_edge(edge)

        chains = WallbreakerDeductionEngine().deduce_all_sinks(graph)
        self.assertEqual(len(chains), 1)
        chain = chains[0]
        self.assertNotEqual(chain.chain_id, "default:sink-cmd:pruned-p1")
        self.assertEqual(chain.impact_level, ImpactLevel.HIGH)
        self.assertEqual(chain.crown_jewel_ids, [])
        self.assertEqual(chain.status, ChainStatus.MITIGATED)
        self.assertEqual(chain.broken_stage, KillChainStage.EDR_EVASION)
        self.assertTrue(any(g.stage == KillChainStage.INITIAL_ACCESS for g in chain.gates))

    def test_neo4j_chain_serialization_roundtrip_and_legacy_defaults(self) -> None:
        import json

        from wallfacer.graph.neo4j_store import deserialize_chain, serialize_chain
        from wallfacer.models import ImpactLevel

        chain = AttackChain(
            chain_id="proj:sink:1",
            target_node_id="sink",
            path_node_ids=["net", "ep", "sink"],
            project_id="proj",
            crown_jewel_ids=["rds-1"],
            impact_level=ImpactLevel.CRITICAL,
        )
        raw = serialize_chain(chain)
        restored = deserialize_chain(raw)
        self.assertEqual(restored.impact_level, ImpactLevel.CRITICAL)
        self.assertEqual(restored.crown_jewel_ids, ["rds-1"])

        legacy_payload = json.loads(raw)
        legacy_payload.pop("impact_level", None)
        legacy_payload.pop("crown_jewel_ids", None)
        legacy_restored = deserialize_chain(json.dumps(legacy_payload))
        self.assertEqual(legacy_restored.impact_level, ImpactLevel.LOW)
        self.assertEqual(legacy_restored.crown_jewel_ids, [])

    def test_security_graph_o1_adjacency_index_dedup_isolation_and_scale(self) -> None:
        import time

        graph = SecurityGraph()
        graph.upsert_node(SecurityNode("n0", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "root", project_id="p1"))
        graph.upsert_node(SecurityNode("n1", NodeType.CODE_SINK, ControlLayer.CODE, "sink", project_id="p1"))
        graph.upsert_edge(SecurityEdge("n0", "n1", RelationType.CALLS, confidence=0.5, project_id="p1"))
        graph.upsert_edge(SecurityEdge("n0", "n1", RelationType.CALLS, confidence=0.95, project_id="p1"))
        graph.upsert_edge(SecurityEdge("n0", "n1", RelationType.CALLS, confidence=0.8, project_id="p2"))

        self.assertEqual(len(graph.list_edges("p1")), 1)
        self.assertEqual(graph.outgoing("n0", "p1")[0].confidence, 0.95)
        self.assertEqual(graph.incoming("n1", "p1")[0].confidence, 0.95)
        self.assertEqual(len(graph.edges), 2)

        t0 = time.monotonic()
        for idx in range(2500):
            src = f"node-{idx}"
            dst = f"node-{idx + 1}"
            graph.upsert_node(SecurityNode(src, NodeType.CODE_ENDPOINT, ControlLayer.CODE, src, project_id="scale"))
            graph.upsert_node(SecurityNode(dst, NodeType.CODE_SINK, ControlLayer.CODE, dst, project_id="scale"))
            graph.upsert_edge(SecurityEdge(src, dst, RelationType.CALLS, project_id="scale"))
        for idx in range(2500):
            self.assertEqual(len(graph.outgoing(f"node-{idx}", "scale")), 1)
            self.assertEqual(len(graph.incoming(f"node-{idx + 1}", "scale")), 1)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 2.0)

        self.assertEqual(graph.get_project_stats("scale")["edge_count"], 2500)
        graph.clear_project("scale")
        self.assertEqual(graph.get_project_stats("scale")["edge_count"], 0)
        self.assertEqual(graph.outgoing("node-0", "scale"), [])
        self.assertEqual(len(graph.edges), 2)

    def test_workspace_pipeline_service_end_to_end(self) -> None:
        from pathlib import Path

        from wallfacer.service import WorkspacePipelineService
        from wallfacer.workspace import LocalWorkspaceManager

        benchmark_dir = Path(__file__).resolve().parent.parent / "examples" / "orders-benchmark"
        ws = LocalWorkspaceManager().load_workspace(str(benchmark_dir))
        store = SecurityGraph()
        service = WorkspacePipelineService()

        status, aligned = service.sync_and_align(ws, store, persist=False)
        self.assertGreaterEqual(status.node_count, 15)
        self.assertGreaterEqual(len(aligned), 6)

        chains = service.deduce(ws, store)
        # Signal-first default keeps the three legacy sink chains and adds
        # confluent corridor chains from high-value targets (N1-1b).
        chain_ids = {c.chain_id for c in chains}
        self.assertIn("orders-benchmark:sink-sqli-orders:1", chain_ids)
        self.assertIn("orders-benchmark:sink-sqli-orders:2", chain_ids)
        self.assertIn("orders-benchmark:sink-diag-cmd:pruned-p1", chain_ids)
        self.assertGreater(len(chains), 3)

        _, replay_results = service.verify_chains(ws, store, chains)
        self.assertGreaterEqual(len(replay_results), 1)

        _, proofs = service.close_chains(ws, store, chains, apply_sandbox=True)
        self.assertGreaterEqual(len(proofs), 2)
        self.assertTrue(all(p.closed for p in proofs))


def _ev(loc: str = "test:1", summary: str = "evidence") -> Evidence:
    return Evidence(source="unit-test", location=loc, summary=summary)


class AttackChainClosureInvariantTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_attack_chain_closed_invariants_and_sandbox_tier_level(self) -> None:
        with self.assertRaises(ValueError):
            AttackChain(
                chain_id="c-empty",
                target_node_id="s1",
                path_node_ids=["s1"],
                status=ChainStatus.CLOSED,
                closure_evidences=[],
            )

        chain = AttackChain(chain_id="c-1", target_node_id="s1", path_node_ids=["s1"])
        with self.assertRaises(ValueError):
            chain.mark_closed([Evidence(source=" ", location="x", summary="y")])

        chain.mark_closed([_ev()], sandbox_tier=SandboxTier.RULE)
        self.assertEqual(chain.status, ChainStatus.CLOSED)
        self.assertEqual(chain.verification_level, VerificationLevel.STATIC_ANALYSIS)

        chain2 = AttackChain(chain_id="c-2", target_node_id="s1", path_node_ids=["s1"])
        chain2.mark_closed([_ev()], sandbox_tier=SandboxTier.LAB)
        self.assertEqual(chain2.verification_level, VerificationLevel.SANDBOX_CONFIRMED)


class ModelsPublicApiTests(unittest.TestCase):
    """The public model vocabulary must stay exported."""

    def test_models_exports_core_vocabulary(self) -> None:
        for name in ("AttrLayer", "LabEnvironmentRef", "VerificationConfig", "VulnType"):
            self.assertIn(name, models.__all__)


if __name__ == "__main__":
    unittest.main()
