"""Smoke tests for core domain models and security graph primitives."""

from __future__ import annotations

import unittest

from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    Evidence,
    GateVerdict,
    NodeType,
    SecurityEdge,
    SecurityNode,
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


if __name__ == "__main__":
    unittest.main()
