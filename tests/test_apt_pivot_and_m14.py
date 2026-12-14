"""M14-1 tests: Identity Pivot transitions and local Gate/Edge requires_all AND preconditions."""

from __future__ import annotations

import unittest

from wallfacer.cli.render import _serialize_chain
from wallfacer.cli.sarif import chains_to_sarif
from wallfacer.deduction import WallbreakerDeductionEngine
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    ChainStatus,
    ControlLayer,
    GateVerdict,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
)
from wallfacer.workspace import WorkspaceStatus


class IdentityPivotTests(unittest.TestCase):
    def test_assume_breach_identity_pivot_to_privileged_role_is_exploitable(self) -> None:
        graph = SecurityGraph()
        for node in (
            SecurityNode(
                "pod:ci-runner",
                NodeType.CONTAINER,
                ControlLayer.HOST,
                "ci-runner",
                {"privileged": False, "egress_open": True, "readonly_rootfs": False},
            ),
            SecurityNode(
                "role:ci-readonly",
                NodeType.IAM_ROLE,
                ControlLayer.IDENTITY,
                "ci-readonly",
                {"is_admin": False, "mfa_required": False},
            ),
            SecurityNode(
                "role:prod-admin",
                NodeType.IAM_ROLE,
                ControlLayer.IDENTITY,
                "prod-admin",
                {"is_admin": True, "permissions": ["*:*"], "mfa_required": False},
            ),
            SecurityNode(
                "cj:prod-db",
                NodeType.CROWN_JEWEL,
                ControlLayer.CLOUD,
                "prod-db",
                {"sensitivity": "critical"},
            ),
        ):
            graph.upsert_node(node)

        for edge in (
            SecurityEdge("pod:ci-runner", "role:ci-readonly", RelationType.ASSUMES_ROLE),
            SecurityEdge("role:ci-readonly", "role:prod-admin", RelationType.CAN_ASSUME_ROLE),
            SecurityEdge("role:prod-admin", "cj:prod-db", RelationType.CAN_ACCESS),
        ):
            graph.upsert_edge(edge)

        chains = WallbreakerDeductionEngine().assume_breach(graph, "pod:ci-runner")
        self.assertEqual(len(chains), 1)
        chain = chains[0]
        self.assertEqual(chain.status, ChainStatus.EXPLOITABLE)
        pivot_gate = next(
            (g for g in chain.gates if g.gate_id == "gate-p2-identity-pivot"), None
        )
        self.assertIsNotNone(pivot_gate)
        assert pivot_gate is not None  # noqa: S101
        self.assertEqual(pivot_gate.verdict, GateVerdict.BYPASSED)
        self.assertEqual(pivot_gate.node_id, "role:prod-admin")
        self.assertTrue(pivot_gate.evidences)

    def test_guarded_identity_pivot_blocks_crown_jewel_chain(self) -> None:
        graph = SecurityGraph()
        for node in (
            SecurityNode(
                "role:dev",
                NodeType.IAM_ROLE,
                ControlLayer.IDENTITY,
                "dev-role",
                {"is_admin": False, "mfa_required": False},
            ),
            SecurityNode(
                "role:ops-scoped",
                NodeType.IAM_ROLE,
                ControlLayer.IDENTITY,
                "ops-scoped",
                {
                    "is_admin": False,
                    "permissions": ["s3:GetObject"],
                    "mfa_required": True,
                    "trust_policy_restricted": True,
                },
            ),
            SecurityNode(
                "cj:billing-bucket",
                NodeType.CROWN_JEWEL,
                ControlLayer.CLOUD,
                "billing-bucket",
            ),
        ):
            graph.upsert_node(node)

        for edge in (
            SecurityEdge("role:dev", "role:ops-scoped", RelationType.CAN_ASSUME_ROLE),
            SecurityEdge("role:ops-scoped", "cj:billing-bucket", RelationType.CAN_ACCESS),
        ):
            graph.upsert_edge(edge)

        chains = WallbreakerDeductionEngine().deduce_from_crown_jewels(graph)
        self.assertEqual(len(chains), 1)
        chain = chains[0]
        self.assertEqual(chain.status, ChainStatus.MITIGATED)
        pivot_gate = next(
            (g for g in chain.gates if g.gate_id == "gate-p2-identity-pivot"), None
        )
        self.assertIsNotNone(pivot_gate)
        assert pivot_gate is not None  # noqa: S101
        self.assertEqual(pivot_gate.verdict, GateVerdict.BLOCKED)
        self.assertEqual(pivot_gate.node_id, "role:ops-scoped")


class LocalEdgePreconditionsTests(unittest.TestCase):
    def _build_precondition_graph(
        self,
        *,
        network_reachable: bool,
        credential_exposed: bool,
    ) -> SecurityGraph:
        graph = SecurityGraph()
        for node in (
            SecurityNode(
                "host:ci-agent",
                NodeType.HOST,
                ControlLayer.HOST,
                "ci-agent",
                {
                    "credential_exposed": credential_exposed,
                    "network_reachable": network_reachable,
                    "egress_open": network_reachable,
                    "readonly_rootfs": False,
                },
            ),
            SecurityNode(
                "role:deploy",
                NodeType.IAM_ROLE,
                ControlLayer.IDENTITY,
                "deploy-role",
                {"is_admin": True, "mfa_required": True},
            ),
            SecurityNode(
                "cj:prod-secrets",
                NodeType.CROWN_JEWEL,
                ControlLayer.CLOUD,
                "prod-secrets",
            ),
        ):
            graph.upsert_node(node)

        graph.upsert_edge(
            SecurityEdge(
                "host:ci-agent",
                "role:deploy",
                RelationType.ASSUMES_ROLE,
                requires_all=("credential_exposed", "network_reachable"),
            )
        )
        graph.upsert_edge(
            SecurityEdge("role:deploy", "cj:prod-secrets", RelationType.CAN_ACCESS)
        )
        return graph

    def test_requires_all_blocks_when_any_conjunct_is_missing(self) -> None:
        graph = self._build_precondition_graph(
            network_reachable=False,
            credential_exposed=True,
        )
        chains = WallbreakerDeductionEngine().assume_breach(graph, "host:ci-agent")
        self.assertEqual(len(chains), 1)
        chain = chains[0]
        self.assertEqual(chain.status, ChainStatus.MITIGATED)
        precond_gates = [g for g in chain.gates if g.gate_id.startswith("gate-precond-")]
        self.assertEqual(len(precond_gates), 1)
        gate = precond_gates[0]
        self.assertEqual(gate.verdict, GateVerdict.BLOCKED)
        self.assertEqual(gate.requires_all, ("credential_exposed", "network_reachable"))
        self.assertIn("network_reachable", gate.description)

    def test_requires_all_passes_when_all_conjuncts_are_satisfied_and_wire_compatible(self) -> None:
        graph = self._build_precondition_graph(
            network_reachable=True,
            credential_exposed=True,
        )
        chains = WallbreakerDeductionEngine().assume_breach(graph, "host:ci-agent")
        self.assertEqual(len(chains), 1)
        chain = chains[0]
        self.assertEqual(chain.status, ChainStatus.EXPLOITABLE)
        precond_gates = [g for g in chain.gates if g.gate_id.startswith("gate-precond-")]
        self.assertEqual(len(precond_gates), 1)
        self.assertEqual(precond_gates[0].verdict, GateVerdict.BYPASSED)

        # Wire compatibility check: CLI JSON serialization and SARIF export succeed cleanly.
        serialized = _serialize_chain(chain)
        self.assertEqual(serialized["status"], "exploitable")
        sarif = chains_to_sarif(
            WorkspaceStatus(project_id="default", workspace_name="m14-test"),
            chains,
        )
        self.assertEqual(len(sarif["runs"][0]["results"]), 1)

    def test_explicit_node_and_attribute_precondition_syntax(self) -> None:
        graph = SecurityGraph()
        for node in (
            SecurityNode(
                "net:internal",
                NodeType.NETWORK_ENTRY,
                ControlLayer.CLOUD,
                "internal-net",
                {"public_exposed": True},
            ),
            SecurityNode(
                "ep:admin",
                NodeType.CODE_ENDPOINT,
                ControlLayer.CODE,
                "/admin",
                {"path": "/admin"},
            ),
            SecurityNode(
                "sink:export",
                NodeType.CODE_SINK,
                ControlLayer.CODE,
                "export",
                {"vuln_type": "IDOR", "file": "app.py", "line": 10},
            ),
            SecurityNode(
                "cfg:feature",
                NodeType.CLOUD_RESOURCE,
                ControlLayer.CLOUD,
                "feature-flag",
                {"allow_impersonation": True},
            ),
        ):
            graph.upsert_node(node)

        graph.upsert_edge(
            SecurityEdge("net:internal", "ep:admin", RelationType.ALLOWS_TRAFFIC)
        )
        graph.upsert_edge(
            SecurityEdge(
                "ep:admin",
                "sink:export",
                RelationType.CALLS,
                requires_all=("node:net:internal", "cfg:feature.allow_impersonation=true"),
            )
        )
        chains = WallbreakerDeductionEngine().deduce_all_sinks(graph)
        self.assertEqual(len(chains), 1)
        precond_gates = [g for g in chains[0].gates if g.gate_id.startswith("gate-precond-")]
        self.assertEqual(len(precond_gates), 1)
        self.assertEqual(precond_gates[0].verdict, GateVerdict.BYPASSED)


if __name__ == "__main__":
    unittest.main()
