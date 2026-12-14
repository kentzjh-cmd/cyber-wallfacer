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
from wallfacer.workspace.runs import _serialize_chain as _serialize_run_chain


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

    def test_guarded_privileged_role_blocks_pivot_while_keeping_iam_risk_orthogonal(self) -> None:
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
                "role:prod-admin-guarded",
                NodeType.IAM_ROLE,
                ControlLayer.IDENTITY,
                "prod-admin-guarded",
                {
                    "is_admin": True,
                    "permissions": ["*:*"],
                    "mfa_required": True,
                    "trust_policy_restricted": True,
                    "external_id_required": True,
                },
            ),
            SecurityNode(
                "cj:prod-db",
                NodeType.CROWN_JEWEL,
                ControlLayer.CLOUD,
                "prod-db",
            ),
        ):
            graph.upsert_node(node)

        for edge in (
            SecurityEdge("role:dev", "role:prod-admin-guarded", RelationType.CAN_ASSUME_ROLE),
            SecurityEdge("role:prod-admin-guarded", "cj:prod-db", RelationType.CAN_ACCESS),
        ):
            graph.upsert_edge(edge)

        chains = WallbreakerDeductionEngine().deduce_from_crown_jewels(graph)
        self.assertEqual(len(chains), 1)
        chain = chains[0]
        self.assertEqual(chain.status, ChainStatus.MITIGATED)
        pivot_gate = next(
            (g for g in chain.gates if g.gate_id == "gate-p2-identity-pivot"), None
        )
        iam_gate = next((g for g in chain.gates if g.gate_id == "gate-p2-iam"), None)
        lateral_gate = next((g for g in chain.gates if g.gate_id == "gate-p1-lateral"), None)
        self.assertIsNotNone(pivot_gate)
        self.assertIsNotNone(iam_gate)
        self.assertIsNotNone(lateral_gate)
        assert pivot_gate is not None  # noqa: S101
        assert iam_gate is not None  # noqa: S101
        assert lateral_gate is not None  # noqa: S101
        self.assertEqual(pivot_gate.verdict, GateVerdict.BLOCKED)
        self.assertEqual(pivot_gate.node_id, "role:prod-admin-guarded")
        self.assertEqual(iam_gate.verdict, GateVerdict.BYPASSED)
        self.assertEqual(lateral_gate.verdict, GateVerdict.BYPASSED)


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

        # Wire compatibility check: CLI JSON, run audit JSON, and SARIF export preserve requires_all
        # only on gates that declare preconditions (omitted when empty).
        serialized = _serialize_chain(chain)
        self.assertEqual(serialized["status"], "exploitable")
        cli_precond = next(
            g for g in serialized["gates"] if g["gate_id"].startswith("gate-precond-")
        )
        self.assertEqual(
            cli_precond["requires_all"], ["credential_exposed", "network_reachable"]
        )
        cli_other = next(
            g for g in serialized["gates"] if not g["gate_id"].startswith("gate-precond-")
        )
        self.assertNotIn("requires_all", cli_other)

        run_serialized = _serialize_run_chain(chain)
        run_precond = next(
            g for g in run_serialized["gates"] if g["gate_id"].startswith("gate-precond-")
        )
        self.assertEqual(
            run_precond["requires_all"], ["credential_exposed", "network_reachable"]
        )
        run_other = next(
            g for g in run_serialized["gates"] if not g["gate_id"].startswith("gate-precond-")
        )
        self.assertNotIn("requires_all", run_other)

        sarif = chains_to_sarif(
            WorkspaceStatus(project_id="default", workspace_name="m14-test"),
            chains,
        )
        self.assertEqual(len(sarif["runs"][0]["results"]), 1)
        sarif_evidences = sarif["runs"][0]["results"][0]["properties"]["evidences"]
        sarif_precond = next(
            ev for ev in sarif_evidences if ev["gate_id"].startswith("gate-precond-")
        )
        self.assertEqual(
            sarif_precond["requires_all"], ["credential_exposed", "network_reachable"]
        )
        sarif_other = next(
            ev for ev in sarif_evidences if not ev["gate_id"].startswith("gate-precond-")
        )
        self.assertNotIn("requires_all", sarif_other)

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

    def test_dotted_node_id_precondition_uses_rsplit(self) -> None:
        graph = SecurityGraph()
        for node in (
            SecurityNode(
                "host:10.0.0.5",
                NodeType.HOST,
                ControlLayer.HOST,
                "10.0.0.5",
                {"privileged": True, "egress_open": True, "readonly_rootfs": False},
            ),
            SecurityNode(
                "svc:api.prod.internal",
                NodeType.CLOUD_RESOURCE,
                ControlLayer.CLOUD,
                "api.prod.internal",
                {"allow_impersonation": True},
            ),
            SecurityNode(
                "cj:prod-db",
                NodeType.CROWN_JEWEL,
                ControlLayer.CLOUD,
                "prod-db",
            ),
        ):
            graph.upsert_node(node)

        graph.upsert_edge(
            SecurityEdge(
                "host:10.0.0.5",
                "cj:prod-db",
                RelationType.CAN_ACCESS,
                requires_all=(
                    "host:10.0.0.5.privileged=true",
                    "svc:api.prod.internal.allow_impersonation=true",
                ),
            )
        )
        chains = WallbreakerDeductionEngine().assume_breach(graph, "host:10.0.0.5")
        self.assertEqual(len(chains), 1)
        precond_gates = [g for g in chains[0].gates if g.gate_id.startswith("gate-precond-")]
        self.assertEqual(len(precond_gates), 1)
        self.assertEqual(precond_gates[0].verdict, GateVerdict.BYPASSED)

    def test_credential_exposed_does_not_treat_missing_mfa_as_exposed_credential(self) -> None:
        graph = SecurityGraph()
        for node in (
            SecurityNode(
                "host:ci-agent",
                NodeType.HOST,
                ControlLayer.HOST,
                "ci-agent",
                {
                    "credential_exposed": False,
                    "imdsv1": False,
                    "secret_exposed": False,
                    "network_reachable": True,
                    "egress_open": True,
                    "readonly_rootfs": False,
                },
            ),
            SecurityNode(
                "role:no-mfa-role",
                NodeType.IAM_ROLE,
                ControlLayer.IDENTITY,
                "no-mfa-role",
                {"is_admin": False, "mfa_required": False},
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
                "role:no-mfa-role",
                RelationType.ASSUMES_ROLE,
                requires_all=("credential_exposed", "no_mfa"),
            )
        )
        graph.upsert_edge(
            SecurityEdge("role:no-mfa-role", "cj:prod-secrets", RelationType.CAN_ACCESS)
        )

        chains = WallbreakerDeductionEngine().assume_breach(graph, "host:ci-agent")
        self.assertEqual(len(chains), 1)
        self.assertEqual(chains[0].status, ChainStatus.MITIGATED)
        precond_gates = [g for g in chains[0].gates if g.gate_id.startswith("gate-precond-")]
        self.assertEqual(len(precond_gates), 1)
        gate = precond_gates[0]
        self.assertEqual(gate.verdict, GateVerdict.BLOCKED)
        self.assertIn("credential_exposed", gate.description)
        self.assertIn("satisfied=['no_mfa']", gate.evidences[0].summary)


if __name__ == "__main__":
    unittest.main()
