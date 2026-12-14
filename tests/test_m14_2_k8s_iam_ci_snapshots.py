"""M14-2 tests: K8s RBAC/NetworkPolicy, AWS IAM, and CI-runner offline snapshot collection & deduction."""

from __future__ import annotations

import unittest
from pathlib import Path

from wallfacer.closure import MinimalCostClosurePlanner
from wallfacer.deduction import WallbreakerDeductionEngine
from wallfacer.graph import DeterministicEntityAligner, SecurityGraph, find_unaligned_nodes
from wallfacer.models import ChainStatus, GateVerdict, NodeType, RelationType
from wallfacer.workspace import LocalWorkspaceManager

_K8S_IAM_CI_LAB = Path(__file__).resolve().parent.parent / "examples" / "k8s-iam-ci-lab"


class K8sIamCiSnapshotLabTests(unittest.TestCase):
    def _load_aligned_lab(self) -> tuple[SecurityGraph, str]:
        manager = LocalWorkspaceManager()
        ws = manager.load_workspace(str(_K8S_IAM_CI_LAB))
        graph = SecurityGraph()
        manager.sync_sources(ws, store=graph, persist=False)
        DeterministicEntityAligner().align(
            graph,
            project_id=ws.project_id,
            bindings=ws.deployment_bindings,
        )
        return graph, ws.project_id

    def test_lab_sync_and_alignment_produces_zero_unaligned_nodes(self) -> None:
        graph, project_id = self._load_aligned_lab()
        unaligned = find_unaligned_nodes(graph, project_id=project_id)
        self.assertEqual(unaligned, [])

        # Verify K8s RBAC, NetworkPolicy, AWS IAM, and CI runner entities were parsed
        nodes = {n.node_id: n for n in graph.list_nodes(project_id=project_id)}
        self.assertIn("sa:prod:payments-sa", nodes)
        self.assertIn("netpol:prod:payments-deny-egress", nodes)
        self.assertTrue(nodes["netpol:prod:payments-deny-egress"].attributes["egress_restricted"])
        self.assertIn("k8s-clusterrole:secret-reader-admin", nodes)
        self.assertTrue(nodes["k8s-clusterrole:secret-reader-admin"].attributes["is_admin"])
        self.assertTrue(nodes["k8s-clusterrole:secret-reader-admin"].attributes["can_read_secrets"])
        self.assertIn("iam:prod-admin-guarded", nodes)
        self.assertTrue(nodes["iam:prod-admin-guarded"].attributes["mfa_required"])
        self.assertTrue(nodes["iam:prod-admin-guarded"].attributes["external_id_required"])
        self.assertIn("ci:github-deploy-runner", nodes)

        # Verify aligned cross-layer edges
        edges = {
            (e.source_id, e.relation, e.target_id) for e in graph.list_edges(project_id=project_id)
        }
        self.assertIn(
            ("ci:github-deploy-runner", RelationType.ASSUMES_ROLE, "iam:ci-oidc-deploy"), edges
        )
        self.assertIn(
            ("iam:ci-oidc-deploy", RelationType.CAN_ASSUME_ROLE, "iam:prod-admin-unguarded"), edges
        )
        self.assertIn(
            ("sa:prod:payments-sa", RelationType.CAN_ASSUME_ROLE, "iam:payments-irsa-role"), edges
        )
        self.assertIn(
            ("ctr:payments-api:api", RelationType.PROTECTED_BY, "netpol:prod:payments-deny-egress"),
            edges,
        )
        self.assertIn(
            (
                "sa:ops:ops-toolbox-sa",
                RelationType.CAN_ASSUME_ROLE,
                "k8s-clusterrole:secret-reader-admin",
            ),
            edges,
        )

    def test_ci_runner_assume_breach_unguarded_identity_pivot_is_exploitable(self) -> None:
        graph, project_id = self._load_aligned_lab()
        engine = WallbreakerDeductionEngine()
        chains = engine.assume_breach(graph, "ci:github-deploy-runner", project_id=project_id)
        self.assertEqual(len(chains), 1)
        chain = chains[0]
        self.assertEqual(chain.status, ChainStatus.EXPLOITABLE)
        self.assertIn("cj:prod-secrets", chain.crown_jewel_ids)

        precond_gates = [g for g in chain.gates if g.gate_id.startswith("gate-precond-")]
        self.assertEqual(len(precond_gates), 1)
        self.assertEqual(precond_gates[0].verdict, GateVerdict.BYPASSED)
        self.assertEqual(
            precond_gates[0].requires_all, ("credential_exposed", "network_reachable")
        )

        pivot_gate = next(
            (g for g in chain.gates if g.gate_id == "gate-p2-identity-pivot"), None
        )
        self.assertIsNotNone(pivot_gate)
        assert pivot_gate is not None  # noqa: S101
        self.assertEqual(pivot_gate.verdict, GateVerdict.BYPASSED)
        self.assertEqual(pivot_gate.node_id, "iam:prod-admin-unguarded")

    def test_hardened_k8s_pod_with_network_policy_and_guarded_irsa_is_mitigated(self) -> None:
        graph, project_id = self._load_aligned_lab()
        engine = WallbreakerDeductionEngine()
        chains = engine.assume_breach(graph, "ctr:payments-api:api", project_id=project_id)
        self.assertEqual(len(chains), 1)
        chain = chains[0]
        self.assertEqual(chain.status, ChainStatus.MITIGATED)

        persistence_gate = next(
            (g for g in chain.gates if g.gate_id == "gate-p2-persistence"), None
        )
        self.assertIsNotNone(persistence_gate)
        assert persistence_gate is not None  # noqa: S101
        self.assertEqual(persistence_gate.verdict, GateVerdict.BLOCKED)
        self.assertEqual(persistence_gate.evidences[0].source, "k8s-networkpolicy")

        pivot_gate = next(
            (g for g in chain.gates if g.gate_id == "gate-p2-identity-pivot"), None
        )
        self.assertIsNotNone(pivot_gate)
        assert pivot_gate is not None  # noqa: S101
        self.assertEqual(pivot_gate.verdict, GateVerdict.BLOCKED)

    def test_k8s_rbac_clusterrole_binding_assume_breach_is_exploitable(self) -> None:
        graph, project_id = self._load_aligned_lab()
        engine = WallbreakerDeductionEngine()
        chains = engine.assume_breach(graph, "ctr:ops-toolbox:toolbox", project_id=project_id)
        self.assertEqual(len(chains), 1)
        chain = chains[0]
        self.assertEqual(chain.status, ChainStatus.EXPLOITABLE)
        self.assertIn("cj:k8s-cluster-secrets", chain.crown_jewel_ids)

    def test_crown_jewel_deduction_and_choke_point_convergence_on_real_fixture(self) -> None:
        graph, project_id = self._load_aligned_lab()
        engine = WallbreakerDeductionEngine()
        chains = engine.deduce_from_crown_jewels(graph, project_id=project_id)
        self.assertGreaterEqual(len(chains), 3)

        exploitable = [c for c in chains if c.status == ChainStatus.EXPLOITABLE]
        mitigated = [c for c in chains if c.status == ChainStatus.MITIGATED]
        self.assertGreaterEqual(len(exploitable), 1)
        self.assertGreaterEqual(len(mitigated), 1)

        choke_points = MinimalCostClosurePlanner().plan_choke_points(exploitable)
        self.assertTrue(choke_points)
        self.assertTrue(
            any(
                node.node_type == NodeType.IAM_ROLE
                for node in graph.list_nodes(project_id=project_id)
            )
        )


if __name__ == "__main__":
    unittest.main()
