"""Batch 3 consolidation tests: collector/aligner precision, resource leaks, and CLI/MCP/Web contracts."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

from wallfacer.cli.mcp_server import WallfacerMcpServer, _is_cve_chain_id
from wallfacer.collectors.cloud import CloudCollector
from wallfacer.collectors.code_java import extract_java_class_fields
from wallfacer.graph import SecurityGraph
from wallfacer.graph.aligner import DeterministicEntityAligner
from wallfacer.graph.exploration import ExplorationGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ConnectorMode,
    ControlGate,
    ControlLayer,
    DataSourceConfig,
    Evidence,
    ExplorationNodeType,
    ExplorationStatus,
    GateVerdict,
    KillChainStage,
    NodeType,
    ProofOfClosureResult,
    RelationType,
    RemediationOption,
    SecurityNode,
    VerificationConfig,
    WorkspaceConfig,
)
from wallfacer.paths import asset_fingerprint
from wallfacer.sandbox.live_transport import perform_request
from wallfacer.service.pipeline import WorkspacePipelineService
from wallfacer.web.dashboard import DASHBOARD_HTML
from wallfacer.web.insights import list_exploration_run_summaries
from wallfacer.workspace.manager import LocalWorkspaceManager


class TestCloudCollectorAndAlignerPrecision(unittest.TestCase):
    """Verify NetworkPolicy, AWS IAM trust policy, and CI/IAM aligner precision."""

    def test_network_policy_open_egress_and_match_expressions_not_collapsed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            k8s_path = Path(td) / "netpol.yaml"
            k8s_path.write_text(
                """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: open-cidr-egress
  namespace: prod
spec:
  podSelector:
    matchExpressions:
      - key: tier
        operator: In
        values:
          - payments
  policyTypes:
    - Egress
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: missing-to-egress
  namespace: prod
spec:
  podSelector: {}
  policyTypes:
    - Egress
  egress:
    - ports:
        - protocol: TCP
          port: 443
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: strict-egress
  namespace: prod
spec:
  podSelector:
    matchExpressions:
      - key: tier
        operator: In
        values:
          - payments
  policyTypes:
    - Egress
  egress:
    - to:
        - ipBlock:
            cidr: 10.0.0.0/8
""",
                encoding="utf-8",
            )
            collector = CloudCollector()
            cfg = DataSourceConfig(
                source_id="k8s",
                layer=ControlLayer.CLOUD,
                provider="k8s",
                mode=ConnectorMode.OFFLINE_SNAPSHOT,
                location=str(k8s_path),
            )
            collected_nodes, _ = collector.collect(cfg, project_id="p1")
            nodes = {n.node_id: n for n in collected_nodes}

            self.assertFalse(nodes["netpol:prod:open-cidr-egress"].attributes["egress_restricted"])
            self.assertFalse(nodes["netpol:prod:missing-to-egress"].attributes["egress_restricted"])
            self.assertTrue(nodes["netpol:prod:strict-egress"].attributes["egress_restricted"])
            self.assertEqual(
                len(nodes["netpol:prod:strict-egress"].attributes["pod_selector_match_expressions"]),
                1,
            )

            # Verify alignment:
            # 1) CI runner with no namespace must NOT match K8s NetworkPolicy
            # 2) Pod in prod without tier=payments must NOT match strict-egress
            # 3) Pod in prod with tier=payments MUST match strict-egress
            store = SecurityGraph()
            for n in collected_nodes:
                store.upsert_node(n)
            for n in (
                SecurityNode(
                    node_id="ci:runner-1",
                    node_type=NodeType.CONTAINER,
                    layer=ControlLayer.HOST,
                    name="ci-runner",
                    attributes={"plane": "ci_runner"},
                    project_id="p1",
                ),
                SecurityNode(
                    node_id="ctr:frontend",
                    node_type=NodeType.CONTAINER,
                    layer=ControlLayer.HOST,
                    name="frontend",
                    attributes={"namespace": "prod", "labels": {"tier": "web"}},
                    project_id="p1",
                ),
                SecurityNode(
                    node_id="ctr:payments",
                    node_type=NodeType.CONTAINER,
                    layer=ControlLayer.HOST,
                    name="payments",
                    attributes={"namespace": "prod", "labels": {"tier": "payments"}},
                    project_id="p1",
                ),
            ):
                store.upsert_node(n)
            edges = DeterministicEntityAligner().align(store, project_id="p1")
            strict_targets = {
                e.source_id
                for e in edges
                if e.relation == RelationType.PROTECTED_BY
                and e.target_id == "netpol:prod:strict-egress"
            }
            self.assertEqual(strict_targets, {"ctr:payments"})
            ci_netpol_edges = [
                e
                for e in edges
                if e.source_id == "ci:runner-1" and e.relation == RelationType.PROTECTED_BY
            ]
            self.assertEqual(ci_netpol_edges, [])

    def test_aws_iam_trust_policy_requires_all_allow_statements_and_truthy_mfa(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            iam_path = Path(td) / "iam.json"
            iam_path.write_text(
                json.dumps(
                    {
                        "Roles": [
                            {
                                "RoleName": "mixed-statements",
                                "Arn": "arn:aws:iam::111122223333:role/mixed-statements",
                                "AssumeRolePolicyDocument": {
                                    "Version": "2012-10-17",
                                    "Statement": [
                                        {
                                            "Effect": "Allow",
                                            "Principal": {"AWS": "arn:aws:iam::111122223333:root"},
                                            "Action": "sts:AssumeRole",
                                            "Condition": {
                                                "Bool": {"aws:MultiFactorAuthPresent": "true"},
                                                "StringEquals": {"sts:ExternalId": "ext-123"},
                                            },
                                        },
                                        {
                                            "Effect": "Allow",
                                            "Principal": {"AWS": "*"},
                                            "Action": "sts:AssumeRole",
                                        },
                                    ],
                                },
                            },
                            {
                                "RoleName": "mfa-false-role",
                                "Arn": "arn:aws:iam::111122223333:role/mfa-false-role",
                                "AssumeRolePolicyDocument": {
                                    "Version": "2012-10-17",
                                    "Statement": [
                                        {
                                            "Effect": "Allow",
                                            "Principal": {"AWS": "arn:aws:iam::111122223333:root"},
                                            "Action": "sts:AssumeRole",
                                            "Condition": {
                                                "Bool": {"aws:MultiFactorAuthPresent": "false"}
                                            },
                                        }
                                    ],
                                },
                            },
                            {
                                "RoleName": "strict-mfa-role",
                                "Arn": "arn:aws:iam::111122223333:role/strict-mfa-role",
                                "AssumeRolePolicyDocument": {
                                    "Version": "2012-10-17",
                                    "Statement": [
                                        {
                                            "Effect": "Allow",
                                            "Principal": {"AWS": "arn:aws:iam::111122223333:root"},
                                            "Action": "sts:AssumeRole",
                                            "Condition": {
                                                "Bool": {"aws:MultiFactorAuthPresent": True},
                                                "StringEquals": {"sts:ExternalId": "ext-999"},
                                            },
                                        }
                                    ],
                                },
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )
            collected_nodes, _ = CloudCollector().collect(
                DataSourceConfig(
                    source_id="aws-iam",
                    layer=ControlLayer.IDENTITY,
                    provider="aws",
                    mode=ConnectorMode.OFFLINE_SNAPSHOT,
                    location=str(iam_path),
                ),
                project_id="p1",
            )
            nodes = {n.node_id: n for n in collected_nodes}
            self.assertFalse(nodes["iam:mixed-statements"].attributes["mfa_required"])
            self.assertFalse(nodes["iam:mixed-statements"].attributes["external_id_required"])
            self.assertFalse(nodes["iam:mixed-statements"].attributes["trust_policy_restricted"])

            self.assertFalse(nodes["iam:mfa-false-role"].attributes["mfa_required"])

            self.assertTrue(nodes["iam:strict-mfa-role"].attributes["mfa_required"])
            self.assertTrue(nodes["iam:strict-mfa-role"].attributes["external_id_required"])
            self.assertTrue(nodes["iam:strict-mfa-role"].attributes["trust_policy_restricted"])

    def test_ci_runner_assumes_roles_arn_alignment_and_namespace_disambiguation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ci_path = Path(td) / "ci.json"
            ci_path.write_text(
                json.dumps(
                    {
                        "ci_runners": [
                            {
                                "node_id": "ci:deploy",
                                "name": "deploy-runner",
                                "assumes_roles": ["arn:aws:iam::111122223333:role/deploy-prod"],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            ci_nodes, _ = CloudCollector().collect(
                DataSourceConfig(
                    source_id="ci",
                    layer=ControlLayer.CLOUD,
                    provider="ci",
                    mode=ConnectorMode.OFFLINE_SNAPSHOT,
                    location=str(ci_path),
                ),
                project_id="p1",
            )
            store = SecurityGraph()
            for n in ci_nodes:
                store.upsert_node(n)
            for n in (
                SecurityNode(
                    node_id="iam:deploy-prod",
                    node_type=NodeType.IAM_ROLE,
                    layer=ControlLayer.IDENTITY,
                    name="deploy-prod",
                    attributes={"arn": "arn:aws:iam::111122223333:role/deploy-prod"},
                    project_id="p1",
                ),
                # Two roles sharing short name "app-role" in different namespaces
                SecurityNode(
                    node_id="iam:dev-app-role",
                    node_type=NodeType.IAM_ROLE,
                    layer=ControlLayer.IDENTITY,
                    name="app-role",
                    attributes={"role_name": "app-role", "namespace": "dev"},
                    project_id="p1",
                ),
                SecurityNode(
                    node_id="iam:prod-app-role",
                    node_type=NodeType.IAM_ROLE,
                    layer=ControlLayer.IDENTITY,
                    name="app-role",
                    attributes={"role_name": "app-role", "namespace": "prod"},
                    project_id="p1",
                ),
                SecurityNode(
                    node_id="ctr:prod-worker",
                    node_type=NodeType.CONTAINER,
                    layer=ControlLayer.HOST,
                    name="prod-worker",
                    attributes={"namespace": "prod", "assumes_role": "app-role"},
                    project_id="p1",
                ),
            ):
                store.upsert_node(n)
            edges = DeterministicEntityAligner().align(store, project_id="p1")
            assumed_by_ci = {
                e.target_id
                for e in edges
                if e.source_id == "ci:deploy" and e.relation == RelationType.ASSUMES_ROLE
            }
            self.assertIn("iam:deploy-prod", assumed_by_ci)

            assumed_by_prod = {
                e.target_id
                for e in edges
                if e.source_id == "ctr:prod-worker" and e.relation == RelationType.ASSUMES_ROLE
            }
            self.assertEqual(assumed_by_prod, {"iam:prod-app-role"})


class TestJavaFieldExtractorPrecision(unittest.TestCase):
    """Verify Java class field scanning ignores method locals and return/throw statements."""

    def test_ignores_local_variables_and_return_throw_keywords(self) -> None:
        source = """\
package com.example;

@RestController
public class OrderController {
    @Autowired
    private OrderService orderService;
    private final AuditHelper auditHelper;

    public OrderDto getOrder(String id) {
        OrderDto localDto = orderService.find(id);
        if (localDto == null) {
            throw notFoundException;
        }
        return localDto;
    }
}
"""
        fields = extract_java_class_fields(source)
        self.assertEqual(
            fields["OrderController"],
            {"orderService": "OrderService", "auditHelper": "AuditHelper"},
        )


class TestResourceLeakFixes(unittest.TestCase):
    """Verify HTTPError and TwinSandbox resources are explicitly closed."""

    def test_guarded_http_request_closes_http_error(self) -> None:
        closed = {"flag": False}

        class _TrackedHttpError(urllib.error.HTTPError):
            def close(self) -> None:
                closed["flag"] = True
                super().close()

        err = _TrackedHttpError(
            url="http://127.0.0.1:8080/api",
            code=403,
            msg="Forbidden",
            hdrs=None,  # type: ignore[arg-type]
            fp=io.BytesIO(b"blocked"),
        )
        with patch("wallfacer.sandbox.live_transport.urllib.request.build_opener") as mock_build:
            mock_build.return_value.open.side_effect = err
            resp = perform_request(
                method="GET",
                base_url="http://127.0.0.1:8080",
                entry_point="/api",
                params={},
                headers={},
                body=None,
                timeout=1,
                allow_remote=False,
                verify_tls=True,
            )
        self.assertEqual(resp.status, 403)
        self.assertTrue(closed["flag"])

    def test_close_chains_closes_owned_sandbox(self) -> None:
        closed = {"count": 0}

        class _ClosableSandbox:
            def close(self) -> None:
                closed["count"] += 1

        stub_opt = RemediationOption(
            layer=ControlLayer.WAF,
            title="Block in WAF",
            action_type="waf_rule",
            estimated_cost=1.0,
        )

        class _StubPlanner:
            def plan_remediations(
                self, chain: AttackChain, store: object = None
            ) -> list[RemediationOption]:
                return [stub_opt]

            def close_chain(
                self, chain: AttackChain, opt: RemediationOption, sandbox: object
            ) -> ProofOfClosureResult:
                return ProofOfClosureResult(
                    chain_id=chain.chain_id,
                    remediation=opt,
                    closed=True,
                    evidences=(Evidence("test", "loc", "ok"),),
                )

        store = SecurityGraph()
        chain = AttackChain(
            chain_id="c1",
            project_id="p1",
            target_node_id="sink:1",
            path_node_ids=("sink:1",),
            status=ChainStatus.EXPLOITABLE,
            gates=[
                ControlGate(
                    gate_id="g1",
                    priority=1,
                    stage=KillChainStage.INITIAL_ACCESS,
                    layer=ControlLayer.WAF,
                    verdict=GateVerdict.BYPASSED,
                    description="WAF bypassed",
                )
            ],
        )
        ws = WorkspaceConfig(
            project_id="p1",
            name="p1",
            root_dir=".",
            verification=VerificationConfig(sandbox="twin"),
        )
        service = WorkspacePipelineService(LocalWorkspaceManager())
        service.planner = _StubPlanner()  # type: ignore[assignment]
        with patch(
            "wallfacer.service.pipeline.build_workspace_sandbox",
            return_value=_ClosableSandbox(),
        ):
            _, proofs = service.close_chains(ws, store, [chain], apply_sandbox=True)
        self.assertEqual(len(proofs), 1)
        self.assertEqual(closed["count"], 1)


class TestCliMcpWebContracts(unittest.TestCase):
    """Verify Batch 3 CLI, MCP, and Web contract fixes."""

    def test_is_cve_chain_id_matches_both_infix_and_suffix(self) -> None:
        self.assertTrue(_is_cve_chain_id("proj:cve:CVE-2024-0001"))
        self.assertTrue(_is_cve_chain_id("proj:host-1:cve"))
        self.assertFalse(_is_cve_chain_id("proj:sink:1"))

    def test_mcp_plan_choke_points_active_count_respects_include_mitigated(self) -> None:
        server = WallfacerMcpServer()
        ws_dir = Path("examples/orders-benchmark").resolve()
        res_default = server.call_tool(
            "wallfacer_plan_choke_points",
            {"workspace": str(ws_dir), "include_mitigated": False},
        )
        res_with_mit = server.call_tool(
            "wallfacer_plan_choke_points",
            {"workspace": str(ws_dir), "include_mitigated": True},
        )
        self.assertLessEqual(res_default["active_chain_count"], res_with_mit["active_chain_count"])

    def test_dashboard_sse_snapshot_preserves_empty_workspace_insights(self) -> None:
        # Ensure SSE empty-workspace branch passes coverageData and chokeData to renderEmptyWorkspace
        idx = DASHBOARD_HTML.index("eventSource.addEventListener('snapshot'")
        snippet = DASHBOARD_HTML[idx : idx + 1200]
        self.assertIn("renderEmptyWorkspace(statusData, coverageData, chokeData, matrixData)", snippet)
        self.assertIn("context-matrix", snippet)

    def test_resume_invalidates_removed_identity_asset(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = WorkspaceConfig(project_id="p1", name="p1", root_dir=td)
            store = SecurityGraph()
            service = WorkspacePipelineService(LocalWorkspaceManager())

            # Record a refuted intent anchored to an identity-only node "host:removed"
            graph = ExplorationGraph(project_id="p1")
            intent = graph.record_node(
                ExplorationNodeType.INTENT,
                "Check removed host",
                node_id="intent:1",
                status=ExplorationStatus.REFUTED,
                attributes={
                    "gate_key": "c1::g1",
                    "asset_fingerprint": asset_fingerprint("host:removed"),
                    "asset_fingerprint_kind": "identity",
                },
            )
            graph.record_anchor(intent.node_id, "host:removed")
            service.persist_exploration(ws, graph, run_id="run-1")

            # Now resume against a store where "host:removed" no longer exists
            resume = service.resume_exploration(ws, store, run_id="run-1")
            self.assertIn("host:removed", resume.changed_asset_ids)
            self.assertIn("intent:1", resume.invalidated_intent_ids)
            self.assertEqual(resume.reused_intent_ids, ())

    def test_list_exploration_run_summaries_respects_limit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws = WorkspaceConfig(project_id="p1", name="p1", root_dir=td)
            service = WorkspacePipelineService(LocalWorkspaceManager())
            for i in range(5):
                g = ExplorationGraph(project_id="p1")
                g.record_node(ExplorationNodeType.GOAL, f"goal-{i}", node_id=f"g:{i}")
                service.persist_exploration(ws, g, run_id=f"run-{i:02d}")
            limited = list_exploration_run_summaries(ws, total_assets_hint=1, limit=2)
            self.assertEqual(len(limited), 2)


if __name__ == "__main__":
    unittest.main()
