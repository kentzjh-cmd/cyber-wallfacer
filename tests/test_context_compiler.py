"""Unit and integration tests for S3-1 (collaboration roots) and S3-2 (VerificationContextCompiler)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from wallfacer.deduction import VerificationContextCompiler, WallbreakerDeductionEngine
from wallfacer.graph import DeterministicEntityAligner, SecurityGraph
from wallfacer.models import (
    AttackChain,
    ConnectorMode,
    ControlGate,
    ControlLayer,
    DataSourceConfig,
    EdgeOrigin,
    Evidence,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
    WorkspaceConfig,
)
from wallfacer.sandbox.local import LocalRuleSandbox
from wallfacer.service import (
    WorkspacePipelineService,
    resolve_workspace_collaboration_roots,
)
from wallfacer.workspace import LocalWorkspaceManager

_REPO_ROOT = Path(__file__).resolve().parent.parent


def _node(
    node_id: str,
    node_type: NodeType,
    layer: ControlLayer,
    name: str,
    *,
    attributes: dict[str, Any] | None = None,
    evidence: tuple[Evidence, ...] = (),
    project_id: str = "p",
) -> SecurityNode:
    return SecurityNode(
        node_id=node_id,
        node_type=node_type,
        layer=layer,
        name=name,
        attributes=attributes or {},
        evidence=evidence,
        project_id=project_id,
    )


def _edge(
    source_id: str,
    target_id: str,
    relation: RelationType | str,
    *,
    project_id: str = "p",
) -> SecurityEdge:
    return SecurityEdge(
        source_id=source_id,
        target_id=target_id,
        relation=relation,
        origin=EdgeOrigin.DETERMINISTIC,
        confidence=1.0,
        project_id=project_id,
    )


class CollaborationConfigRootTests(unittest.TestCase):
    """S3-1: collaborate() must expose both code roots and config roots."""

    def test_resolve_workspace_collaboration_roots_merges_and_deduplicates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ws_root = base / "workspace"
            code_repo = base / "external-code"
            nginx_dir = base / "external-nginx"
            waf_file = base / "external-waf" / "coraza.conf"
            ws_root.mkdir()
            code_repo.mkdir()
            nginx_dir.mkdir()
            waf_file.parent.mkdir()
            waf_file.write_text("SecRuleEngine On\n", encoding="utf-8")

            ws = WorkspaceConfig(
                project_id="p-roots",
                name="Roots",
                root_dir=str(ws_root),
                repo_paths=[str(code_repo)],
                sources=[
                    DataSourceConfig(
                        source_id="src-code",
                        layer=ControlLayer.CODE,
                        provider="semgrep-sarif",
                        mode=ConnectorMode.OFFLINE_SNAPSHOT,
                        location=str(code_repo),
                        options={"repo_paths": [str(code_repo)]},
                    ),
                    DataSourceConfig(
                        source_id="src-nginx",
                        layer=ControlLayer.CLOUD,
                        provider="nginx",
                        mode=ConnectorMode.OFFLINE_SNAPSHOT,
                        location=str(nginx_dir),
                    ),
                    DataSourceConfig(
                        source_id="src-waf",
                        layer=ControlLayer.WAF,
                        provider="modsecurity",
                        mode=ConnectorMode.OFFLINE_SNAPSHOT,
                        location=str(waf_file),
                    ),
                ],
            )

            merged = resolve_workspace_collaboration_roots(ws)
            self.assertEqual(len(merged), len(set(merged)))
            self.assertIn(ws_root.resolve(), merged)
            self.assertIn(code_repo.resolve(), merged)
            self.assertIn(nginx_dir.resolve(), merged)
            self.assertIn(waf_file.parent.resolve(), merged)

    def test_collaborate_passes_merged_code_and_config_roots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ws_root = base / "workspace"
            code_repo = base / "svc-code"
            cfg_dir = base / "infra-nginx"
            ws_root.mkdir()
            code_repo.mkdir()
            cfg_dir.mkdir()

            ws = WorkspaceConfig(
                project_id="p-collab",
                name="CollabRoots",
                root_dir=str(ws_root),
                repo_paths=[str(code_repo)],
                sources=[
                    DataSourceConfig(
                        source_id="nginx",
                        layer=ControlLayer.CLOUD,
                        provider="nginx",
                        mode=ConnectorMode.OFFLINE_SNAPSHOT,
                        location=str(cfg_dir),
                    )
                ],
            )
            graph = SecurityGraph()
            captured: dict[str, Any] = {}

            class _FakeCoordinator:
                def __init__(self, **kwargs: Any) -> None:
                    captured["allowed_roots"] = tuple(kwargs["allowed_roots"])

                def run_sync(self, **kwargs: Any) -> Any:
                    from wallfacer.deduction.collaboration import CollaborationReport

                    return CollaborationReport(
                        chains=(),
                    )

            with patch(
                "wallfacer.service.pipeline.AsyncCollaborationCoordinator",
                _FakeCoordinator,
            ):
                WorkspacePipelineService().collaborate(
                    ws,
                    graph,
                    sandbox=LocalRuleSandbox(graph),
                    initial_chains=[],
                )

            self.assertIn(code_repo.resolve(), captured["allowed_roots"])
            self.assertIn(cfg_dir.resolve(), captured["allowed_roots"])


class VerificationContextCompilerTests(unittest.TestCase):
    """S3-2: Deterministic VerificationContextCompiler rules and edge cases."""

    def test_nginx_rewrite_composition_and_single_root_rewrite(self) -> None:
        graph = SecurityGraph()
        graph.upsert_node(
            _node(
                "ing-edge",
                NodeType.INGRESS_ROUTE,
                ControlLayer.CLOUD,
                "/edge",
                attributes={
                    "path_prefix": "/edge",
                    "rewrite_target": "/api/v1/$1",
                    "service": "export-svc",
                    "server_names": ["api.example.com"],
                    "listen_ports": [443],
                    "upstream_targets": ["127.0.0.1:8080"],
                    "public": True,
                },
            )
        )
        graph.upsert_node(
            _node(
                "ep-export",
                NodeType.CODE_ENDPOINT,
                ControlLayer.CODE,
                "GET /api/v1/export",
                attributes={"path": "/api/v1/export", "method": "GET", "service": "export-svc"},
            )
        )
        graph.upsert_node(
            _node(
                "sink-sqli",
                NodeType.CODE_SINK,
                ControlLayer.CODE,
                "export_sql",
                attributes={"vuln_type": "SQLi", "file": "export-svc/app.py", "line": 42},
            )
        )

        chain = AttackChain(
            chain_id="c-rewrite",
            target_node_id="sink-sqli",
            anchor_node_id="sink-sqli",
            path_node_ids=["ing-edge", "ep-export", "sink-sqli"],
            project_id="p",
        )

        ctx = VerificationContextCompiler().compile(graph, chain)
        self.assertEqual(ctx.entry.backend_path, "/api/v1/export")
        self.assertEqual(ctx.entry.external_path, "/edge/export")
        self.assertEqual(ctx.entry.allowed_methods, ("GET",))
        self.assertTrue(ctx.entry.public_exposed)
        self.assertEqual(len(ctx.entry.ingress_hops), 1)
        self.assertEqual(ctx.entry.ingress_hops[0].listen_ports, (443,))

        # Root rewrite: /api + /$1 + /orders -> /api/orders
        graph.upsert_node(
            _node(
                "ing-root",
                NodeType.INGRESS_ROUTE,
                ControlLayer.CLOUD,
                "/api",
                attributes={"path_prefix": "/api", "rewrite_target": "/$1"},
            )
        )
        graph.upsert_node(
            _node(
                "ep-orders",
                NodeType.CODE_ENDPOINT,
                ControlLayer.CODE,
                "POST /orders",
                attributes={"path": "/orders"},
            )
        )
        root_chain = AttackChain(
            chain_id="c-root-rewrite",
            target_node_id="sink-sqli",
            anchor_node_id="sink-sqli",
            path_node_ids=["ing-root", "ep-orders", "sink-sqli"],
            project_id="p",
        )
        root_ctx = VerificationContextCompiler().compile(graph, root_chain)
        self.assertEqual(root_ctx.entry.external_path, "/api/orders")
        self.assertEqual(root_ctx.entry.allowed_methods, ("POST",))

    def test_multi_hop_ingress_rewrite_and_mismatch_warnings(self) -> None:
        graph = SecurityGraph()
        graph.upsert_node(
            _node(
                "ing-outer",
                NodeType.INGRESS_ROUTE,
                ControlLayer.CLOUD,
                "/public",
                attributes={"path_prefix": "/public", "rewrite_target": "/gw/$1"},
            )
        )
        graph.upsert_node(
            _node(
                "ing-inner",
                NodeType.INGRESS_ROUTE,
                ControlLayer.CLOUD,
                "/gw/v1",
                attributes={"path_prefix": "/gw/v1", "rewrite_target": "/internal/$1"},
            )
        )
        graph.upsert_node(
            _node(
                "ep-item",
                NodeType.CODE_ENDPOINT,
                ControlLayer.CODE,
                "/internal/items/{item_id}",
                attributes={"path": "/internal/items/{item_id}"},
            )
        )
        graph.upsert_node(
            _node(
                "sink-1",
                NodeType.CODE_SINK,
                ControlLayer.CODE,
                "cursor.execute",
                attributes={"vuln_type": "SQLi"},
            )
        )
        chain = AttackChain(
            chain_id="c-multi",
            target_node_id="sink-1",
            anchor_node_id="sink-1",
            path_node_ids=["ing-outer", "ing-inner", "ep-item", "sink-1"],
            project_id="p",
        )
        ctx = VerificationContextCompiler().compile(graph, chain)
        self.assertEqual(ctx.entry.backend_path, "/internal/items/{item_id}")
        self.assertEqual(ctx.entry.external_path, "/public/v1/items/{item_id}")
        self.assertIn("http_method_unconstrained", ctx.warnings)
        self.assertIn("waf_policy_missing", ctx.warnings)

        # Rewrite mismatch & prefix mismatch emit warnings without fabricating paths
        graph.upsert_node(
            _node(
                "ing-bad-rewrite",
                NodeType.INGRESS_ROUTE,
                ControlLayer.CLOUD,
                "/edge",
                attributes={"path_prefix": "/edge", "rewrite_target": "/other/$1"},
            )
        )
        graph.upsert_node(
            _node(
                "ing-bad-prefix",
                NodeType.INGRESS_ROUTE,
                ControlLayer.CLOUD,
                "/admin",
                attributes={"path_prefix": "/admin"},
            )
        )
        mismatch_rewrite_chain = AttackChain(
            chain_id="c-bad-rw",
            target_node_id="sink-1",
            anchor_node_id="sink-1",
            path_node_ids=["ing-bad-rewrite", "ep-item", "sink-1"],
            project_id="p",
        )
        mismatch_prefix_chain = AttackChain(
            chain_id="c-bad-pfx",
            target_node_id="sink-1",
            anchor_node_id="sink-1",
            path_node_ids=["ing-bad-prefix", "ep-item", "sink-1"],
            project_id="p",
        )
        rw_ctx = VerificationContextCompiler().compile(graph, mismatch_rewrite_chain)
        pfx_ctx = VerificationContextCompiler().compile(graph, mismatch_prefix_chain)
        self.assertEqual(rw_ctx.entry.external_path, "/internal/items/{item_id}")
        self.assertIn("ingress_rewrite_mismatch", rw_ctx.warnings)
        self.assertEqual(pfx_ctx.entry.external_path, "/internal/items/{item_id}")
        self.assertIn("ingress_prefix_mismatch", pfx_ctx.warnings)

    def test_methods_params_and_auth_middlewares(self) -> None:
        graph = SecurityGraph()
        graph.upsert_node(
            _node(
                "ep-1",
                NodeType.CODE_ENDPOINT,
                ControlLayer.CODE,
                "ANY /users/<int:user_id>/orders/:orderId",
                attributes={
                    "path": "/users/<int:user_id>/orders/:orderId",
                    "methods": ["GET", "post", "ANY"],
                    "query_params": ["filter"],
                    "body_params": ["payload"],
                    "header_params": ["X-Trace"],
                },
            )
        )
        graph.upsert_node(
            _node(
                "ep-any",
                NodeType.CODE_ENDPOINT,
                ControlLayer.CODE,
                "ANY /open",
                attributes={"path": "/open", "method": "ANY"},
            )
        )
        graph.upsert_node(
            _node(
                "auth-jwt",
                NodeType.AUTH_MIDDLEWARE,
                ControlLayer.CODE,
                "require_jwt",
                attributes={"enforced": True},
            )
        )
        graph.upsert_node(
            _node(
                "auth-soft",
                NodeType.AUTH_MIDDLEWARE,
                ControlLayer.CODE,
                "optional_session",
                attributes={"enforced": False},
            )
        )
        graph.upsert_node(
            _node(
                "sink-1",
                NodeType.CODE_SINK,
                ControlLayer.CODE,
                "eval",
                attributes={
                    "vuln_type": "RCE",
                    "exploit_hypothesis": {"parameter": "expr", "carrier": "json"},
                },
            )
        )
        graph.upsert_edge(_edge("ep-1", "auth-jwt", RelationType.GUARDED_BY_AUTH))
        graph.upsert_edge(_edge("ep-any", "auth-soft", RelationType.GUARDED_BY_AUTH))

        chain_enforced = AttackChain(
            chain_id="c-auth-on",
            target_node_id="sink-1",
            anchor_node_id="sink-1",
            path_node_ids=["ep-1", "sink-1"],
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="RCE",
                vector="HTTP POST (param=q)",
                entry_point="/users/<int:user_id>/orders/:orderId",
            ),
            project_id="p",
        )
        ctx_enforced = VerificationContextCompiler().compile(graph, chain_enforced)
        self.assertEqual(ctx_enforced.entry.allowed_methods, ("GET", "POST"))
        self.assertTrue(ctx_enforced.entry.auth_required)
        self.assertEqual(ctx_enforced.entry.auth_middlewares, ("require_jwt",))
        self.assertEqual(ctx_enforced.sink.vuln_type, "CODE_EXEC")
        for expected_param in (
            "path:user_id",
            "path:orderId",
            "query:filter",
            "body:payload",
            "header:X-Trace",
            "json:expr",
            "param:q",
        ):
            self.assertIn(expected_param, ctx_enforced.entry.parameter_hints)

        chain_soft = AttackChain(
            chain_id="c-auth-soft",
            target_node_id="sink-1",
            anchor_node_id="sink-1",
            path_node_ids=["ep-any", "sink-1"],
            project_id="p",
        )
        ctx_soft = VerificationContextCompiler().compile(graph, chain_soft)
        self.assertEqual(ctx_soft.entry.allowed_methods, ())
        self.assertFalse(ctx_soft.entry.auth_required)
        self.assertEqual(ctx_soft.entry.auth_middlewares, ("optional_session",))
        self.assertIn("http_method_unconstrained", ctx_soft.warnings)

    def test_waf_profile_protected_by_lookup_and_rule_matching(self) -> None:
        graph = SecurityGraph()
        graph.upsert_node(
            _node(
                "ing-1",
                NodeType.INGRESS_ROUTE,
                ControlLayer.CLOUD,
                "/orders",
                attributes={"path_prefix": "/orders"},
            )
        )
        graph.upsert_node(
            _node(
                "ep-1",
                NodeType.CODE_ENDPOINT,
                ControlLayer.CODE,
                "GET /orders",
                attributes={"path": "/orders", "method": "GET"},
            )
        )
        graph.upsert_node(
            _node(
                "sink-1",
                NodeType.CODE_SINK,
                ControlLayer.CODE,
                "sqlite3.execute",
                attributes={"vuln_type": "SQLi"},
            )
        )
        graph.upsert_node(
            _node(
                "waf-det",
                NodeType.WAF_POLICY,
                ControlLayer.WAF,
                "waf-detect",
                attributes={"mode": "DetectionOnly"},
            )
        )
        graph.upsert_node(
            _node(
                "waf-blk",
                NodeType.WAF_POLICY,
                ControlLayer.WAF,
                "waf-block",
                attributes={"mode": "block"},
            )
        )
        graph.upsert_node(
            _node(
                "rule-sqli",
                NodeType.WAF_RULE,
                ControlLayer.WAF,
                "942100",
                attributes={
                    "rule_id": "942100",
                    "action": "deny",
                    "variables": "ARGS",
                    "operator": "@detectSQLi",
                    "transforms": ["urlDecode", "lowercase"],
                    "tags": ["attack-sqli"],
                    "msg": "SQL Injection Attack Detected",
                },
            )
        )
        graph.upsert_node(
            _node(
                "rule-xss",
                NodeType.WAF_RULE,
                ControlLayer.WAF,
                "941100",
                attributes={
                    "rule_id": "941100",
                    "action": "deny",
                    "tags": ["attack-xss"],
                    "msg": "XSS Attack Detected",
                },
            )
        )
        # WAF_POLICY is NOT in path_node_ids; linked via PROTECTED_BY on ingress and endpoint
        graph.upsert_edge(_edge("waf-det", "ing-1", RelationType.PROTECTED_BY))
        graph.upsert_edge(_edge("ep-1", "waf-blk", RelationType.PROTECTED_BY))
        graph.upsert_edge(_edge("waf-blk", "rule-sqli", RelationType.HAS_RULE))
        graph.upsert_edge(_edge("waf-det", "rule-xss", RelationType.HAS_RULE))

        chain = AttackChain(
            chain_id="c-waf",
            target_node_id="sink-1",
            anchor_node_id="sink-1",
            path_node_ids=["ing-1", "ep-1", "sink-1"],
            project_id="p",
        )
        ctx = VerificationContextCompiler().compile(graph, chain)
        self.assertEqual(ctx.waf.policy_ids, ("waf-blk", "waf-det"))
        self.assertEqual(ctx.waf.effective_mode, "block")
        self.assertEqual(ctx.waf.matching_rule_ids, ("942100",))
        self.assertEqual(len(ctx.waf.rules), 2)
        sqli_summary = next(r for r in ctx.waf.rules if r.rule_id == "942100")
        self.assertEqual(sqli_summary.transforms, ("urlDecode", "lowercase"))
        self.assertEqual(sqli_summary.variables, "ARGS")
        self.assertTrue(sqli_summary.covers_target_vuln)

    def test_edr_profile_modes_and_blast_radius_fallback(self) -> None:
        for agent_status, policy_mode, expected_mode in (
            ("online", "block", "block"),
            ("online", "detect_only", "detect_only"),
            ("offline", "block", "offline"),
        ):
            graph = SecurityGraph()
            graph.upsert_node(
                _node(
                    "sink-1",
                    NodeType.CODE_SINK,
                    ControlLayer.CODE,
                    "os.system",
                    attributes={"vuln_type": "CMD_INJECTION"},
                )
            )
            graph.upsert_node(
                _node("ctr-1", NodeType.CONTAINER, ControlLayer.HOST, "app-ctr")
            )
            graph.upsert_node(
                _node(
                    "edr-1",
                    NodeType.EDR_AGENT,
                    ControlLayer.EDR,
                    "wazuh-1",
                    attributes={"agent_status": agent_status},
                )
            )
            graph.upsert_node(
                _node(
                    "edr-pol-1",
                    NodeType.EDR_POLICY,
                    ControlLayer.EDR,
                    "edr-pol",
                    attributes={
                        "policy_mode": policy_mode,
                        "covered_tactics": ["execution", "persistence"],
                    },
                )
            )
            graph.upsert_edge(_edge("sink-1", "ctr-1", RelationType.DEPLOYED_ON))
            graph.upsert_edge(_edge("ctr-1", "edr-1", RelationType.MONITORED_BY))
            graph.upsert_edge(_edge("edr-1", "edr-pol-1", RelationType.DETECTED_BY))

            # Empty blast_radius_node_ids triggers store.find_blast_radius fallback
            chain = AttackChain(
                chain_id=f"c-edr-{expected_mode}",
                target_node_id="sink-1",
                anchor_node_id="sink-1",
                path_node_ids=["sink-1"],
                blast_radius_node_ids=[],
                project_id="p",
            )
            ctx = VerificationContextCompiler().compile(graph, chain)
            self.assertEqual(ctx.edr.enforcement_mode, expected_mode)
            self.assertEqual(ctx.edr.agent_ids, ("edr-1",))
            self.assertEqual(ctx.edr.policy_ids, ("edr-pol-1",))
            self.assertEqual(ctx.edr.covered_tactics, ("execution", "persistence"))

    def test_determinism_json_roundtrip_and_compile_many(self) -> None:
        graph = SecurityGraph()
        graph.upsert_node(
            _node(
                "ep-1",
                NodeType.CODE_ENDPOINT,
                ControlLayer.CODE,
                "GET /items",
                attributes={"path": "/items", "method": "GET"},
            )
        )
        graph.upsert_node(
            _node(
                "sink-1",
                NodeType.CODE_SINK,
                ControlLayer.CODE,
                "db.query",
                attributes={"vuln_type": "SQLi", "file": "app.py", "line": 10},
                evidence=(
                    Evidence(source="semgrep", location="app.py:10", summary="sql"),
                ),
            )
        )
        chain = AttackChain(
            chain_id="c-det",
            target_node_id="sink-1",
            anchor_node_id="sink-1",
            path_node_ids=["ep-1", "sink-1"],
            gates=[
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    description="pending",
                    verdict=GateVerdict.UNKNOWN,
                )
            ],
            project_id="p",
        )
        compiler = VerificationContextCompiler()
        first = compiler.compile(graph, chain)
        second = compiler.compile(graph, chain)
        self.assertEqual(first, second)
        self.assertEqual(first.open_gate_ids, ("gate-p3-waf",))
        self.assertEqual(first.sink.evidence_locations, ("app.py:10",))

        payload = first.to_dict()
        dumped = json.dumps(payload, sort_keys=True)
        loaded = json.loads(dumped)
        self.assertEqual(loaded["chain_id"], "c-det")
        self.assertEqual(loaded["sink"]["vuln_type"], "SQLi")

        many = compiler.compile_many(graph, [chain])
        self.assertEqual(many, {"c-det": first})

    def test_orders_benchmark_and_eval_drift_topologies(self) -> None:
        ws_path = _REPO_ROOT / "examples" / "orders-benchmark"
        manager = LocalWorkspaceManager()
        ws = manager.load_workspace(ws_path)
        graph = SecurityGraph()
        manager.sync_sources(ws, store=graph, persist=False)
        DeterministicEntityAligner().align(
            graph, project_id=ws.project_id, bindings=ws.deployment_bindings
        )
        chains = WallbreakerDeductionEngine().deduce_all_sinks(graph, project_id=ws.project_id)
        self.assertTrue(chains)

        contexts = VerificationContextCompiler().compile_many(graph, chains, project_id=ws.project_id)
        self.assertEqual(set(contexts), {c.chain_id for c in chains})
        for chain_obj in chains:
            ctx = contexts[chain_obj.chain_id]
            self.assertTrue(ctx.sink.vuln_type)
            if chain_obj.chain_id.endswith(":pruned-p1"):
                self.assertIn("no_code_endpoint_on_path", ctx.warnings)
            else:
                self.assertEqual(ctx.entry.backend_path, "/api/v1/orders/export")
                self.assertEqual(ctx.entry.external_path, "/api/v1/orders/export")

        # Verify drift-01, drift-02, drift-03 topologies from benchmarks/eval/cases.json
        eval_cases = json.loads(
            (_REPO_ROOT / "benchmarks" / "eval" / "cases.json").read_text(encoding="utf-8")
        )["cases"]
        by_id = {c["case_id"]: c for c in eval_cases}

        for case_id in (
            "drift-01-nginx-rewrite-prefix",
            "drift-02-host-ip-identity",
            "drift-03-waf-mode-drift-detect",
        ):
            case = by_id[case_id]
            case_graph = SecurityGraph()
            pid = case_id
            for raw_n in case["nodes"]:
                case_graph.upsert_node(
                    SecurityNode(
                        node_id=raw_n["node_id"],
                        node_type=NodeType(raw_n["node_type"]),
                        layer=ControlLayer(raw_n["layer"]),
                        name=raw_n["name"],
                        attributes=dict(raw_n.get("attributes", {})),
                        project_id=pid,
                    )
                )
            for raw_e in case["edges"]:
                case_graph.upsert_edge(
                    SecurityEdge(
                        source_id=raw_e["source_id"],
                        target_id=raw_e["target_id"],
                        relation=RelationType(raw_e["relation"]),
                        origin=EdgeOrigin.DETERMINISTIC,
                        confidence=1.0,
                        project_id=pid,
                    )
                )
            DeterministicEntityAligner().align(case_graph, project_id=pid)
            case_chains = WallbreakerDeductionEngine().deduce_all_sinks(case_graph, project_id=pid)
            self.assertTrue(case_chains, f"Expected chains for {case_id}")
            ctx = VerificationContextCompiler().compile(case_graph, case_chains[0], project_id=pid)
            if case_id == "drift-01-nginx-rewrite-prefix":
                self.assertEqual(ctx.entry.backend_path, "/api/v1/export")
                self.assertEqual(ctx.entry.external_path, "/edge/export")
                self.assertEqual(ctx.waf.effective_mode, "block")
                self.assertEqual(ctx.waf.matching_rule_ids, ("942100",))
            elif case_id == "drift-02-host-ip-identity":
                self.assertEqual(ctx.edr.enforcement_mode, "block")
                self.assertEqual(ctx.edr.agent_ids, ("edr-ip",))
            elif case_id == "drift-03-waf-mode-drift-detect":
                self.assertEqual(ctx.waf.effective_mode, "detection_only")


if __name__ == "__main__":
    unittest.main()
