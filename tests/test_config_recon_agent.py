"""Tests for ConfigRecon tools, multi-turn ConfigReconAgent, CLI/Web integration, and guardrails."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
import urllib.request
from pathlib import Path
from typing import Any
from unittest.mock import patch

from wallfacer.agentcore import (
    AgentBudget,
    AgentGuardrailError,
    CodeAuditSessionState,
    FindConfigReferencesTool,
    InspectConfigSectionTool,
    ReadCodeContextTool,
    RecordAlignmentEdgeTool,
    RecordConfigFindingTool,
    RegexRedactor,
    ScriptedLLMClient,
    ToolInputError,
    build_config_recon_tools,
)
from wallfacer.agentcore.code_tools import normalize_roots, resolve_confined_path
from wallfacer.cli import main as cli_main
from wallfacer.deduction import CodeAuditAgent, WallbreakerDeductionEngine
from wallfacer.graph import (
    ConfigReconAgent,
    EntityAligner,
    SecurityGraph,
    resolve_workspace_config_roots,
)
from wallfacer.models import (
    ChainStatus,
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    EdgeOrigin,
    Evidence,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
    WorkspaceConfig,
)
from wallfacer.service import merge_unique_edges

_BENCHMARK_DIR = Path(__file__).resolve().parent.parent / "examples" / "orders-benchmark"


def _http_request(url: str, method: str = "GET", payload: dict | None = None) -> tuple[int, str]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=5.0) as resp:
        return resp.status, resp.read().decode("utf-8")


class ConfigReconAndAgentTests(unittest.TestCase):
    def test_inspect_config_section_formats_outline_inspection_and_guardrails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env.local").write_text("DB_PASS=secret\n", encoding="utf-8")
            (root / "deploy.yaml").write_text(
                "apiVersion: networking.k8s.io/v1\n"
                "kind: Ingress\n"
                "metadata:\n"
                "  name: orders-ing\n"
                "  annotations:\n"
                "    nginx.ingress.kubernetes.io/rewrite-target: /internal/$1\n"
                "spec:\n"
                "  rules:\n"
                "    - host: api.example.com\n"
                "---\n"
                "apiVersion: apps/v1\n"
                "kind: Deployment\n"
                "metadata:\n"
                "  name: orders-api\n",
                encoding="utf-8",
            )
            (root / "iam.tf").write_text(
                'resource "aws_iam_role" "orders_exec" {\n'
                '  name = "OrdersExecRole"\n'
                "}\n",
                encoding="utf-8",
            )
            (root / "nginx.conf").write_text(
                "server {\n"
                "  location /public-orders/ {\n"
                "    proxy_pass http://orders-api:8080/internal/orders;\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "waf.rules").write_text(
                'SecRuleEngine On\n'
                'SecRule ARGS "@rx union\\s+select" \\\n'
                '  "id:1001,deny,status:403"\n',
                encoding="utf-8",
            )
            (root / "cloud.json").write_text(
                '{\n  "crown_jewels": [\n    {"node_id": "jewel:db"}\n  ]\n}\n',
                encoding="utf-8",
            )
            (root / "Dockerfile").write_text(
                "FROM python:3.12-slim\n"
                "USER appuser\n"
                "EXPOSE 8080\n",
                encoding="utf-8",
            )
            (root / "oversized.yaml").write_text("k: " + "x" * 500 + "\n", encoding="utf-8")

            session = CodeAuditSessionState()
            redactor = RegexRedactor()
            tool = InspectConfigSectionTool(root, redactor, session=session, max_file_bytes=350)

            # Outline-only call MUST NOT mark file as inspected
            outline = tool.execute({"path": "deploy.yaml"})
            self.assertGreaterEqual(outline["section_count"], 2)
            self.assertTrue(
                any(sec["kind"] == "yaml_document" and sec["name"] == "Ingress/orders-ing" for sec in outline["sections"])
            )
            self.assertFalse(session.has_inspected(root / "deploy.yaml"))

            # Targeted section call returns line-numbered content and marks inspected
            ing_sec = tool.execute({"path": "deploy.yaml", "section": "Ingress/orders-ing"})
            self.assertEqual(ing_sec["section_count"], 1)
            self.assertIn("rewrite-target", ing_sec["sections"][0]["content"])
            self.assertTrue(session.has_inspected(root / "deploy.yaml"))

            tf_sec = tool.execute({"path": "iam.tf", "section": "aws_iam_role"})
            self.assertEqual(tf_sec["sections"][0]["start_line"], 1)
            self.assertEqual(tf_sec["sections"][0]["end_line"], 3)

            nginx_sec = tool.execute({"path": "nginx.conf", "section": "/public-orders"})
            self.assertIn("proxy_pass", nginx_sec["sections"][0]["content"])

            waf_sec = tool.execute({"path": "waf.rules", "section": "1001"})
            self.assertEqual(waf_sec["sections"][0]["start_line"], 2)
            self.assertEqual(waf_sec["sections"][0]["end_line"], 3)

            json_sec = tool.execute({"path": "cloud.json", "section": "crown_jewels"})
            self.assertIn("jewel:db", json_sec["sections"][0]["content"])

            df_sec = tool.execute({"path": "Dockerfile", "section": "EXPOSE"})
            self.assertIn("8080", df_sec["sections"][0]["content"])

            with self.assertRaises(AgentGuardrailError):
                tool.execute({"path": ".env.local"})
            with self.assertRaises(AgentGuardrailError):
                tool.execute({"path": "../../etc/passwd"})
            with self.assertRaises(ToolInputError):
                tool.execute({"path": "oversized.yaml"})

    def test_find_config_references_priority_redaction_and_size_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "terraform").mkdir()
            (root / "terraform" / "main.tf").write_text(
                'role_arn = "OrdersRole" # key AKIAIOSFODNN7EXAMPLE\n',
                encoding="utf-8",
            )
            (root / "k8s.yaml").write_text("serviceAccountName: ordersrole\n", encoding="utf-8")
            (root / "huge.json").write_text('{"ref": "OrdersRole", "pad": "' + "a" * 300 + '"}\n', encoding="utf-8")

            session = CodeAuditSessionState()
            tool = FindConfigReferencesTool(
                root, RegexRedactor(), session=session, max_file_bytes=200
            )
            res = tool.execute({"identifier": "OrdersRole"})
            self.assertEqual(res["count"], 2)
            self.assertEqual(res["skipped_large_files"], 1)
            self.assertTrue(session.has_inspected(root / "k8s.yaml"))
            self.assertTrue(session.has_inspected(root / "terraform" / "main.tf"))
            tf_match = next(m for m in res["matches"] if m["path"].endswith("terraform/main.tf"))
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", tf_match["snippet"])
            self.assertIn("[REDACTED_AWS_ACCESS_KEY]", tf_match["snippet"])

    def test_record_alignment_edge_guardrails_and_authoritative_edge_preservation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env.local").write_text("TOKEN=abc\n", encoding="utf-8")
            (root / "nginx.conf").write_text(
                "location /public-orders {\n  proxy_pass http://orders/internal/orders;\n}\n",
                encoding="utf-8",
            )
            graph = SecurityGraph()
            graph.upsert_node(
                SecurityNode("ing:orders", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, "/public-orders", {}, "p")
            )
            graph.upsert_node(
                SecurityNode("ep:orders", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "GET /internal/orders", {}, "p")
            )
            graph.upsert_node(
                SecurityNode("ctr:orders", NodeType.CONTAINER, ControlLayer.HOST, "orders-ctr", {}, "p")
            )
            graph.upsert_edge(
                SecurityEdge(
                    "ep:orders",
                    "ctr:orders",
                    RelationType.DEPLOYED_ON,
                    (Evidence("deterministic-aligner", "service=orders", "Deterministic match"),),
                    EdgeOrigin.DETERMINISTIC,
                    1.0,
                    "p",
                )
            )

            session = CodeAuditSessionState()
            redactor = RegexRedactor()
            edge_tool = RecordAlignmentEdgeTool(graph, "p", root, redactor, session=session)

            # Uninspected file must fail with recoverable ToolInputError
            with self.assertRaises(ToolInputError):
                edge_tool.execute(
                    {
                        "source_id": "ing:orders",
                        "target_id": "ep:orders",
                        "relation": "EXPOSES",
                        "file_path": "nginx.conf",
                        "start_line": 2,
                        "summary": "Uninspected write attempt",
                    }
                )

            ReadCodeContextTool(root, redactor, session=session).execute(
                {"path": "nginx.conf", "start_line": 1, "end_line": 3}
            )

            # Security boundaries remain hard AgentGuardrailError
            with self.assertRaises(AgentGuardrailError):
                edge_tool.execute(
                    {
                        "source_id": "ing:orders",
                        "target_id": "ep:orders",
                        "relation": "EXPOSES",
                        "file_path": ".env.local",
                        "start_line": 1,
                        "summary": "bad",
                    }
                )
            with self.assertRaises(AgentGuardrailError):
                edge_tool.execute(
                    {
                        "source_id": "ing:orders",
                        "target_id": "ep:orders",
                        "relation": "EXPOSES",
                        "file_path": "../../etc/passwd",
                        "start_line": 1,
                        "summary": "bad",
                    }
                )

            # Invalid nodes, self-loops, out-of-range lines, and code relations reject with ToolInputError
            with self.assertRaises(ToolInputError):
                edge_tool.execute(
                    {
                        "source_id": "ing:orders",
                        "target_id": "missing:node",
                        "relation": "EXPOSES",
                        "file_path": "nginx.conf",
                        "start_line": 2,
                        "summary": "missing node",
                    }
                )
            with self.assertRaises(ToolInputError):
                edge_tool.execute(
                    {
                        "source_id": "ing:orders",
                        "target_id": "ing:orders",
                        "relation": "EXPOSES",
                        "file_path": "nginx.conf",
                        "start_line": 2,
                        "summary": "self loop",
                    }
                )
            with self.assertRaises(ToolInputError):
                edge_tool.execute(
                    {
                        "source_id": "ing:orders",
                        "target_id": "ep:orders",
                        "relation": "CALLS",
                        "file_path": "nginx.conf",
                        "start_line": 2,
                        "summary": "forbidden code rel",
                    }
                )
            with self.assertRaises(ToolInputError):
                edge_tool.execute(
                    {
                        "source_id": "ing:orders",
                        "target_id": "ep:orders",
                        "relation": "EXPOSES",
                        "file_path": "nginx.conf",
                        "start_line": 99,
                        "summary": "bad line",
                    }
                )

            # Valid write creates LLM_INFERRED edge with file:line evidence
            created = edge_tool.execute(
                {
                    "source_id": "ing:orders",
                    "target_id": "ep:orders",
                    "relation": "EXPOSES",
                    "file_path": "nginx.conf",
                    "start_line": 1,
                    "end_line": 2,
                    "summary": "Rewrite rule routes /public-orders to /internal/orders",
                    "confidence": 0.9,
                }
            )
            self.assertEqual(created["origin"], EdgeOrigin.LLM_INFERRED.value)
            self.assertEqual(created["confidence"], 0.9)

            # Writing over existing DETERMINISTIC edge preserves origin/confidence and appends Evidence
            preserved = edge_tool.execute(
                {
                    "source_id": "ep:orders",
                    "target_id": "ctr:orders",
                    "relation": "DEPLOYED_ON",
                    "file_path": "nginx.conf",
                    "start_line": 2,
                    "summary": "Nginx upstream confirms container service name",
                    "confidence": 0.8,
                }
            )
            self.assertEqual(preserved["origin"], EdgeOrigin.DETERMINISTIC.value)
            self.assertEqual(preserved["confidence"], 1.0)
            dep_edge = next(
                e
                for e in graph.outgoing("ep:orders", "p")
                if e.target_id == "ctr:orders" and e.relation == RelationType.DEPLOYED_ON
            )
            self.assertEqual(len(dep_edge.evidence), 2)

    def test_record_config_finding_guardrails_atomicity_and_dedup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "edr.json").write_text(
                '{\n  "policy_id": "edr:pol:prod",\n  "exclusions": ["/app/tmp"]\n}\n',
                encoding="utf-8",
            )
            graph = SecurityGraph()
            graph.upsert_node(
                SecurityNode("host:prod", NodeType.HOST, ControlLayer.HOST, "prod-1", {}, "p")
            )
            graph.upsert_node(
                SecurityNode(
                    "edr:pol:prod",
                    NodeType.EDR_POLICY,
                    ControlLayer.EDR,
                    "ProdPolicy",
                    {"policy_mode": "detect_only", "file": f"{root.name}/edr.json", "line": 2},
                    "p",
                )
            )

            session = CodeAuditSessionState()
            redactor = RegexRedactor()
            ReadCodeContextTool(root, redactor, session=session).execute(
                {"path": "edr.json", "start_line": 1, "end_line": 4}
            )
            cfg_tool = RecordConfigFindingTool(graph, "p", root, redactor, session=session)

            # Rejects code node types and ControlLayer.CODE
            with self.assertRaises(ToolInputError):
                cfg_tool.execute(
                    {
                        "node_type": "code_sink",
                        "layer": "cloud",
                        "name": "bad",
                        "file_path": "edr.json",
                        "start_line": 1,
                        "summary": "forbidden node type",
                    }
                )
            with self.assertRaises(ToolInputError):
                cfg_tool.execute(
                    {
                        "node_type": "ingress_route",
                        "layer": "code",
                        "name": "bad",
                        "file_path": "edr.json",
                        "start_line": 1,
                        "summary": "forbidden code layer",
                    }
                )

            # Rejects changing node_type of existing node
            with self.assertRaises(ToolInputError):
                cfg_tool.execute(
                    {
                        "node_id": "edr:pol:prod",
                        "node_type": "host",
                        "layer": "host",
                        "name": "mismatch",
                        "file_path": "edr.json",
                        "start_line": 2,
                        "summary": "type mismatch",
                    }
                )

            # Atomic link validation: invalid link_to_node_id must NOT leave a partial new node
            before_count = len(graph.list_nodes("p"))
            with self.assertRaises(ToolInputError):
                cfg_tool.execute(
                    {
                        "node_type": "iam_role",
                        "layer": "identity",
                        "name": "PhantomRole",
                        "file_path": "edr.json",
                        "start_line": 3,
                        "summary": "should rollback/not persist",
                        "link_to_node_id": "does:not:exist",
                        "link_relation": "ASSUMES_ROLE",
                    }
                )
            self.assertEqual(len(graph.list_nodes("p")), before_count)

            # Deduplicates on (node_type, file, line) & enriches existing edr:pol:prod safely
            enriched = cfg_tool.execute(
                {
                    "node_type": "edr_policy",
                    "layer": "edr",
                    "name": "ProdPolicy",
                    "file_path": "edr.json",
                    "start_line": 2,
                    "summary": "EDR excludes /app/tmp directory; AKIAIOSFODNN7EXAMPLE",
                    "attributes": {"exclusions": ["/app/tmp"]},
                    "link_to_node_id": "host:prod",
                    "link_relation": "DETECTED_BY",
                    "link_direction": "incoming",
                }
            )
            self.assertTrue(enriched["deduplicated"])
            self.assertEqual(enriched["node_id"], "edr:pol:prod")
            self.assertIsNotNone(enriched["linked_edge"])
            pol = graph.get_node("edr:pol:prod", "p")
            assert pol is not None
            self.assertEqual(pol.attributes["policy_mode"], "detect_only")
            self.assertEqual(pol.attributes["exclusions"], ["/app/tmp"])
            self.assertIn("[REDACTED_AWS_ACCESS_KEY]", pol.attributes["summary"])

    def test_resolve_workspace_config_roots(self) -> None:
        with tempfile.TemporaryDirectory() as ws_tmp, tempfile.TemporaryDirectory() as ext_tmp:
            ws_root = Path(ws_tmp)
            rel_infra = ws_root / "infra"
            rel_infra.mkdir()
            ext_k8s = Path(ext_tmp) / "k8s-manifests"
            ext_k8s.mkdir()
            ext_cfg_dir = Path(ext_tmp) / "waf-bundle"
            ext_cfg_dir.mkdir()
            ext_waf_file = ext_cfg_dir / "coraza.conf"
            ext_waf_file.write_text("SecRuleEngine On\n", encoding="utf-8")
            sibling_secret = ext_cfg_dir / "ssl-private.key"
            sibling_secret.write_text("PRIVATE KEY DATA\n", encoding="utf-8")

            ws = WorkspaceConfig(
                project_id="cfg-roots",
                name="Cfg Roots",
                root_dir=str(ws_root),
                repo_paths=["infra"],
                sources=[
                    DataSourceConfig("cloud", ControlLayer.CLOUD, "terraform", location=str(ext_k8s)),
                    DataSourceConfig("waf", ControlLayer.WAF, "coraza", location=str(ext_waf_file)),
                ],
            )
            roots = resolve_workspace_config_roots(ws)
            self.assertEqual(
                roots,
                (
                    ws_root.resolve(),
                    rel_infra.resolve(),
                    ext_k8s.resolve(),
                    ext_waf_file.resolve(),
                ),
            )
            self.assertNotIn(ext_cfg_dir.resolve(), roots)

    def test_config_recon_agent_e2e_bridges_nginx_rewrite_and_iam_role_to_wallbreaker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "nginx.conf").write_text(
                "server {\n"
                "  location /public-orders {\n"
                "    proxy_pass http://orders-api:8080/internal/orders;\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            (root / "iam.tf").write_text(
                'resource "aws_iam_role" "orders_exec" {\n'
                '  name = "OrdersExecRole"\n'
                "  # Grants s3/rds access to jewel:orders-db for orders-api\n"
                "}\n",
                encoding="utf-8",
            )

            graph = SecurityGraph()
            for node in (
                SecurityNode("net:internet", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, "0.0.0.0/0", {"cidr": "0.0.0.0/0"}, "p"),
                SecurityNode("ing:rewrite", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, "/public-orders", {"path_prefix": "/public-orders", "service": "orders-api"}, "p"),
                SecurityNode("ep:internal", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "GET /internal/orders", {"path": "/internal/orders", "service": "orders-api"}, "p"),
                SecurityNode("sink:sqli", NodeType.CODE_SINK, ControlLayer.CODE, "cursor.execute", {"vuln_type": "SQLi", "service": "orders-api", "file": "orders.py", "line": 12}, "p"),
                SecurityNode("ctr:orders", NodeType.CONTAINER, ControlLayer.HOST, "orders-api", {"service": "orders-api"}, "p"),
                SecurityNode("jewel:orders-db", NodeType.CROWN_JEWEL, ControlLayer.CLOUD, "OrdersDB", {}, "p"),
            ):
                graph.upsert_node(node)

            for edge in (
                SecurityEdge("net:internet", "ing:rewrite", RelationType.EXPOSED_TO, project_id="p"),
                SecurityEdge("ep:internal", "sink:sqli", RelationType.CALLS, project_id="p"),
            ):
                graph.upsert_edge(edge)

            # Scripted multi-turn ConfigReconAgent session inspects nginx.conf & iam.tf,
            # links ing:rewrite -> ep:internal (blocked from DeterministicEntityAligner by rewrite),
            # and records the Terraform IAM role linked to ctr:orders & jewel:orders-db.
            llm = ScriptedLLMClient(
                [
                    {
                        "content": "",
                        "tool_calls": [
                            {"id": "1", "function": {"name": "list_workspace_files", "arguments": {}}},
                        ],
                        "usage": {"total_tokens": 20},
                    },
                    {
                        "content": "",
                        "tool_calls": [
                            {
                                "id": "2",
                                "function": {
                                    "name": "inspect_config_section",
                                    "arguments": {"path": "nginx.conf", "section": "/public-orders"},
                                },
                            },
                            {
                                "id": "3",
                                "function": {
                                    "name": "find_config_references",
                                    "arguments": {"identifier": "orders-api"},
                                },
                            },
                        ],
                        "usage": {"total_tokens": 45},
                    },
                    {
                        "content": "",
                        "tool_calls": [
                            {
                                "id": "4",
                                "function": {
                                    "name": "record_alignment_edge",
                                    "arguments": {
                                        "source_id": "ing:rewrite",
                                        "target_id": "ep:internal",
                                        "relation": "EXPOSES",
                                        "file_path": "nginx.conf",
                                        "start_line": 2,
                                        "end_line": 4,
                                        "summary": "Nginx proxy_pass rewrites /public-orders to /internal/orders",
                                        "confidence": 0.9,
                                    },
                                },
                            },
                            {
                                "id": "5",
                                "function": {
                                    "name": "record_config_finding",
                                    "arguments": {
                                        "node_id": "iam:orders-exec",
                                        "node_type": "iam_role",
                                        "layer": "identity",
                                        "name": "OrdersExecRole",
                                        "file_path": "iam.tf",
                                        "start_line": 1,
                                        "end_line": 4,
                                        "summary": "Terraform binds OrdersExecRole for orders-api container",
                                        "link_to_node_id": "ctr:orders",
                                        "link_relation": "ASSUMES_ROLE",
                                        "link_direction": "incoming",
                                    },
                                },
                            },
                            {
                                "id": "6",
                                "function": {
                                    "name": "record_alignment_edge",
                                    "arguments": {
                                        "source_id": "iam:orders-exec",
                                        "target_id": "jewel:orders-db",
                                        "relation": "CAN_ACCESS",
                                        "file_path": "iam.tf",
                                        "start_line": 3,
                                        "summary": "IAM role policy allows access to OrdersDB",
                                        "confidence": 0.9,
                                    },
                                },
                            },
                        ],
                        "usage": {"total_tokens": 60},
                    },
                    {
                        "content": "Integrated Nginx rewrite and Terraform IAM edges.",
                        "tool_calls": [],
                        "usage": {"total_tokens": 15},
                    },
                ]
            )

            agent = ConfigReconAgent(llm_client=llm, workspace_root=root, run_deterministic=True)
            report = agent.recon(graph, project_id="p")

            self.assertIn("jewel:orders-db", report.unaligned_before)
            self.assertEqual(report.unaligned_after, ())
            self.assertIn("iam:orders-exec", report.discovered_node_ids)
            self.assertGreaterEqual(len(report.created_edges), 3)
            self.assertEqual(len(report.agent_runs), 1)
            self.assertEqual(report.batch_errors, {})

            # Wallbreaker immediately deduces the full EXPLOITABLE attack chain through the newly linked graph
            chains = WallbreakerDeductionEngine().deduce_chains(graph, "sink:sqli", project_id="p")
            self.assertEqual(len(chains), 1)
            self.assertEqual(chains[0].status, ChainStatus.EXPLOITABLE)
            self.assertIn("jewel:orders-db", chains[0].blast_radius_node_ids)

    def test_config_recon_prioritization_batch_isolation_filters_and_protocol(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            graph = SecurityGraph()
            graph.upsert_node(
                SecurityNode("waf:only", NodeType.WAF_POLICY, ControlLayer.WAF, "waf", {"file": "other.rules"}, "p")
            )
            graph.upsert_node(
                SecurityNode("ing:gap", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, "/gap", {"file": "ing.yaml"}, "p")
            )
            # Isolated node without 'file' attribute must not accidentally match target_files filter
            graph.upsert_node(
                SecurityNode("jewel:nofile", NodeType.CROWN_JEWEL, ControlLayer.CLOUD, "CoreDB", {}, "p")
            )

            det_filtered = ConfigReconAgent(
                llm_client=None, workspace_root=root, run_deterministic=False
            ).recon(graph, project_id="p", target_files=["ing.yaml"])
            self.assertEqual(det_filtered.inspected_targets, ("ing:gap",))

            # Batch isolation: batch 1 exceeds max_tool_calls=1 while batch 2 finishes cleanly
            llm = ScriptedLLMClient(
                [
                    {
                        "content": "",
                        "tool_calls": [
                            {"id": "1", "function": {"name": "list_workspace_files", "arguments": {}}},
                            {"id": "2", "function": {"name": "list_workspace_files", "arguments": {}}},
                        ],
                        "usage": {"total_tokens": 10},
                    },
                    {"content": "Batch 2 finished.", "tool_calls": [], "usage": {"total_tokens": 10}},
                ]
            )
            batched = ConfigReconAgent(
                llm_client=llm,
                workspace_root=root,
                budget=AgentBudget(max_steps=3, max_tool_calls=1, max_tokens=1000),
                batch_size=1,
                max_batches=2,
                run_deterministic=False,
            ).recon(graph, project_id="p")
            # ing:gap (isolated +45, ingress_missing_exposes +40 = 85) outranks waf:only (70) and jewel:nofile (70)
            self.assertEqual(batched.inspected_targets[0], "ing:gap")
            self.assertIn("p:config-recon:batch-1", batched.batch_errors)
            self.assertIn("p:config-recon:batch-2", batched.agent_runs)

            # Implements EntityAligner protocol (.align) & exposes 10 controlled tools
            aligner: EntityAligner = ConfigReconAgent(llm_client=None, workspace_root=root)
            self.assertIsInstance(aligner.align(graph, project_id="p"), list)
            tool_names = [t.name for t in build_config_recon_tools(graph, "p", workspace_root=root)]
            self.assertEqual(len(tool_names), 10)
            self.assertIn("inspect_config_section", tool_names)
            self.assertIn("record_alignment_edge", tool_names)
            self.assertIn("record_config_finding", tool_names)

    def test_cli_align_run_and_web_workbench_align_endpoint(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli_main(["align", "--workspace", str(_BENCHMARK_DIR), "--format", "json"])
        self.assertEqual(code, 0)
        align_payload = json.loads(buf.getvalue())
        self.assertGreaterEqual(align_payload["aligned_edges_count"], 6)
        self.assertEqual(align_payload["recon"]["project_id"], "orders-benchmark")
        self.assertEqual(align_payload["recon"]["unaligned_after"], [])

        run_buf = io.StringIO()
        with contextlib.redirect_stdout(run_buf):
            run_code = cli_main(
                [
                    "run",
                    "--workspace",
                    str(_BENCHMARK_DIR),
                    "--recon-config",
                    "--verify",
                    "--close",
                    "--format",
                    "json",
                ]
            )
        self.assertEqual(run_code, 0)
        run_payload = json.loads(run_buf.getvalue())
        run_chain_ids = {c["chain_id"] for c in run_payload["chains"]}
        self.assertIn("orders-benchmark:sink-sqli-orders:1", run_chain_ids)
        self.assertIn("orders-benchmark:sink-sqli-orders:2", run_chain_ids)
        self.assertGreater(len(run_payload["chains"]), 3)

    def test_per_batch_top_k_refreshed_candidate_catalog_and_target_file_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "extra.tf").write_text(
                'resource "aws_iam_role" "batch1_discovered" {\n  name = "DiscoveredRole"\n}\n',
                encoding="utf-8",
            )
            graph = SecurityGraph()
            # Two high-priority gaps so batch_size=1 creates 2 batches + many noise nodes > max_candidate_nodes
            graph.upsert_node(
                SecurityNode("ing:target", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, "/pay", {"service": "pay"}, "p")
            )
            graph.upsert_node(
                SecurityNode("ep:pay", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "GET /pay", {"service": "pay"}, "p")
            )
            for idx in range(20):
                graph.upsert_node(
                    SecurityNode(
                        f"res:noise:{idx:02d}",
                        NodeType.CLOUD_RESOURCE,
                        ControlLayer.CLOUD,
                        f"noise-{idx}",
                        {"service": f"noise-{idx}"},
                        "p",
                    )
                )

            llm = ScriptedLLMClient(
                [
                    # Batch 1 reads extra.tf and creates a brand-new node cfg:iam_role:...
                    {
                        "content": "",
                        "tool_calls": [
                            {"id": "1", "function": {"name": "read_code_context", "arguments": {"path": "extra.tf"}}}
                        ],
                        "usage": {"total_tokens": 10},
                    },
                    {
                        "content": "",
                        "tool_calls": [
                            {
                                "id": "2",
                                "function": {
                                    "name": "record_config_finding",
                                    "arguments": {
                                        "node_id": "iam:batch1-new",
                                        "node_type": "iam_role",
                                        "layer": "identity",
                                        "name": "DiscoveredRole",
                                        "file_path": "extra.tf",
                                        "start_line": 1,
                                        "summary": "Discovered role in batch 1 for pay",
                                        "attributes": {"service": "pay"},
                                    },
                                },
                            }
                        ],
                        "usage": {"total_tokens": 10},
                    },
                    {"content": "Batch 1 done.", "tool_calls": [], "usage": {"total_tokens": 10}},
                    # Batch 2 finishes cleanly after receiving refreshed candidate_nodes
                    {"content": "Batch 2 done.", "tool_calls": [], "usage": {"total_tokens": 10}},
                ]
            )

            report = ConfigReconAgent(
                llm_client=llm,
                workspace_root=root,
                batch_size=1,
                max_batches=2,
                run_deterministic=False,
                max_candidate_nodes=5,
            ).recon(graph, project_id="p")

            self.assertEqual(report.batch_errors, {})
            self.assertIn("iam:batch1-new", report.discovered_node_ids)

            batch1_prompt = llm.recorded_messages[0][1]["content"]
            batch1_json = json.loads(batch1_prompt.split("\n", 1)[1])
            self.assertLessEqual(len(batch1_json["candidate_nodes"]), 5)
            self.assertTrue(batch1_json["candidate_nodes_truncated"])
            self.assertEqual(batch1_json["candidate_nodes_total"], 22)
            self.assertIn("query_graph", batch1_prompt)

            # Batch 2 prompt must be refreshed and include the node discovered during Batch 1
            batch2_prompt = llm.recorded_messages[3][1]["content"]
            batch2_json = json.loads(batch2_prompt.split("\n", 1)[1])
            self.assertLessEqual(len(batch2_json["candidate_nodes"]), 5)
            self.assertEqual(batch2_json["candidate_nodes_total"], 23)
            self.assertIn("iam:batch1-new", {c["node_id"] for c in batch2_json["candidate_nodes"]})

            # target_files fallback: nodes lack 'file' attribute, so unaligned context fallback kicks in
            fallback_report = ConfigReconAgent(
                llm_client=None,
                workspace_root=root,
                run_deterministic=False,
            ).recon(graph, project_id="p", target_files=["nonexistent.yaml"])
            self.assertGreater(len(fallback_report.inspected_targets), 0)
            targets_ctx = ConfigReconAgent._build_recon_targets(graph, "p", ("nonexistent.yaml",))
            self.assertTrue(all(item.get("fallback_unaligned_context") for item in targets_ctx))

    def test_node_type_layer_validation_and_deterministic_attribute_protection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "edr_waf.yaml").write_text(
                "edr:\n  policy_mode: detect_only\nwaf:\n  mode: detection\nauth:\n  mode: jwt\n",
                encoding="utf-8",
            )
            graph = SecurityGraph()
            graph.upsert_node(
                SecurityNode(
                    "edr:det",
                    NodeType.EDR_POLICY,
                    ControlLayer.EDR,
                    "DetEDR",
                    {"policy_mode": "block", "detector": "edr-collector", "file": "edr_waf.yaml", "line": 2},
                    "p",
                )
            )
            graph.upsert_node(
                SecurityNode(
                    "waf:det",
                    NodeType.WAF_POLICY,
                    ControlLayer.WAF,
                    "DetWAF",
                    {"mode": "block", "detector": "waf-collector", "file": "edr_waf.yaml", "line": 4},
                    "p",
                )
            )

            session = CodeAuditSessionState()
            redactor = RegexRedactor()
            ReadCodeContextTool(root, redactor, session=session).execute(
                {"path": "edr_waf.yaml", "start_line": 1, "end_line": 6}
            )
            tool = RecordConfigFindingTool(graph, "p", root, redactor, session=session)

            # Rejects incompatible node_type <-> layer pairs with actionable error
            with self.assertRaises(ToolInputError) as cm_iam:
                tool.execute(
                    {
                        "node_type": "iam_role",
                        "layer": "waf",
                        "name": "WrongLayerRole",
                        "file_path": "edr_waf.yaml",
                        "start_line": 1,
                        "summary": "IAM role misplaced under waf layer",
                    }
                )
            self.assertIn("identity", str(cm_iam.exception))

            with self.assertRaises(ToolInputError) as cm_auth:
                tool.execute(
                    {
                        "node_type": "auth_middleware",
                        "layer": "code",
                        "name": "CodeAuth",
                        "file_path": "edr_waf.yaml",
                        "start_line": 5,
                        "summary": "code layer auth forbidden here",
                    }
                )
            self.assertIn("record_code_finding", str(cm_auth.exception))

            # AUTH_MIDDLEWARE under allowed gateway/WAF layer succeeds
            ok_auth = tool.execute(
                {
                    "node_type": "auth_middleware",
                    "layer": "waf",
                    "name": "GatewayJWT",
                    "file_path": "edr_waf.yaml",
                    "start_line": 5,
                    "summary": "Gateway JWT validation",
                }
            )
            self.assertEqual(ok_auth["layer"], "waf")

            # Deterministic policy_mode="block" and WAF mode="block" MUST NOT be silently overwritten
            edr_res = tool.execute(
                {
                    "node_id": "edr:det",
                    "node_type": "edr_policy",
                    "layer": "edr",
                    "name": "DetEDR",
                    "file_path": "edr_waf.yaml",
                    "start_line": 2,
                    "summary": "Saw detect_only in stale yaml; also found exclusions",
                    "attributes": {"policy_mode": "detect_only", "exclusions": ["/var/tmp"]},
                }
            )
            self.assertEqual(edr_res["protected_overrides"], ["policy_mode"])
            edr_node = graph.get_node("edr:det", "p")
            assert edr_node is not None
            self.assertEqual(edr_node.attributes["policy_mode"], "block")
            self.assertEqual(edr_node.attributes["exclusions"], ["/var/tmp"])
            self.assertEqual(len(edr_node.attributes["recon_overrides"]), 1)
            self.assertEqual(edr_node.attributes["recon_overrides"][0]["proposed_value"], "detect_only")

            waf_res = tool.execute(
                {
                    "node_id": "waf:det",
                    "node_type": "waf_policy",
                    "layer": "waf",
                    "name": "DetWAF",
                    "file_path": "edr_waf.yaml",
                    "start_line": 4,
                    "summary": "Saw detection mode in yaml",
                    "attributes": {"mode": "detection"},
                }
            )
            self.assertEqual(waf_res["protected_overrides"], ["mode"])
            waf_node = graph.get_node("waf:det", "p")
            assert waf_node is not None
            self.assertEqual(waf_node.attributes["mode"], "block")

    def test_config_section_parsers_handle_interpolations_yaml_block_scalars_and_minified_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. Terraform interpolation + comment containing unmatched '{'
            (root / "interp.tf").write_text(
                'resource "aws_iam_role" "app" {\n'
                '  name = "app-${var.env}" # comment with unmatched {\n'
                '  description = "inline } bracket"\n'
                "}\n"
                'resource "aws_s3_bucket" "logs" {\n'
                '  bucket = "logs"\n'
                "}\n",
                encoding="utf-8",
            )
            # 2. YAML ConfigMap with block scalar containing embedded nginx.conf & '---'
            (root / "configmap.yaml").write_text(
                "apiVersion: v1\n"
                "kind: ConfigMap\n"
                "metadata:\n"
                "  name: proxy-cfg\n"
                "data:\n"
                "  nginx.conf: |\n"
                "    server {\n"
                "      location / {\n"
                "        ---\n"
                "        fake_key: should_be_ignored\n"
                "      }\n"
                "    }\n"
                "---\n"
                "kind: Service\n"
                "metadata:\n"
                "  name: orders\n",
                encoding="utf-8",
            )
            # 3. Minified single-line JSON & tab-indented JSON
            (root / "mini.json").write_text(
                '{"network_entries":[{"node_id":"n1"}],"crown_jewels":[{"node_id":"db1"}]}',
                encoding="utf-8",
            )
            (root / "tabs.json").write_text(
                '{\n\t"ingress_routes": [\n\t\t{"path": "/api", "label": "}{"}\n\t]\n}\n',
                encoding="utf-8",
            )

            session = CodeAuditSessionState()
            tool = InspectConfigSectionTool(root, RegexRedactor(), session=session)

            tf_out = tool.execute({"path": "interp.tf"})
            app_sec = next(s for s in tf_out["sections"] if "aws_iam_role.app" in s["name"])
            self.assertEqual(app_sec["start_line"], 1)
            self.assertEqual(app_sec["end_line"], 4)

            cm_out = tool.execute({"path": "configmap.yaml"})
            doc_names = [s["name"] for s in cm_out["sections"] if s["kind"] == "yaml_document"]
            self.assertEqual(doc_names, ["ConfigMap/proxy-cfg", "Service/orders"])
            self.assertFalse(any("fake_key" in s["name"] for s in cm_out["sections"]))

            mini_out = tool.execute({"path": "mini.json"})
            self.assertEqual([s["name"] for s in mini_out["sections"]], ["network_entries", "crown_jewels"])
            mini_det = tool.execute({"path": "mini.json", "section": "crown_jewels"})
            self.assertIn("db1", mini_det["sections"][0]["content"])

            tab_out = tool.execute({"path": "tabs.json"})
            self.assertEqual(tab_out["sections"][0]["name"], "ingress_routes")
            self.assertEqual(tab_out["sections"][0]["end_line"], 4)

    def test_cli_run_executes_config_recon_before_code_audit_and_dedups_aligned_edges(self) -> None:
        e1 = SecurityEdge("a", "b", RelationType.EXPOSES, project_id="p")
        e2 = SecurityEdge("a", "b", RelationType.EXPOSES, project_id="p")
        e3 = SecurityEdge("b", "c", RelationType.DEPLOYED_ON, project_id="p")
        self.assertEqual(len(merge_unique_edges([e1], [e2, e3])), 2)

        call_order: list[str] = []
        orig_recon = ConfigReconAgent.recon
        orig_audit = CodeAuditAgent.audit

        def _spy_recon(
            agent_self: ConfigReconAgent,
            store: SecurityGraph,
            project_id: str = "default",
            target_files: list[str] | None = None,
            **_kwargs: object,
        ) -> object:
            call_order.append("config_recon")
            return orig_recon(agent_self, store, project_id=project_id, target_files=target_files)

        def _spy_audit(
            agent_self: CodeAuditAgent,
            store: SecurityGraph,
            project_id: str = "default",
            target_files: list[str] | None = None,
            **_kwargs: object,
        ) -> object:
            call_order.append("code_audit")
            return orig_audit(agent_self, store, project_id=project_id, target_files=target_files)

        with patch.object(ConfigReconAgent, "recon", _spy_recon), patch.object(
            CodeAuditAgent, "audit", _spy_audit
        ):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main(
                    [
                        "run",
                        "--workspace",
                        str(_BENCHMARK_DIR),
                        "--audit-code",
                        "--recon-config",
                        "--format",
                        "json",
                    ]
                )
        self.assertEqual(rc, 0)
        self.assertEqual(call_order, ["config_recon", "code_audit"])

    def test_record_tools_expose_enums_and_list_allowed_values_on_invalid_input(self) -> None:
        from wallfacer.agentcore import RegexRedactor, ToolInputError
        from wallfacer.agentcore.config_tools import (
            RecordAlignmentEdgeTool,
            RecordConfigFindingTool,
        )

        store = SecurityGraph()
        store.upsert_node(
            SecurityNode(
                node_id="proxy:caddy:/admin",
                node_type=NodeType.INGRESS_ROUTE,
                layer=ControlLayer.WAF,
                name="/admin",
                project_id="proj",
            )
        )
        store.upsert_node(
            SecurityNode(
                node_id="host:app-1",
                node_type=NodeType.HOST,
                layer=ControlLayer.HOST,
                name="app-1",
                project_id="proj",
            )
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / "Caddyfile"
            cfg.write_text("handle /admin { reverse_proxy 127.0.0.1:8080 }\n", encoding="utf-8")

            edge_tool = RecordAlignmentEdgeTool(store, "proj", root, RegexRedactor())
            rel_enum = edge_tool.input_schema["properties"]["relation"]["enum"]
            self.assertIn(RelationType.EXPOSES.value, rel_enum)
            self.assertIn(RelationType.DEPLOYED_ON.value, rel_enum)
            self.assertNotIn(RelationType.CALLS.value, rel_enum)
            self.assertNotIn(RelationType.HAS_VULNERABILITY.value, rel_enum)

            with self.assertRaises(ToolInputError) as ctx:
                edge_tool.execute(
                    {
                        "source_id": "proxy:caddy:/admin",
                        "target_id": "host:app-1",
                        "relation": "APPLIES_TO",
                        "file_path": "Caddyfile",
                        "start_line": 1,
                        "summary": "invalid relation test",
                    }
                )
            self.assertIn("allowed alignment relations", str(ctx.exception))
            self.assertIn(RelationType.DEPLOYED_ON.value, str(ctx.exception))

            finding_tool = RecordConfigFindingTool(store, "proj", root, RegexRedactor())
            props = finding_tool.input_schema["properties"]
            self.assertIn(NodeType.INGRESS_ROUTE.value, props["node_type"]["enum"])
            self.assertNotIn(ControlLayer.CODE.value, props["layer"]["enum"])
            self.assertEqual(props["link_relation"]["enum"], rel_enum)

            with self.assertRaises(ToolInputError) as ctx_nt:
                finding_tool.execute(
                    {
                        "node_type": "NOT_A_NODE",
                        "layer": "waf",
                        "name": "bad",
                        "file_path": "Caddyfile",
                        "start_line": 1,
                        "summary": "bad node type",
                    }
                )
            self.assertIn("allowed:", str(ctx_nt.exception))

            with self.assertRaises(ToolInputError) as ctx_lr:
                finding_tool.execute(
                    {
                        "node_type": NodeType.INGRESS_ROUTE.value,
                        "layer": ControlLayer.WAF.value,
                        "name": "route",
                        "file_path": "Caddyfile",
                        "start_line": 1,
                        "summary": "bad link relation",
                        "link_to_node_id": "host:app-1",
                        "link_relation": "ROUTES_TO",
                    }
                )
            self.assertIn("allowed alignment relations", str(ctx_lr.exception))


class _CountingLLMClient:
    """Scripted LLM client that counts calls and can raise on demand."""

    def __init__(self, responses: list[dict[str, Any] | Exception]) -> None:
        self._responses = list(responses)
        self.calls: int = 0
        self.prompts: list[str] = []

    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        self.calls += 1
        user_msgs = [str(m.get("content") or "") for m in messages if m.get("role") == "user"]
        self.prompts.append(user_msgs[0] if user_msgs else "")
        if not self._responses:
            return _ok_reply("Done.")
        nxt = self._responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt


def _ok_reply(content: str) -> dict[str, Any]:
    return {
        "content": content,
        "tool_calls": [],
        "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120},
    }


class ConfigReconProtectedAttrsTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_config_recon_two_call_protected_attr_bypass_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / "nginx.conf"
            cfg.write_text("server {\n  listen 80;\n}\n", encoding="utf-8")
            graph = SecurityGraph()
            graph.upsert_node(
                SecurityNode(
                    node_id="waf-1",
                    node_type=NodeType.WAF_POLICY,
                    layer=ControlLayer.WAF,
                    name="waf-1",
                    attributes={"mode": "on"},  # deterministic node without "detector"
                )
            )
            tool = RecordConfigFindingTool(graph, "default", root, RegexRedactor())
            base_args = {
                "node_id": "waf-1",
                "node_type": "waf_policy",
                "layer": "waf",
                "name": "waf-1",
                "file_path": "nginx.conf",
                "start_line": 1,
                "end_line": 3,
                "summary": "inspect waf",
                "attributes": {"mode": "off"},
            }
            tool.execute(base_args)
            tool.execute(base_args)
            node = graph.get_node("waf-1")
            assert node is not None
            self.assertEqual(node.attributes["mode"], "on")


class ExternalSourceConfinementTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_external_single_file_source_does_not_expose_parent_siblings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ws_dir = base / "workspace"
            ext_dir = base / "external-waf"
            ws_dir.mkdir()
            ext_dir.mkdir()
            waf_file = ext_dir / "coraza.conf"
            waf_file.write_text("SecRuleEngine On\n", encoding="utf-8")
            sibling = ext_dir / "sibling-secret.conf"
            sibling.write_text("secret_key=stub-sibling-secret\n", encoding="utf-8")

            roots = normalize_roots(
                ws_dir,
                [ws_dir, waf_file],
            )
            _resolved, _root = resolve_confined_path(roots, str(waf_file))
            with self.assertRaises(AgentGuardrailError):
                resolve_confined_path(roots, str(sibling))

            # InspectConfigSectionTool can inspect the declared file, not its sibling
            tool = InspectConfigSectionTool(ws_dir, RegexRedactor(), allowed_roots=[ws_dir, waf_file])
            res = tool.execute({"path": "coraza.conf"})
            self.assertEqual(res["path"], "coraza.conf")
            with self.assertRaises(AgentGuardrailError):
                tool.execute({"path": str(sibling)})

            # And WorkspaceConfig root collection agrees
            from wallfacer.graph.config_recon import resolve_workspace_config_roots

            ws = WorkspaceConfig(
                project_id="ext-file",
                name="ExtFile",
                root_dir=str(ws_dir),
                sources=[
                    DataSourceConfig(
                        "waf", ControlLayer.WAF, "coraza", mode=ConnectorMode.OFFLINE_SNAPSHOT, location=str(waf_file)
                    )
                ],
            )
            self.assertIn(waf_file.resolve(), resolve_workspace_config_roots(ws))
            self.assertNotIn(ext_dir.resolve(), resolve_workspace_config_roots(ws))


class ConfigReconCheckpointResumeTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_config_recon_batch_checkpoint_skip_and_invalidation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "nginx.conf").write_text(
                "location /api { proxy_pass http://app; }\n", encoding="utf-8"
            )
            (root / "host.json").write_text('{"edr": "none"}\n', encoding="utf-8")

            graph = SecurityGraph()
            graph.upsert_node(
                SecurityNode(
                    node_id="proxy:nginx:/api",
                    node_type=NodeType.INGRESS_ROUTE,
                    layer=ControlLayer.WAF,
                    name="/api",
                    attributes={"file": "nginx.conf", "path": "/api"},
                    project_id="p1",
                )
            )
            graph.upsert_node(
                SecurityNode(
                    node_id="host:web-01",
                    node_type=NodeType.HOST,
                    layer=ControlLayer.HOST,
                    name="web-01",
                    attributes={"file": "host.json"},
                    project_id="p1",
                )
            )

            completed_fps: dict[str, str] = {}

            def _on_batch(b_key: str, b_fp: str, _res: Any, err: str | None) -> None:
                if err is None:
                    completed_fps[b_key] = b_fp

            llm_1 = _CountingLLMClient([_ok_reply("Batch 1 done."), _ok_reply("Batch 2 done.")])
            agent_1 = ConfigReconAgent(
                llm_client=llm_1,  # type: ignore[arg-type]
                workspace_root=root,
                batch_size=1,
                max_batch_concurrency=1,
                run_deterministic=False,
            )
            agent_1.recon(graph, project_id="p1", on_batch_complete=_on_batch)
            self.assertEqual(len(completed_fps), 2)
            self.assertEqual(llm_1.calls, 2)

            llm_2 = _CountingLLMClient([])
            agent_2 = ConfigReconAgent(
                llm_client=llm_2,  # type: ignore[arg-type]
                workspace_root=root,
                batch_size=1,
                max_batch_concurrency=1,
                run_deterministic=False,
            )
            rep_2 = agent_2.recon(
                graph,
                project_id="p1",
                completed_batch_fingerprints=completed_fps,
            )
            self.assertEqual(llm_2.calls, 0)
            self.assertEqual(len(rep_2.skipped_batches), 2)

            (root / "nginx.conf").write_text(
                "location /admin { proxy_pass http://app; }\n", encoding="utf-8"
            )
            llm_3 = _CountingLLMClient([_ok_reply("Re-recon nginx.")])
            agent_3 = ConfigReconAgent(
                llm_client=llm_3,  # type: ignore[arg-type]
                workspace_root=root,
                batch_size=1,
                max_batch_concurrency=1,
                run_deterministic=False,
            )
            rep_3 = agent_3.recon(
                graph,
                project_id="p1",
                completed_batch_fingerprints=completed_fps,
            )
            self.assertEqual(llm_3.calls, 1)
            self.assertEqual(len(rep_3.skipped_batches), 1)


class ConfigReconBudgetTests(unittest.TestCase):
    """Config recon must stop when the cumulative agent budget is exhausted."""

    def test_config_recon_agent_stops_when_cumulative_budget_is_exhausted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_file = root / "app.conf"
            cfg_file.write_text("server { listen 80; }\n", encoding="utf-8")
            store = SecurityGraph()
            for idx in range(4):
                store.upsert_node(
                    SecurityNode(
                        f"waf:{idx}",
                        NodeType.WAF_POLICY,
                        ControlLayer.WAF,
                        f"waf-{idx}",
                        {"file": "app.conf"},
                        "p",
                    )
                )

            llm = ScriptedLLMClient(
                [
                    {
                        "content": "done",
                        "tool_calls": [],
                        "usage": {"prompt_tokens": 60, "completion_tokens": 40, "total_tokens": 100},
                    }
                    for _ in range(4)
                ]
            )
            agent = ConfigReconAgent(
                llm_client=llm,
                workspace_root=root,
                budget=AgentBudget(max_tokens=100),
                batch_size=1,
                max_batches=4,
                run_deterministic=False,
            )
            report = agent.recon(store, project_id="p")
            total_tokens = sum(run.tokens_used for run in report.agent_runs.values())
            self.assertEqual(total_tokens, 100)
            self.assertEqual(len(llm.recorded_messages), 1)
            self.assertTrue(
                any("Cumulative AgentBudget exhausted" in msg for msg in report.batch_errors.values())
            )

    def test_early_stops_llm_when_zero_unaligned_and_no_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / "nginx.conf"
            cfg.write_text("server { location /api { proxy_pass http://app; } }\n", encoding="utf-8")
            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    "ing-1",
                    NodeType.INGRESS_ROUTE,
                    ControlLayer.CLOUD,
                    "/api",
                    {"file": "nginx.conf", "path_prefix": "/api"},
                    project_id="p",
                )
            )
            store.upsert_node(
                SecurityNode(
                    "ep-1",
                    NodeType.CODE_ENDPOINT,
                    ControlLayer.CODE,
                    "/api",
                    {"path": "/api"},
                    project_id="p",
                )
            )
            store.upsert_edge(
                SecurityEdge("ing-1", "ep-1", RelationType.EXPOSES, project_id="p")
            )
            llm = ScriptedLLMClient([{"content": "should not run", "tool_calls": []}])
            agent = ConfigReconAgent(
                llm_client=llm,
                workspace_root=root,
                run_deterministic=False,
            )
            report = agent.recon(store, project_id="p")
            self.assertEqual(report.unaligned_before, ())
            self.assertEqual(report.unaligned_after, ())
            self.assertEqual(len(llm.recorded_messages), 0)
            self.assertEqual(report.agent_runs, {})

    def test_early_stops_llm_when_deterministic_align_clears_unaligned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = root / "nginx.conf"
            cfg.write_text("server { location /api { proxy_pass http://app; } }\n", encoding="utf-8")
            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    "ing-1",
                    NodeType.INGRESS_ROUTE,
                    ControlLayer.CLOUD,
                    "/api",
                    {"file": "nginx.conf", "path_prefix": "/api", "service": "orders"},
                    project_id="p",
                )
            )
            store.upsert_node(
                SecurityNode(
                    "ep-1",
                    NodeType.CODE_ENDPOINT,
                    ControlLayer.CODE,
                    "/api",
                    {"path": "/api", "service": "orders"},
                    project_id="p",
                )
            )
            llm = ScriptedLLMClient([{"content": "should not run", "tool_calls": []}])
            agent = ConfigReconAgent(
                llm_client=llm,
                workspace_root=root,
                run_deterministic=True,
            )
            report = agent.recon(store, project_id="p")
            self.assertTrue(report.unaligned_before)
            self.assertEqual(report.unaligned_after, ())
            self.assertEqual(len(llm.recorded_messages), 0)
            self.assertEqual(report.agent_runs, {})


if __name__ == "__main__":
    unittest.main()
