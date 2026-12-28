"""Tests for AST source auditing, cross-file call graph, controlled code tools, and CodeAuditAgent."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
import urllib.request
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any

from wallfacer.agentcore import (
    AgentBudget,
    AgentGuardrailError,
    AgentHarness,
    CodeAuditSessionState,
    FindCallersTool,
    GetFileOutlineTool,
    ListWorkspaceFilesTool,
    ReadCodeContextTool,
    RecordCodeFindingTool,
    RegexRedactor,
    ReviewAstFindingTool,
    ScriptedLLMClient,
    SearchCodeTool,
    ToolInputError,
    build_code_audit_tools,
)
from wallfacer.cli import main as cli_main
from wallfacer.collectors import CodeCollector
from wallfacer.deduction import (
    CodeAuditAgent,
    WallbreakerDeductionEngine,
    resolve_workspace_code_roots,
)
from wallfacer.graph import DeterministicEntityAligner, SecurityGraph
from wallfacer.models import (
    ChainStatus,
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
from wallfacer.paths import canonical_path

_BENCHMARK_DIR = Path(__file__).resolve().parent.parent / "examples" / "orders-benchmark"


def _http_request(url: str, method: str = "GET", payload: dict | None = None) -> tuple[int, str]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if payload is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=5.0) as resp:
        return resp.status, resp.read().decode("utf-8")


class CodeAuditAndAgentTests(unittest.TestCase):
    def test_code_collector_ast_sinks_router_auth_and_cross_file_callgraph(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "svc"
            repo.mkdir()
            (repo / "dao.py").write_text(
                "import requests\n\n"
                "def query_orders(cursor, order_id):\n"
                '    sql = f"SELECT * FROM orders WHERE id = \'{order_id}\'"\n'
                "    return cursor.execute(sql)\n\n"
                "def fetch_webhook(target_url):\n"
                "    return requests.get(target_url)\n",
                encoding="utf-8",
            )
            (repo / "service.py").write_text(
                "from svc import dao\n\n"
                "def search_orders(cursor, order_id, callback_url):\n"
                "    dao.fetch_webhook(callback_url)\n"
                "    return dao.query_orders(cursor, order_id)\n",
                encoding="utf-8",
            )
            (repo / "routes.py").write_text(
                "from svc import service\n\n"
                "router = APIRouter(dependencies=[Depends(verify_token)])\n\n"
                "@app.get('/orders/search')\n"
                "def ep_search(order_id, callback_url):\n"
                "    return service.search_orders(None, order_id, callback_url)\n\n"
                "@router.post('/admin/sync')\n"
                "def ep_admin():\n"
                "    return 'ok'\n",
                encoding="utf-8",
            )
            sarif = repo / "scan.sarif.json"
            sarif.write_text(
                json.dumps(
                    {
                        "runs": [
                            {
                                "tool": {
                                    "driver": {
                                        "name": "Semgrep OSS",
                                        "semanticVersion": "1.188.0",
                                        "rules": [
                                            {
                                                "id": "python.lang.security.audit.formatted-sql-query",
                                                "properties": {"tags": ["CWE-89: SQL Injection"]},
                                            },
                                            {
                                                "id": "python.requests.security.disabled-cert-validation",
                                                "properties": {"tags": ["CWE-918: Server-Side Request Forgery (SSRF)"]},
                                            },
                                        ],
                                    }
                                },
                                "results": [
                                    {
                                        "ruleId": "python.lang.security.audit.formatted-sql-query",
                                        "message": {"text": "dynamic SQL"},
                                        "locations": [
                                            {
                                                "physicalLocation": {
                                                    "artifactLocation": {"uri": "svc/dao.py"},
                                                    "region": {"startLine": 4},
                                                }
                                            }
                                        ],
                                    },
                                    {
                                        "ruleId": "python.requests.security.disabled-cert-validation",
                                        "message": {"text": "outbound request with user-controlled URL"},
                                        "locations": [
                                            {
                                                "physicalLocation": {
                                                    "artifactLocation": {"uri": "svc/dao.py"},
                                                    "region": {"startLine": 8},
                                                }
                                            }
                                        ],
                                    },
                                ],
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            cfg = DataSourceConfig(
                source_id="code-ast",
                layer=ControlLayer.CODE,
                provider="semgrep-sarif",
                location=str(repo),
                options={"service": "orders-api"},
            )
            nodes, edges = CodeCollector().collect(cfg, project_id="proj-ast")
            sinks = [n for n in nodes if n.node_type == NodeType.CODE_SINK]
            vuln_types = {n.attributes["vuln_type"] for n in sinks}
            self.assertIn("SQLi", vuln_types)
            self.assertIn("SSRF", vuln_types)

            # Router-level Depends(verify_token) must guard @router.post('/admin/sync')
            admin_auth_edges = [
                e
                for e in edges
                if e.source_id == "ep:post:/admin/sync"
                and e.relation == RelationType.GUARDED_BY_AUTH
            ]
            self.assertEqual(len(admin_auth_edges), 1)
            self.assertEqual(admin_auth_edges[0].target_id, "auth:verify_token")

            # Cross-file callgraph links ep:get:/orders/search -> SQLi & SSRF sinks in dao.py
            ep_calls = [
                e
                for e in edges
                if e.source_id == "ep:get:/orders/search" and e.relation == RelationType.CALLS
            ]
            self.assertEqual(len(ep_calls), 2)
            self.assertTrue(
                all(e.evidence[0].source == "python-ast-callgraph" for e in ep_calls)
            )
            self.assertTrue(
                any("ep_search -> search_orders -> query_orders" in e.evidence[0].summary for e in ep_calls)
            )

    def test_code_collector_binds_sarif_sink_to_python_route(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo = root / "app"
            repo.mkdir()
            (repo / "handlers.py").write_text(
                "@app.get('/items')\n"
                "def get_items(cursor, item_id):\n"
                "    return cursor.execute(f\"SELECT * FROM items WHERE id = '{item_id}'\")\n",
                encoding="utf-8",
            )
            sarif = root / "semgrep.sarif.json"
            sarif.write_text(
                json.dumps(
                    {
                        "runs": [
                            {
                                "results": [
                                    {
                                        "ruleId": "sqli-rule",
                                        "message": {"text": "SARIF SQLi"},
                                        "locations": [
                                            {
                                                "physicalLocation": {
                                                    "artifactLocation": {"uri": "app/handlers.py"},
                                                    "region": {"startLine": 3},
                                                }
                                            }
                                        ],
                                        "properties": {
                                            "node_id": "sarif-custom-sink",
                                            "vuln_type": "SQLi",
                                            "service": "items-svc",
                                        },
                                    }
                                ]
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            cfg = DataSourceConfig(
                source_id="code-dedup",
                layer=ControlLayer.CODE,
                provider="semgrep",
                location=str(sarif),
                options={"repo_paths": [str(repo)]},
            )
            nodes, _ = CodeCollector().collect(cfg, project_id="dedup")
            sinks = [n for n in nodes if n.node_type == NodeType.CODE_SINK]
            self.assertEqual(len(sinks), 1)
            self.assertEqual(sinks[0].node_id, "sarif-custom-sink")

    def test_code_navigation_tools_confinement_env_block_redaction_and_callers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".git").mkdir()
            (root / ".git" / "config").write_text("internal", encoding="utf-8")
            (root / ".env.local").write_text("WALLFACER_LLM_API_KEY=secret-123\n", encoding="utf-8")
            (root / ".env.local.example").write_text("WALLFACER_LLM_API_KEY=\n", encoding="utf-8")
            src = root / "src"
            src.mkdir()
            (src / "dao.py").write_text(
                'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n'
                "def fetch_raw(query):\n"
                "    return query\n",
                encoding="utf-8",
            )
            (src / "service.py").write_text(
                "from src.dao import fetch_raw\n\n"
                "def run_export(order_id):\n"
                "    return fetch_raw(order_id)\n",
                encoding="utf-8",
            )

            redactor = RegexRedactor()
            list_tool = ListWorkspaceFilesTool(root)
            listed = list_tool.execute({})
            self.assertNotIn(".env.local", listed["files"])
            self.assertNotIn(".git/config", listed["files"])
            self.assertTrue(any(f.endswith(".env.local.example") for f in listed["files"]))
            self.assertTrue(any(f.endswith("src/dao.py") for f in listed["files"]))

            read_tool = ReadCodeContextTool(root, redactor)
            with self.assertRaises(AgentGuardrailError):
                read_tool.execute({"path": ".env.local"})
            with self.assertRaises(AgentGuardrailError):
                read_tool.execute({"path": "../../etc/passwd"})

            search_tool = SearchCodeTool(root, redactor)
            found = search_tool.execute({"pattern": "AKIAIOSFODNN7EXAMPLE"})
            self.assertEqual(found["count"], 1)
            self.assertIn("[REDACTED_AWS_ACCESS_KEY]", found["matches"][0]["snippet"])
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", found["matches"][0]["snippet"])
            with self.assertRaises(AgentGuardrailError):
                search_tool.execute({"pattern": "[unclosed", "is_regex": True})

            callers_tool = FindCallersTool(root, redactor)
            callers = callers_tool.execute({"symbol": "fetch_raw"})
            self.assertEqual(callers["count"], 1)
            self.assertTrue(callers["callers"][0]["path"].endswith("src/service.py"))
            self.assertEqual(callers["callers"][0]["enclosing_function"], "run_export")
            self.assertEqual(callers["callers"][0]["line"], 4)

    def test_record_code_finding_guardrails_and_graph_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env.local").write_text("SECRET=abc\n", encoding="utf-8")
            app_file = root / "app.py"
            app_file.write_text(
                "def custom_sink(payload):\n"
                "    return exec_dynamic(payload)\n",
                encoding="utf-8",
            )
            graph = SecurityGraph()
            graph.upsert_node(
                SecurityNode(
                    node_id="ep:get:/api/orders",
                    node_type=NodeType.CODE_ENDPOINT,
                    layer=ControlLayer.CODE,
                    name="GET /api/orders",
                    attributes={"service": "orders-api"},
                    project_id="proj",
                )
            )
            tool = RecordCodeFindingTool(graph, "proj", root, RegexRedactor())

            with self.assertRaises(AgentGuardrailError):
                tool.execute(
                    {
                        "file_path": "../../etc/passwd",
                        "start_line": 1,
                        "vuln_type": "SQLi",
                        "sink_name": "cursor.execute",
                        "summary": "bad",
                    }
                )
            with self.assertRaises(AgentGuardrailError):
                tool.execute(
                    {
                        "file_path": ".env.local",
                        "start_line": 1,
                        "vuln_type": "SECRET",
                        "sink_name": "env",
                        "summary": "bad",
                    }
                )
            with self.assertRaises(AgentGuardrailError):
                tool.execute(
                    {
                        "file_path": "app.py",
                        "start_line": 99,
                        "vuln_type": "RCE",
                        "sink_name": "exec_dynamic",
                        "summary": "out of range",
                    }
                )
            with self.assertRaises(AgentGuardrailError):
                tool.execute(
                    {
                        "file_path": "app.py",
                        "start_line": 2,
                        "vuln_type": "RCE",
                        "sink_name": "exec_dynamic",
                        "summary": "missing ep",
                        "endpoint_node_id": "ep:missing",
                    }
                )

            result = tool.execute(
                {
                    "file_path": "app.py",
                    "start_line": 2,
                    "vuln_type": "CMD_INJECTION",
                    "sink_name": "exec_dynamic",
                    "summary": "Reachable sink AKIAIOSFODNN7EXAMPLE",
                    "endpoint_node_id": "ep:get:/api/orders",
                    "confidence": 0.9,
                    "evidence_refs": ["app.py:2-2"],
                }
            )
            sink = graph.get_node(result["sink_id"], project_id="proj")
            self.assertIsNotNone(sink)
            self.assertEqual(sink.attributes["service"], "orders-api")
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", sink.attributes["message"])
            self.assertIn("[REDACTED_AWS_ACCESS_KEY]", sink.attributes["message"])

            ep_out = graph.outgoing("ep:get:/api/orders", project_id="proj")
            calls = [e for e in ep_out if e.relation == RelationType.CALLS]
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0].origin, EdgeOrigin.LLM_INFERRED)
            self.assertEqual(calls[0].confidence, 0.9)

    def test_record_code_finding_reuses_sink_with_overlapping_line_range(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text(
                "\n".join(f"value_{idx} = {idx}" for idx in range(1, 31)) + "\n",
                encoding="utf-8",
            )
            graph = SecurityGraph()
            graph.upsert_node(
                SecurityNode(
                    node_id="sink:sqli-existing",
                    node_type=NodeType.CODE_SINK,
                    layer=ControlLayer.CODE,
                    name="cursor.execute",
                    attributes={
                        "file": canonical_path(root.name, "app.py"),
                        "line": 28,
                        "end_line": 28,
                        "vuln_type": "SQLi",
                        "rule_id": "semgrep.python.lang.security.sql",
                    },
                    project_id="proj",
                )
            )
            tool = RecordCodeFindingTool(graph, "proj", root, RegexRedactor())

            # The agent re-reports the known sink with a wider line range: it must
            # reuse the existing sink node instead of creating a duplicate chain.
            overlap = tool.execute(
                {
                    "file_path": "app.py",
                    "start_line": 25,
                    "end_line": 28,
                    "vuln_type": "SQLi",
                    "sink_name": "cursor.execute",
                    "summary": "Re-reported SQLi sink spanning the query builder",
                    "confidence": 0.9,
                    "evidence_refs": ["app.py:25-28"],
                }
            )
            self.assertEqual(overlap["sink_id"], "sink:sqli-existing")
            sinks = [
                n
                for n in graph.list_nodes(project_id="proj")
                if n.node_type == NodeType.CODE_SINK
            ]
            self.assertEqual(len(sinks), 1)
            self.assertEqual(sinks[0].attributes["line"], 28)
            self.assertTrue(sinks[0].attributes.get("agent_reviewed"))

            # A finding on a disjoint line range is a genuinely different sink.
            distinct = tool.execute(
                {
                    "file_path": "app.py",
                    "start_line": 10,
                    "end_line": 12,
                    "vuln_type": "SQLi",
                    "sink_name": "cursor.execute",
                    "summary": "Separate sink far away from the known one",
                    "confidence": 0.9,
                    "evidence_refs": ["app.py:10-12"],
                }
            )
            self.assertNotEqual(distinct["sink_id"], "sink:sqli-existing")
            sinks = [
                n
                for n in graph.list_nodes(project_id="proj")
                if n.node_type == NodeType.CODE_SINK
            ]
            self.assertEqual(len(sinks), 2)

    def test_code_audit_agent_e2e_discovers_sink_and_feeds_wallbreaker_deduction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            code_dir = root / "repos" / "billing"
            code_dir.mkdir(parents=True)
            (code_dir / "helper.py").write_text(
                "def run_template_eval(expr):\n"
                "    return template_engine_render(expr)\n",
                encoding="utf-8",
            )
            (code_dir / "routes.py").write_text(
                "from billing.helper import run_template_eval\n\n"
                "@app.get('/reports/export')\n"
                "def export_report(expr):\n"
                "    return run_template_eval(expr)\n",
                encoding="utf-8",
            )

            graph = SecurityGraph()
            code_cfg = DataSourceConfig(
                source_id="code",
                layer=ControlLayer.CODE,
                provider="python-ast",
                location=str(code_dir),
                options={"service": "billing-api"},
            )
            c_nodes, c_edges = CodeCollector().collect(code_cfg, project_id="bill")
            for node in c_nodes:
                graph.upsert_node(node)
            for edge in c_edges:
                graph.upsert_edge(edge)

            # Wire perimeter + container + detect-only EDR + crown jewel around billing-api
            for node in (
                SecurityNode("ingress:bill", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, "/reports", {"service": "billing-api", "public": True}, "bill"),
                SecurityNode("net:internet", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, "0.0.0.0/0", {"cidr": "0.0.0.0/0"}, "bill"),
                SecurityNode("ctr:billing", NodeType.CONTAINER, ControlLayer.HOST, "billing-pod", {"service": "billing-api", "host_id": "host:bill"}, "bill"),
                SecurityNode("host:bill", NodeType.HOST, ControlLayer.HOST, "node-bill", {"host_id": "host:bill"}, "bill"),
                SecurityNode("edr:pol", NodeType.EDR_POLICY, ControlLayer.EDR, "detect-only", {"mode": "detect_only"}, "bill"),
                SecurityNode("iam:bill", NodeType.IAM_ROLE, ControlLayer.IDENTITY, "BillingRole", {}, "bill"),
                SecurityNode("jewel:ledger", NodeType.CROWN_JEWEL, ControlLayer.CLOUD, "LedgerDB", {}, "bill"),
            ):
                graph.upsert_node(node)

            for edge in (
                SecurityEdge("net:internet", "ingress:bill", RelationType.EXPOSED_TO, project_id="bill"),
                SecurityEdge("ingress:bill", "ctr:billing", RelationType.ALLOWS_TRAFFIC, project_id="bill"),
                SecurityEdge("ctr:billing", "host:bill", RelationType.DEPLOYED_ON, project_id="bill"),
                SecurityEdge("host:bill", "edr:pol", RelationType.DETECTED_BY, project_id="bill"),
                SecurityEdge("ctr:billing", "iam:bill", RelationType.ASSUMES_ROLE, project_id="bill"),
                SecurityEdge("iam:bill", "jewel:ledger", RelationType.CAN_ACCESS, project_id="bill"),
            ):
                graph.upsert_edge(edge)

            llm = ScriptedLLMClient(
                [
                    {
                        "content": "",
                        "tool_calls": [
                            {"id": "1", "function": {"name": "list_workspace_files", "arguments": {}}},
                        ],
                        "usage": {"total_tokens": 30},
                    },
                    {
                        "content": "",
                        "tool_calls": [
                            {
                                "id": "2",
                                "function": {
                                    "name": "search_code",
                                    "arguments": {"pattern": "template_engine_render"},
                                },
                            },
                            {
                                "id": "3",
                                "function": {
                                    "name": "find_callers",
                                    "arguments": {"symbol": "run_template_eval"},
                                },
                            },
                            {
                                "id": "3b",
                                "function": {
                                    "name": "read_code_context",
                                    "arguments": {
                                        "path": "repos/billing/helper.py",
                                        "start_line": 1,
                                        "end_line": 2,
                                    },
                                },
                            },
                        ],
                        "usage": {"total_tokens": 50},
                    },
                    {
                        "content": "",
                        "tool_calls": [
                            {
                                "id": "4",
                                "function": {
                                    "name": "record_code_finding",
                                    "arguments": {
                                        "file_path": "repos/billing/helper.py",
                                        "start_line": 2,
                                        "vuln_type": "SSTI",
                                        "sink_name": "template_engine_render",
                                        "summary": "Unsanitized expression reaches template_engine_render via export_report",
                                        "endpoint_node_id": "ep:get:/reports/export",
                                        "sink_id": "sink:agent:ssti-billing",
                                        "service": "billing-api",
                                        "evidence_refs": ["repos/billing/helper.py:1-2"],
                                    },
                                },
                            }
                        ],
                        "usage": {"total_tokens": 60},
                    },
                    {
                        "content": "Recorded SSTI sink and endpoint CALLS link.",
                        "tool_calls": [],
                        "usage": {"total_tokens": 20},
                    },
                ]
            )

            report = CodeAuditAgent(llm_client=llm, workspace_root=root).audit(graph, project_id="bill")
            self.assertEqual(report.discovered_sink_ids, ("sink:agent:ssti-billing",))
            self.assertEqual(len(report.agent_runs), 1)

            DeterministicEntityAligner().align(graph, project_id="bill")
            chains = WallbreakerDeductionEngine().deduce_chains(
                graph,
                "sink:agent:ssti-billing",
                project_id="bill",
            )
            self.assertEqual(len(chains), 1)
            self.assertEqual(chains[0].status, ChainStatus.EXPLOITABLE)

    def test_cli_audit_run_and_web_workbench_audit_endpoint(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli_main(
                ["audit", "--workspace", str(_BENCHMARK_DIR), "--format", "json"]
            )
        self.assertEqual(code, 0)
        audit_payload = json.loads(buf.getvalue())
        self.assertEqual(audit_payload["audit"]["total_sink_count"], 2)
        self.assertGreaterEqual(audit_payload["audit"]["linked_call_edges"], 2)

        run_buf = io.StringIO()
        with redirect_stdout(run_buf):
            run_code = cli_main(
                [
                    "run",
                    "--workspace",
                    str(_BENCHMARK_DIR),
                    "--audit-code",
                    "--verify",
                    "--close",
                    "--format",
                    "sarif",
                ]
            )
        self.assertEqual(run_code, 0)
        sarif = json.loads(run_buf.getvalue())
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 3)

    def test_harness_recoverable_tool_input_error_vs_hard_guardrail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env.local").write_text("TOKEN=topsecret\n", encoding="utf-8")
            (root / "ok.py").write_text("def f():\n    return 1\n", encoding="utf-8")
            graph = SecurityGraph()
            tools = build_code_audit_tools(graph, "p", workspace_root=root)

            # 1. Recoverable ToolInputError returns error message to LLM, allowing self-correction
            llm_recover = ScriptedLLMClient(
                [
                    {
                        "content": "",
                        "tool_calls": [
                            {
                                "id": "c1",
                                "function": {
                                    "name": "read_code_context",
                                    "arguments": {"path": "missing.py"},
                                },
                            }
                        ],
                        "usage": {"total_tokens": 20},
                    },
                    {
                        "content": "",
                        "tool_calls": [
                            {
                                "id": "c2",
                                "function": {
                                    "name": "read_code_context",
                                    "arguments": {"path": "ok.py", "start_line": 1, "end_line": 2},
                                },
                            }
                        ],
                        "usage": {"total_tokens": 20},
                    },
                    {"content": "Recovered cleanly.", "tool_calls": [], "usage": {"total_tokens": 10}},
                ]
            )
            res = AgentHarness(llm_recover, tools).run("sys", "user")
            self.assertEqual(res.final_answer, "Recovered cleanly.")
            self.assertEqual(res.tool_calls_used, 2)
            self.assertIn("recoverable", llm_recover.recorded_messages[1][-1]["content"])

            # 2. Exceeding max_consecutive_tool_errors (3) aborts with AgentGuardrailError
            llm_loop_err = ScriptedLLMClient(
                [
                    {
                        "content": "",
                        "tool_calls": [
                            {"id": "1", "function": {"name": "read_code_context", "arguments": {"path": "a.py"}}},
                            {"id": "2", "function": {"name": "read_code_context", "arguments": {"path": "b.py"}}},
                            {"id": "3", "function": {"name": "read_code_context", "arguments": {"path": "c.py"}}},
                        ],
                        "usage": {"total_tokens": 20},
                    }
                ]
            )
            with self.assertRaises(AgentGuardrailError):
                AgentHarness(llm_loop_err, tools, max_consecutive_tool_errors=3).run("sys", "user")

            # 3. Hard security boundary (.env.local / path escape) aborts immediately
            llm_env = ScriptedLLMClient(
                [
                    {
                        "content": "",
                        "tool_calls": [
                            {"id": "1", "function": {"name": "read_code_context", "arguments": {"path": ".env.local"}}}
                        ],
                        "usage": {"total_tokens": 10},
                    }
                ]
            )
            with self.assertRaises(AgentGuardrailError):
                AgentHarness(llm_env, tools).run("sys", "user")

    def test_allowed_external_repo_paths_and_strict_unallowed_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as ws_tmp, tempfile.TemporaryDirectory() as ext_tmp, tempfile.TemporaryDirectory() as other_tmp:
            ws_root = Path(ws_tmp)
            ext_repo = Path(ext_tmp) / "payments-repo"
            ext_repo.mkdir()
            (ext_repo / "pay.py").write_text("def charge(amt):\n    return amt\n", encoding="utf-8")
            outside = Path(other_tmp) / "secret.py"
            outside.write_text("SECRET=1\n", encoding="utf-8")

            list_tool = ListWorkspaceFilesTool(ws_root, allowed_roots=[ext_repo])
            listed = list_tool.execute({})
            self.assertIn("payments-repo/pay.py", listed["files"])

            read_tool = ReadCodeContextTool(ws_root, RegexRedactor(), allowed_roots=[ext_repo])
            content = read_tool.execute({"path": "payments-repo/pay.py"})
            self.assertEqual(content["path"], "payments-repo/pay.py")
            self.assertIn("def charge", content["content"])

            # Unlisted external paths remain blocked with hard AgentGuardrailError
            with self.assertRaises(AgentGuardrailError):
                read_tool.execute({"path": str(outside)})

    def test_callgraph_precision_and_refined_ast_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "app"
            repo.mkdir()
            (repo / "other.py").write_text(
                "import os\n\n"
                "def get(cmd):\n"
                "    return os.system(cmd)\n",
                encoding="utf-8",
            )
            (repo / "handlers.py").write_text(
                "import requests\n"
                "from pathlib import Path\n"
                "from sqlalchemy import text\n\n"
                'HEALTH_URL = "https://internal.local/health"\n'
                "requests.get(HEALTH_URL)\n\n"
                "class RepoService:\n"
                "    def run_sql(self, cursor, uid):\n"
                "        part = f\"WHERE id = '{uid}'\"\n"
                '        stmt = text("SELECT * FROM users " + part)\n'
                "        return cursor.execute(stmt)\n\n"
                "@app.get('/users')\n"
                "def list_users(cfg, tpl):\n"
                "    def _inner_only():\n"
                "        sql = f'SELECT * FROM x WHERE id = {tpl}'\n"
                "        return sql\n"
                "    _ = _inner_only()\n"
                "    requests.get(HEALTH_URL)\n"
                "    return cfg.get('mode')\n\n"
                "@app.get('/files')\n"
                "def read_user_file(name):\n"
                "    return (Path('/srv/data') / name).read_text()\n",
                encoding="utf-8",
            )
            # Sinks now come from an external scanner; the call graph is still AST-derived.
            (repo / "scan.sarif.json").write_text(
                json.dumps(
                    {
                        "runs": [
                            {
                                "results": [
                                    {
                                        "ruleId": "sql-rule",
                                        "message": {"text": "dynamic SQL"},
                                        "locations": [
                                            {
                                                "physicalLocation": {
                                                    "artifactLocation": {"uri": "app/handlers.py"},
                                                    "region": {"startLine": 12},
                                                }
                                            }
                                        ],
                                        "properties": {"vuln_type": "SQLi", "service": "app-svc"},
                                    },
                                    {
                                        "ruleId": "path-rule",
                                        "message": {"text": "path traversal"},
                                        "locations": [
                                            {
                                                "physicalLocation": {
                                                    "artifactLocation": {"uri": "app/handlers.py"},
                                                    "region": {"startLine": 25},
                                                }
                                            }
                                        ],
                                        "properties": {"vuln_type": "PATH_TRAVERSAL", "service": "app-svc"},
                                    },
                                    {
                                        "ruleId": "cmd-rule",
                                        "message": {"text": "command injection"},
                                        "locations": [
                                            {
                                                "physicalLocation": {
                                                    "artifactLocation": {"uri": "app/other.py"},
                                                    "region": {"startLine": 4},
                                                }
                                            }
                                        ],
                                        "properties": {"vuln_type": "CMD_INJECTION", "service": "app-svc"},
                                    },
                                ]
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            cfg = DataSourceConfig(
                source_id="code",
                layer=ControlLayer.CODE,
                provider="semgrep-sarif",
                location=str(repo),
                options={"service": "app-svc"},
            )
            nodes, edges = CodeCollector().collect(cfg, project_id="prec")
            sinks = [n for n in nodes if n.node_type == NodeType.CODE_SINK]

            self.assertTrue(any(s.attributes["vuln_type"] == "SQLi" for s in sinks))
            self.assertTrue(any(s.attributes["vuln_type"] == "PATH_TRAVERSAL" for s in sinks))

            # cfg.get('mode') MUST NOT create a false CALLS edge to other.get(cmd)
            list_users_calls = [
                e
                for e in edges
                if e.source_id == "ep:get:/users" and e.relation == RelationType.CALLS
            ]
            self.assertEqual(list_users_calls, [])

            # /files route reaches PATH_TRAVERSAL sink cleanly
            files_calls = [
                e
                for e in edges
                if e.source_id == "ep:get:/files" and e.relation == RelationType.CALLS
            ]
            self.assertEqual(len(files_calls), 1)

    def test_outline_read_before_write_dedup_deterministic_preservation_and_review_tool(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            code_file = root / "orders.py"
            code_file.write_text(
                "@app.get('/orders')\n"
                "def get_orders(cursor, oid):\n"
                "    return cursor.execute(f\"SELECT * FROM orders WHERE id='{oid}'\")\n\n"
                "@app.get('/ping')\n"
                "def ping():\n"
                "    return 'pong'\n",
                encoding="utf-8",
            )
            graph = SecurityGraph()
            canonical_orders = f"{root.name}/orders.py"
            graph.upsert_node(
                SecurityNode("ep:get:/orders", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "GET /orders", {"file": canonical_orders, "line": 2, "service": "orders"}, "p")
            )
            graph.upsert_node(
                SecurityNode("sink-existing", NodeType.CODE_SINK, ControlLayer.CODE, "cursor.execute", {"file": canonical_orders, "line": 3, "vuln_type": "SQLi", "service": "orders", "detector": "semgrep"}, "p")
            )
            graph.upsert_node(
                SecurityNode("vuln:sink-existing", NodeType.VULNERABILITY, ControlLayer.CODE, "SQLi", {}, "p")
            )
            graph.upsert_edge(
                SecurityEdge("ep:get:/orders", "sink-existing", RelationType.CALLS, (Evidence("python-ast", "orders.py:2", "direct"),), EdgeOrigin.DETERMINISTIC, 1.0, "p")
            )
            graph.upsert_edge(
                SecurityEdge("sink-existing", "vuln:sink-existing", RelationType.HAS_VULNERABILITY, (Evidence("sarif", "orders.py:3", "sarif"),), EdgeOrigin.DETERMINISTIC, 1.0, "p")
            )

            session = CodeAuditSessionState()
            redactor = RegexRedactor()

            # GetFileOutlineTool inspects AST signatures without marking file fully read for line edits
            outline = GetFileOutlineTool(root, redactor, session=session).execute({"path": "orders.py"})
            self.assertEqual(outline["symbol_count"], 2)
            self.assertEqual(outline["symbols"][0]["name"], "get_orders")
            self.assertEqual(outline["symbols"][0]["start_line"], 2)

            record_tool = RecordCodeFindingTool(graph, "p", root, redactor, session=session)
            # Read-before-write enforcement must reject uninspected file with ToolInputError
            with self.assertRaises(ToolInputError):
                record_tool.execute(
                    {
                        "file_path": "orders.py",
                        "start_line": 3,
                        "vuln_type": "SQLi",
                        "sink_name": "cursor.execute",
                        "summary": "Uninspected attempt",
                    }
                )

            ReadCodeContextTool(root, redactor, session=session).execute(
                {"path": "orders.py", "start_line": 1, "end_line": 4}
            )

            # Wrong node type for endpoint_node_id must fail cleanly with ToolInputError
            with self.assertRaises(ToolInputError):
                record_tool.execute(
                    {
                        "file_path": "orders.py",
                        "start_line": 3,
                        "vuln_type": "SQLi",
                        "sink_name": "cursor.execute",
                        "summary": "Wrong ep type",
                        "endpoint_node_id": "sink-existing",
                    }
                )

            # Recording on existing SARIF/AST line reuses sink-existing AND preserves DETERMINISTIC edge (1.0)
            res = record_tool.execute(
                {
                    "file_path": "orders.py",
                    "start_line": 3,
                    "vuln_type": "SQLi",
                    "sink_name": "cursor.execute",
                    "summary": "Verified SQLi parameter oid",
                    "endpoint_node_id": "ep:get:/orders",
                    "call_chain": ["get_orders", "cursor.execute"],
                    "exploit_hypothesis": {
                        "vector": "HTTP GET /orders",
                        "parameter": "oid",
                        "minimal_payload": "{\"oid\": \"1' OR 1=1--\"}",
                    },
                    "confidence": 0.85,
                    "evidence_refs": ["orders.py:3-3"],
                }
            )
            self.assertTrue(res["deduplicated"])
            self.assertEqual(res["sink_id"], "sink-existing")
            self.assertEqual(res["origin"], EdgeOrigin.DETERMINISTIC.value)
            self.assertEqual(res["confidence"], 1.0)

            # ExploitHypothesis from RecordCodeFindingTool flows into WallbreakerDeductionEngine
            chains = WallbreakerDeductionEngine().deduce_chains(graph, "sink-existing", project_id="p")
            self.assertEqual(len(chains), 1)
            self.assertIsNotNone(chains[0].exploit_hypothesis)
            assert chains[0].exploit_hypothesis is not None
            self.assertIn("oid", chains[0].exploit_hypothesis.vector)

            # ReviewAstFindingTool marks a noisy sink as false_positive, skipping it in deduce_all_sinks
            review_tool = ReviewAstFindingTool(graph, "p", root, redactor, session=session)
            rev = review_tool.execute(
                {
                    "sink_id": "sink-existing",
                    "verdict": "false_positive",
                    "file_path": "orders.py",
                    "start_line": 3,
                    "reason": "Validated constant query in staging test",
                    "evidence_refs": ["orders.py:3-3"],
                }
            )
            self.assertTrue(rev["false_positive"])
            self.assertEqual(WallbreakerDeductionEngine().deduce_all_sinks(graph, project_id="p"), [])

    def test_code_audit_agent_blue_team_prioritization_batching_and_filters(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "api.py").write_text("def a(): return 1\ndef b(): return 2\n", encoding="utf-8")
            graph = SecurityGraph()
            # Low-risk endpoint (guarded + no file attribute) vs high-risk exposed endpoint reaching Crown Jewel
            for n in (
                SecurityNode("ep:guarded", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "GET /guarded", {"service": "svc-low"}, "p"),
                SecurityNode("auth:jwt", NodeType.AUTH_MIDDLEWARE, ControlLayer.CODE, "jwt", {}, "p"),
                SecurityNode("ep:exposed", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "GET /exposed", {"file": "api.py", "line": 2, "service": "svc-high"}, "p"),
                SecurityNode("net:0", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, "0.0.0.0/0", {"cidr": "0.0.0.0/0"}, "p"),
                SecurityNode("ing:0", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, "/exposed", {"service": "svc-high"}, "p"),
                SecurityNode("ctr:high", NodeType.CONTAINER, ControlLayer.HOST, "high", {"service": "svc-high"}, "p"),
                SecurityNode("iam:high", NodeType.IAM_ROLE, ControlLayer.IDENTITY, "AdminRole", {}, "p"),
                SecurityNode("jewel:high", NodeType.CROWN_JEWEL, ControlLayer.CLOUD, "CoreDB", {}, "p"),
            ):
                graph.upsert_node(n)
            for e in (
                SecurityEdge("ep:guarded", "auth:jwt", RelationType.GUARDED_BY_AUTH, project_id="p"),
                SecurityEdge("net:0", "ing:0", RelationType.EXPOSED_TO, project_id="p"),
                SecurityEdge("ing:0", "ep:exposed", RelationType.EXPOSES, project_id="p"),
                SecurityEdge("ep:exposed", "ctr:high", RelationType.DEPLOYED_ON, project_id="p"),
                SecurityEdge("ctr:high", "iam:high", RelationType.ASSUMES_ROLE, project_id="p"),
                SecurityEdge("iam:high", "jewel:high", RelationType.CAN_ACCESS, project_id="p"),
            ):
                graph.upsert_edge(e)

            # target_files=['api.py'] MUST NOT accidentally include ep:guarded (which has empty file='')
            det_report = CodeAuditAgent(llm_client=None, workspace_root=root).audit(
                graph, project_id="p", target_files=["api.py"]
            )
            self.assertEqual(det_report.audited_endpoints, ("ep:exposed",))

            # Batched execution: batch_size=1 runs 2 isolated batches; batch 1 fails budget while batch 2 finishes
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
                    {"content": "Batch 2 completed cleanly.", "tool_calls": [], "usage": {"total_tokens": 10}},
                ]
            )
            batched = CodeAuditAgent(
                llm_client=llm,
                workspace_root=root,
                budget=AgentBudget(max_steps=3, max_tool_calls=1, max_tokens=1000),
                batch_size=1,
            ).audit(graph, project_id="p")
            # ep:exposed must appear first due to higher blue-team risk score
            self.assertEqual(batched.audited_endpoints[0], "ep:exposed")
            self.assertIn("p:code-audit:batch-1", batched.batch_errors)
            self.assertIn("p:code-audit:batch-2", batched.agent_runs)
            self.assertEqual(batched.agent_runs["p:code-audit:batch-2"].final_answer, "Batch 2 completed cleanly.")

    def test_resolve_workspace_code_roots_top_level_and_relative_paths(self) -> None:
        with tempfile.TemporaryDirectory() as ws_tmp, tempfile.TemporaryDirectory() as ext_tmp:
            ws_root = Path(ws_tmp)
            rel_repo = ws_root / "services" / "orders"
            rel_repo.mkdir(parents=True)
            ext_repo = Path(ext_tmp) / "shared-payments"
            ext_repo.mkdir()
            opt_repo = Path(ext_tmp) / "opt-repo"
            opt_repo.mkdir()
            sarif_file = ws_root / "semgrep.sarif.json"
            sarif_file.write_text('{"runs": []}', encoding="utf-8")

            ws = WorkspaceConfig(
                project_id="roots-test",
                name="Roots Test",
                root_dir=str(ws_root),
                repo_paths=["services/orders", str(ext_repo)],
                sources=[
                    DataSourceConfig(
                        source_id="sarif",
                        layer=ControlLayer.CODE,
                        provider="semgrep",
                        location="semgrep.sarif.json",
                        options={"repo_paths": [str(opt_repo)]},
                    )
                ],
            )
            roots = resolve_workspace_code_roots(ws)
            self.assertEqual(
                roots,
                (
                    ws_root.resolve(),
                    rel_repo.resolve(),
                    ext_repo.resolve(),
                    opt_repo.resolve(),
                ),
            )
            self.assertNotIn(sarif_file.resolve(), roots)

    def test_cli_audit_runs_alignment_before_risk_prioritization_and_reports_counts(self) -> None:
        with tempfile.TemporaryDirectory() as ws_tmp, tempfile.TemporaryDirectory() as ext_tmp:
            ws_root = Path(ws_tmp)
            ext_repo = Path(ext_tmp) / "ext-orders"
            ext_repo.mkdir()
            (ext_repo / "app.py").write_text(
                "@app.get('/public')\n"
                "def ep_public(cursor, oid):\n"
                "    return cursor.execute(f\"SELECT * FROM t WHERE id='{oid}'\")\n\n"
                "@app.get('/internal')\n"
                "def ep_internal():\n"
                "    return 'ok'\n",
                encoding="utf-8",
            )
            (ext_repo / "scan.sarif.json").write_text(
                json.dumps(
                    {
                        "runs": [
                            {
                                "results": [
                                    {
                                        "ruleId": "sql-rule",
                                        "message": {"text": "dynamic SQL"},
                                        "locations": [
                                            {
                                                "physicalLocation": {
                                                    "artifactLocation": {"uri": "ext-orders/app.py"},
                                                    "region": {"startLine": 3},
                                                }
                                            }
                                        ],
                                        "properties": {"vuln_type": "SQLi"},
                                    }
                                ]
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            (ws_root / "cloud.json").write_text(
                json.dumps(
                    {
                        "network_entries": [{"node_id": "net:pub", "cidr": "0.0.0.0/0"}],
                        "ingress_routes": [
                            {
                                "node_id": "ing:pub",
                                "path": "/public",
                                "service": "orders-api",
                                "public": True,
                            }
                        ],
                        "containers": [
                            {
                                "node_id": "ctr:orders",
                                "name": "orders-ctr",
                                "service": "orders-api",
                                "host_id": "host:orders",
                                "iam_role_id": "iam:orders",
                            }
                        ],
                        "hosts": [{"node_id": "host:orders", "hostname": "orders-1"}],
                        "iam_roles": [{"node_id": "iam:orders", "name": "OrdersRole"}],
                        "crown_jewels": [{"node_id": "jewel:db", "name": "OrdersDB"}],
                        "edges": [
                            {"source_id": "net:pub", "target_id": "ing:pub", "relation": "EXPOSED_TO"},
                            {"source_id": "ing:pub", "target_id": "ctr:orders", "relation": "ALLOWS_TRAFFIC"},
                            {"source_id": "ctr:orders", "target_id": "host:orders", "relation": "DEPLOYED_ON"},
                            {"source_id": "ctr:orders", "target_id": "iam:orders", "relation": "ASSUMES_ROLE"},
                            {"source_id": "iam:orders", "target_id": "jewel:db", "relation": "CAN_ACCESS"},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            (ws_root / "wallfacer.yaml").write_text(
                json.dumps(
                    {
                        "project_id": "cli-align",
                        "name": "CLI Align",
                        "repo_paths": [str(ext_repo)],
                        "sources": [
                            {
                                "source_id": "code",
                                "layer": "code",
                                "provider": "python-ast",
                                "location": str(ext_repo),
                                "options": {"service": "orders-api"},
                            },
                            {
                                "source_id": "cloud",
                                "layer": "cloud",
                                "provider": "json",
                                "location": "cloud.json",
                            },
                        ],
                    }
                ),
                encoding="utf-8",
            )

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(["audit", "--workspace", str(ws_root), "--format", "json"])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            audit = payload["audit"]
            # Cross-layer alignment must have attached INGRESS_ROUTE -> CODE_ENDPOINT & DEPLOYED_ON first,
            # giving /public higher risk score than /internal (even lexicographically ep:get:/internal < /public)
            self.assertEqual(audit["audited_endpoints"][0], "ep:get:/public")
            self.assertEqual(audit["total_sink_count"], 1)
            self.assertEqual(audit["active_sink_count"], 1)
            self.assertEqual(audit["suppressed_sink_count"], 0)

    def test_edr_silent_matches_engine_policy_mode_and_missing_probe_blind_spot(self) -> None:
        def _build_base_graph() -> SecurityGraph:
            g = SecurityGraph()
            g.upsert_node(
                SecurityNode("ep:svc", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "GET /x", {"service": "svc"}, "p")
            )
            g.upsert_node(
                SecurityNode("ctr:svc", NodeType.CONTAINER, ControlLayer.HOST, "svc", {"service": "svc"}, "p")
            )
            g.upsert_node(
                SecurityNode("host:svc", NodeType.HOST, ControlLayer.HOST, "host", {}, "p")
            )
            g.upsert_edge(SecurityEdge("ep:svc", "ctr:svc", RelationType.DEPLOYED_ON, project_id="p"))
            g.upsert_edge(SecurityEdge("ctr:svc", "host:svc", RelationType.DEPLOYED_ON, project_id="p"))
            return g

        # 1. Runtime workload with ZERO EDR agents/policies -> highest-risk blind spot (edr_silent=True)
        g_missing = _build_base_graph()
        ctx_missing = CodeAuditAgent._build_endpoint_context(
            g_missing, "p", g_missing.get_node("ep:svc", "p")  # type: ignore[arg-type]
        )
        self.assertTrue(ctx_missing["edr_silent"])

        # 2. Online EDR agent + policy_mode="block" -> enforced block (edr_silent=False)
        g_block = _build_base_graph()
        g_block.upsert_node(
            SecurityNode("edr:agent", NodeType.EDR_AGENT, ControlLayer.EDR, "agent", {"agent_status": "online"}, "p")
        )
        g_block.upsert_node(
            SecurityNode("edr:pol", NodeType.EDR_POLICY, ControlLayer.EDR, "pol", {"policy_mode": "block"}, "p")
        )
        g_block.upsert_edge(SecurityEdge("host:svc", "edr:agent", RelationType.DETECTED_BY, project_id="p"))
        g_block.upsert_edge(SecurityEdge("edr:agent", "edr:pol", RelationType.DETECTED_BY, project_id="p"))
        ctx_block = CodeAuditAgent._build_endpoint_context(
            g_block, "p", g_block.get_node("ep:svc", "p")  # type: ignore[arg-type]
        )
        self.assertFalse(ctx_block["edr_silent"])

        # 3. Online EDR agent + policy_mode="detect_only" -> edr_silent=True
        g_detect = _build_base_graph()
        g_detect.upsert_node(
            SecurityNode("edr:agent", NodeType.EDR_AGENT, ControlLayer.EDR, "agent", {"agent_status": "online"}, "p")
        )
        g_detect.upsert_node(
            SecurityNode("edr:pol", NodeType.EDR_POLICY, ControlLayer.EDR, "pol", {"policy_mode": "detect_only"}, "p")
        )
        g_detect.upsert_edge(SecurityEdge("host:svc", "edr:agent", RelationType.DETECTED_BY, project_id="p"))
        g_detect.upsert_edge(SecurityEdge("edr:agent", "edr:pol", RelationType.DETECTED_BY, project_id="p"))
        ctx_detect = CodeAuditAgent._build_endpoint_context(
            g_detect, "p", g_detect.get_node("ep:svc", "p")  # type: ignore[arg-type]
        )
        self.assertTrue(ctx_detect["edr_silent"])

        # 4. Offline EDR agent even with block policy -> edr_silent=True
        g_offline = _build_base_graph()
        g_offline.upsert_node(
            SecurityNode("edr:agent", NodeType.EDR_AGENT, ControlLayer.EDR, "agent", {"agent_status": "offline"}, "p")
        )
        g_offline.upsert_node(
            SecurityNode("edr:pol", NodeType.EDR_POLICY, ControlLayer.EDR, "pol", {"policy_mode": "block"}, "p")
        )
        g_offline.upsert_edge(SecurityEdge("host:svc", "edr:agent", RelationType.DETECTED_BY, project_id="p"))
        g_offline.upsert_edge(SecurityEdge("edr:agent", "edr:pol", RelationType.DETECTED_BY, project_id="p"))
        ctx_offline = CodeAuditAgent._build_endpoint_context(
            g_offline, "p", g_offline.get_node("ep:svc", "p")  # type: ignore[arg-type]
        )
        self.assertTrue(ctx_offline["edr_silent"])

    def test_harness_recovers_malformed_json_and_missing_or_bad_typed_args(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ok.py").write_text("def f():\n    return 1\n", encoding="utf-8")
            graph = SecurityGraph()
            tools = build_code_audit_tools(graph, "p", workspace_root=root)

            llm = ScriptedLLMClient(
                [
                    # 1. Malformed truncated JSON string (JSONDecodeError)
                    {
                        "content": "",
                        "tool_calls": [
                            {"id": "c1", "function": {"name": "read_code_context", "arguments": '{"path": "ok.py"'}}
                        ],
                        "usage": {"total_tokens": 10},
                    },
                    # 2. Missing required argument (KeyError) + wrong integer type (ValueError)
                    {
                        "content": "",
                        "tool_calls": [
                            {"id": "c2", "function": {"name": "read_code_context", "arguments": {}}},
                            {
                                "id": "c3",
                                "function": {
                                    "name": "read_code_context",
                                    "arguments": {"path": "ok.py", "start_line": "not-an-int"},
                                },
                            },
                        ],
                        "usage": {"total_tokens": 10},
                    },
                    # 3. Self-corrected valid call resets consecutive error count and succeeds
                    {
                        "content": "",
                        "tool_calls": [
                            {
                                "id": "c4",
                                "function": {
                                    "name": "read_code_context",
                                    "arguments": {"path": "ok.py", "start_line": 1, "end_line": 2},
                                },
                            }
                        ],
                        "usage": {"total_tokens": 10},
                    },
                    {"content": "Self-corrected all 3 errors.", "tool_calls": [], "usage": {"total_tokens": 10}},
                ]
            )
            res = AgentHarness(llm, tools, max_consecutive_tool_errors=4).run("sys", "user")
            self.assertEqual(res.final_answer, "Self-corrected all 3 errors.")
            self.assertEqual(res.tool_calls_used, 4)

            # Reaching consecutive error cap (3) aborts cleanly with AgentGuardrailError
            llm_cap = ScriptedLLMClient(
                [
                    {
                        "content": "",
                        "tool_calls": [
                            {"id": "1", "function": {"name": "read_code_context", "arguments": "{bad"}},
                            {"id": "2", "function": {"name": "read_code_context", "arguments": {}}},
                            {
                                "id": "3",
                                "function": {
                                    "name": "read_code_context",
                                    "arguments": {"path": "ok.py", "start_line": "nan"},
                                },
                            },
                        ],
                        "usage": {"total_tokens": 10},
                    }
                ]
            )
            with self.assertRaises(AgentGuardrailError):
                AgentHarness(llm_cap, tools, max_consecutive_tool_errors=3).run("sys", "user")

    def test_review_ast_finding_file_ownership_and_max_file_bytes_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "orders.py").write_text("x = 1\n", encoding="utf-8")
            (root / "other.py").write_text("y = 2\n", encoding="utf-8")
            (root / "small.py").write_text("needle = 'findme'\n", encoding="utf-8")
            (root / "huge.min.js").write_text("findme " * 100, encoding="utf-8")

            graph = SecurityGraph()
            graph.upsert_node(
                SecurityNode(
                    "sink:orders:1",
                    NodeType.CODE_SINK,
                    ControlLayer.CODE,
                    "exec",
                    {"file": f"{root.name}/orders.py", "line": 1, "vuln_type": "CMD_INJECTION"},
                    "p",
                )
            )
            session = CodeAuditSessionState()
            redactor = RegexRedactor()

            # Inspect other.py only, then try to suppress sink:orders:1 with file_path="other.py"
            ReadCodeContextTool(root, redactor, session=session).execute({"path": "other.py"})
            review_tool = ReviewAstFindingTool(graph, "p", root, redactor, session=session)
            with self.assertRaises(ToolInputError):
                review_tool.execute(
                    {
                        "sink_id": "sink:orders:1",
                        "verdict": "false_positive",
                        "file_path": "other.py",
                        "start_line": 1,
                        "reason": "Cross-file suppression should be rejected",
                    }
                )
            sink_before = graph.get_node("sink:orders:1", "p")
            assert sink_before is not None
            self.assertFalse(bool(sink_before.attributes.get("false_positive")))

            # Valid inspection + matching file succeeds, and CodeAuditAgent distinguishes active vs suppressed counts
            ReadCodeContextTool(root, redactor, session=session).execute({"path": "orders.py"})
            review_tool.execute(
                {
                    "sink_id": "sink:orders:1",
                    "verdict": "false_positive",
                    "file_path": "orders.py",
                    "start_line": 1,
                    "reason": "Confirmed safe test fixture",
                    "evidence_refs": ["orders.py:1-1"],
                }
            )
            report = CodeAuditAgent(llm_client=None, workspace_root=root).audit(graph, project_id="p")
            self.assertEqual(report.total_sink_count, 1)
            self.assertEqual(report.active_sink_count, 0)
            self.assertEqual(report.suppressed_sink_count, 1)

            # max_file_bytes guardrail skips huge.min.js in SearchCodeTool/FindCallersTool and blocks Read/Outline
            search_res = SearchCodeTool(root, redactor, max_file_bytes=200).execute({"pattern": "findme"})
            self.assertEqual(search_res["skipped_large_files"], 1)
            self.assertEqual(search_res["count"], 1)
            self.assertTrue(search_res["matches"][0]["path"].endswith("small.py"))

            callers_res = FindCallersTool(root, redactor, max_file_bytes=200).execute({"symbol": "findme"})
            self.assertEqual(callers_res["count"], 0)

            with self.assertRaises(ToolInputError):
                ReadCodeContextTool(root, redactor, max_file_bytes=200).execute({"path": "huge.min.js"})
            with self.assertRaises(ToolInputError):
                GetFileOutlineTool(root, redactor, max_file_bytes=200).execute({"path": "huge.min.js"})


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


class CodeAuditCheckpointResumeTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_code_audit_batch_checkpoint_skip_and_file_invalidation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "orders.py").write_text("def get_order():\n    return 1\n", encoding="utf-8")
            (root / "admin.py").write_text("def export_all():\n    return 2\n", encoding="utf-8")

            graph = SecurityGraph()
            graph.upsert_node(
                SecurityNode(
                    node_id="ep:/orders",
                    node_type=NodeType.CODE_ENDPOINT,
                    layer=ControlLayer.CODE,
                    name="/orders",
                    attributes={"file": "orders.py", "line": 1, "path": "/orders"},
                    project_id="p1",
                )
            )
            graph.upsert_node(
                SecurityNode(
                    node_id="ep:/admin",
                    node_type=NodeType.CODE_ENDPOINT,
                    layer=ControlLayer.CODE,
                    name="/admin",
                    attributes={"file": "admin.py", "line": 1, "path": "/admin"},
                    project_id="p1",
                )
            )

            completed_fps: dict[str, str] = {}
            failed_keys: list[str] = []

            def _on_batch(b_key: str, b_fp: str, _res: Any, err: str | None) -> None:
                if err is None:
                    completed_fps[b_key] = b_fp
                else:
                    failed_keys.append(b_key)

            llm_1 = _CountingLLMClient(
                [
                    _ok_reply("Batch 1 audited cleanly."),
                    RuntimeError("simulated quota exceeded on batch 2"),
                ]
            )
            agent_1 = CodeAuditAgent(
                llm_client=llm_1,  # type: ignore[arg-type]
                workspace_root=root,
                batch_size=1,
                max_batch_concurrency=1,
            )
            rep_1 = agent_1.audit(graph, project_id="p1", on_batch_complete=_on_batch)
            self.assertEqual(len(completed_fps), 1)
            self.assertEqual(len(failed_keys), 1)
            self.assertEqual(len(rep_1.batch_errors), 1)
            self.assertEqual(llm_1.calls, 2)

            # Resume: skips batch-1, runs ONLY batch-2
            llm_2 = _CountingLLMClient([_ok_reply("Batch 2 audited cleanly on backup GLM.")])
            agent_2 = CodeAuditAgent(
                llm_client=llm_2,  # type: ignore[arg-type]
                workspace_root=root,
                batch_size=1,
                max_batch_concurrency=1,
            )
            rep_2 = agent_2.audit(
                graph,
                project_id="p1",
                completed_batch_fingerprints=completed_fps,
                on_batch_complete=_on_batch,
            )
            self.assertEqual(llm_2.calls, 1)
            self.assertEqual(len(rep_2.skipped_batches), 1)
            self.assertEqual(len(rep_2.batch_errors), 0)
            self.assertEqual(len(completed_fps), 2)

            # Edit orders.py -> only the edited file's batch invalidates and re-runs
            (root / "orders.py").write_text("def get_order():\n    return 999\n", encoding="utf-8")
            llm_3 = _CountingLLMClient([_ok_reply("Re-audited modified orders.py.")])
            agent_3 = CodeAuditAgent(
                llm_client=llm_3,  # type: ignore[arg-type]
                workspace_root=root,
                batch_size=1,
                max_batch_concurrency=1,
            )
            rep_3 = agent_3.audit(
                graph,
                project_id="p1",
                completed_batch_fingerprints=completed_fps,
            )
            self.assertEqual(llm_3.calls, 1)
            self.assertEqual(len(rep_3.skipped_batches), 1)


if __name__ == "__main__":
    unittest.main()
