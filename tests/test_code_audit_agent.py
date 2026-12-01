"""Tests for AST source auditing, cross-file call graph, controlled code tools, and CodeAuditAgent."""

from __future__ import annotations

import io
import json
import tempfile
import threading
import unittest
import urllib.request
from contextlib import redirect_stdout
from pathlib import Path

from wallfacer.agentcore import (
    AgentGuardrailError,
    FindCallersTool,
    ListWorkspaceFilesTool,
    ReadCodeContextTool,
    RecordCodeFindingTool,
    RegexRedactor,
    ScriptedLLMClient,
    SearchCodeTool,
)
from wallfacer.cli import main as cli_main
from wallfacer.collectors import CodeCollector
from wallfacer.deduction import CodeAuditAgent, WallbreakerDeductionEngine
from wallfacer.graph import DeterministicEntityAligner, SecurityGraph
from wallfacer.models import (
    ChainStatus,
    ControlLayer,
    DataSourceConfig,
    EdgeOrigin,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
)
from wallfacer.web import WebServerConfig, create_workbench_server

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
            cfg = DataSourceConfig(
                source_id="code-ast",
                layer=ControlLayer.CODE,
                provider="python-ast",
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

    def test_code_collector_deduplicates_ast_sinks_against_sarif(self) -> None:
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
            self.assertIn(".env.local.example", listed["files"])
            self.assertIn("src/dao.py", listed["files"])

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
            self.assertEqual(callers["callers"][0]["path"], "src/service.py")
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
        self.assertEqual(len(sarif["runs"][0]["results"]), 3)

        server = create_workbench_server(
            [str(_BENCHMARK_DIR)],
            WebServerConfig(host="127.0.0.1", port=0, open_browser=False),
        )
        host, port = server.server_address[:2]
        base = f"http://{host}:{port}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            code_html, html = _http_request(f"{base}/")
            self.assertEqual(code_html, 200)
            self.assertIn("Audit Code", html)

            code_sync, _ = _http_request(
                f"{base}/api/workspaces/orders-benchmark/sync",
                method="POST",
                payload={},
            )
            self.assertEqual(code_sync, 200)

            code_aud, raw_aud = _http_request(
                f"{base}/api/workspaces/orders-benchmark/audit",
                method="POST",
                payload={},
            )
            self.assertEqual(code_aud, 200)
            web_aud = json.loads(raw_aud)
            self.assertEqual(web_aud["audit"]["total_sink_count"], 2)
            self.assertIn("ep:get:/api/v1/orders/export", web_aud["audit"]["audited_endpoints"])
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
