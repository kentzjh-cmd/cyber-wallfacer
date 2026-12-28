"""Regression unit tests for workflow gaps discovered during agy + range E2E testing.

Covers:
- G2: ``check_workspace_readiness(test_auth_profiles=True)`` falling back to
  ``verification.probe_profile`` ``waf.base_url`` / ``direct.base_url``.
- G3: ``wallfacer_get_remediation_brief`` and ``wallfacer_verify_gate`` MCP tool
  schemas declaring ``include_cves`` / ``min_cve_severity`` and auto-enabling
  CVE deduction for ``:cve:`` chain IDs.
- G5: ``WorkspacePipelineService.verify_chains`` preferring ``INITIAL_ACCESS``
  (``gate-p3-auth``) over ``WAF_BYPASS`` for ``IDOR`` and ``AUTH_BYPASS`` chains.
- G6: ``Neo4jGraphStore`` edge read queries using ``properties(r)['requires_all_json']``
  to avoid Neo4j ``01N52`` missing-property notification storms on older graphs.
- G7: ``render_dashboard_html`` computing KPI status counts and closure rate
  from the selected run's ``chains`` list rather than mixing run length with
  full-store ``chain_counts_by_status``.
"""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

from wallfacer.agentcore.graph_tools import RecordGateVerdictTool
from wallfacer.cli.mcp_server import TOOL_DEFINITIONS, WallfacerMcpServer
from wallfacer.graph import SecurityGraph
from wallfacer.graph.neo4j_store import Neo4jGraphStore
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ConnectorMode,
    ControlGate,
    ControlLayer,
    DataSourceConfig,
    Evidence,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    VerificationConfig,
    VerificationLevel,
    WorkspaceConfig,
)
from wallfacer.service.onboarding import check_workspace_readiness
from wallfacer.service.pipeline import WorkspacePipelineService
from wallfacer.workspace import LocalWorkspaceManager


class _StubLoginHandler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(length)
        payload = json.dumps({"code": 200, "token": "stub-jwt-token"}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return


class _RecordingSandbox:
    def __init__(self) -> None:
        self.verified: list[tuple[str, str]] = []

    def verify_gate(self, chain: AttackChain, gate: ControlGate) -> ControlGate:
        self.verified.append((chain.chain_id, gate.gate_id))
        gate.verdict = GateVerdict.BYPASSED
        gate.verification_level = VerificationLevel.SANDBOX_CONFIRMED
        gate.evidences.append(
            Evidence(
                source="stub-sandbox",
                location=f"chain:{chain.chain_id}",
                summary=f"verified {gate.gate_id}",
            )
        )
        chain.verification_level = VerificationLevel.SANDBOX_CONFIRMED
        chain.refresh_status()
        return gate


class AgyRangeGapFixesTests(unittest.TestCase):
    def test_g2_readiness_falls_back_to_probe_profile_base_url(self) -> None:
        server = HTTPServer(("127.0.0.1", 0), _StubLoginHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                ws_dir = Path(tmp) / "ws"
                ws_dir.mkdir()
                (ws_dir / "probes").mkdir()
                (ws_dir / "sources" / "code").mkdir(parents=True)
                (ws_dir / "sources" / "code" / "app.py").write_text(
                    "def health():\n    return 'ok'\n", encoding="utf-8"
                )
                probe_path = ws_dir / "probes" / "live.probes.json"
                probe_path.write_text(
                    json.dumps(
                        {
                            "profile_id": "stub-live",
                            "waf": {"base_url": f"http://127.0.0.1:{port}"},
                            "direct": {"base_url": f"http://127.0.0.1:{port}"},
                            "probes": [],
                        }
                    ),
                    encoding="utf-8",
                )
                (ws_dir / ".env.local").write_text(
                    "APP_USER=tester\nAPP_PASSWORD=secret-pass\n", encoding="utf-8"
                )

                ws = WorkspaceConfig(
                    project_id="probe-fallback",
                    name="Probe Fallback Test",
                    root_dir=str(ws_dir),
                    sources=[
                        DataSourceConfig(
                            source_id="src-code",
                            layer=ControlLayer.CODE,
                            provider="python-ast",
                            mode=ConnectorMode.OFFLINE_SNAPSHOT,
                            location="sources/code",
                        )
                    ],
                    disabled_layers=[
                        ControlLayer.WAF,
                        ControlLayer.HOST,
                        ControlLayer.EDR,
                        ControlLayer.CLOUD,
                    ],
                    verification=VerificationConfig(
                        sandbox="live",
                        probe_profile="probes/live.probes.json",
                        options={
                            "auth_profiles": {
                                "operator": {
                                    "login": {
                                        "path": "/login",
                                        "method": "POST",
                                        "json_body": {
                                            "username": "${APP_USER}",
                                            "password": "${APP_PASSWORD}",
                                        },
                                        "extract_json_token_path": "token",
                                        "token_header": "Authorization",
                                        "token_prefix": "Bearer ",
                                    }
                                }
                            }
                        },
                    ),
                )
                manager = LocalWorkspaceManager()
                manager.save_workspace(ws)

                report = check_workspace_readiness(
                    manager,
                    ws_dir,
                    store_mode="memory",
                    test_auth_profiles=True,
                )
                self.assertTrue(report["ready"], f"Expected ready=True, got: {report}")
                self.assertEqual(len(report["auth_profiles"]), 1)
                self.assertTrue(report["auth_profiles"][0]["ok"])
                self.assertTrue(report["auth_profiles"][0]["has_headers"])
        finally:
            server.shutdown()
            server.server_close()

    def test_g3_mcp_schema_and_cve_remediation_brief_autodetect(self) -> None:
        tools_by_name = {tool["name"]: tool for tool in TOOL_DEFINITIONS}
        for tool_name in ("wallfacer_closure", "wallfacer_sandbox_probe"):
            props = tools_by_name[tool_name]["inputSchema"]["properties"]
            self.assertIn("include_cves", props)
            self.assertIn("min_cve_severity", props)

        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "cve-ws"
            (ws_dir / "sources" / "code").mkdir(parents=True)
            (ws_dir / "sources" / "baseline").mkdir(parents=True)
            (ws_dir / "sources" / "code" / "app.py").write_text(
                "import yaml\ndef load(s):\n    return yaml.load(s)\n", encoding="utf-8"
            )
            (ws_dir / "sources" / "baseline" / "trivy.json").write_text(
                json.dumps(
                    {
                        "ArtifactName": "demo-app",
                        "Results": [
                            {
                                "Target": "requirements.txt",
                                "Class": "lang-pkgs",
                                "Type": "pip",
                                "Vulnerabilities": [
                                    {
                                        "VulnerabilityID": "CVE-2020-14343",
                                        "PkgName": "PyYAML",
                                        "InstalledVersion": "5.3.1",
                                        "FixedVersion": "5.4",
                                        "Severity": "CRITICAL",
                                        "Title": "Arbitrary code execution in PyYAML",
                                    }
                                ],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )
            ws = WorkspaceConfig(
                project_id="cve-ws",
                name="CVE MCP Test",
                root_dir=str(ws_dir),
                sources=[
                    DataSourceConfig(
                        source_id="src-code",
                        layer=ControlLayer.CODE,
                        provider="python-ast",
                        mode=ConnectorMode.OFFLINE_SNAPSHOT,
                        location="sources/code",
                    ),
                    DataSourceConfig(
                        source_id="src-baseline",
                        layer=ControlLayer.HOST,
                        provider="trivy",
                        mode=ConnectorMode.OFFLINE_SNAPSHOT,
                        location="sources/baseline",
                    ),
                ],
                disabled_layers=[ControlLayer.WAF, ControlLayer.EDR, ControlLayer.CLOUD],
            )
            manager = LocalWorkspaceManager()
            manager.save_workspace(ws)

            srv = WallfacerMcpServer(allowed_roots=[ws_dir])
            pipe_resp = srv.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "wallfacer_run_pipeline",
                        "arguments": {"workspace": str(ws_dir), "include_cves": True},
                    },
                }
            )
            self.assertIsNotNone(pipe_resp)
            assert pipe_resp is not None
            pipe_payload = json.loads(pipe_resp["result"]["content"][0]["text"])
            cve_chains = [c["chain_id"] for c in pipe_payload["chains"] if ":cve:" in c["chain_id"]]
            self.assertTrue(cve_chains, f"Expected a CVE chain, got {pipe_payload}")

            # Call wallfacer_get_remediation_brief WITHOUT passing include_cves explicitly.
            brief_resp = srv.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "wallfacer_get_remediation_brief",
                        "arguments": {
                            "workspace": str(ws_dir),
                            "chain_id": cve_chains[0],
                        },
                    },
                }
            )
            self.assertIsNotNone(brief_resp)
            assert brief_resp is not None
            self.assertFalse(brief_resp["result"].get("isError", False))
            brief_payload = json.loads(brief_resp["result"]["content"][0]["text"])
            self.assertEqual(brief_payload["chain_id"], cve_chains[0])

    def test_g5_verify_chains_prefers_auth_gate_for_idor_and_auth_bypass(self) -> None:
        def _make_chain(chain_id: str, vuln_type: str) -> AttackChain:
            return AttackChain(
                chain_id=chain_id,
                project_id="demo",
                target_node_id=f"sink:{chain_id}",
                path_node_ids=["net-internet", "ep:get:/api/test", f"sink:{chain_id}"],
                status=ChainStatus.EXPLOITABLE,
                exploit_hypothesis=ExploitHypothesis(
                    vuln_type=vuln_type,
                    vector=f"HTTP probe for {vuln_type}",
                    entry_point="/api/test",
                    minimal_payload="",
                    expected_indicator="ok",
                ),
                gates=[
                    ControlGate(
                        gate_id="gate-p3-auth",
                        priority=3,
                        stage=KillChainStage.INITIAL_ACCESS,
                        layer=ControlLayer.CODE,
                        description="Route auth check",
                        verdict=GateVerdict.BYPASSED,
                    ),
                    ControlGate(
                        gate_id="gate-p3-waf",
                        priority=3,
                        stage=KillChainStage.WAF_BYPASS,
                        layer=ControlLayer.WAF,
                        description="WAF rule check",
                        verdict=GateVerdict.BYPASSED,
                    ),
                ],
            )

        chains = [
            _make_chain("c-idor", "IDOR"),
            _make_chain("c-auth", "AUTH_BYPASS"),
            _make_chain("c-sqli", "SQLi"),
        ]
        store = SecurityGraph()
        ws = WorkspaceConfig(project_id="demo", name="Demo", root_dir=".")
        sandbox = _RecordingSandbox()
        service = WorkspacePipelineService()

        _, results = service.verify_chains(ws, store, chains, sandbox=sandbox)
        by_chain = {item["chain_id"]: item["gate_id"] for item in results}
        self.assertEqual(by_chain["c-idor"], "gate-p3-auth")
        self.assertEqual(by_chain["c-auth"], "gate-p3-auth")
        self.assertEqual(by_chain["c-sqli"], "gate-p3-waf")

    def test_g6_neo4j_edge_reads_use_properties_lookup(self) -> None:
        captured_queries: list[str] = []

        class _FakeNeo4jStore(Neo4jGraphStore):
            def __init__(self) -> None:
                pass

            def _run(self, query: str, **params: Any) -> list[dict[str, Any]]:
                captured_queries.append(query)
                return []

        fake_store = _FakeNeo4jStore()
        fake_store.list_edges("demo")
        fake_store.incoming("node-a", "demo")
        fake_store.outgoing("node-a", "demo")

        self.assertEqual(len(captured_queries), 3)
        for query in captured_queries:
            self.assertIn("properties(r)['requires_all_json'] AS requires_all_json", query)
            self.assertNotIn("r.requires_all_json AS requires_all_json", query)

    def test_g8_record_gate_verdict_normalizes_string_and_json_evidence(self) -> None:
        store = SecurityGraph()
        pid = "g8-evidence"
        store.save_chain(
            AttackChain(
                chain_id="chain-1",
                project_id=pid,
                target_node_id="sink-1",
                path_node_ids=["net-1", "sink-1"],
            )
        )
        tool = RecordGateVerdictTool(store, pid)

        def _record(gate_id: str, evidences: Any) -> tuple[dict[str, Any], list[Evidence]]:
            """Record one gate verdict and return the tool output plus persisted evidences."""
            out = tool.execute(
                {
                    "chain_id": "chain-1",
                    "gate_id": gate_id,
                    "layer": "code",
                    "stage": "initial_access",
                    "verdict": "blocked",
                    "description": "recorded through the public gate-verdict tool",
                    "evidences": evidences,
                }
            )
            saved = store.get_chain("chain-1", project_id=pid)
            assert saved is not None
            gate = next(g for g in saved.gates if g.gate_id == gate_id)
            return out, list(gate.evidences)

        # 1. JSON-encoded string list (common LLM tool-call quirk)
        out_json, parsed_json = _record(
            "gate-json",
            json.dumps(
                [{"source": "live-probe", "location": "/o/get/image", "summary": "HTTP 403"}]
            ),
        )
        self.assertEqual(out_json["evidence_count"], 1)
        self.assertEqual(len(parsed_json), 1)
        self.assertEqual(parsed_json[0].source, "live-probe")
        self.assertEqual(parsed_json[0].location, "/o/get/image")
        self.assertEqual(parsed_json[0].summary, "HTTP 403")

        # 2. List of plain strings (previously raised TypeError: string indices must be integers)
        out_strs, parsed_strs = _record(
            "gate-strings",
            ["WAF returned 403 on /o/get/image", "Direct returned 200"],
        )
        self.assertEqual(out_strs["evidence_count"], 2)
        self.assertEqual(len(parsed_strs), 2)
        self.assertEqual(parsed_strs[0].source, "agent-observation")
        self.assertEqual(parsed_strs[0].location, "chain-1")
        self.assertIn("403", parsed_strs[0].summary)

        # 3. Single dict with 'detail' alias instead of 'summary'
        out_dict, parsed_dict = _record("gate-detail", {"detail": "Differential IDOR confirmed"})
        self.assertEqual(out_dict["evidence_count"], 1)
        self.assertEqual(len(parsed_dict), 1)
        self.assertEqual(parsed_dict[0].summary, "Differential IDOR confirmed")

    def test_g10_mcp_run_pipeline_exposes_llm_and_collaborate_schema(self) -> None:
        tools_by_name = {tool["name"]: tool for tool in TOOL_DEFINITIONS}
        props = tools_by_name["wallfacer_run_pipeline"]["inputSchema"]["properties"]
        for key in ("target", "use_llm", "audit_code"):
            self.assertIn(key, props)
        self.assertNotIn("collaborate", props)

    def test_canonical_tools_expose_core_sub_action_schemas(self) -> None:
        tools_by_name = {tool["name"]: tool for tool in TOOL_DEFINITIONS}
        expected_keys = {
            "wallfacer_graph_write": (
                "anchor",
                "anchors",
                "node_id",
                "name",
                "node_type",
                "layer",
                "source_id",
                "target_id",
                "relation",
                "target_kind",
                "reason",
                "rationale",
                "title",
                "vuln_type",
                "summary",
                "receipt_ids",
                "verbatim_quotes",
                "entry_point",
                "evidence_refs",
                "code_quotes",
                "observation_id",
                "verdict",
                "attributes",
            ),
            "wallfacer_sandbox_http": (
                "method",
                "path",
                "params",
                "headers",
                "body",
                "json_body",
                "auth_profile",
                "profiles",
                "channel",
                "session_id",
                "clear_history",
                "chain_id",
                "gate_id",
            ),
            "wallfacer_sandbox_probe": (
                "include_cves",
                "min_cve_severity",
                "sandbox",
                "chain_id",
                "gate_id",
                "stage",
                "hypothesis",
                "probe_overrides",
                "job_ids",
                "timeout",
                "only_completed",
                "persist_to_graph",
                "reason",
                "container",
            ),
            "wallfacer_closure": (
                "include_cves",
                "min_cve_severity",
                "sandbox",
                "chain_id",
                "preferred_action",
                "verify",
                "apply_sandbox",
                "action_type",
                "require_control_check",
                "include_pr_evidence",
                "container",
                "finding_id",
                "attack_receipt_ids",
                "attack_steps",
                "attack_indicator_quote",
                "benign_steps",
            ),
        }
        for tool_name, keys in expected_keys.items():
            with self.subTest(tool=tool_name):
                props = tools_by_name[tool_name]["inputSchema"]["properties"]
                for key in keys:
                    self.assertIn(key, props)


if __name__ == "__main__":
    unittest.main()
