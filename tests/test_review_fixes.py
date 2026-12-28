"""Regression tests for the MCP pipeline, path confinement, and redaction review fixes.

The covered findings are:

1. ``wallfacer_run_pipeline`` dropped ``include_cves`` / ``min_cve_severity`` in the
   collaboration branch and silently discarded the LLM-stage reports.
2. The workspace readiness check read ``verification.probe_profile`` without a
   workspace-root boundary check.
3. ``RecordGateVerdictTool`` stored unredacted gate descriptions and evidence.
"""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from unittest import mock

from wallfacer.agentcore import RecordGateVerdictTool, RegexRedactor
from wallfacer.cli.mcp_server import WallfacerMcpServer
from wallfacer.deduction.code_audit import CodeAuditReport
from wallfacer.graph import SecurityGraph
from wallfacer.graph.config_recon import ConfigReconReport
from wallfacer.models import (
    AttackChain,
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    VerificationConfig,
    WorkspaceConfig,
)
from wallfacer.service.onboarding import check_workspace_readiness
from wallfacer.service.pipeline import WorkspacePipelineService
from wallfacer.workspace import LocalWorkspaceManager

_TRIVY_FIXTURE: dict[str, object] = {
    "ArtifactName": "web:1.0",
    "Results": [
        {
            "Target": "requirements.txt",
            "Class": "lang-pkgs",
            "Type": "pip",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2023-32681",
                    "PkgName": "requests",
                    "InstalledVersion": "2.28.0",
                    "FixedVersion": "2.31.0",
                    "Severity": "HIGH",
                }
            ],
        }
    ],
}


def _seed_cve_workspace(root: Path) -> None:
    """Create a minimal workspace exposing one reachable HIGH-severity component CVE."""
    (root / "app.py").write_text("import requests\n", encoding="utf-8")
    (root / "requirements.txt").write_text("requests==2.28.0\n", encoding="utf-8")
    trivy_path = root / "sources" / "baseline" / "trivy.json"
    trivy_path.parent.mkdir(parents=True, exist_ok=True)
    trivy_path.write_text(json.dumps(_TRIVY_FIXTURE), encoding="utf-8")


def _init_workspace(server: WallfacerMcpServer, root: Path) -> None:
    """Initialize a code+baseline-only workspace through the MCP onboarding tool."""
    server.call_tool(
        "wallfacer_init_workspace",
        {"directory": str(root), "disabled_layers": ["waf", "edr", "cloud"]},
    )


class McpRunPipelineRegressionTests(unittest.TestCase):
    """The MCP pipeline tool must honor its CVE options and surface stage failures."""

    def test_collaborate_option_raises_migration_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _seed_cve_workspace(root)
            server = WallfacerMcpServer(allowed_roots=(root,))
            _init_workspace(server, root)
            with self.assertRaisesRegex(ValueError, "collaborate=true"):
                server.call_tool(
                    "wallfacer_run_pipeline",
                    {"workspace": str(root), "collaborate": True, "include_cves": True},
                )

    def test_deduce_branch_keeps_cves_when_a_target_is_set(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _seed_cve_workspace(root)
            server = WallfacerMcpServer(allowed_roots=(root,))
            _init_workspace(server, root)
            manager = LocalWorkspaceManager()
            ws = manager.load_workspace(str(root))
            store = SecurityGraph()
            service = WorkspacePipelineService(manager)
            service.sync_and_align(ws, store)
            nodes = store.list_nodes(project_id=ws.project_id)
            self.assertTrue(nodes, "expected the seeded workspace to expose graph nodes")
            chains = service.deduce(
                ws,
                store,
                target_node_id=nodes[0].node_id,
                include_cves=True,
                min_cve_severity="HIGH",
            )
            chain_ids = [c.chain_id for c in chains]
            self.assertTrue(
                any("CVE-2023-32681" in cid for cid in chain_ids),
                f"expected the CVE chain to survive an explicit target, got {chain_ids}",
            )

    def test_llm_stage_failures_are_surfaced_as_warnings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _seed_cve_workspace(root)
            server = WallfacerMcpServer(allowed_roots=(root,))
            _init_workspace(server, root)
            recon_report = ConfigReconReport(
                project_id="probe",
                inspected_targets=(),
                unaligned_before=(),
                unaligned_after=(),
                created_edges=(),
                discovered_node_ids=(),
                enriched_node_ids=(),
                batch_errors={"probe:config-recon": "no LLM provider is configured"},
            )
            audit_report = CodeAuditReport(
                project_id="probe",
                audited_endpoints=(),
                discovered_sink_ids=(),
                total_sink_count=0,
                linked_call_edges=0,
                llm_skipped=True,
                skip_reason="no audit targets",
            )
            with (
                mock.patch(
                    "wallfacer.cli.commands.common.build_llm_client",
                    return_value=mock.Mock(),
                ),
                mock.patch.object(
                    WorkspacePipelineService,
                    "recon_config",
                    return_value=(recon_report, []),
                ),
                mock.patch.object(
                    WorkspacePipelineService,
                    "audit_code",
                    return_value=(audit_report, []),
                ),
            ):
                res = server.call_tool(
                    "wallfacer_run_pipeline",
                    {"workspace": str(root), "use_llm": True, "audit_code": True},
                )
            warnings = [str(item) for item in res.get("warnings", [])]
            self.assertIn(
                "config_recon: probe:config-recon: no LLM provider is configured",
                warnings,
            )
            self.assertIn("code_audit: LLM stage skipped (no audit targets).", warnings)


class _ProfileStubServer:
    """Loopback stub that records the login requests a readiness check triggers."""

    def __init__(self) -> None:
        self.requests: list[str] = []
        self._server = HTTPServer(("127.0.0.1", 0), self._make_handler())
        self.port = int(self._server.server_address[1])
        self.base_url = f"http://127.0.0.1:{self.port}/"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        requests = self.requests

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length") or "0")
                self.rfile.read(length)
                requests.append(self.path)
                body = b'{"error":"unauthorized"}'
                self.send_response(401)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        return _Handler

    def __enter__(self) -> _ProfileStubServer:
        return self

    def __exit__(self, *_args: object) -> bool:
        self._server.shutdown()
        self._server.server_close()
        return False


class ProbeProfileConfinementTests(unittest.TestCase):
    """``verification.probe_profile`` must stay inside the workspace root.

    The public entry point is ``check_workspace_readiness``: it resolves the
    declared probe profile, reports a rejection note in ``next_steps`` when
    the profile escapes the workspace root, and only then derives the live
    target base URL from the resolved profile.
    """

    def _workspace(self, root: Path, probe_profile: str) -> WorkspaceConfig:
        return WorkspaceConfig(
            project_id="probe-ws",
            name="Probe confinement",
            root_dir=str(root),
            sources=[
                DataSourceConfig(
                    source_id="src-code",
                    layer=ControlLayer.CODE,
                    provider="python-ast",
                    mode=ConnectorMode.OFFLINE_SNAPSHOT,
                    location="sources/code",
                )
            ],
            verification=VerificationConfig(
                sandbox="local_rule",
                probe_profile=probe_profile,
                options={
                    "auth_profiles": {
                        "default": {
                            "login": {"path": "/login", "json_body": {"username": "probe"}}
                        }
                    }
                },
            ),
            disabled_layers=[ControlLayer.WAF, ControlLayer.EDR, ControlLayer.CLOUD],
        )

    def _readiness(self, root: Path, probe_profile: str) -> dict[str, Any]:
        """Persist the workspace manifest and run the public readiness check."""
        manager = LocalWorkspaceManager()
        manager.save_workspace(self._workspace(root, probe_profile))
        return check_workspace_readiness(manager, root, test_auth_profiles=True)

    def test_relative_escape_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            outer = Path(tmp)
            root = outer / "ws"
            (root / "sources" / "code").mkdir(parents=True)
            (outer / "profile.json").write_text(
                json.dumps({"waf": {"base_url": "http://127.0.0.1:1/"}}),
                encoding="utf-8",
            )
            result = self._readiness(root, "../profile.json")
            next_steps = [str(step) for step in result["next_steps"]]
            self.assertTrue(
                any("outside the workspace root" in step for step in next_steps),
                f"expected a rejection note in next_steps, got {next_steps}",
            )
            # The escaped profile is never read, so no base URL was derived from it.
            self.assertEqual(
                result["auth_profiles"][0]["error"],
                "auth login requires a base_url",
            )

    def test_absolute_escape_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            outer = Path(tmp)
            root = outer / "ws"
            (root / "sources" / "code").mkdir(parents=True)
            outside = outer / "profile.json"
            outside.write_text(
                json.dumps({"waf": {"base_url": "http://127.0.0.1:1/"}}),
                encoding="utf-8",
            )
            result = self._readiness(root, str(outside))
            next_steps = [str(step) for step in result["next_steps"]]
            self.assertTrue(
                any("outside the workspace root" in step for step in next_steps),
                f"expected a rejection note in next_steps, got {next_steps}",
            )
            self.assertEqual(
                result["auth_profiles"][0]["error"],
                "auth login requires a base_url",
            )

    def test_profile_inside_the_workspace_is_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, _ProfileStubServer() as stub:
            root = Path(tmp)
            (root / "sources" / "code").mkdir(parents=True)
            (root / "profile.json").write_text(
                json.dumps({"waf": {"base_url": stub.base_url}}),
                encoding="utf-8",
            )
            result = self._readiness(root, "profile.json")
            next_steps = [str(step) for step in result["next_steps"]]
            self.assertFalse(
                any("outside the workspace root" in step for step in next_steps),
                f"expected no rejection note in next_steps, got {next_steps}",
            )
            # The in-root profile was resolved and used as the live target base URL.
            self.assertEqual(stub.requests, ["/login"])
            self.assertEqual(
                result["auth_profiles"][0]["error"],
                "login rejected with HTTP 401",
            )

    def test_readiness_reports_a_rejected_probe_profile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            outer = Path(tmp)
            root = outer / "ws"
            (root / "sources" / "code").mkdir(parents=True)
            (outer / "profile.json").write_text(
                json.dumps({"waf": {"base_url": "http://127.0.0.1:1/"}}),
                encoding="utf-8",
            )
            result = self._readiness(root, "../profile.json")
            next_steps = [str(step) for step in result["next_steps"]]
            self.assertTrue(
                any("outside the workspace root" in step for step in next_steps),
                f"expected a rejection note in next_steps, got {next_steps}",
            )


class GateVerdictRedactionTests(unittest.TestCase):
    """Gate descriptions and evidence must be redacted before they are persisted."""

    def test_description_and_evidence_are_redacted(self) -> None:
        graph = SecurityGraph()
        graph.save_chain(AttackChain("c1", "sink-1", ["waf-1", "sink-1"]))
        tool = RecordGateVerdictTool(graph, "default", redactor=RegexRedactor())
        tool.execute(
            {
                "chain_id": "c1",
                "gate_id": "g-waf",
                "layer": "waf",
                "stage": "waf_bypass",
                "verdict": "bypassed",
                "verification_level": "sandbox_confirmed",
                "description": "replayed with key AKIAIOSFODNN7EXAMPLE",
                "evidences": [
                    {
                        "source": "sandbox",
                        "location": "coraza",
                        "summary": "observed AKIAIOSFODNN7EXAMPLE in the response",
                    }
                ],
            }
        )
        saved = graph.get_chain("c1")
        assert saved is not None
        gate = saved.gates[0]
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", gate.description)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", gate.evidences[0].summary)
        self.assertIn("[REDACTED_AWS_ACCESS_KEY]", gate.description)
        self.assertIn("[REDACTED_AWS_ACCESS_KEY]", gate.evidences[0].summary)


if __name__ == "__main__":
    unittest.main()
