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
import unittest
from pathlib import Path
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
from wallfacer.service.onboarding import (
    _resolve_workspace_probe_profile,
    check_workspace_readiness,
)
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

    def test_collaborate_branch_honors_include_cves(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _seed_cve_workspace(root)
            server = WallfacerMcpServer(allowed_roots=(root,))
            _init_workspace(server, root)
            res = server.call_tool(
                "wallfacer_run_pipeline",
                {"workspace": str(root), "collaborate": True, "include_cves": True},
            )
            chain_ids = [str(c["chain_id"]) for c in res["chains"]]
            self.assertTrue(
                any("CVE-2023-32681" in cid for cid in chain_ids),
                f"expected a CVE chain in the collaborate branch, got {chain_ids}",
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
                    "wallfacer.cli.commands.common._build_llm_client",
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


class ProbeProfileConfinementTests(unittest.TestCase):
    """``verification.probe_profile`` must stay inside the workspace root."""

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
                options={"auth_profiles": {"default": {}}},
            ),
            disabled_layers=[ControlLayer.WAF, ControlLayer.EDR, ControlLayer.CLOUD],
        )

    def test_relative_escape_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            outer = Path(tmp)
            root = outer / "ws"
            root.mkdir()
            (outer / "profile.json").write_text(
                json.dumps({"waf": {"base_url": "http://127.0.0.1:1/"}}),
                encoding="utf-8",
            )
            ws = self._workspace(root, "../profile.json")
            path, note = _resolve_workspace_probe_profile(ws, root)
            self.assertIsNone(path)
            self.assertIn("outside the workspace root", note)

    def test_absolute_escape_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            outer = Path(tmp)
            root = outer / "ws"
            root.mkdir()
            outside = outer / "profile.json"
            outside.write_text(
                json.dumps({"waf": {"base_url": "http://127.0.0.1:1/"}}),
                encoding="utf-8",
            )
            ws = self._workspace(root, str(outside))
            path, note = _resolve_workspace_probe_profile(ws, root)
            self.assertIsNone(path)
            self.assertIn("outside the workspace root", note)

    def test_profile_inside_the_workspace_is_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "profile.json").write_text(
                json.dumps({"waf": {"base_url": "http://127.0.0.1:1/"}}),
                encoding="utf-8",
            )
            ws = self._workspace(root, "profile.json")
            path, note = _resolve_workspace_probe_profile(ws, root)
            self.assertEqual(note, "")
            self.assertIsNotNone(path)
            assert path is not None
            self.assertEqual(path, (root / "profile.json").resolve())

    def test_readiness_reports_a_rejected_probe_profile(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            outer = Path(tmp)
            root = outer / "ws"
            root.mkdir()
            (outer / "profile.json").write_text(
                json.dumps({"waf": {"base_url": "http://127.0.0.1:1/"}}),
                encoding="utf-8",
            )
            manager = LocalWorkspaceManager()
            manager.save_workspace(self._workspace(root, "../profile.json"))
            result = check_workspace_readiness(manager, root, test_auth_profiles=True)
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
