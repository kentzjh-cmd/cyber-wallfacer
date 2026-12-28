"""Unit tests for actionable blue-team Markdown reporting and ``report.md`` run persistence."""

from __future__ import annotations

import json
import tempfile
import unittest

from wallfacer.cli.render import render_report
from wallfacer.deduction import CollaborationReport, CollaborationTelemetry
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ConnectorStatus,
    ControlGate,
    ControlLayer,
    Evidence,
    ExploitHypothesis,
    GateVerdict,
    ImpactLevel,
    KillChainStage,
    RemediationOption,
    VerificationLevel,
)
from wallfacer.workspace import WorkspaceStatus, save_run_audit


def _sample_report_inputs() -> tuple[WorkspaceStatus, list[AttackChain], CollaborationReport]:
    status = WorkspaceStatus(
        project_id="bt-proj",
        workspace_name="Blue Team Target",
        source_statuses={"src-code": ConnectorStatus.SYNCED, "src-waf": ConnectorStatus.SYNCED},
        node_count=2500,
        edge_count=2900,
        unaligned_node_ids=["node-u1"],
        chain_counts_by_status={ChainStatus.EXPLOITABLE: 1},
    )
    vuln_nodes = [f"vuln:CVE-2026-{i:04d}" for i in range(1, 2001)]
    chain = AttackChain(
        chain_id="bt-proj:sink:sqli:1",
        target_node_id="sink:sqli",
        anchor_node_id="sink:sqli",
        path_node_ids=["waf-1", "ep:get:/search", "sink:sqli"],
        blast_radius_node_ids=["ctr:app", "edr:agent-004", *vuln_nodes],
        crown_jewel_ids=["prod-db"],
        impact_level=ImpactLevel.HIGH,
        verification_level=VerificationLevel.SANDBOX_CONFIRMED,
        exploit_hypothesis=ExploitHypothesis(
            vuln_type="SQLi",
            vector="query:q",
            entry_point="/search",
            minimal_payload="' OR 1=1--",
        ),
        gates=[
            ControlGate(
                gate_id="gate-p1-edr",
                priority=1,
                layer=ControlLayer.EDR,
                stage=KillChainStage.EDR_EVASION,
                description="EDR silent check",
                verdict=GateVerdict.BYPASSED,
                verification_level=VerificationLevel.SANDBOX_CONFIRMED,
                evidences=[Evidence(source="lab:live-edr-observer", location="agent-004", summary="edr_silent_observed")],
            ),
            ControlGate(
                gate_id="gate-p3-waf",
                priority=3,
                layer=ControlLayer.WAF,
                stage=KillChainStage.WAF_BYPASS,
                description="WAF probe bypassed",
                verdict=GateVerdict.BYPASSED,
                verification_level=VerificationLevel.SANDBOX_CONFIRMED,
                evidences=[Evidence(source="live-target-probe:waf", location="/search", summary="200 bypassed AKIAIOSFODNN7EXAMPLE")],
            ),
        ],
        remediations=[
            RemediationOption(
                layer=ControlLayer.WAF,
                title="Deploy coraza virtual patch on /search",
                action_type="waf_virtual_patch",
                estimated_cost="low",
                time_to_apply="minutes",
                target_stage=KillChainStage.WAF_BYPASS,
                patch_preview='SecRule REQUEST_URI "@beginsWith /search" "id:99001,deny"',
            )
        ],
    )
    chain.refresh_status()
    collab = CollaborationReport(
        chains=[chain],
        telemetry=CollaborationTelemetry(
            elapsed_ms=42.5,
            total_tokens=1500,
            probes_sent=2,
            waf_triggered=1,
            wasted_probes=0,
            sandbox_backend="live",
        ),
    )
    return status, [chain], collab


class BlueTeamReportTests(unittest.TestCase):
    def test_markdown_report_contains_summary_compact_blast_radius_gate_table_and_patch_blocks(self) -> None:
        status, chains, collab = _sample_report_inputs()
        md = render_report(
            status,
            chains,
            "markdown",
            aligned_edges_count=12,
            collaboration_report=collab,
        )
        self.assertIn("## Executive Summary", md)
        self.assertIn("| Total Attack Chains | 1 |", md)
        self.assertIn("| Sandbox-Confirmed Chains | 1 / 1 |", md)
        self.assertIn("| Collaboration Backend | `live` |", md)
        self.assertIn("`ctr:app`, `edr:agent-004`", md)
        self.assertIn("+ 2000 baseline CVE finding(s)", md)
        self.assertNotIn("CVE-2026-1999", md)
        self.assertIn("| Priority | Stage | Layer | Verdict | Verification | Evidence |", md)
        self.assertIn("```apache", md)
        self.assertIn("SecRule REQUEST_URI", md)

    def test_json_sarif_and_text_formats_remain_valid(self) -> None:
        status, chains, _ = _sample_report_inputs()
        parsed_json = json.loads(render_report(status, chains, "json"))
        self.assertEqual(len(parsed_json["chains"]), 1)
        parsed_sarif = json.loads(render_report(status, chains, "sarif"))
        self.assertEqual(parsed_sarif["version"], "2.1.0")
        txt = render_report(status, chains, "text")
        self.assertIn("[EXPLOITABLE] bt-proj:sink:sqli:1", txt)

    def test_save_run_audit_writes_redacted_report_md(self) -> None:
        status, chains, _ = _sample_report_inputs()
        with tempfile.TemporaryDirectory() as tmpdir:
            out_dir = save_run_audit(
                tmpdir,
                status=status,
                chains=chains,
                run_id="run-md-001",
                sandbox_backend="live",
            )
            md_path = out_dir / "report.md"
            self.assertTrue(md_path.is_file())
            content = md_path.read_text(encoding="utf-8")
            self.assertIn("## Executive Summary", content)
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", content)


class CliRenderContractTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_markdown_summary_counts_needs_sandbox_check_chains(self) -> None:
        status = WorkspaceStatus(
            project_id="demo",
            workspace_name="Demo",
            source_statuses={"src1": ConnectorStatus.SYNCED},
            node_count=1,
            edge_count=0,
        )
        chain = AttackChain(
            chain_id="demo:chain-1",
            project_id="demo",
            target_node_id="sink:1",
            anchor_node_id="sink:1",
            path_node_ids=["sink:1"],
            status=ChainStatus.NEEDS_SANDBOX_CHECK,
        )
        rendered = render_report(status, [chain], "markdown")
        self.assertIn("| Unverified / Needs Triage | 1 |", rendered)


if __name__ == "__main__":
    unittest.main()
