"""Unit and E2E tests for SARIF codeFlows, OpenVEX, and ``wallfacer export`` (N7-3)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wallfacer.cli.app import main as cli_main
from wallfacer.cli.openvex import OPENVEX_CONTEXT, chains_to_openvex
from wallfacer.cli.sarif import chains_to_sarif
from wallfacer.deduction.cve_verifier import CveAssessment
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ChainStep,
    ControlGate,
    ControlLayer,
    EpistemicState,
    Evidence,
    ExploitHypothesis,
    GateVerdict,
    ImpactLevel,
    KillChainStage,
    NodeType,
    SecurityNode,
    VerificationLevel,
)
from wallfacer.workspace import WorkspaceStatus

REPO_ROOT = Path(__file__).resolve().parent.parent


def _make_chain(
    chain_id: str,
    status: ChainStatus,
    *,
    verification_level: VerificationLevel = VerificationLevel.STATIC_ANALYSIS,
    epistemic_state: EpistemicState = EpistemicState.CONFIGURED,
    gate_verdict: GateVerdict | None = None,
    scope: str = "/api/orders",
    ev_location: str = "waf:rule-1",
    ev_summary: str = "Static rule present",
    raw_ref: str | None = None,
    closure_raw_ref: str | None = None,
    steps: list[ChainStep] | None = None,
) -> AttackChain:
    gate = ControlGate(
        gate_id="gate-waf",
        layer=ControlLayer.WAF,
        description="WAF check",
        verdict=(
            gate_verdict
            if gate_verdict is not None
            else (
                GateVerdict.BLOCKED
                if status in (ChainStatus.MITIGATED, ChainStatus.CLOSED)
                else GateVerdict.BYPASSED
            )
        ),
        stage=KillChainStage.WAF_BYPASS,
        epistemic_state=epistemic_state,
        scope=scope,
        evidences=[Evidence(source="test", location=ev_location, summary=ev_summary, raw_ref=raw_ref)],
    )
    closure_evs = (
        [Evidence(source="sandbox-http", location="receipt:1", summary="403 blocked", raw_ref=closure_raw_ref)]
        if closure_raw_ref
        else []
    )
    return AttackChain(
        chain_id=chain_id,
        project_id="proj-export",
        target_node_id="sink:orders:sqli",
        path_node_ids=["net:public", "ing:orders", "sink:orders:sqli"],
        gates=[gate],
        status=status,
        verification_level=verification_level,
        impact_level=ImpactLevel.HIGH,
        exploit_hypothesis=ExploitHypothesis(
            vuln_type="SQLi",
            vector="HTTP",
            entry_point="/api/orders",
            minimal_payload="' OR 1=1 --",
            expected_indicator="sql error",
        ),
        closure_evidences=closure_evs,
        steps=steps or [],
    )


class ExportStandardsTests(unittest.TestCase):
    def test_sarif_includes_code_flows_and_evidence_tiers(self) -> None:
        status = WorkspaceStatus(project_id="proj-export", workspace_name="Export Test")
        runtime_chain = _make_chain(
            "c-runtime",
            ChainStatus.EXPLOITABLE,
            verification_level=VerificationLevel.SANDBOX_CONFIRMED,
            epistemic_state=EpistemicState.VERIFIED,
            raw_ref="sha256:receipt-01",
            steps=[
                ChainStep(
                    step_id="s1",
                    stage=KillChainStage.INITIAL_ACCESS,
                    node_id="ing:orders",
                    primitive="POST /api/orders",
                    postcondition=("reached",),
                ),
                ChainStep(
                    step_id="s2",
                    stage=KillChainStage.EXECUTION,
                    node_id="sink:orders:sqli",
                    primitive="cursor.execute",
                    postcondition=("exploited",),
                ),
            ],
        )
        code_chain = _make_chain(
            "c-code",
            ChainStatus.EXPLOITABLE,
            ev_location="app/orders.py:42",
        )
        hyp_chain = _make_chain(
            "c-hyp",
            ChainStatus.NEEDS_SANDBOX_CHECK,
            gate_verdict=GateVerdict.UNKNOWN,
            scope="",
            ev_location="waf:rule-1",
        )

        sarif = chains_to_sarif(status, [runtime_chain, code_chain, hyp_chain])
        self.assertEqual(sarif["version"], "2.1.0")
        results = {r["properties"]["chain_id"]: r for r in sarif["runs"][0]["results"]}

        self.assertEqual(results["c-runtime"]["properties"]["evidence_tier"], "runtime_proven")
        self.assertEqual(results["c-code"]["properties"]["evidence_tier"], "code_confirmed")
        self.assertEqual(results["c-hyp"]["properties"]["evidence_tier"], "hardening_hypothesis")

        rt_locs = results["c-runtime"]["codeFlows"][0]["threadFlows"][0]["locations"]
        self.assertEqual(len(rt_locs), 2)
        self.assertIn("cursor.execute", rt_locs[1]["location"]["message"]["text"])

        code_locs = results["c-code"]["codeFlows"][0]["threadFlows"][0]["locations"]
        self.assertEqual(len(code_locs), 3)

    def test_openvex_never_emits_not_affected_for_static_configured_posture(self) -> None:
        status = WorkspaceStatus(project_id="proj-export", workspace_name="Export Test")
        exploitable = _make_chain("c-exp", ChainStatus.EXPLOITABLE, ev_location="app/orders.py:10")
        static_mitigated = _make_chain(
            "c-static",
            ChainStatus.MITIGATED,
            epistemic_state=EpistemicState.CONFIGURED,
            ev_location="waf:rule-1",
        )
        verified_closed = _make_chain(
            "c-closed",
            ChainStatus.CLOSED,
            verification_level=VerificationLevel.SANDBOX_CONFIRMED,
            epistemic_state=EpistemicState.VERIFIED,
            closure_raw_ref="sha256:http-receipt-99",
        )
        unused_assessment = CveAssessment(
            cve_node_id="cve:orders:CVE-2024-99999",
            cve_id="CVE-2024-99999",
            package_name="unused-pkg",
            installed_version="1.0.0",
            fixed_version="1.0.1",
            severity="HIGH",
            category="dependency",
            workload_node_id="ctr:orders",
            exposed=True,
            reachability_status="unused_in_code",
            preconditions_met=(),
            mitigations=("unused_in_code",),
            evidences=(),
        )

        vex = chains_to_openvex(
            status,
            [exploitable, static_mitigated, verified_closed],
            cve_assessments=[unused_assessment],
        )
        self.assertEqual(vex["@context"], OPENVEX_CONTEXT)
        by_note = {
            s["vulnerability"]["name"] if "chain_id=" not in s.get("status_notes", "") else s["status_notes"].split(";")[0].split("=")[1]: s
            for s in vex["statements"]
        }
        self.assertEqual(by_note["c-exp"]["status"], "affected")
        # Anti-hallucination core check: pure static CONFIGURED mitigation => under_investigation!
        self.assertEqual(by_note["c-static"]["status"], "under_investigation")
        self.assertNotIn("justification", by_note["c-static"])
        # Verified runtime closure => not_affected + inline_mitigations_already_exist
        self.assertEqual(by_note["c-closed"]["status"], "not_affected")
        self.assertEqual(by_note["c-closed"]["justification"], "inline_mitigations_already_exist")
        # Confirmed unused_in_code => not_affected + vulnerable_code_not_in_execute_path
        self.assertEqual(by_note["CVE-2024-99999"]["status"], "not_affected")
        self.assertEqual(
            by_note["CVE-2024-99999"]["justification"],
            "vulnerable_code_not_in_execute_path",
        )

    def test_cli_export_orders_benchmark_end_to_end(self) -> None:
        ws_dir = REPO_ROOT / "examples" / "orders-benchmark"
        with tempfile.TemporaryDirectory() as tmp:
            runs_dir = Path(tmp) / "runs"
            rc = cli_main(
                [
                    "run",
                    "--workspace",
                    str(ws_dir),
                    "--verify",
                    "--close",
                    "--save-run",
                    "--runs-dir",
                    str(runs_dir),
                    "--format",
                    "json",
                ]
            )
            self.assertEqual(rc, 0)
            saved_runs = [p for p in runs_dir.iterdir() if p.is_dir()]
            self.assertEqual(len(saved_runs), 1)
            run_dir = saved_runs[0]

            sarif_out = Path(tmp) / "report.sarif.json"
            vex_out = Path(tmp) / "vex.openvex.json"
            md_out = Path(tmp) / "risk_delta.md"

            self.assertEqual(
                cli_main(["export", "--run-dir", str(run_dir), "--format", "sarif", "--output", str(sarif_out)]),
                0,
            )
            self.assertEqual(
                cli_main(["export", "--run-dir", str(run_dir), "--format", "openvex", "--output", str(vex_out)]),
                0,
            )
            self.assertEqual(
                cli_main(["export", "--run-dir", str(run_dir), "--format", "risk-delta-md", "--output", str(md_out)]),
                0,
            )

            sarif_doc = json.loads(sarif_out.read_text(encoding="utf-8"))
            self.assertEqual(sarif_doc["version"], "2.1.0")
            self.assertTrue(sarif_doc["runs"][0]["results"])
            first_res = sarif_doc["runs"][0]["results"][0]
            self.assertIn("evidence_tier", first_res["properties"])
            self.assertIn("codeFlows", first_res)

            vex_doc = json.loads(vex_out.read_text(encoding="utf-8"))
            self.assertEqual(vex_doc["@context"], OPENVEX_CONTEXT)
            self.assertTrue(vex_doc["statements"])

            md_text = md_out.read_text(encoding="utf-8")
            self.assertIn("## Cyber Wallfacer Risk Delta", md_text)
            self.assertIn("Newly reachable CVEs", md_text)

    def test_openvex_populates_real_purl_and_falls_back(self) -> None:
        status = WorkspaceStatus(project_id="proj-purl", workspace_name="PURL Test")
        maven_purl = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
        pypi_purl = "pkg:pypi/requests@2.31.0"

        cve_chain = _make_chain("c-log4j", ChainStatus.EXPLOITABLE, ev_location="pom.xml:12")
        cve_chain.target_node_id = "cve:app:CVE-2021-44228:log4j-core"
        cve_chain.path_node_ids = ["net:public", "ctr:app", cve_chain.target_node_id]

        no_purl_chain = _make_chain("c-nopurl", ChainStatus.EXPLOITABLE, ev_location="app/main.py:5")

        maven_node = SecurityNode(
            node_id=cve_chain.target_node_id,
            node_type=NodeType.VULNERABILITY,
            layer=ControlLayer.HOST,
            name="CVE-2021-44228",
            attributes={"purl": maven_purl},
            project_id="proj-purl",
        )
        pypi_snapshot_node = {
            "node_id": "cve:app:CVE-2023-32681:requests",
            "attributes": {"purl": pypi_purl},
        }
        assessment = CveAssessment(
            cve_node_id="cve:app:CVE-2023-32681:requests",
            cve_id="CVE-2023-32681",
            package_name="requests",
            installed_version="2.31.0",
            fixed_version="2.31.1",
            severity="MEDIUM",
            category="dependency",
            workload_node_id="ctr:app",
            exposed=True,
            reachability_status="unused_in_code",
            preconditions_met=(),
            mitigations=("unused_in_code",),
            evidences=(),
        )

        vex = chains_to_openvex(
            status,
            [cve_chain, no_purl_chain],
            cve_assessments=[assessment],
            graph_nodes=[maven_node, pypi_snapshot_node],
        )
        by_vuln = {s["vulnerability"]["name"]: s for s in vex["statements"]}
        self.assertEqual(by_vuln["CVE-2021-44228"]["products"], [{"@id": maven_purl}])
        self.assertEqual(by_vuln["CVE-2023-32681"]["products"], [{"@id": pypi_purl}])
        self.assertEqual(by_vuln["WALLFACER-SQLI"]["products"], [{"@id": "pkg:wallfacer/proj-purl"}])

    def test_cli_export_openvex_reads_purl_from_graph_snapshot(self) -> None:
        purl = "pkg:pypi/urllib3@1.26.5"
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run-001"
            run_dir.mkdir()
            chains_payload = {
                "chains": [
                    {
                        "chain_id": "c-cve-1",
                        "project_id": "proj-snap",
                        "target_node_id": "cve:svc:CVE-2023-45803:urllib3",
                        "anchor_node_id": "cve:svc:CVE-2023-45803:urllib3",
                        "anchor_mode": "sink",
                        "status": "exploitable",
                        "reachability": "reachable",
                        "verification_level": "static_analysis",
                        "path_node_ids": ["net:public", "ctr:svc", "cve:svc:CVE-2023-45803:urllib3"],
                        "blast_radius_node_ids": [],
                        "impact_level": "high",
                        "crown_jewel_ids": [],
                        "gates": [],
                        "remediations": [],
                        "closure_evidences": [],
                    }
                ]
            }
            (run_dir / "chains.json").write_text(json.dumps(chains_payload), encoding="utf-8")
            (run_dir / "summary.json").write_text(
                json.dumps({"workspace": {"project_id": "proj-snap", "name": "Snap"}}),
                encoding="utf-8",
            )
            (run_dir / "graph_snapshot.json").write_text(
                json.dumps(
                    {
                        "nodes": [
                            {
                                "node_id": "cve:svc:CVE-2023-45803:urllib3",
                                "attributes": {"purl": purl},
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            vex_out = Path(tmp) / "vex.openvex.json"
            self.assertEqual(
                cli_main(["export", "--run-dir", str(run_dir), "--format", "openvex", "--output", str(vex_out)]),
                0,
            )
            vex_doc = json.loads(vex_out.read_text(encoding="utf-8"))
            self.assertEqual(vex_doc["statements"][0]["products"], [{"@id": purl}])

    def test_pr_gate_workflow_avoids_shell_injection_and_wires_incremental(self) -> None:
        wf_path = REPO_ROOT / ".github" / "workflows" / "wallfacer-pr-gate.yml"
        text = wf_path.read_text(encoding="utf-8")
        lines = text.splitlines()

        in_run_block = False
        run_indent = 0
        for idx, line in enumerate(lines, start=1):
            stripped = line.lstrip()
            indent = len(line) - len(stripped)
            if in_run_block and stripped and indent <= run_indent:
                in_run_block = False
            if stripped.startswith("run:"):
                after = stripped[4:].strip()
                if after in ("|", ">", "|-", ">-"):
                    in_run_block = True
                    run_indent = indent
                    continue
                self.assertNotIn("${{", after, f"Unsafe GitHub expression in run: at line {idx}")
                continue
            if in_run_block:
                self.assertNotIn("${{", line, f"Unsafe GitHub expression in run block at line {idx}")

        self.assertIn("WF_WORKSPACE: ${{ inputs.workspace }}", text)
        self.assertIn("WF_BASE_RUN_ARTIFACT: ${{ inputs.base_run_artifact }}", text)
        self.assertIn("WF_RUN_DIR: ${{ steps.run.outputs.run_dir }}", text)
        self.assertIn("--incremental --base-run", text)


if __name__ == "__main__":
    unittest.main()
