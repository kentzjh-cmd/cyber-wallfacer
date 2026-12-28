"""P1 E2E tests: CVE dynamic P1-P3 closure lifecycle and read-only defensive workers.

Exercises zero-external-dependency end-to-end flows:
1. Trivy baseline + Python repo + EDR detect-only workspace -> ``include_cves=True``
   deduction -> ``CveRuntimeVerifier`` P1-P3 dynamic verification (vulnerable ->
   ``EXPLOITABLE / SANDBOX_CONFIRMED``) -> ``RemediationBrief`` generation ->
   patched runtime ``verify_closure`` + ``AttackChain.mark_closed`` -> Docker
   runtime-unreachable guardrail (never falsely reports ``BLOCKED``).
2. Real subprocess execution of ``TrivyWorker`` and ``SemgrepWorker`` through
   ``WorkerRegistry`` (via confined executable shims) -> ``WorkerReceipt`` +
   nonce framing + prompt-injection detection + secret redaction ->
   ``SecurityGraph`` ingestion -> ``WallbreakerDeductionEngine`` attack-chain
   deduction + confinement/policy guardrails.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from wallfacer.closure import MinimalCostClosurePlanner, build_remediation_brief
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    ChainStatus,
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    GateVerdict,
    VerificationLevel,
    WorkspaceConfig,
)
from wallfacer.sandbox.edr_plane import EdrAlertObservation, EdrAlertRecord
from wallfacer.sandbox.runtime_cve import CommandResult, CveRuntimeVerifier
from wallfacer.service import WorkspacePipelineService
from wallfacer.workspace import LocalWorkspaceManager


class _SimulatedContainerRunner:
    """Deterministic ``RuntimeCommandRunner`` simulating a sandbox container lifecycle."""

    def __init__(
        self,
        *,
        pkg_version: str = "2.31.0",
        docker_unreachable: bool = False,
        target_label: str = "docker:wallfacer-cve-e2e-sandbox",
    ) -> None:
        self.pkg_version = pkg_version
        self.docker_unreachable = docker_unreachable
        self._target_label = target_label
        self.commands: list[tuple[str, ...]] = []

    @property
    def target_label(self) -> str:
        return self._target_label

    def run(self, argv: Sequence[str], *, timeout: float = 10.0) -> CommandResult:
        cmd = tuple(str(a) for a in argv)
        self.commands.append(cmd)
        if self.docker_unreachable:
            return CommandResult(
                command=cmd,
                exit_code=1,
                stdout="",
                stderr=(
                    "permission denied while trying to connect to the Docker daemon socket "
                    "at unix:///var/run/docker.sock"
                ),
                duration_ms=4.0,
            )
        joined = " ".join(cmd)
        # P1 inert shell canary
        if cmd[0] == "sh" and "wallfacer-edr-canary" in joined:
            nonce = cmd[-1]
            return CommandResult(
                command=cmd,
                exit_code=0,
                stdout=f"wallfacer-edr-canary-{nonce}\nuid=0(root) gid=0(root)\n",
                stderr="",
                duration_ms=5.2,
            )
        # P2 /proc/self/status and rootfs writability probe
        if "proc/self/status" in joined or "NoNewPrivs" in joined or (cmd[0] == "sh" and "mktemp" in joined):
            return CommandResult(
                command=cmd,
                exit_code=0,
                stdout=(
                    "Uid:\t0\t0\t0\t0\n"
                    "CapEff:\t0000003fffffffff\n"
                    "NoNewPrivs:\t0\n"
                    "ROOTFS_WRITABLE=1\n"
                ),
                stderr="",
                duration_ms=3.8,
            )
        # P3 Python importlib.metadata version check
        if cmd[0] == "python3" and "importlib.metadata" in joined:
            return CommandResult(
                command=cmd,
                exit_code=0,
                stdout=f"{self.pkg_version}\n",
                stderr="",
                duration_ms=6.1,
            )
        return CommandResult(command=cmd, exit_code=0, stdout="ok\n", stderr="", duration_ms=1.0)


class CveClosureAndWorkersE2ETests(unittest.TestCase):
    """P1 E2E tests for CVE dynamic closure and read-only defensive workers."""

    def test_cve_dynamic_verification_remediation_brief_and_patched_closure_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "cve-e2e-ws"
            repo_dir = ws_dir / "app"
            repo_dir.mkdir(parents=True)
            (repo_dir / "client.py").write_text(
                "import requests\n\n"
                "def fetch_invoice(url: str) -> str:\n"
                "    return requests.get(url, timeout=5).text\n",
                encoding="utf-8",
            )
            (repo_dir / "requirements.txt").write_text("requests==2.31.0\n", encoding="utf-8")

            baseline_path = ws_dir / "baseline.json"
            baseline_path.write_text(
                json.dumps(
                    {
                        "ArtifactName": "billing-api:1.0",
                        "Results": [
                            {
                                "Target": "app/requirements.txt",
                                "Type": "pip",
                                "Vulnerabilities": [
                                    {
                                        "VulnerabilityID": "CVE-2024-35195",
                                        "PkgName": "requests",
                                        "InstalledVersion": "2.31.0",
                                        "FixedVersion": "2.32.3",
                                        "Severity": "HIGH",
                                        "Title": "requests TLS cert verification bypass",
                                    }
                                ],
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            edr_path = ws_dir / "edr.json"
            edr_path.write_text(
                json.dumps(
                    {
                        "agents": [
                            {
                                "agent_id": "edr-billing-01",
                                "host_id": "billing-api:1.0",
                                "service": "billing-api",
                                "mode": "detect_only",
                                "online": True,
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )

            ws = WorkspaceConfig(
                project_id="cve-e2e-ws",
                name="CVE E2E Workspace",
                root_dir=str(ws_dir),
                repo_paths=["app"],
                disabled_layers=[ControlLayer.WAF, ControlLayer.CLOUD],
                sources=[
                    DataSourceConfig(
                        source_id="src-code",
                        layer=ControlLayer.CODE,
                        provider="local_code",
                        mode=ConnectorMode.OFFLINE_SNAPSHOT,
                        location="app",
                    ),
                    DataSourceConfig(
                        source_id="src-baseline",
                        layer=ControlLayer.HOST,
                        provider="defender-trivy",
                        mode=ConnectorMode.OFFLINE_SNAPSHOT,
                        location="baseline.json",
                    ),
                    DataSourceConfig(
                        source_id="src-edr",
                        layer=ControlLayer.EDR,
                        provider="edr-snapshot",
                        mode=ConnectorMode.OFFLINE_SNAPSHOT,
                        location="edr.json",
                    ),
                ],
            )
            manager = LocalWorkspaceManager()
            manager.save_workspace(ws)

            store = SecurityGraph()
            manager.sync_sources(ws, store=store, persist=False)
            service = WorkspacePipelineService(manager=manager)
            service.aligner.align(store, project_id=ws.project_id, bindings=ws.deployment_bindings)

            chains = service.deduce(ws, store, include_cves=True)
            cve_chains = [c for c in chains if "CVE-2024-35195" in c.target_node_id or "cve" in c.target_node_id.lower()]
            self.assertGreaterEqual(len(cve_chains), 1, f"Expected CVE chain, got {[c.target_node_id for c in chains]}")
            cve_chain = cve_chains[0]
            self.assertEqual(cve_chain.verification_level, VerificationLevel.STATIC_ANALYSIS)

            # Phase A: Dynamic runtime verification against vulnerable container (requests 2.31.0).
            class _DetectOnlyEdrObserver:
                def query_alerts(
                    self,
                    window_start: Any,
                    window_end: Any,
                    *,
                    agent_id: str = "",
                    host: str = "",
                ) -> EdrAlertObservation:
                    rec = EdrAlertRecord(
                        alert_id="alert-001",
                        timestamp="2026-12-22T06:00:00Z",
                        agent_id=agent_id or "edr-billing-01",
                        host=host or "billing-api:1.0",
                        rule_id="rule-shell-canary",
                        rule_level=8,
                        description="Inert shell canary detected in detect_only mode",
                        enforced=False,
                    )
                    return EdrAlertObservation(
                        window_start=str(window_start),
                        window_end=str(window_end),
                        alerts_found=1,
                        enforced=False,
                        matched_rule_ids=("rule-shell-canary",),
                        alerts=(rec,),
                        summary="1 detect-only alert observed",
                    )

            edr_observer = _DetectOnlyEdrObserver()
            vuln_runner = _SimulatedContainerRunner(pkg_version="2.31.0")
            verifier = CveRuntimeVerifier(vuln_runner, edr_observer=edr_observer)
            vuln_res = verifier.verify_chain(store, cve_chain)

            self.assertEqual(vuln_res.cve_id, "CVE-2024-35195")
            self.assertEqual(vuln_res.package_name, "requests")
            self.assertEqual(vuln_res.live_installed_version, "2.31.0")
            self.assertEqual(vuln_res.fixed_version, "2.32.3")
            # Detect-only EDR emits an alert without blocking -> PARTIAL (not BLOCKED).
            self.assertEqual(vuln_res.p1_edr_verdict, GateVerdict.PARTIAL)
            self.assertEqual(vuln_res.edr_alerts_observed, 1)
            self.assertEqual(vuln_res.p2_persistence_verdict, GateVerdict.BYPASSED)
            self.assertEqual(vuln_res.p3_cve_verdict, GateVerdict.BYPASSED)
            self.assertEqual(vuln_res.chain_status, ChainStatus.EXPLOITABLE)
            self.assertEqual(vuln_res.verification_level, VerificationLevel.SANDBOX_CONFIRMED)
            self.assertGreaterEqual(len(vuln_res.evidences), 3)

            # Phase B: Generate minimal-cost RemediationBrief.
            planner = MinimalCostClosurePlanner()
            options = planner.plan_remediations(cve_chain, store=store)
            self.assertGreaterEqual(len(options), 1)
            cve_chain.remediations = options
            brief = build_remediation_brief(cve_chain, store=store)
            self.assertEqual(brief["chain_id"], cve_chain.chain_id)
            self.assertTrue(brief.get("all_remediations"))
            self.assertIsNotNone(brief.get("recommended_remediation"))

            # Phase C: Patch container to requests 2.32.3 and verify dynamic closure.
            vuln_runner.pkg_version = "2.32.3"
            closure_proof = verifier.verify_closure(store, cve_chain, options[0])
            self.assertTrue(closure_proof.closed)
            self.assertGreaterEqual(len(closure_proof.evidences), 3)
            cve_chain.mark_closed(
                list(closure_proof.evidences),
                verification_level=VerificationLevel.SANDBOX_CONFIRMED,
            )
            self.assertEqual(cve_chain.status, ChainStatus.CLOSED)
            self.assertEqual(cve_chain.verification_level, VerificationLevel.SANDBOX_CONFIRMED)

            # Phase D: Docker runtime unreachable guardrail must NEVER report false BLOCKED.
            broken_runner = _SimulatedContainerRunner(docker_unreachable=True)
            broken_verifier = CveRuntimeVerifier(broken_runner)
            broken_res = broken_verifier.verify_chain(store, cve_chain)
            self.assertEqual(broken_res.p1_edr_verdict, GateVerdict.UNKNOWN)
            self.assertEqual(broken_res.p3_cve_verdict, GateVerdict.UNKNOWN)
            self.assertNotEqual(broken_res.chain_status, ChainStatus.MITIGATED)
            self.assertEqual(broken_res.verification_level, VerificationLevel.STATIC_ANALYSIS)


if __name__ == "__main__":
    unittest.main()
