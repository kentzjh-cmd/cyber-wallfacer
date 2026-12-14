"""Regression tests for the PR #98 / #100 merge resolution of `wallfacer_run_pipeline`.

PR #98 (`feat/m14-3-mcp-assume-breach-chokepoints`) rewrote the inline
`wallfacer_run_pipeline` body into the split `_handle_run_pipeline` handler,
which dropped the `use_llm` / `audit_code` / `collaborate` / `target` options
introduced by PR #100. The merged handler must keep both feature sets:

* from PR #100 - `target`, `use_llm`, `audit_code`, `collaborate`,
  `include_cves` / `min_cve_severity` and the caller-visible `warnings` list;
* from PR #98 - `assume_breach_node_id`, `include_crown_jewels`,
  `resume_run_id` / `save_run`, Choke Point ranking and asset coverage.
"""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from wallfacer.cli.mcp_server import WallfacerMcpServer
from wallfacer.graph import SecurityGraph
from wallfacer.graph.exploration import ExplorationGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    Evidence,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    VerificationLevel,
)
from wallfacer.sandbox.twin import TwinSandbox
from wallfacer.service.pipeline import WorkspacePipelineService
from wallfacer.workspace import LocalWorkspaceManager

REPO_ROOT = Path(__file__).resolve().parents[1]
ORDERS_FIXTURE = REPO_ROOT / "examples" / "orders-benchmark"
K8S_IAM_CI_FIXTURE = REPO_ROOT / "examples" / "k8s-iam-ci-lab"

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


def _seed_workspace(root: Path) -> None:
    """Create a minimal workspace exposing one reachable HIGH-severity component CVE."""
    (root / "app.py").write_text("import requests\n", encoding="utf-8")
    (root / "requirements.txt").write_text("requests==2.28.0\n", encoding="utf-8")
    trivy_path = root / "sources" / "baseline" / "trivy.json"
    trivy_path.parent.mkdir(parents=True, exist_ok=True)
    trivy_path.write_text(json.dumps(_TRIVY_FIXTURE), encoding="utf-8")


def _container_node_id(root: Path) -> str:
    """Return the node id of the single seeded container workload."""
    manager = LocalWorkspaceManager()
    ws = manager.load_workspace(str(root))
    store = SecurityGraph()
    WorkspacePipelineService(manager).sync_and_align(ws, store)
    containers = [
        node.node_id
        for node in store.list_nodes(project_id=ws.project_id)
        if node.node_type.value == "container"
    ]
    assert containers, "expected the seeded workspace to expose a container node"
    return str(containers[0])


class MergedRunPipelineTests(unittest.TestCase):
    """The merged `_handle_run_pipeline` must serve both PR #98 and PR #100."""

    def _server(self, root: Path) -> WallfacerMcpServer:
        server = WallfacerMcpServer(allowed_roots=(root,))
        server.call_tool(
            "wallfacer_init_workspace",
            {"directory": str(root), "disabled_layers": ["waf", "edr", "cloud"]},
        )
        return server

    def test_target_anchor_survives_the_split_handler(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _seed_workspace(root)
            server = self._server(root)
            node_id = _container_node_id(root)
            res = server.call_tool(
                "wallfacer_run_pipeline",
                {"workspace": str(root), "target": node_id},
            )
            chain_ids = [str(c["chain_id"]) for c in res["chains"]]
            self.assertTrue(
                any(node_id in cid for cid in chain_ids),
                f"expected a target-anchored chain, got {chain_ids}",
            )

    def test_pr98_features_survive_the_split_handler(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _seed_workspace(root)
            server = self._server(root)
            node_id = _container_node_id(root)
            res = server.call_tool(
                "wallfacer_run_pipeline",
                {"workspace": str(root), "assume_breach_node_id": node_id},
            )
            self.assertIn("coverage", res)
            self.assertIn("choke_points", res)
            self.assertEqual(res["assume_breach_node_id"], node_id)
            chain_ids = [str(c["chain_id"]) for c in res["chains"]]
            self.assertTrue(
                any("assume-breach" in cid for cid in chain_ids),
                f"expected an assume-breach chain, got {chain_ids}",
            )

    def test_include_cves_is_forwarded_in_the_deduce_branch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _seed_workspace(root)
            server = self._server(root)
            res = server.call_tool(
                "wallfacer_run_pipeline",
                {"workspace": str(root), "include_cves": True},
            )
            chain_ids = [str(c["chain_id"]) for c in res["chains"]]
            self.assertTrue(
                any("CVE-2023-32681" in cid for cid in chain_ids),
                f"expected a CVE chain, got {chain_ids}",
            )
            self.assertIn("coverage", res)

    def test_include_cves_is_forwarded_in_the_collaborate_branch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _seed_workspace(root)
            server = self._server(root)
            res = server.call_tool(
                "wallfacer_run_pipeline",
                {"workspace": str(root), "collaborate": True, "include_cves": True},
            )
            chain_ids = [str(c["chain_id"]) for c in res["chains"]]
            self.assertTrue(
                any("CVE-2023-32681" in cid for cid in chain_ids),
                f"expected a CVE chain in the collaborate branch, got {chain_ids}",
            )
            self.assertIn("collaboration", res)

    def test_verify_upgrades_statically_bypassed_orders_chain_and_idor_gates(self) -> None:
        # 1. Static BYPASSED chain on orders-benchmark must be dynamically verified
        #    (not silently skipped by an UNKNOWN/PARTIAL-only filter).
        server = WallfacerMcpServer(allowed_roots=(ORDERS_FIXTURE,))
        static_res = server.call_tool(
            "wallfacer_run_pipeline",
            {"workspace": str(ORDERS_FIXTURE), "verify": False},
        )
        verified_res = server.call_tool(
            "wallfacer_run_pipeline",
            {"workspace": str(ORDERS_FIXTURE), "verify": True},
        )
        static_c1 = next(
            c for c in static_res["chains"] if c["chain_id"] == "orders-benchmark:sink-sqli-orders:1"
        )
        verified_c1 = next(
            c
            for c in verified_res["chains"]
            if c["chain_id"] == "orders-benchmark:sink-sqli-orders:1"
        )
        static_waf = next(g for g in static_c1["gates"] if g["gate_id"] == "gate-p3-waf")
        verified_waf = next(g for g in verified_c1["gates"] if g["gate_id"] == "gate-p3-waf")
        self.assertGreater(verified_waf["evidence_count"], static_waf["evidence_count"])

        # 2. IDOR / AUTH_BYPASS chains must prioritize INITIAL_ACCESS over WAF_BYPASS
        #    even when statically BYPASSED, and persist the verified chain to the store.
        verified_gates: list[tuple[str, str]] = []

        class _RecordingSandbox:
            def verify_gate(self, chain: AttackChain, gate: ControlGate) -> ControlGate:
                verified_gates.append((chain.chain_id, gate.gate_id))
                gate.verdict = GateVerdict.BYPASSED
                gate.verification_level = VerificationLevel.SANDBOX_CONFIRMED
                gate.evidences.append(
                    Evidence(
                        source="stub-live",
                        location=f"chain:{chain.chain_id}",
                        summary=f"verified {gate.gate_id}",
                    )
                )
                chain.verification_level = VerificationLevel.SANDBOX_CONFIRMED
                chain.refresh_status()
                return gate

        idor_chain = AttackChain(
            chain_id="orders-benchmark:idor:1",
            project_id="orders-benchmark",
            target_node_id="sink:idor",
            path_node_ids=["net-internet", "ep:get:/api/orders/1", "sink:idor"],
            status=ChainStatus.EXPLOITABLE,
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="IDOR",
                vector="Cross-tenant object access",
                entry_point="/api/orders/1",
                minimal_payload="",
                expected_indicator="200",
            ),
            gates=[
                ControlGate(
                    gate_id="gate-p3-auth",
                    priority=3,
                    stage=KillChainStage.INITIAL_ACCESS,
                    layer=ControlLayer.CODE,
                    description="Missing ownership check",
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

        with (
            patch.object(WorkspacePipelineService, "deduce", return_value=[idor_chain]),
            patch(
                "wallfacer.cli.mcp_server.build_workspace_sandbox",
                return_value=_RecordingSandbox(),
            ),
        ):
            idor_res = server.call_tool(
                "wallfacer_run_pipeline",
                {"workspace": str(ORDERS_FIXTURE), "verify": True},
            )
        self.assertEqual(verified_gates, [("orders-benchmark:idor:1", "gate-p3-auth")])
        self.assertEqual(idor_res["chains"][0]["verification_level"], "sandbox_confirmed")

    def test_collaborate_preserves_assume_breach_and_crown_jewels(self) -> None:
        server = WallfacerMcpServer(allowed_roots=(K8S_IAM_CI_FIXTURE,))
        res = server.call_tool(
            "wallfacer_run_pipeline",
            {
                "workspace": str(K8S_IAM_CI_FIXTURE),
                "assume_breach_node_id": "ci:github-deploy-runner",
                "collaborate": True,
            },
        )
        self.assertEqual(res["assume_breach_node_id"], "ci:github-deploy-runner")
        self.assertGreaterEqual(res["chain_count"], 1)
        self.assertIn("collaboration", res)
        self.assertEqual(res["chains"][0]["anchor_mode"], "assume_breach")
        self.assertEqual(res["chains"][0]["anchor_node_id"], "ci:github-deploy-runner")

    def test_resume_backfills_reusable_gates_for_collaborate_and_verify_false(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "orders-copy"
            shutil.copytree(ORDERS_FIXTURE, ws_dir)
            waf_path = ws_dir / "sources" / "waf" / "coraza.conf"
            waf_text = waf_path.read_text(encoding="utf-8")
            waf_path.write_text(
                waf_text
                + "\n"
                + 'SecRule REQUEST_BODY|ARGS "@detectSQLi" '
                + '"id:942999,phase:2,deny,status:403,t:none,t:urlDecodeUni,t:lowercase,'
                + "msg:'Strict SQLi block',tag:'attack-sqli'\"\n",
                encoding="utf-8",
            )
            server = WallfacerMcpServer(allowed_roots=(ws_dir,))
            first = server.call_tool(
                "wallfacer_run_pipeline",
                {
                    "workspace": str(ws_dir),
                    "verify": True,
                    "save_run": True,
                    "run_id": "resume-check-1",
                },
            )
            first_statuses = {c["chain_id"]: c["status"] for c in first["chains"]}
            self.assertIn("mitigated", first_statuses.values())

            # 1. Resume with collaborate=True must backfill BLOCKED & populate skipped_reusable_gates.
            collab_resumed = server.call_tool(
                "wallfacer_run_pipeline",
                {
                    "workspace": str(ws_dir),
                    "collaborate": True,
                    "resume_run_id": "resume-check-1",
                },
            )
            self.assertIn("collaboration", collab_resumed)
            self.assertGreaterEqual(len(collab_resumed["resume"]["skipped_reusable_gates"]), 1)
            collab_statuses = {c["chain_id"]: c["status"] for c in collab_resumed["chains"]}
            self.assertEqual(collab_statuses, first_statuses)
            mitigated_ids = {
                cid for cid, status in collab_statuses.items() if status == "mitigated"
            }
            for cp in collab_resumed["choke_points"]:
                self.assertTrue(
                    mitigated_ids.isdisjoint(cp["covered_chain_ids"]),
                    f"mitigated chain leaked into choke_points: {cp}",
                )

            # 2. Resume with verify=False must also backfill BLOCKED & populate skipped_reusable_gates.
            no_verify_resumed = server.call_tool(
                "wallfacer_run_pipeline",
                {
                    "workspace": str(ws_dir),
                    "verify": False,
                    "resume_run_id": "resume-check-1",
                },
            )
            self.assertGreaterEqual(len(no_verify_resumed["resume"]["skipped_reusable_gates"]), 1)
            no_verify_statuses = {c["chain_id"]: c["status"] for c in no_verify_resumed["chains"]}
            self.assertEqual(no_verify_statuses, first_statuses)
            for cp in no_verify_resumed["choke_points"]:
                self.assertTrue(
                    mitigated_ids.isdisjoint(cp["covered_chain_ids"]),
                    f"mitigated chain leaked into choke_points: {cp}",
                )

    def test_recon_config_and_audit_code_receive_exploration_graph(self) -> None:
        server = WallfacerMcpServer(allowed_roots=(ORDERS_FIXTURE,))
        seen_explorations: dict[str, Any] = {}

        class _FakeReport:
            batch_errors: list[str] = []
            llm_skipped: bool = False
            skip_reason: str = ""

        def _fake_recon(
            self_svc: WorkspacePipelineService,
            ws: Any,
            store: Any,
            *,
            llm_client: Any = None,
            exploration: ExplorationGraph | None = None,
            **kwargs: Any,
        ) -> tuple[_FakeReport, list[Any]]:
            del self_svc, ws, store, llm_client, kwargs
            seen_explorations["recon"] = exploration
            return _FakeReport(), []

        def _fake_audit(
            self_svc: WorkspacePipelineService,
            ws: Any,
            store: Any,
            *,
            llm_client: Any = None,
            exploration: ExplorationGraph | None = None,
            **kwargs: Any,
        ) -> tuple[_FakeReport, list[Any]]:
            del self_svc, ws, store, llm_client, kwargs
            seen_explorations["audit"] = exploration
            return _FakeReport(), []

        with (
            patch("wallfacer.cli.commands.common._build_llm_client", return_value=object()),
            patch.object(WorkspacePipelineService, "recon_config", _fake_recon),
            patch.object(WorkspacePipelineService, "audit_code", _fake_audit),
        ):
            server.call_tool(
                "wallfacer_run_pipeline",
                {
                    "workspace": str(ORDERS_FIXTURE),
                    "use_llm": True,
                    "audit_code": True,
                    "verify": False,
                },
            )
        self.assertIsInstance(seen_explorations.get("recon"), ExplorationGraph)
        self.assertIsInstance(seen_explorations.get("audit"), ExplorationGraph)
        self.assertIs(seen_explorations["recon"], seen_explorations["audit"])

    def test_collaborate_closes_self_created_twin_sandbox(self) -> None:
        manager = LocalWorkspaceManager()
        ws = manager.load_workspace(str(ORDERS_FIXTURE))
        store = SecurityGraph()
        service = WorkspacePipelineService(manager)
        service.sync_and_align(ws, store)

        closed_flags: list[bool] = []

        class _FakeTwinSandbox(TwinSandbox):
            def __init__(self) -> None:
                pass

            @property
            def supported_stages(self) -> frozenset[KillChainStage]:
                return frozenset({KillChainStage.WAF_BYPASS})

            def close(self) -> None:
                closed_flags.append(True)

        fake_twin = _FakeTwinSandbox()
        with patch(
            "wallfacer.service.pipeline.build_workspace_sandbox",
            return_value=fake_twin,
        ):
            service.collaborate(ws, store, sandbox_kind="twin", initial_chains=[])
        self.assertEqual(closed_flags, [True])

        # Caller-provided TwinSandbox must NOT be closed by service.collaborate().
        closed_flags.clear()
        service.collaborate(ws, store, sandbox=fake_twin, initial_chains=[])
        self.assertEqual(closed_flags, [])


if __name__ == "__main__":  # pragma: no cover - manual execution helper
    unittest.main()
