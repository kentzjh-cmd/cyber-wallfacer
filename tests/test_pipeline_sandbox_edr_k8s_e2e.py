"""Zero-Docker end-to-end tests for L1 TwinSandbox closure, runtime EDR silence, and K8s/IAM/CI plane.

Covers three critical end-to-end verification loops without Docker or external services:

1. ``TwinSandbox`` bidirectional flip (``BYPASSED`` -> over-broad patch rejected by
   benign-control guard -> targeted remediation ``CLOSED`` with ``twin-*`` evidence).
2. Runtime EDR silence (``MockEdrControlPlane``) overturning a static ``policy_mode=block``
   snapshot inside a full workspace sync -> align -> deduce -> verify -> plan loop.
3. ``examples/k8s-iam-ci-lab`` full CLI -> persisted run -> SARIF 2.1.0 -> read-only
   Dashboard API E2E (Identity Pivot, ``NetworkPolicy``, and ``requires_all`` gates).
"""

from __future__ import annotations

import io
import json
import shutil
import tempfile
import threading
import unittest
import urllib.request
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any

from wallfacer.cli.app import main as cli_main
from wallfacer.closure import MinimalCostClosurePlanner
from wallfacer.deduction import WallbreakerDeductionEngine
from wallfacer.graph import DeterministicEntityAligner, SecurityGraph
from wallfacer.lab.twin import (
    TwinContract,
    TwinRoute,
    TwinSandbox,
    TwinSinkSpec,
)
from wallfacer.models import (
    ChainStatus,
    ControlLayer,
    GateVerdict,
    KillChainStage,
    NodeType,
    RemediationOption,
    SecurityNode,
)
from wallfacer.sandbox import (
    LiveProbe,
    LiveProbeProfile,
    MockEdrControlPlane,
)
from wallfacer.sandbox.probe_profile import BenignControlSpec
from wallfacer.web import WebServerConfig, create_workbench_server
from wallfacer.workspace import LocalWorkspaceManager, list_persisted_runs

REPO_ROOT = Path(__file__).resolve().parents[1]


def _http_get_json(url: str, *, headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
    req = urllib.request.Request(url, headers=headers or {}, method="GET")  # noqa: S310
    with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310
        return resp.status, json.loads(resp.read().decode("utf-8"))


class PipelineSandboxEdrK8sE2ETests(unittest.TestCase):
    """End-to-end tests for TwinSandbox closure, runtime EDR silence, and K8s/IAM/CI."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _copy_example(self, name: str) -> Path:
        dst = self.tmp_root / name
        shutil.copytree(
            REPO_ROOT / "examples" / name,
            dst,
            ignore=shutil.ignore_patterns("runs", ".env.local", ".lab"),
        )
        return dst

    def _load_orders_graph_and_sqli_chain(self) -> tuple[SecurityGraph, Any]:
        ws_dir = self._copy_example("orders-benchmark")
        manager = LocalWorkspaceManager()
        ws = manager.load_workspace(str(ws_dir))
        store = SecurityGraph()
        manager.sync_sources(ws, store=store, persist=False)
        DeterministicEntityAligner().align(store, project_id=ws.project_id)
        chains = WallbreakerDeductionEngine().deduce_all_sinks(store, project_id=ws.project_id)
        sqli_chain = next(c for c in chains if c.target_node_id == "sink-sqli-orders")
        return store, sqli_chain

    def test_twin_sandbox_bidirectional_closure_and_benign_control_guard(self) -> None:
        store, chain = self._load_orders_graph_and_sqli_chain()
        entry_path = (
            chain.exploit_hypothesis.entry_point
            if chain.exploit_hypothesis is not None
            else "/api/orders"
        )
        contract = TwinContract(
            contract_id="orders-sqli-twin",
            waf_mode="block",
            routes=(
                TwinRoute(
                    path=entry_path,
                    methods=("GET",),
                    param_carrier="query",
                    param_name="id",
                    sink=TwinSinkSpec(
                        type="body_regex",
                        trigger_pattern=r"(?:union\s+select|or\s+1=1|')",
                        canary_body='{"rows":[{"order_id":1,"canary":"sqli-canary-leaked"}]}',
                        canary_status=200,
                    ),
                    default_status=200,
                    default_body='{"rows":[{"order_id":1}]}',
                ),
            ),
        )
        profile = LiveProbeProfile(
            profile_id="orders-sqli-profile",
            waf_base_url="http://127.0.0.1:1",
            direct_base_url="http://127.0.0.1:1",
            probes=(
                LiveProbe(
                    probe_id="orders-sqli-probe",
                    vuln_type="SQLi",
                    entry_point=entry_path,
                    method="GET",
                    params={"id": "1' OR 1=1--"},
                    sink={"type": "body_regex", "value": "sqli-canary-leaked"},
                    control=BenignControlSpec(
                        method="GET",
                        entry_point=entry_path,
                        params={"id": "1001"},
                        expected_status=(200,),
                    ),
                ),
            ),
        )

        twin = TwinSandbox(store, project_id=chain.project_id, contract=contract, profile=profile)
        try:
            # Phase A: Unpatched target -> real loopback HTTP replay confirms BYPASSED + sink triggered.
            waf_gate = next(g for g in chain.gates if g.stage == KillChainStage.WAF_BYPASS)
            twin.verify_gate(chain, waf_gate)
            self.assertEqual(waf_gate.verdict, GateVerdict.BYPASSED)
            self.assertTrue(any(ev.source.startswith("twin-") for ev in waf_gate.evidences))

            # Phase B (Negative guard): Over-broad WAF rule blocks benign control -> MUST NOT close.
            overbroad_rem = RemediationOption(
                layer=ControlLayer.WAF,
                title="Over-broad WAF rule blocking all requests",
                action_type="waf_virtual_patch",
                estimated_cost=1.0,
                patch_preview='SecRule ARGS "@rx .*" "id:999001,phase:2,deny,status:403"',
                target_stage=KillChainStage.WAF_BYPASS,
            )
            bad_closure = twin.verify_closure(chain, overbroad_rem)
            self.assertFalse(bad_closure.closed, f"Over-broad patch must not close: {bad_closure}")
            self.assertIs(bad_closure.control_passed, False)

            # Phase C (Positive closure): Targeted code_patch breaks sink while benign control returns 200.
            planner = MinimalCostClosurePlanner()
            code_rem = RemediationOption(
                layer=ControlLayer.CODE,
                title="Parameterize SQL query",
                action_type="code_patch",
                estimated_cost=2.0,
                patch_preview="cursor.execute('SELECT * FROM orders WHERE id = %s', (order_id,))",
                target_stage=KillChainStage.INITIAL_ACCESS,
            )
            good_closure = twin.verify_closure(chain, code_rem)
            self.assertTrue(good_closure.closed, f"Expected verified closure: {good_closure}")
            self.assertIs(good_closure.control_passed, True)
            chain.mark_closed(
                list(good_closure.evidences),
                sandbox_tier=twin.SANDBOX_TIER,
            )
            self.assertEqual(chain.status, ChainStatus.CLOSED)
            self.assertTrue(
                any(ev.source.startswith("twin-") for ev in good_closure.evidences),
                "Closure evidence must preserve twin-* provenance",
            )
            # Also confirm MinimalCostClosurePlanner.plan_remediations produces ranked options.
            self.assertGreaterEqual(len(planner.plan_remediations(chain)), 1)
        finally:
            twin.close()

    def test_runtime_edr_silence_overturns_static_block_policy_end_to_end(self) -> None:
        store, chain = self._load_orders_graph_and_sqli_chain()
        pid = chain.project_id

        # Upgrade static EDR policy to block so static deduction alone considers EDR blocking,
        # while attaching an online MockEdrControlPlane agent that stays silent at runtime.
        edr_policy = next(
            n
            for n in store.list_nodes(project_id=pid)
            if n.node_type == NodeType.EDR_POLICY
        )
        updated_policy = SecurityNode(
            node_id=edr_policy.node_id,
            node_type=edr_policy.node_type,
            layer=edr_policy.layer,
            name=edr_policy.name,
            attributes={
                **edr_policy.attributes,
                "policy_mode": "block",
                "covered_tactics": ["lateral_movement", "privilege_escalation", "initial_access"],
            },
            project_id=pid,
        )
        store.upsert_node(updated_policy)

        agent_node = SecurityNode(
            node_id="edr-agent-orders-01",
            node_type=NodeType.EDR_AGENT,
            layer=ControlLayer.EDR,
            name="orders-host-01",
            attributes={"agent_id": "edr-agent-orders-01", "host": "10.0.1.15"},
            project_id=pid,
        )
        store.upsert_node(agent_node)

        # Re-deduce with static block EDR policy and attach agent to blast radius.
        chains = WallbreakerDeductionEngine().deduce_all_sinks(store, project_id=pid)
        chain = next(c for c in chains if c.target_node_id == "sink-sqli-orders")
        if agent_node.node_id not in chain.blast_radius_node_ids:
            chain.blast_radius_node_ids.append(agent_node.node_id)

        edr_gate = next(g for g in chain.gates if g.stage == KillChainStage.EDR_EVASION)
        edr_gate.verdict = GateVerdict.BLOCKED

        # Mock EDR plane has agent online with policy_mode=block, yet records ZERO alerts during replay.
        plane = MockEdrControlPlane(provider="wazuh")
        plane.register_agent("edr-agent-orders-01", "10.0.1.15", status="online", group="orders")
        plane.set_policy(edr_policy.node_id, "orders-block", "block", ["initial_access"], group="orders")

        entry_path = (
            chain.exploit_hypothesis.entry_point
            if chain.exploit_hypothesis is not None
            else "/api/orders"
        )
        contract = TwinContract(
            contract_id="orders-edr-silence-twin",
            waf_mode="detect_only",
            routes=(
                TwinRoute(
                    path=entry_path,
                    methods=("GET",),
                    param_carrier="query",
                    param_name="id",
                    sink=TwinSinkSpec(
                        type="body_regex",
                        trigger_pattern=r"(?:or\s+1=1|')",
                        canary_body='{"rows":[{"canary":"edr-silence-canary"}]}',
                        canary_status=200,
                    ),
                ),
            ),
        )
        profile = LiveProbeProfile(
            profile_id="orders-sqli-profile",
            waf_base_url="http://127.0.0.1:1",
            direct_base_url="http://127.0.0.1:1",
            probes=(
                LiveProbe(
                    probe_id="orders-edr-probe",
                    vuln_type="SQLi",
                    entry_point=entry_path,
                    method="GET",
                    params={"id": "1' OR 1=1--"},
                    sink={"type": "body_regex", "value": "edr-silence-canary"},
                ),
            ),
        )

        twin = TwinSandbox(
            store,
            project_id=pid,
            contract=contract,
            profile=profile,
            edr_observer=plane,
        )
        try:
            self.assertIn(KillChainStage.EDR_EVASION, twin.supported_stages)
            twin.verify_gate(chain, edr_gate)
            self.assertEqual(
                edr_gate.verdict,
                GateVerdict.BYPASSED,
                f"Silent runtime EDR must overturn static BLOCKED policy: {edr_gate}",
            )
            self.assertTrue(
                any("edr_silent_observed" in ev.summary for ev in edr_gate.evidences),
                f"Expected edr_silent_observed evidence: {edr_gate.evidences}",
            )

            # Remediation planner should now include an EDR hardening option.
            options = MinimalCostClosurePlanner().plan_remediations(chain)
            self.assertTrue(
                any(opt.layer == ControlLayer.EDR for opt in options),
                f"Expected EDR remediation after runtime silence overturn: {options}",
            )
        finally:
            twin.close()

    def test_k8s_iam_ci_lab_cli_sarif_and_dashboard_e2e(self) -> None:
        lab_dir = self._copy_example("k8s-iam-ci-lab")
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(
                [
                    "run",
                    "--workspace",
                    str(lab_dir),
                    "--assume-breach",
                    "ci:github-deploy-runner",
                    "--include-crown-jewels",
                    "--save-run",
                    "--format",
                    "json",
                ]
            )
        self.assertEqual(rc, 0, f"CLI failed: {buf.getvalue()[:400]}")
        cli_report = json.loads(buf.getvalue())
        self.assertEqual(cli_report["workspace"]["project_id"], "k8s-iam-ci-lab")
        self.assertEqual(cli_report["workspace"]["unaligned_node_ids"], [])

        runs = list_persisted_runs(lab_dir)
        self.assertEqual(len(runs), 1)
        run_id = str(runs[0]["run_id"])
        self.assertTrue((lab_dir / "runs" / run_id / "report.sarif.json").is_file())

        server = create_workbench_server(
            [str(lab_dir)],
            config=WebServerConfig(host="127.0.0.1", port=0, open_browser=False, read_only=True),
        )
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{port}"
            headers = {"Origin": base}

            code, detail = _http_get_json(
                f"{base}/api/workspaces/k8s-iam-ci-lab/runs/{run_id}",
                headers=headers,
            )
            self.assertEqual(code, 200)
            chains = detail.get("chains") or []
            self.assertGreaterEqual(len(chains), 1)
            all_gate_ids = {
                g["gate_id"]
                for c in chains
                for g in (c.get("gates") or [])
            }
            self.assertIn("gate-p2-identity-pivot", all_gate_ids)
            has_requires_all = any(
                bool(g.get("requires_all"))
                for c in chains
                for g in (c.get("gates") or [])
            )
            self.assertTrue(has_requires_all, "Expected requires_all AND precondition gate in persisted run")

            # SARIF 2.1.0 endpoint
            code, sarif = _http_get_json(
                f"{base}/api/workspaces/k8s-iam-ci-lab/runs/{run_id}/sarif",
                headers=headers,
            )
            self.assertEqual(code, 200)
            self.assertEqual(sarif.get("version"), "2.1.0")
            self.assertGreaterEqual(len(sarif["runs"][0]["results"]), 1)

            # Coverage & Choke-Points & Lineage panels
            code, cov = _http_get_json(
                f"{base}/api/workspaces/k8s-iam-ci-lab/coverage?run_id={run_id}",
                headers=headers,
            )
            self.assertEqual(code, 200)
            self.assertEqual(cov.get("project_id"), "k8s-iam-ci-lab")
            self.assertGreaterEqual(int(cov.get("total_assets") or 0), 1)
            self.assertGreaterEqual(int(cov.get("covered_assets") or 0), 1)
            self.assertEqual(int(cov.get("unaligned_node_count") or 0), 0)

            code, cp = _http_get_json(
                f"{base}/api/workspaces/k8s-iam-ci-lab/choke-points?run_id={run_id}&top_n=5",
                headers=headers,
            )
            self.assertEqual(code, 200)
            self.assertGreaterEqual(len(cp.get("choke_points") or []), 1)

            code, lineage = _http_get_json(
                f"{base}/api/workspaces/k8s-iam-ci-lab/runs/{run_id}/lineage",
                headers=headers,
            )
            self.assertEqual(code, 200)
            self.assertIn("mermaid", lineage)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
