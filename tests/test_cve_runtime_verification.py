"""Unit tests for dynamic P1-P3 CVE runtime verification and agent/MCP execution."""

from __future__ import annotations

import json
import tempfile
import unittest
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from unittest import mock

from wallfacer.agentcore import VerifyCveRuntimeTool, build_wallbreaker_tools
from wallfacer.cli.mcp_server import WallfacerMcpServer
from wallfacer.collectors import BaselineCollector
from wallfacer.deduction import WallbreakerDeductionEngine
from wallfacer.deduction.cve_verifier import check_package_code_reachability, deduce_cve_chains
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlLayer,
    DataSourceConfig,
    GateVerdict,
    KillChainStage,
    NodeType,
    RelationType,
    RemediationOption,
    SecurityEdge,
    SecurityNode,
    VerificationLevel,
)
from wallfacer.sandbox import (
    CommandResult,
    CveRuntimeVerifier,
    DockerExecRunner,
    MockEdrControlPlane,
    is_version_fixed,
)


class _ScriptedRuntimeRunner:
    """Deterministic in-memory RuntimeCommandRunner for unit tests."""

    def __init__(
        self,
        *,
        label: str = "docker:sandbox-app",
        p1_result: CommandResult | None = None,
        p2_result: CommandResult | None = None,
        p3_result: CommandResult | None = None,
        on_p1: Any = None,
    ) -> None:
        self._label = label
        self._on_p1 = on_p1
        self._p1 = p1_result or CommandResult(
            command=("sh", "-c", "..."),
            exit_code=0,
            stdout="wallfacer-edr-canary-test\nuid=0(root) gid=0(root)\n",
            stderr="",
        )
        self._p2 = p2_result or CommandResult(
            command=("sh", "-c", "..."),
            exit_code=0,
            stdout="0\nUid:\t0\t0\t0\t0\nCapEff:\t00000000a80425fb\nNoNewPrivs:\t0\nROOTFS_WRITABLE=true\n",
            stderr="",
        )
        self._p3 = p3_result or CommandResult(
            command=("python3", "-c", "..."),
            exit_code=0,
            stdout="2.28.0\n",
            stderr="",
        )
        self.calls: list[tuple[str, ...]] = []

    @property
    def target_label(self) -> str:
        return self._label

    def run(self, argv: Sequence[str], *, timeout: float = 10.0) -> CommandResult:
        del timeout
        cmd = tuple(str(a) for a in argv)
        self.calls.append(cmd)
        joined = " ".join(cmd)
        if "wallfacer-edr-canary" in joined:
            if callable(self._on_p1):
                self._on_p1()
            return self._p1
        if "ROOTFS_WRITABLE" in joined:
            return self._p2
        return self._p3


def _write_trivy_fixture(path: Path) -> None:
    payload = {
        "ArtifactName": "demo-app:1.0",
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
                        "Title": "Proxy-Authorization header leak",
                    }
                ],
            }
        ],
    }
    path.write_text(json.dumps(payload), encoding="utf-8")


class CveRuntimeVerificationTests(unittest.TestCase):
    def test_version_comparison_handles_semver_and_epochs(self) -> None:
        self.assertFalse(is_version_fixed("2.28.0", "2.31.0"))
        self.assertTrue(is_version_fixed("2.31.0", "2.31.0"))
        self.assertTrue(is_version_fixed("2.32.3", "2.31.0"))
        self.assertTrue(is_version_fixed("1:3.0.13-1~deb12u1", "3.0.11"))
        self.assertFalse(is_version_fixed("v1.4.2", "v1.5.0"))
        self.assertIsNone(is_version_fixed("unknown", "2.31.0"))

    def test_docker_exec_runner_rejects_unsafe_container_names(self) -> None:
        with self.assertRaises(ValueError):
            DockerExecRunner("bad; rm -rf /")
        with self.assertRaises(ValueError):
            DockerExecRunner("")
        runner = DockerExecRunner("wallfacer-sandbox_app.1")
        self.assertEqual(runner.target_label, "docker:wallfacer-sandbox_app.1")

    def _build_cve_graph(self, tmp: Path) -> tuple[SecurityGraph, Any]:
        app_py = tmp / "app.py"
        app_py.write_text("import requests\n\ndef fetch(u):\n    return requests.get(u)\n", encoding="utf-8")
        trivy_json = tmp / "trivy.json"
        _write_trivy_fixture(trivy_json)

        store = SecurityGraph()
        nodes, edges = BaselineCollector().collect(
            DataSourceConfig(
                source_id="trivy-baseline",
                layer=ControlLayer.HOST,
                provider="trivy",
                location=str(trivy_json),
            ),
            project_id="demo",
        )
        for node in nodes:
            store.upsert_node(node)
        for edge in edges:
            store.upsert_edge(edge)
        # Attach EDR agent to the container so observe_edr_window resolves it
        store.upsert_node(
            SecurityNode(
                node_id="edr:agent-001",
                node_type=NodeType.EDR_AGENT,
                layer=ControlLayer.EDR,
                name="sandbox-app",
                attributes={"agent_id": "001", "host": "sandbox-app"},
                project_id="demo",
            )
        )
        store.upsert_edge(
            SecurityEdge(
                source_id="container:demo-app:1.0",
                target_id="edr:agent-001",
                relation=RelationType.MONITORED_BY,
                project_id="demo",
            )
        )
        engine = WallbreakerDeductionEngine()
        chains = engine.deduce_component_cves(store, project_id="demo", code_roots=[tmp])
        self.assertEqual(len(chains), 1)
        store.save_chain(chains[0])
        return store, chains[0]

    def test_dynamic_verifier_unhardened_vulnerable_container(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            store, chain = self._build_cve_graph(Path(tmpdir))
            runner = _ScriptedRuntimeRunner()
            verifier = CveRuntimeVerifier(runner)

            result = verifier.verify_chain(store, chain)
            self.assertEqual(result.p1_edr_verdict, GateVerdict.BYPASSED)
            self.assertEqual(result.p2_persistence_verdict, GateVerdict.BYPASSED)
            self.assertEqual(result.p3_cve_verdict, GateVerdict.BYPASSED)
            self.assertEqual(result.verification_level, VerificationLevel.SANDBOX_CONFIRMED)
            self.assertEqual(result.live_installed_version, "2.28.0")
            self.assertEqual(result.chain_status.value, "exploitable")

    def test_dynamic_verifier_edr_alert_yields_partial_p1(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            store, chain = self._build_cve_graph(Path(tmpdir))
            edr_plane = MockEdrControlPlane()
            edr_plane.register_agent("001", host="sandbox-app")
            runner = _ScriptedRuntimeRunner(
                on_p1=lambda: edr_plane.record_alert(
                    "001",
                    "100200",
                    "Unauthorized shell execution detected",
                    rule_level=10,
                    timestamp=datetime.now(timezone.utc),
                )
            )
            verifier = CveRuntimeVerifier(runner, edr_observer=edr_plane)
            result = verifier.verify_chain(store, chain)
            self.assertEqual(result.p1_edr_verdict, GateVerdict.PARTIAL)
            self.assertGreaterEqual(result.edr_alerts_observed, 1)

    def test_dynamic_verifier_hardened_and_blocked_mitigates_apt_chain(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            store, chain = self._build_cve_graph(Path(tmpdir))
            runner = _ScriptedRuntimeRunner(
                p1_result=CommandResult(
                    command=("sh", "-c", "..."),
                    exit_code=126,
                    stdout="",
                    stderr="sh: Operation not permitted",
                ),
                p2_result=CommandResult(
                    command=("sh", "-c", "..."),
                    exit_code=0,
                    stdout="1000\nUid:\t1000\t1000\t1000\t1000\nCapEff:\t0000000000000000\nNoNewPrivs:\t1\nROOTFS_WRITABLE=false\n",
                    stderr="",
                ),
            )
            verifier = CveRuntimeVerifier(runner)
            result = verifier.verify_chain(store, chain)
            self.assertEqual(result.p1_edr_verdict, GateVerdict.BLOCKED)
            self.assertEqual(result.p2_persistence_verdict, GateVerdict.BLOCKED)
            self.assertEqual(result.p3_cve_verdict, GateVerdict.BYPASSED)
            self.assertEqual(result.chain_status.value, "mitigated")

    def test_dynamic_verifier_patched_package_proves_closure(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            store, chain = self._build_cve_graph(Path(tmpdir))
            runner = _ScriptedRuntimeRunner(
                p3_result=CommandResult(
                    command=("python3", "-c", "..."),
                    exit_code=0,
                    stdout="2.32.3\n",
                    stderr="",
                )
            )
            verifier = CveRuntimeVerifier(runner)
            rem = RemediationOption(
                layer=ControlLayer.CODE,
                title="Upgrade requests -> >= 2.31.0",
                action_type="dependency_upgrade",
                estimated_cost="low",
                target_stage=KillChainStage.INITIAL_ACCESS,
            )
            proof = verifier.verify_closure(store, chain, rem)
            self.assertTrue(proof.closed)
            self.assertEqual(chain.verification_level, VerificationLevel.SANDBOX_CONFIRMED)
            self.assertTrue(proof.evidences)

    def test_wallbreaker_agent_tool_executes_dynamic_cve_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            store, chain = self._build_cve_graph(tmp)
            verifier = CveRuntimeVerifier(_ScriptedRuntimeRunner())
            tools = build_wallbreaker_tools(
                store,
                "demo",
                workspace_root=tmp,
                cve_verifier=verifier,
            )
            tool = next((t for t in tools if isinstance(t, VerifyCveRuntimeTool)), None)
            self.assertIsNotNone(tool)
            assert tool is not None
            output = tool.execute({"chain_id": chain.chain_id})
            self.assertEqual(output["cve_id"], "CVE-2023-32681")
            self.assertEqual(output["verification_level"], "sandbox_confirmed")
            self.assertEqual(output["p3_cve_verdict"], "bypassed")

    def test_mcp_verify_cve_runtime_and_close_chain(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ws_dir = Path(tmpdir)
            code_dir = ws_dir / "app"
            code_dir.mkdir()
            (code_dir / "main.py").write_text("import requests\n", encoding="utf-8")
            trivy_json = ws_dir / "trivy.json"
            _write_trivy_fixture(trivy_json)
            (ws_dir / "wallfacer.yaml").write_text(
                "\n".join(
                    [
                        "project_id: cve-mcp-demo",
                        "name: CVE MCP Demo",
                        "sources:",
                        "  - source_id: app-code",
                        "    layer: code",
                        "    provider: python_ast",
                        "    location: app",
                        "  - source_id: trivy-scan",
                        "    layer: host",
                        "    provider: trivy",
                        "    location: trivy.json",
                        "verification:",
                        "  sandbox: local_rule",
                        "  options:",
                        "    sandbox_container: demo-sandbox-ctr",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            # 1) Vulnerable live container -> verify_cve_runtime reports exploitable, close_chain refuses
            vuln_server = WallfacerMcpServer(
                allowed_roots=(ws_dir,),
                cve_runner_factory=lambda _ctr: _ScriptedRuntimeRunner(),
            )
            verify_out = vuln_server.call_tool(
                "wallfacer_verify_cve_runtime",
                {"workspace": str(ws_dir)},
            )
            self.assertEqual(verify_out["verified_count"], 1)
            entry = verify_out["results"][0]
            self.assertEqual(entry["cve_id"], "CVE-2023-32681")
            self.assertEqual(entry["p1_edr_verdict"], "bypassed")
            self.assertEqual(entry["p3_cve_verdict"], "bypassed")
            chain_id = entry["chain_id"]

            with self.assertRaises(ValueError):
                vuln_server.call_tool(
                    "wallfacer_close_chain",
                    {
                        "workspace": str(ws_dir),
                        "chain_id": chain_id,
                        "include_cves": True,
                        "apply_sandbox": True,
                        "action_type": "dependency_upgrade",
                    },
                )

            # 2) Patched live container -> close_chain proves LIVE_VERIFIED closure
            patched_runner = _ScriptedRuntimeRunner(
                p3_result=CommandResult(
                    command=("python3", "-c", "..."),
                    exit_code=0,
                    stdout="2.32.3\n",
                    stderr="",
                )
            )
            patched_server = WallfacerMcpServer(
                allowed_roots=(ws_dir,),
                cve_runner_factory=lambda _ctr: patched_runner,
            )
            close_out = patched_server.call_tool(
                "wallfacer_close_chain",
                {
                    "workspace": str(ws_dir),
                    "chain_id": chain_id,
                    "include_cves": True,
                    "apply_sandbox": True,
                    "action_type": "dependency_upgrade",
                },
            )
            self.assertTrue(close_out["closed"])
            self.assertEqual(close_out["action_type"], "dependency_upgrade")
            self.assertIn("closure_proof_markdown", close_out)


class CveRuntimeVersionComparisonTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_cve_version_comparison_readonly_rootfs_and_truncation(self) -> None:
        self.assertFalse(is_version_fixed("3.0.11-1~deb12u1", "3.0.11-1~deb12u2"))
        self.assertTrue(is_version_fixed("3.0.11-1~deb12u2", "3.0.11-1~deb12u2"))
        self.assertTrue(is_version_fixed("1:1.0.0", "2.0.0"))
        self.assertFalse(is_version_fixed("1.0.0~rc1", "1.0.0"))

        graph = SecurityGraph()
        wl = SecurityNode(
            "wl-1",
            NodeType.CONTAINER,
            ControlLayer.HOST,
            "wl-1",
            {"readonly_rootfs": True, "privileged": False},
        )
        cve = SecurityNode(
            "cve-1",
            NodeType.VULNERABILITY,
            ControlLayer.HOST,
            "CVE-2024-0001",
            {
                "cve_id": "CVE-2024-0001",
                "package_name": "openssl",
                "installed_version": "3.0.11-1~deb12u1",
                "fixed_version": "3.0.11-1~deb12u2",
                "severity": "HIGH",
            },
        )
        baseline = SecurityNode(
            "base-1",
            NodeType.BASELINE_CONTROL,
            ControlLayer.HOST,
            "cis-hardened",
            {"status": "pass"},
        )
        net = SecurityNode("net-1", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, "public")
        for n in (wl, cve, baseline, net):
            graph.upsert_node(n)
        graph.upsert_edge(SecurityEdge("net-1", "wl-1", RelationType.EXPOSES))
        graph.upsert_edge(SecurityEdge("wl-1", "cve-1", RelationType.HAS_VULNERABILITY))
        graph.upsert_edge(SecurityEdge("wl-1", "base-1", RelationType.HAS_BASELINE))
        chains = deduce_cve_chains(graph, project_id="default")
        self.assertEqual(len(chains), 1)
        self.assertEqual(chains[0].status, ChainStatus.MITIGATED)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # The reachability scan is capped: an import that only appears after
            # the cap stays inconclusive instead of being reported as reachable.
            for idx in range(2000):
                (root / f"f{idx:04d}.py").write_text("x = 1\n", encoding="utf-8")
            (root / "z_import.py").write_text("import requests\n", encoding="utf-8")
            found, evidences = check_package_code_reachability("requests", [root])
            self.assertIsNone(found)
            self.assertEqual(evidences, ())
            # A reference inside the scanned window is still reported as reachable.
            (root / "a_import.py").write_text("import requests\n", encoding="utf-8")
            found, evidences = check_package_code_reachability("requests", [root])
            self.assertTrue(found)
            self.assertTrue(evidences)


class CveRuntimeSandboxExecGuardTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_runtime_cve_blocks_option_injection_and_path_traversal(self) -> None:
        def _verify(pkg: str) -> tuple[Any, list[list[str]]]:
            """Run the public P1-P3 verification for a CVE node carrying the package.

            Returns the verification result and every argv the sandbox runner saw.
            """
            runner = mock.MagicMock()
            runner.target_label = "docker:sandbox-app"
            runner.run.return_value = CommandResult(
                command=(), exit_code=0, stdout="1.0.0", stderr=""
            )
            verifier = CveRuntimeVerifier(runner)
            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    node_id="cve:pkg",
                    node_type=NodeType.VULNERABILITY,
                    layer=ControlLayer.HOST,
                    name="CVE-2024-0002",
                    attributes={
                        "cve_id": "CVE-2024-0002",
                        "pkg": pkg,
                        "pkg_type": "debian",
                        "installed_version": "1.0.0",
                        "fixed_version": "1.0.1",
                    },
                    project_id="demo",
                )
            )
            chain = AttackChain(
                chain_id="demo:chain:cve:pkg",
                target_node_id="cve:pkg",
                path_node_ids=["cve:pkg"],
                project_id="demo",
            )
            result = verifier.verify_chain(store, chain)
            argvs = [list(call.args[0]) for call in runner.run.call_args_list]
            return result, argvs

        # Malicious package names are rejected before any sandbox command runs.
        for bad_pkg in ("-rf", "--help", "../../etc/passwd"):
            result, argvs = _verify(bad_pkg)
            self.assertEqual(result.live_installed_version, "")
            self.assertFalse(any(bad_pkg in " ".join(argv) for argv in argvs))

        # A legitimate package name is queried with the "--" separator so it can
        # never be interpreted as an option.
        result, argvs = _verify("openssl")
        self.assertEqual(result.live_installed_version, "1.0.0")
        pkg_argvs = [argv for argv in argvs if argv and argv[0] == "dpkg-query"]
        self.assertEqual(len(pkg_argvs), 1)
        called_argv = pkg_argvs[0]
        self.assertIn("--", called_argv)
        self.assertEqual(called_argv[-2:], ["--", "openssl"])


if __name__ == "__main__":
    unittest.main()
