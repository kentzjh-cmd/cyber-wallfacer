"""Regression tests for MCP hardening (container confinement and workspace path confinement).

Covers two confirmed security defects:

1. P0 - an MCP ``container`` argument must be confined to the containers the workspace
   itself declares under ``verification.options.sandbox_container`` /
   ``verification.options.target_container`` (never an unrelated host container).
2. P1 - MCP workspace bootstrap must confine ``repo_paths`` entries and file-backed
   ``offline_snapshot`` source locations to the workspace root.
"""

from __future__ import annotations

import json
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path

from wallfacer.cli.mcp_server import WallfacerMcpServer
from wallfacer.sandbox import CommandResult
from wallfacer.service.onboarding import (
    configure_workspace_source,
    init_guided_workspace,
    validate_repo_path_entry,
    validate_snapshot_location,
)
from wallfacer.workspace import LocalWorkspaceManager


def _write_trivy_fixture(path: Path) -> None:
    """Write a minimal Trivy baseline fixture declaring one vulnerable component."""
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


class _ScriptedRuntimeRunner:
    """Deterministic in-memory RuntimeCommandRunner for unit tests."""

    def __init__(self, label: str = "docker:sandbox-app") -> None:
        self._label = label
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
            return CommandResult(
                command=cmd,
                exit_code=0,
                stdout="wallfacer-edr-canary-test\n",
                stderr="",
            )
        if "ROOTFS_WRITABLE" in joined:
            return CommandResult(
                command=cmd,
                exit_code=0,
                stdout="0\nUid:\t0\t0\t0\t0\nCapEff:\t00000000a80425fb\n"
                "NoNewPrivs:\t0\nROOTFS_WRITABLE=true\n",
                stderr="",
            )
        return CommandResult(command=cmd, exit_code=0, stdout="2.28.0\n", stderr="")


class _RecordingRunnerFactory:
    """Runner factory recording every container name it is asked to build a runner for."""

    def __init__(self) -> None:
        self.calls: list[str | None] = []

    def __call__(self, container: str | None) -> _ScriptedRuntimeRunner:
        self.calls.append(container)
        return _ScriptedRuntimeRunner(label=f"docker:{container or 'default'}")


def _write_workspace(root: Path, *, containers: dict[str, str] | None = None) -> Path:
    """Create a minimal workspace manifest with optional declared sandbox containers."""
    code_dir = root / "app"
    code_dir.mkdir(parents=True, exist_ok=True)
    (code_dir / "main.py").write_text("import requests\n", encoding="utf-8")
    _write_trivy_fixture(root / "trivy.json")
    lines = [
        "project_id: hardening-demo",
        "name: Hardening Demo",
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
    ]
    if containers:
        lines.append("  options:")
        for key, value in containers.items():
            lines.append(f"    {key}: {value}")
    (root / "wallfacer.yaml").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return root


def _make_workspace_dir(tmp: str, name: str = "ws") -> Path:
    """Create an empty workspace directory with a discoverable code marker."""
    root = Path(tmp) / name
    root.mkdir(parents=True, exist_ok=True)
    (root / "app.py").write_text("def index():\n    return 'ok'\n", encoding="utf-8")
    (root / "requirements.txt").write_text("requests\n", encoding="utf-8")
    return root


class McpContainerConfinementTests(unittest.TestCase):
    """P0: an MCP container argument may only target workspace-declared containers."""

    def test_undeclared_container_is_rejected_and_never_reaches_a_runner(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = _write_workspace(
                Path(tmp), containers={"sandbox_container": "declared-sandbox-ctr"}
            )
            factory = _RecordingRunnerFactory()
            server = WallfacerMcpServer(allowed_roots=(ws_dir,), cve_runner_factory=factory)

            with self.assertRaises(ValueError) as ctx:
                server.call_tool(
                    "wallfacer_verify_cve_runtime",
                    {"workspace": str(ws_dir), "container": "unrelated-host-ctr"},
                )
            message = str(ctx.exception)
            self.assertIn("unrelated-host-ctr", message)
            self.assertIn("not declared", message)
            self.assertIn("sandbox_container", message)
            self.assertEqual(factory.calls, [])

            with self.assertRaises(ValueError) as ctx_close:
                server.call_tool(
                    "wallfacer_close_chain",
                    {
                        "workspace": str(ws_dir),
                        "chain_id": "any-chain",
                        "apply_sandbox": True,
                        "container": "unrelated-host-ctr",
                    },
                )
            self.assertIn("unrelated-host-ctr", str(ctx_close.exception))
            self.assertEqual(factory.calls, [])

    def test_declared_sandbox_container_is_still_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = _write_workspace(
                Path(tmp), containers={"sandbox_container": "declared-sandbox-ctr"}
            )
            factory = _RecordingRunnerFactory()
            server = WallfacerMcpServer(allowed_roots=(ws_dir,), cve_runner_factory=factory)

            out = server.call_tool(
                "wallfacer_verify_cve_runtime",
                {"workspace": str(ws_dir), "container": "declared-sandbox-ctr"},
            )
            self.assertEqual(factory.calls, ["declared-sandbox-ctr"])
            self.assertEqual(out["verified_count"], 1)

    def test_declared_target_container_is_still_accepted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = _write_workspace(Path(tmp), containers={"target_container": "declared-target-ctr"})
            factory = _RecordingRunnerFactory()
            server = WallfacerMcpServer(allowed_roots=(ws_dir,), cve_runner_factory=factory)

            out = server.call_tool(
                "wallfacer_verify_cve_runtime",
                {"workspace": str(ws_dir), "container": "declared-target-ctr"},
            )
            self.assertEqual(factory.calls, ["declared-target-ctr"])
            self.assertEqual(out["verified_count"], 1)

    def test_container_is_rejected_when_workspace_declares_none(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = _write_workspace(Path(tmp))
            factory = _RecordingRunnerFactory()
            server = WallfacerMcpServer(allowed_roots=(ws_dir,), cve_runner_factory=factory)

            with self.assertRaises(ValueError) as ctx:
                server.call_tool(
                    "wallfacer_verify_cve_runtime",
                    {"workspace": str(ws_dir), "container": "any-host-ctr"},
                )
            self.assertIn("any-host-ctr", str(ctx.exception))
            self.assertEqual(factory.calls, [])

    def test_omitted_container_falls_back_to_workspace_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = _write_workspace(
                Path(tmp), containers={"sandbox_container": "declared-sandbox-ctr"}
            )
            factory = _RecordingRunnerFactory()
            server = WallfacerMcpServer(allowed_roots=(ws_dir,), cve_runner_factory=factory)

            out = server.call_tool("wallfacer_verify_cve_runtime", {"workspace": str(ws_dir)})
            self.assertEqual(factory.calls, [None])
            self.assertEqual(out["verified_count"], 1)


class WorkspacePathConfinementTests(unittest.TestCase):
    """P1: repo_paths entries and snapshot locations must stay inside the workspace root."""

    def test_init_guided_workspace_rejects_escaping_repo_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_workspace_dir(tmp)
            manager = LocalWorkspaceManager()

            for bad in ("../../etc/passwd", "/etc", "/etc/passwd", "~/other-project"):
                with self.subTest(repo=bad):
                    with self.assertRaises(ValueError) as ctx:
                        init_guided_workspace(manager, root, repo_paths=[bad])
                    self.assertIn(bad, str(ctx.exception))

            with self.assertRaises(ValueError):
                init_guided_workspace(manager, root, repo_paths=["   "])

            self.assertFalse((root / "wallfacer.yaml").exists())

    def test_mcp_init_workspace_rejects_escaping_repo_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_workspace_dir(tmp)
            server = WallfacerMcpServer(allowed_roots=(root,))

            with self.assertRaises(ValueError) as ctx:
                server.call_tool(
                    "wallfacer_init_workspace",
                    {"directory": str(root), "repo_paths": ["../../etc/passwd"]},
                )
            self.assertIn("../../etc/passwd", str(ctx.exception))
            self.assertFalse((root / "wallfacer.yaml").exists())

    def test_init_guided_workspace_accepts_contained_relative_repo_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_workspace_dir(tmp)
            (root / "services").mkdir()
            manager = LocalWorkspaceManager()

            init_guided_workspace(manager, root, repo_paths=["services"])
            ws = manager.load_workspace(str(root))
            self.assertIn("services", ws.repo_paths)

    def test_configure_workspace_source_rejects_escaping_snapshot_location(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_workspace_dir(tmp)
            manager = LocalWorkspaceManager()
            init_guided_workspace(manager, root)

            for bad in ("../../etc/passwd", "/etc/passwd", "../outside/rules.conf"):
                with self.subTest(location=bad):
                    with self.assertRaises(ValueError) as ctx:
                        configure_workspace_source(
                            manager,
                            root,
                            action="upsert",
                            source_id="src-waf-local",
                            layer="waf",
                            provider="modsecurity",
                            location=bad,
                            mode="offline_snapshot",
                        )
                    self.assertIn(bad, str(ctx.exception))

            ws = manager.load_workspace(str(root))
            self.assertNotIn("src-waf-local", [s.source_id for s in ws.sources])

    def test_configure_workspace_source_accepts_contained_and_online_locations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _make_workspace_dir(tmp)
            manager = LocalWorkspaceManager()
            init_guided_workspace(manager, root)

            local_res = configure_workspace_source(
                manager,
                root,
                action="upsert",
                source_id="src-waf-local",
                layer="waf",
                provider="modsecurity",
                location="sources/waf/rules.conf",
                mode="offline_snapshot",
            )
            self.assertEqual(local_res["source"]["location"], "sources/waf/rules.conf")

            online_res = configure_workspace_source(
                manager,
                root,
                action="upsert",
                source_id="src-waf-remote",
                layer="waf",
                provider="safeline",
                location="https://waf.example.internal/api",
                mode="online_readonly",
            )
            self.assertEqual(online_res["source"]["location"], "https://waf.example.internal/api")


class PathConfinementHelperTests(unittest.TestCase):
    """Unit tests for the reusable onboarding path-confinement helpers."""

    def test_validate_repo_path_entry_accepts_contained_paths_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            self.assertEqual(validate_repo_path_entry("app", root), "app")
            self.assertEqual(validate_repo_path_entry("./app/", root), "app")
            self.assertEqual(validate_repo_path_entry(".", root), ".")
            for bad in ("../escape", "app/../../escape", "/etc", "~/elsewhere", ""):
                with self.subTest(entry=bad):
                    with self.assertRaises(ValueError):
                        validate_repo_path_entry(bad, root)

    def test_validate_snapshot_location_accepts_contained_paths_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            self.assertEqual(
                validate_snapshot_location("sources/waf/rules.conf", root),
                "sources/waf/rules.conf",
            )
            for bad in ("../escape.conf", "/etc/passwd", ""):
                with self.subTest(location=bad):
                    with self.assertRaises(ValueError):
                        validate_snapshot_location(bad, root)


if __name__ == "__main__":
    unittest.main()