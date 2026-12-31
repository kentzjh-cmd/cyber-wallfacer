"""Packaging contract tests for the zero-dependency wheel (N2-6).

These tests are pure stdlib and run without a build backend: they assert that
everything the quickstart and the MCP/agent skill need is actually declared in
``pyproject.toml`` so a clean ``pip install cyber-wallfacer`` ships it.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback below
    tomllib = None  # type: ignore[assignment]

import wallfacer
import wallfacer.cli
from wallfacer.cli import CLI_COMMANDS
from wallfacer.cli.app import build_parser
from wallfacer.cli.commands.agent import handle_skill
from wallfacer.cli.mcp.protocol import (
    MCP_PROTOCOL_VERSION,
    MCP_SUPPORTED_PROTOCOL_VERSIONS,
    handle_mcp_message,
)

_REPO_ROOT = Path(__file__).resolve().parent.parent
_PYPROJECT = _REPO_ROOT / "pyproject.toml"
_README = _REPO_ROOT / "README.md"
_README_ZH = _REPO_ROOT / "docs" / "zh" / "README.md"


def _load_toml(text: str) -> dict:
    """Parse the small TOML subset used by pyproject.toml.

    Python 3.10 has no ``tomllib``, so a pure-stdlib fallback keeps the
    packaging contract test runnable across the 3.10-3.12 CI matrix.
    """
    if tomllib is not None:
        return tomllib.loads(text)
    return _parse_toml_subset(text)


def _parse_toml_subset(text: str) -> dict:
    """Minimal TOML reader: [table] headers, scalars and (multi-line) [..] arrays."""
    root: dict = {}
    current = root
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        line = lines[index].strip()
        index += 1
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            header = line.strip("[]").strip()
            current = root
            for part in header.split("."):
                current = current.setdefault(part.strip().strip('"'), {})
            continue
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip().strip('"')
        value = value.strip()
        if value.startswith("["):
            block = value
            while not block.rstrip().endswith("]") and index < len(lines):
                block += " " + lines[index].strip()
                index += 1
            inner = block.strip()[1:-1].strip()
            current[key] = [
                item.strip().strip('"').strip("'")
                for item in inner.split(",")
                if item.strip()
            ]
        elif value.startswith('"') and value.endswith('"'):
            current[key] = value.strip('"')
        elif value.startswith("'") and value.endswith("'"):
            current[key] = value.strip("'")
        elif value in ("true", "false"):
            current[key] = value == "true"
        else:
            try:
                current[key] = int(value)
            except ValueError:
                current[key] = value
    return root


def _pyproject() -> dict:
    return _load_toml(_PYPROJECT.read_text(encoding="utf-8"))


def _package_data() -> dict[str, list[str]]:
    return _pyproject()["tool"]["setuptools"]["package-data"]


class PackagingContractTests(unittest.TestCase):
    """Assert the declared wheel contents match what the quickstart needs."""

    def test_py_typed_marker_is_packaged(self) -> None:
        marker = _REPO_ROOT / "src" / "wallfacer" / "py.typed"
        self.assertTrue(marker.is_file(), "src/wallfacer/py.typed must exist")
        self.assertIn("py.typed", _package_data()["wallfacer"])

    def test_packaged_skill_md_is_declared_and_matches_repo_copy(self) -> None:
        packaged = _REPO_ROOT / "src" / "wallfacer" / "playbooks" / "SKILL.md"
        self.assertTrue(packaged.is_file(), "packaged SKILL.md must exist")
        self.assertIn("*.md", _package_data()["wallfacer.playbooks"])
        repo_skill = _REPO_ROOT / "skills" / "wallfacer" / "SKILL.md"
        self.assertEqual(
            packaged.read_text(encoding="utf-8"),
            repo_skill.read_text(encoding="utf-8"),
            "packaged SKILL.md drifted from skills/wallfacer/SKILL.md",
        )
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            exit_code = handle_skill(SimpleNamespace(skill_action="show"))
        self.assertEqual(exit_code, 0)
        skill_text = buffer.getvalue()
        # N2-5 layer query views must be documented in the packaged skill
        self.assertIn("wallfacer_graph_query", skill_text)
        for view in (
            "layer_signals",
            "exposure_corridors",
            "unconsumed_signals",
            "context",
        ):
            self.assertIn(view, skill_text)

    def test_packaged_collect_skill_md_matches_repo_copy(self) -> None:
        packaged = _REPO_ROOT / "src" / "wallfacer" / "playbooks" / "COLLECT_SKILL.md"
        repo_skill = _REPO_ROOT / "skills" / "wallfacer-collect" / "SKILL.md"
        self.assertTrue(packaged.is_file(), "packaged COLLECT_SKILL.md must exist")
        self.assertIn("*.md", _package_data()["wallfacer.playbooks"])
        self.assertEqual(
            packaged.read_text(encoding="utf-8"),
            repo_skill.read_text(encoding="utf-8"),
            "packaged COLLECT_SKILL.md drifted from skills/wallfacer-collect/SKILL.md",
        )

    def test_skill_install_supports_all_common_targets(self) -> None:
        targets = {
            "agy": lambda home, cwd: home / ".gemini" / "config" / "skills",
            "agents": lambda home, cwd: cwd / ".agents" / "skills",
            "claude": lambda home, cwd: home / ".claude" / "skills",
            "cursor": lambda home, cwd: cwd / ".cursor" / "skills",
            "codex": lambda home, cwd: home / ".codex" / "skills",
            "mcode": lambda home, cwd: home / ".minimax" / "skills",
            "zcode": lambda home, cwd: home / ".zcode" / "skills",
            "pi": lambda home, cwd: home / ".pi" / "agent" / "skills",
            "opencode": lambda home, cwd: home / ".config" / "opencode" / "skills",
            "kimi": lambda home, cwd: home / ".kimi" / "skills",
        }
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp) / "home"
            fake_cwd = Path(tmp) / "repo"
            fake_home.mkdir()
            fake_cwd.mkdir()
            prev_cwd = Path.cwd()
            try:
                os.chdir(fake_cwd)
                with patch.object(Path, "home", return_value=fake_home):
                    for target, root_fn in targets.items():
                        buf = io.StringIO()
                        with contextlib.redirect_stdout(buf):
                            rc = wallfacer.cli.main(["skill", "install", "--target", target])
                        self.assertEqual(rc, 0, f"skill install failed for target={target}")
                        root = root_fn(fake_home, fake_cwd)
                        self.assertTrue((root / "wallfacer" / "SKILL.md").is_file())
                        self.assertTrue((root / "wallfacer-collect" / "SKILL.md").is_file())
            finally:
                os.chdir(prev_cwd)

    def test_mcp_protocol_version_negotiation_and_empty_capabilities(self) -> None:
        dummy_server = SimpleNamespace()
        for requested in MCP_SUPPORTED_PROTOCOL_VERSIONS:
            resp = handle_mcp_message(
                dummy_server,
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": requested}},
                tool_definitions=(),
            )
            assert resp is not None
            self.assertEqual(resp["result"]["protocolVersion"], requested)

        for params in ({"protocolVersion": "2099-01-01"}, {}):
            resp = handle_mcp_message(
                dummy_server,
                {"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": params},
                tool_definitions=(),
            )
            assert resp is not None
            self.assertEqual(resp["result"]["protocolVersion"], MCP_PROTOCOL_VERSION)

        res_resp = handle_mcp_message(
            dummy_server,
            {"jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {}},
            tool_definitions=(),
        )
        assert res_resp is not None
        self.assertEqual(res_resp["result"], {"resources": []})

        prompts_resp = handle_mcp_message(
            dummy_server,
            {"jsonrpc": "2.0", "id": 4, "method": "prompts/list", "params": {}},
            tool_definitions=(),
        )
        assert prompts_resp is not None
        self.assertEqual(prompts_resp["result"], {"prompts": []})

    def test_plugin_and_registry_manifests_match_pyproject_version(self) -> None:
        expected_version = _pyproject()["project"]["version"]
        plugin = json.loads((_REPO_ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
        mcp_cfg = json.loads((_REPO_ROOT / ".mcp.json").read_text(encoding="utf-8"))
        server = json.loads((_REPO_ROOT / "server.json").read_text(encoding="utf-8"))

        self.assertEqual(plugin["version"], expected_version)
        self.assertEqual(server["version"], expected_version)
        self.assertEqual(server["packages"][0]["version"], expected_version)
        self.assertLessEqual(len(server["description"]), 100)
        self.assertIn(f"mcp-name: {server['name']}", _README.read_text(encoding="utf-8"))
        for skill_rel in plugin["skills"]:
            self.assertTrue((_REPO_ROOT / skill_rel / "SKILL.md").is_file(), skill_rel)
        self.assertIn("wallfacer", mcp_cfg["mcpServers"])

    def test_playbook_payloads_are_declared(self) -> None:
        playbooks = _REPO_ROOT / "src" / "wallfacer" / "playbooks"
        json_files = sorted(path.name for path in playbooks.glob("*.json"))
        self.assertTrue(json_files, "expected packaged playbook JSON payloads")
        data = _package_data()["wallfacer.playbooks"]
        self.assertIn("*.json", data)

    def test_every_subpackage_has_an_init_module(self) -> None:
        src = _REPO_ROOT / "src" / "wallfacer"
        missing = [
            str(path.parent.relative_to(src))
            for path in src.glob("**/*.py")
            if path.name != "__init__.py"
            and not (path.parent / "__init__.py").is_file()
            and path.parent != src
        ]
        self.assertEqual(missing, [], "every package directory needs __init__.py")

    def test_version_matches_between_package_and_pyproject(self) -> None:
        self.assertEqual(wallfacer.__version__, _pyproject()["project"]["version"])

    def test_console_script_target_resolves(self) -> None:
        scripts = _pyproject()["project"]["scripts"]
        self.assertEqual(scripts.get("wallfacer"), "wallfacer.cli:main")
        self.assertTrue(callable(wallfacer.cli.main))

    def test_project_declares_zero_runtime_dependencies(self) -> None:
        project = _pyproject()["project"]
        self.assertEqual(project.get("dependencies"), [])
        self.assertIn(">=3.10", project["requires-python"])

    def test_release_workflow_smokes_the_wheel_entrypoint(self) -> None:
        workflow = (_REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("pip install dist/*.whl", workflow)
        self.assertIn("wallfacer --help", workflow)


class QuickstartContractTests(unittest.TestCase):
    """Assert the README quickstart commands exist in the real CLI parser."""

    def _commands(self, readme: str) -> list[list[str]]:
        pattern = re.compile(r"python3 -m wallfacer\.cli\s+(\S+)")
        return [match.groups() for match in pattern.finditer(readme)]

    def test_readme_quickstart_commands_are_registered(self) -> None:
        registered = {spec.name for spec in CLI_COMMANDS}
        for readme in (_README, _README_ZH):
            text = readme.read_text(encoding="utf-8")
            commands = self._commands(text)
            self.assertTrue(commands, f"{readme} must document at least one CLI command")
            for (command,) in commands:
                self.assertIn(
                    command,
                    registered,
                    f"{readme} references unregistered command {command!r}",
                )

    def test_top_level_choices_match_the_command_registry(self) -> None:
        parser = build_parser()
        choices = set(parser._subparsers._group_actions[0].choices)  # noqa: SLF001
        self.assertEqual(choices, {spec.name for spec in CLI_COMMANDS})

    def test_readme_documents_the_n2_surfaces(self) -> None:
        for readme in (_README, _README_ZH):
            text = readme.read_text(encoding="utf-8")
            self.assertIn("wallfacer.cli onboard", text)
            self.assertTrue(
                "gate" in text or "PR gate" in text or "PR 门禁" in text,
                f"{readme} must mention the PR gate",
            )

    def test_onboard_bare_repo_without_scanners_or_docker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bare_repo = Path(tmp) / "bare-app"
            bare_repo.mkdir()
            (bare_repo / "app.py").write_text(
                "from fastapi import FastAPI\n"
                "app = FastAPI()\n\n"
                "@app.get('/items')\n"
                "def list_items(q: str, db):\n"
                "    return db.execute(f'SELECT * FROM items WHERE name = {q}')\n",
                encoding="utf-8",
            )
            buf = io.StringIO()
            with patch.dict(os.environ, {"PATH": ""}, clear=False), contextlib.redirect_stdout(buf):
                exit_code = wallfacer.cli.main(["onboard", str(bare_repo)])
            self.assertEqual(exit_code, 0)
            top_lines = "\n".join(buf.getvalue().splitlines()[:10])
            for marker in (
                "Guided onboarding",
                "Decision Summary:",
                "signal(s)",
                "pruned",
                "reachable chain(s)",
                "Top 1 Choke Point:",
            ):
                self.assertIn(marker, top_lines)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
