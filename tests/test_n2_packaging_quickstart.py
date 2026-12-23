"""Packaging contract tests for the zero-dependency wheel (N2-6).

These tests are pure stdlib and run without a build backend: they assert that
everything the quickstart and the MCP/agent skill need is actually declared in
``pyproject.toml`` so a clean ``pip install cyber-wallfacer`` ships it.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback below
    tomllib = None  # type: ignore[assignment]

import wallfacer
import wallfacer.cli
from wallfacer.cli import CLI_COMMANDS
from wallfacer.cli.app import _build_parser
from wallfacer.cli.commands.agent import _read_packaged_skill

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
        skill_text = _read_packaged_skill()
        # N2-5 layer tools must be documented in the packaged skill
        for tool in (
            "wallfacer_layer_signals",
            "wallfacer_exposure_corridors",
            "wallfacer_unconsumed_signals",
            "wallfacer_context_query",
        ):
            self.assertIn(tool, skill_text)

    def test_playbook_payloads_are_declared(self) -> None:
        playbooks = _REPO_ROOT / "src" / "wallfacer" / "playbooks"
        json_files = sorted(path.name for path in playbooks.glob("*.json"))
        self.assertTrue(json_files, "expected packaged playbook JSON payloads")
        data = _package_data()["wallfacer.playbooks"]
        self.assertIn("*.json", data)

    def test_lab_assets_are_declared(self) -> None:
        data = _package_data()["wallfacer.lab"]
        self.assertIn("assets/compose/*.yml", data)
        self.assertIn("assets/templates/*.yaml", data)
        lab_assets = _REPO_ROOT / "src" / "wallfacer" / "lab" / "assets"
        self.assertTrue((lab_assets / "templates" / "kvm-node.yaml").is_file())
        self.assertTrue((lab_assets / "compose" / "neo4j.compose.yml").is_file())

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
        parser = _build_parser()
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


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
