"""Architecture dependency-layering guard tests enforcing AGENTS.md rules."""

from __future__ import annotations

import ast
import sys
import unittest
from pathlib import Path

_SRC_ROOT = Path(__file__).resolve().parent.parent / "src" / "wallfacer"


def _top_level_import_roots(file_path: Path) -> set[str]:
    tree = ast.parse(file_path.read_text(encoding="utf-8"), filename=str(file_path))
    roots: set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                roots.add(alias.name.split(".")[0])
        elif isinstance(stmt, ast.ImportFrom) and stmt.module:
            roots.add(stmt.module.split(".")[0])
    return roots


class ArchitectureGuardTests(unittest.TestCase):
    def test_models_is_pure_stdlib_everywhere(self) -> None:
        models_path = _SRC_ROOT / "models.py"
        tree = ast.parse(models_path.read_text(encoding="utf-8"), filename=str(models_path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    self.assertIn(root, sys.stdlib_module_names, f"Non-stdlib import in models.py: {root}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                root = node.module.split(".")[0]
                self.assertIn(root, sys.stdlib_module_names, f"Non-stdlib import in models.py: {root}")

    def test_package_contracts_have_no_third_party_top_level_imports(self) -> None:
        allowed = sys.stdlib_module_names | {"wallfacer"}
        for init_file in sorted(_SRC_ROOT.rglob("__init__.py")):
            roots = _top_level_import_roots(init_file)
            disallowed = roots - allowed
            self.assertEqual(
                disallowed,
                set(),
                f"Third-party top-level imports forbidden in {init_file}: {disallowed}",
            )


if __name__ == "__main__":
    unittest.main()
