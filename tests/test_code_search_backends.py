"""Tests for the code search backends: ripgrep, GNU grep, and pure-Python parity."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from wallfacer.agentcore import RegexRedactor, SearchCodeTool


class SearchCodeGrepFallbackTests(unittest.TestCase):
    """Verify GNU grep fallback matches pure-Python search semantics and confinement."""

    def test_grep_fallback_parity_hidden_files_secret_exclusion_and_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".git").mkdir()
            (root / ".git" / "config").write_text("GETPOST inside git\n", encoding="utf-8")
            (root / ".env").write_text("API_KEY=GETPOST_SECRET\n", encoding="utf-8")
            (root / ".htaccess").write_text("RewriteRule GETPOST_HIDDEN /index.php\n", encoding="utf-8")
            (root / "app").mkdir()
            (root / "app" / "one.php").write_text(
                "<?php\n$a = GETPOST('id', 123);\n$b = GETPOST('name', 456);\n",
                encoding="utf-8",
            )
            (root / "app" / "two.php").write_text(
                "<?php\n// GETPOST match 3\n",
                encoding="utf-8",
            )

            # The GNU grep backend and the pure-Python backend are selected through
            # the public tool constructor instead of patching module constants.
            grep_tool = SearchCodeTool(
                root,
                RegexRedactor(),
                rg_executable=None,
                grep_executable=shutil.which("grep") or "grep",
            )
            py_tool = SearchCodeTool(
                root,
                RegexRedactor(),
                rg_executable=None,
                grep_executable=None,
            )

            grep_content = grep_tool.execute({"pattern": "GETPOST", "max_matches": 4})
            grep_files = grep_tool.execute(
                {"pattern": "GETPOST", "output_mode": "files_with_matches", "max_matches": 10}
            )
            grep_pcre = grep_tool.execute(
                {"pattern": r"GETPOST\('[^']+',\s*\d+\)", "is_regex": True, "max_matches": 10}
            )
            grep_exact = grep_tool.execute({"pattern": "GETPOST", "max_matches": 4})
            grep_trunc = grep_tool.execute({"pattern": "GETPOST", "max_matches": 2})

            py_content = py_tool.execute({"pattern": "GETPOST", "max_matches": 4})
            py_files = py_tool.execute(
                {"pattern": "GETPOST", "output_mode": "files_with_matches", "max_matches": 10}
            )

            grep_paths = {m["path"] for m in grep_content["matches"]}
            py_paths = {m["path"] for m in py_content["matches"]}
            self.assertEqual(grep_paths, py_paths)
            self.assertTrue(any(p.endswith("/.htaccess") for p in grep_paths))
            self.assertFalse(any(p.endswith("/.env") for p in grep_paths))
            self.assertFalse(any(".git" in p for p in grep_paths))
            self.assertEqual(grep_files["file_count"], py_files["file_count"])
            self.assertEqual(grep_files["total_matches"], py_files["total_matches"])
            self.assertEqual(grep_pcre["count"], 2)
            # Exact max_matches (4 hits == max_matches 4) must not report truncated=True.
            self.assertEqual(grep_exact["count"], 4)
            self.assertFalse(grep_exact["truncated"])
            # 2 < 4 must report truncated=True.
            self.assertEqual(grep_trunc["count"], 2)
            self.assertTrue(grep_trunc["truncated"])
