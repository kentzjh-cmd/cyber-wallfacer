"""Unit tests for TransportContext (sandbox) and ToolContext (agentcore)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from wallfacer.agentcore import AgentGuardrailError, RegexRedactor, ToolInputError
from wallfacer.agentcore.tool_context import (
    ToolContext,
    parse_bounded_int,
    parse_optional_float,
    parse_optional_str_list,
    require_non_empty_str,
)
from wallfacer.sandbox.live_transport import TransportContext
from wallfacer.sandbox.probe_profile import UnsafeTargetURLError


class TestTransportContext(unittest.TestCase):
    def test_validates_urls_and_redacts_secrets_and_url_encoded_variants(self) -> None:
        with self.assertRaises(UnsafeTargetURLError):
            TransportContext.create(
                waf_base_url="http://169.254.169.254/latest/meta-data",
                allow_remote=False,
            )

        ctx = TransportContext.create(
            waf_base_url="http://127.0.0.1:8080",
            direct_base_url="http://127.0.0.1:8081",
            auth_headers={"Authorization": "Bearer s3cr3t/token+val"},
            secret_values=("tok/en+1",),
            include_url_encoded=True,
        )
        self.assertEqual(ctx.redact_text("raw=tok/en+1 enc=tok%2Fen%2B1"), "raw=[REDACTED_SECRET] enc=[REDACTED_SECRET]")
        # Anonymous profile never inherits static auth_headers.
        anon = ctx.resolve_headers({"X-Probe": "1"}, auth_profile="anonymous")
        self.assertEqual(anon, {"X-Probe": "1"})
        # Default profile inherits static auth_headers.
        default = ctx.resolve_headers({"X-Probe": "1"})
        self.assertEqual(default["Authorization"], "Bearer s3cr3t/token+val")
        self.assertEqual(default["X-Probe"], "1")


class TestToolContext(unittest.TestCase):
    def test_confines_paths_and_reads_redacted_text(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "app.py"
            target.write_text("API_KEY='sk-1234567890abcdefghij'\n", encoding="utf-8")
            ctx = ToolContext.create(root, redactor=RegexRedactor(), require_session=True)
            resolved, matched_root = ctx.resolve_path("app.py", require_file=True)
            self.assertEqual(resolved, target.resolve())
            self.assertEqual(ctx.display_path(resolved, matched_root), f"{root.name}/app.py")
            self.assertIn("[REDACTED_SECRET]", ctx.redact_text(ctx.read_text(resolved, "app.py")))
            with self.assertRaises(AgentGuardrailError):
                ctx.resolve_path("../escape.py")
            with self.assertRaises(ToolInputError):
                ctx.resolve_path("missing.py", require_file=True, label="Source file")

    def test_argument_parsing_helpers(self) -> None:
        self.assertEqual(require_non_empty_str({"k": "  val  "}, "k"), "val")
        with self.assertRaises(ToolInputError):
            require_non_empty_str({"k": "   "}, "k")

        self.assertEqual(parse_bounded_int({"n": 999}, "n", 10, minimum=1, maximum=50), 50)
        self.assertEqual(parse_bounded_int({"n": -5}, "n", 10, minimum=1, maximum=50), 1)
        with self.assertRaises(ToolInputError):
            parse_bounded_int({"n": True}, "n", 10)
        with self.assertRaises(ToolInputError):
            parse_bounded_int({"n": "abc"}, "n", 10)

        self.assertEqual(parse_optional_float({"c": "0.5"}, "c", minimum=0.0, maximum=1.0), 0.5)
        self.assertIsNone(parse_optional_float({}, "c"))
        with self.assertRaises(ToolInputError):
            parse_optional_float({"c": 2.0}, "c", maximum=1.0)

        self.assertEqual(parse_optional_str_list({"tags": ["a", "  ", "b"]}, "tags"), ["a", "b"])
        with self.assertRaises(ToolInputError):
            parse_optional_str_list({"tags": "not-a-list"}, "tags")


if __name__ == "__main__":
    unittest.main()
