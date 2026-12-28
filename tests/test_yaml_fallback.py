"""Unit tests for the zero-dependency YAML fallback parser."""

from __future__ import annotations

import unittest

from wallfacer import _yaml_fallback


class YamlFallbackParserTests(unittest.TestCase):
    """Block scalars, flow sequences, multi-document splits, and malformed input."""

    def test_yaml_fallback_rejects_trailing_malformed_lines(self) -> None:
        bad_yaml = "name: demo\n  stray_indented: true\n"
        with self.assertRaises(ValueError):
            _yaml_fallback.load_yaml_or_json(bad_yaml)

    def test_yaml_fallback_parses_block_scalars_and_flow_sequences(self) -> None:
        doc = _yaml_fallback.load_yaml_or_json(
            "items:\n"
            "  - script: | # block with comment\n"
            "      line1\n"
            "      line2\n"
            'tags: ["a,b", c]\n'
            "...\n"
        )
        self.assertEqual(doc["items"][0]["script"], "line1\nline2\n")
        self.assertEqual(doc["tags"], ["a,b", "c"])

    def test_yaml_fallback_load_all_splits_documents_and_trims_block_chomping(self) -> None:
        docs = _yaml_fallback.load_all_yaml_or_json(
            "a: |\n"
            "  hello\n"
            "  ---\n"
            "  world\n"
            "---\n"
            "b: |-\n"
            "  trimmed\n"
        )
        self.assertEqual(len(docs), 2)
        self.assertEqual(docs[0]["a"], "hello\n---\nworld\n")
        self.assertEqual(docs[1]["b"], "trimmed")
