"""Regression tests for Round 15 pstack fixes in zero-dependency _yaml_fallback.py."""

from __future__ import annotations

import unittest

from wallfacer._yaml_fallback import (
    _unescape_double_quoted,
    load_all_yaml_or_json,
    load_yaml_or_json,
)


class YamlFallbackRound15Tests(unittest.TestCase):
    def test_flow_collections_in_sequences_and_root(self) -> None:
        self.assertEqual(
            load_yaml_or_json("- {apiVersion: v1, kind: Pod}"),
            [{"apiVersion": "v1", "kind": "Pod"}],
        )
        self.assertEqual(
            load_yaml_or_json("- [{a: 1}]"),
            [[{"a": 1}]],
        )
        self.assertEqual(
            load_yaml_or_json("{apiVersion: v1, kind: Pod}"),
            {"apiVersion": "v1", "kind": "Pod"},
        )
        self.assertEqual(
            load_all_yaml_or_json("{apiVersion: v1, kind: Pod}"),
            [{"apiVersion": "v1", "kind": "Pod"}],
        )

    def test_non_bmp_block_scalar_and_surrogate_pair_unescape(self) -> None:
        doc = load_yaml_or_json("msg: |\n  \U0001f600\n")
        self.assertEqual(doc["msg"], "\U0001f600\n")
        self.assertEqual(doc["msg"].encode("utf-8"), b"\xf0\x9f\x98\x80\n")
        self.assertEqual(_unescape_double_quoted(r"\ud83d\ude00"), "\U0001f600")

    def test_single_quoted_key_unescape_and_multi_literal_scalar(self) -> None:
        self.assertEqual(load_yaml_or_json("'it''s': 1"), {"it's": 1})
        self.assertEqual(load_yaml_or_json('val: "a" "b"'), {"val": '"a" "b"'})
        self.assertEqual(load_yaml_or_json("val: 'a' 'b'"), {"val": "'a' 'b'"})


if __name__ == "__main__":
    unittest.main()
