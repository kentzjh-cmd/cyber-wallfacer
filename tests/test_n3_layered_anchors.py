"""N3-1 layered anchor verification tests (zero-token, pure stdlib)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from wallfacer.agentcore import ToolInputError
from wallfacer.guardrails.layered_anchors import (
    LAYERED_ANCHOR_SCHEMA_VERSION,
    AnchorKind,
    AnchorLayer,
    LayeredAnchor,
    layered_anchor_summary,
    verify_layered_anchor,
    verify_layered_anchors,
)


def _w(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


class LayeredAnchorTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        _w(self.root / "app" / "main.py", "def f():\n    return db.execute(q)\n")
        _w(
            self.root / "k8s" / "netpol.yaml",
            "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nname: default-deny\n",
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_code_quote_anchor_verifies_with_fingerprint(self) -> None:
        anchor = verify_layered_anchor(
            {
                "layer": "code",
                "ref": "app/main.py:2-2",
                "quote": "db.execute(q)",
            },
            roots=[self.root],
        )
        self.assertIsInstance(anchor, LayeredAnchor)
        self.assertEqual(anchor.layer, AnchorLayer.CODE)
        self.assertEqual(anchor.kind, AnchorKind.CODE_QUOTE)
        self.assertEqual(anchor.line_start, 2)
        self.assertEqual(anchor.line_end, 2)
        self.assertTrue(anchor.fingerprint)
        self.assertEqual(anchor.ref, "app/main.py:2-2")

    def test_code_quote_rejects_quote_mismatch(self) -> None:
        with self.assertRaises(ToolInputError):
            verify_layered_anchor(
                {"layer": "code", "ref": "app/main.py:2-2", "quote": "not present"},
                roots=[self.root],
            )

    def test_config_quote_anchor_verifies_with_hash(self) -> None:
        anchor = verify_layered_anchor(
            {
                "layer": "config",
                "ref": "k8s/netpol.yaml:2-3",
                "quote": "kind: NetworkPolicy name: default-deny",
            },
            roots=[self.root],
        )
        self.assertEqual(anchor.layer, AnchorLayer.CONFIG)
        self.assertEqual(anchor.kind, AnchorKind.CONFIG_QUOTE)
        self.assertTrue(anchor.fingerprint)

    def test_config_quote_rejects_non_config_file(self) -> None:
        with self.assertRaises(ToolInputError):
            verify_layered_anchor(
                {"layer": "config", "ref": "app/main.py:1-2", "quote": "def f"},
                roots=[self.root],
            )

    def test_cloud_receipt_requires_read_only_call_and_digest(self) -> None:
        anchor = verify_layered_anchor(
            {
                "layer": "cloud_k8s",
                "call": "DescribeSecurityGroups sg-123",
                "digest": "sha256:abcdef0123456789",
            }
        )
        self.assertEqual(anchor.layer, AnchorLayer.CLOUD_K8S)
        self.assertEqual(anchor.kind, AnchorKind.CLOUD_RECEIPT)
        self.assertEqual(anchor.digest, "sha256:abcdef0123456789")

    def test_cloud_receipt_rejects_mutating_call(self) -> None:
        with self.assertRaises(ToolInputError):
            verify_layered_anchor(
                {"layer": "cloud_k8s", "call": "DeleteSecurityGroup sg-123", "digest": "abcd"}
            )

    def test_cloud_receipt_requires_digest(self) -> None:
        with self.assertRaises(ToolInputError):
            verify_layered_anchor({"layer": "cloud_k8s", "call": "GetCluster c"})

    def test_runtime_window_requires_ordered_iso_timestamps(self) -> None:
        anchor = verify_layered_anchor(
            {
                "layer": "runtime",
                "window_start": "2024-05-01T10:00:00Z",
                "window_end": "2024-05-01T10:05:00Z",
            }
        )
        self.assertEqual(anchor.layer, AnchorLayer.RUNTIME)
        self.assertEqual(anchor.kind, AnchorKind.RUNTIME_WINDOW)
        self.assertEqual(anchor.window_start, "2024-05-01T10:00:00+00:00")

    def test_runtime_window_rejects_reversed_window(self) -> None:
        with self.assertRaises(ToolInputError):
            verify_layered_anchor(
                {
                    "layer": "runtime",
                    "window_start": "2024-05-01T10:05:00Z",
                    "window_end": "2024-05-01T10:00:00Z",
                }
            )

    def test_unknown_layer_rejected(self) -> None:
        with self.assertRaises(ToolInputError):
            verify_layered_anchor({"layer": "quantum", "ref": "x"})

    def test_verify_layered_anchors_dedupes_and_summarizes(self) -> None:
        payloads = [
            {"layer": "code", "ref": "app/main.py:2-2", "quote": "db.execute(q)"},
            {"layer": "code", "ref": "app/main.py:2-2", "quote": "db.execute(q)"},
            {
                "layer": "config",
                "ref": "k8s/netpol.yaml:2-3",
                "quote": "kind: NetworkPolicy name: default-deny",
            },
            {"layer": "cloud_k8s", "call": "ListRoles", "digest": "sha256:deadbeef"},
            {
                "layer": "runtime",
                "window_start": "2024-05-01T10:00:00Z",
                "window_end": "2024-05-01T10:05:00Z",
            },
        ]
        anchors = verify_layered_anchors(payloads, roots=[self.root])
        self.assertEqual(len(anchors), 4)
        summary = layered_anchor_summary(anchors)
        self.assertEqual(summary["schema_version"], LAYERED_ANCHOR_SCHEMA_VERSION)
        self.assertEqual(summary["total"], 4)
        self.assertEqual(
            set(summary["layers_present"]), {"code", "config", "cloud_k8s", "runtime"}
        )
        self.assertEqual(summary["by_kind"]["code_quote"], 1)
        self.assertEqual(summary["by_kind"]["config_quote"], 1)
        self.assertEqual(summary["by_kind"]["cloud_receipt"], 1)
        self.assertEqual(summary["by_kind"]["runtime_window"], 1)

    def test_fingerprint_is_stable_across_verifications(self) -> None:
        payload = {"layer": "code", "ref": "app/main.py:2-2", "quote": "db.execute(q)"}
        first = verify_layered_anchor(payload, roots=[self.root])
        second = verify_layered_anchor(payload, roots=[self.root])
        self.assertEqual(first.fingerprint, second.fingerprint)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
