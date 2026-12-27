"""Regression tests for Round 13 pstack fixes: lab path/volume confinement, PID reuse guard, and review lineage merging."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from wallfacer.graph import SecurityGraph
from wallfacer.lab.builder import LabBuilder
from wallfacer.lab.errors import LabBuildError
from wallfacer.lab.template import (
    _candidate_paths,
    _validate_container_volume,
)
from wallfacer.models import (
    ControlLayer,
    Evidence,
    NodeType,
    RelationType,
    ReviewStatus,
    SecurityEdge,
    SecurityNode,
)


class PstackRound13Tests(unittest.TestCase):
    def test_candidate_paths_reject_relative_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws_dir = Path(td) / "ws"
            ws_dir.mkdir()
            candidates = _candidate_paths("../../../../etc/passwd", ws_dir)
            self.assertEqual(candidates, [])

            ok = _candidate_paths("env.yaml", ws_dir)
            self.assertTrue(ok)
            self.assertEqual(ok[0], (ws_dir / "env.yaml").resolve())

    def test_resolve_compose_file_rejects_relative_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws_dir = Path(td) / "ws"
            ws_dir.mkdir()
            outside = Path(td) / "evil.yml"
            outside.write_text("services: {}\n", encoding="utf-8")
            builder = LabBuilder(
                {"apiVersion": "wallfacer.io/v1alpha1", "kind": "VerificationEnvironment", "metadata": {"name": "t"}, "spec": {}},
                ws_dir,
                template_path=ws_dir / "env.yaml",
            )
            with self.assertRaises(LabBuildError):
                builder.resolve_compose_file("../evil.yml")

    def test_validate_container_volume_blocks_home_and_secret_segments(self) -> None:
        for bad in (
            "/home/user/.ssh:/mnt/ssh:ro",
            "/opt/secrets:/mnt/sec:ro",
            "/srv/data:/mnt/data:ro",
            "/tmp/app/.env.local:/mnt/env:ro",
        ):
            errs: list[str] = []
            _validate_container_volume(bad, 0, errs)
            self.assertTrue(errs, msg=f"expected rejection for {bad}")

    def test_stop_target_fails_closed_when_proc_cmdline_unreadable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws_dir = Path(td) / "ws"
            ws_dir.mkdir()
            builder = LabBuilder(
                {"apiVersion": "wallfacer.io/v1alpha1", "kind": "VerificationEnvironment", "metadata": {"name": "t"}, "spec": {}},
                ws_dir,
                template_path=ws_dir / "env.yaml",
            )
            paths = builder.target_paths()
            paths["pid"].parent.mkdir(parents=True, exist_ok=True)
            paths["pid"].write_text(f"{os.getpid()}\n", encoding="utf-8")
            with (
                mock.patch.object(Path, "read_bytes", side_effect=PermissionError("denied")),
                mock.patch("wallfacer.lab.builder.os.kill") as kill_mock,
            ):
                builder.stop_target()
                kill_mock.assert_not_called()
            self.assertFalse(paths["pid"].exists())

    def test_set_review_status_merges_evidence_and_layered_anchors(self) -> None:
        store = SecurityGraph()
        ev1 = Evidence(source="s1", location="a.py:1", summary="first")
        ev2 = Evidence(source="s2", location="a.py:2", summary="second")
        a1 = {"kind": "code_quote", "ref": "a.py:1-1", "quote": "x = 1"}
        a2 = {"kind": "code_quote", "ref": "a.py:2-2", "quote": "y = 2"}
        store.upsert_node(
            SecurityNode(
                node_id="n1",
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name="n1",
                evidence=(ev1,),
                layered_anchors=(a1,),
            )
        )
        store.upsert_node(
            SecurityNode(node_id="n2", node_type=NodeType.CODE_SINK, layer=ControlLayer.CODE, name="n2")
        )
        store.upsert_edge(
            SecurityEdge("n1", "n2", RelationType.CALLS, evidence=(ev1,), layered_anchors=(a1,))
        )

        updated_node = store.set_node_review_status(
            "n1", ReviewStatus.REFUTED, evidence=(ev2,), layered_anchors=(a2,)
        )
        assert updated_node is not None
        self.assertEqual(len(updated_node.evidence), 2)
        self.assertEqual(len(updated_node.layered_anchors), 2)

        updated_edge = store.set_edge_review_status(
            "n1", "n2", RelationType.CALLS, ReviewStatus.REFUTED, evidence=(ev2,), layered_anchors=(a2,)
        )
        assert updated_edge is not None
        self.assertEqual(len(updated_edge.evidence), 2)
        self.assertEqual(len(updated_edge.layered_anchors), 2)


if __name__ == "__main__":
    unittest.main()
