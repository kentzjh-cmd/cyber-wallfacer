"""Regression tests for Round 13 pstack fixes: lab path/volume confinement, PID reuse guard, and review lineage merging."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from wallfacer.lab.builder import LabBuilder
from wallfacer.lab.errors import LabBuildError
from wallfacer.lab.template import (
    _candidate_paths,
    _validate_container_volume,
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


if __name__ == "__main__":
    unittest.main()
