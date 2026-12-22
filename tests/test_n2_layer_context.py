"""Zero-token tests for N2-4: layer-first Web context matrix.

Pins the N2-4 contract from PRD §3, §5 and ARCH §8: the workbench shows
per-layer coverage, signal sources, control posture, and gaps in one view.
"""

from __future__ import annotations

import unittest
from pathlib import Path

from wallfacer.service.layer_context import (
    LAYER_CONTEXT_SCHEMA_VERSION,
    build_layer_context_matrix,
)
from wallfacer.web.server import WorkbenchState

_REPO_ROOT = Path(__file__).resolve().parent.parent
_BENCHMARK_DIR = _REPO_ROOT / "examples" / "orders-benchmark"


class LayerContextMatrixTests(unittest.TestCase):
    def test_matrix_has_per_layer_coverage_sources_posture_gaps(self) -> None:
        state = WorkbenchState([str(_BENCHMARK_DIR)])
        try:
            state.sync("orders-benchmark")
            state.deduce("orders-benchmark")
            matrix = state.get_context_matrix("orders-benchmark")
            self.assertEqual(matrix["schema_version"], LAYER_CONTEXT_SCHEMA_VERSION)
            self.assertIn("layers", matrix)
            self.assertIn("unconsumed_signals", matrix)
            self.assertGreaterEqual(len(matrix["layers"]), 1)
            for layer, info in matrix["layers"].items():
                self.assertIn("sources", info)
                self.assertIn("signal_count", info)
                self.assertIn("asset_count", info)
                self.assertIn("control_posture", info)
                self.assertIn("gaps", info)
                self.assertIsInstance(info["sources"], list)
                self.assertIsInstance(info["control_posture"], dict)
        finally:
            state.shutdown()

    def test_matrix_reports_control_posture_after_deduction(self) -> None:
        state = WorkbenchState([str(_BENCHMARK_DIR)])
        try:
            state.sync("orders-benchmark")
            state.deduce("orders-benchmark")
            matrix = state.get_context_matrix("orders-benchmark")
            postures = [
                info["control_posture"] for info in matrix["layers"].values() if info["control_posture"]
            ]
            self.assertTrue(postures, "expected non-empty control posture after deduction")
        finally:
            state.shutdown()

    def test_matrix_reports_missing_layer_gaps(self) -> None:
        from wallfacer.models import ControlLayer, DataSourceConfig, WorkspaceConfig

        ws = WorkspaceConfig(
            project_id="demo",
            name="demo",
            root_dir=str(_BENCHMARK_DIR),
            sources=[
                DataSourceConfig(
                    source_id="src-code",
                    layer=ControlLayer.CODE,
                    provider="python-ast",
                    location=".",
                )
            ],
        )
        from wallfacer.graph import SecurityGraph

        matrix = build_layer_context_matrix(
            ws,
            SecurityGraph(),
            gaps=[
                {"gap_id": "gap-layer-waf", "target_id": "waf", "details": {"layer": "waf"}}
            ],
        )
        self.assertIn("waf", matrix["layers"])
        self.assertIn("gap-layer-waf", matrix["layers"]["waf"]["gaps"])


if __name__ == "__main__":
    unittest.main()
