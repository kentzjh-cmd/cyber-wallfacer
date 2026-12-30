"""Unit tests for pure helpers extracted into ``wallfacer.graph.config_recon_helpers``."""

from __future__ import annotations

import unittest

from wallfacer.graph import SecurityGraph
from wallfacer.graph.config_recon_helpers import (
    _partition_recon_batches,
    _recon_domain,
    _should_run_llm_recon,
)
from wallfacer.models import ControlLayer, NodeType, RelationType, SecurityEdge, SecurityNode


class ConfigReconHelpersTests(unittest.TestCase):
    def test_should_run_llm_recon_skips_when_deterministic_clears_unaligned(self) -> None:
        store = SecurityGraph()
        store.upsert_node(
            SecurityNode("ing-1", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, "/api", project_id="p")
        )
        store.upsert_node(
            SecurityNode("ep-1", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "/api", project_id="p")
        )
        store.upsert_edge(
            SecurityEdge("ing-1", "ep-1", RelationType.EXPOSES, project_id="p")
        )

        self.assertFalse(
            _should_run_llm_recon(
                store,
                "p",
                run_deterministic=True,
                unaligned_before=("ing-1", "ep-1"),
                normalized_targets=(),
            )
        )
        self.assertTrue(
            _should_run_llm_recon(
                store,
                "p",
                run_deterministic=False,
                unaligned_before=("ing-1", "ep-1"),
                normalized_targets=(),
            )
        )

    def test_should_run_llm_recon_runs_when_targets_or_unaligned_remain(self) -> None:
        store = SecurityGraph()
        store.upsert_node(
            SecurityNode("ing-1", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, "/api", project_id="p")
        )

        self.assertTrue(
            _should_run_llm_recon(
                store,
                "p",
                run_deterministic=True,
                unaligned_before=(),
                normalized_targets=("nginx.conf",),
            )
        )
        self.assertTrue(
            _should_run_llm_recon(
                store,
                "p",
                run_deterministic=True,
                unaligned_before=(),
                normalized_targets=(),
            )
        )

    def test_recon_domain_and_partition_batches(self) -> None:
        perimeter = {"node_id": "n1", "node_type": "ingress_route", "layer": "cloud", "file": "nginx.conf"}
        runtime = {"node_id": "n2", "node_type": "container", "layer": "host", "file": "compose.yml"}
        iam = {"node_id": "n3", "node_type": "iam_role", "layer": "identity", "file": "iam.json"}

        self.assertEqual(_recon_domain(perimeter), "perimeter_waf")
        self.assertEqual(_recon_domain(runtime), "host_runtime_edr")
        self.assertEqual(_recon_domain(iam), "app_iam_infra")

        serial = _partition_recon_batches(
            [perimeter, runtime, iam], batch_size=2, max_batches=4, concurrency=1
        )
        self.assertEqual([dom for dom, _ in serial], ["all", "all"])
        self.assertEqual([len(chunk) for _, chunk in serial], [2, 1])

        concurrent = _partition_recon_batches(
            [perimeter, runtime, iam], batch_size=2, max_batches=4, concurrency=3
        )
        self.assertEqual(
            [dom for dom, _ in concurrent],
            ["perimeter_waf", "host_runtime_edr", "app_iam_infra"],
        )


if __name__ == "__main__":
    unittest.main()
