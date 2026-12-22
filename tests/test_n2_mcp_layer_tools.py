"""Zero-token tests for N2-5: MCP tools for layer signals, exposure corridors, unconsumed_signals and context queries.

Pins the N2-5 contract (PRD §1, §5; ARCH §7.2): external agents can query
layer signals, potential exposure corridors, `unconsumed_signals`, coverage
and gaps over stdio JSON-RPC through the MCP server.
"""

from __future__ import annotations

import unittest

from wallfacer.cli.mcp_server import TOOL_DEFINITIONS, WallfacerMcpServer

_BENCHMARK = "examples/orders-benchmark"
_NON_CODE = "examples/k8s-iam-ci-lab"


def _tool_names() -> set[str]:
    return {str(tool["name"]) for tool in TOOL_DEFINITIONS}


class N2McpLayerToolDefinitionsTests(unittest.TestCase):
    def test_new_tools_are_registered(self) -> None:
        names = _tool_names()
        for tool in (
            "wallfacer_layer_signals",
            "wallfacer_exposure_corridors",
            "wallfacer_unconsumed_signals",
            "wallfacer_context_query",
        ):
            self.assertIn(tool, names)

    def test_new_tools_require_workspace(self) -> None:
        by_name = {str(t["name"]): t for t in TOOL_DEFINITIONS}
        for tool in (
            "wallfacer_layer_signals",
            "wallfacer_exposure_corridors",
            "wallfacer_unconsumed_signals",
            "wallfacer_context_query",
        ):
            schema = by_name[tool]["inputSchema"]
            self.assertIn("workspace", schema.get("required", []), tool)


class N2McpLayerToolDispatchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = WallfacerMcpServer()

    def test_layer_signals_returns_ranked_signals(self) -> None:
        out = self.server._dispatch_tool(
            "wallfacer_layer_signals", {"workspace": _BENCHMARK, "limit": 5}
        )
        self.assertIn("signals", out)
        self.assertIn("total_signals", out)
        self.assertIn("unconsumed_count", out)
        self.assertLessEqual(len(out["signals"]), 5)
        for signal in out["signals"]:
            self.assertIn("layer", signal)
            self.assertIn("signal_kind", signal)
            self.assertIn("reachability_score", signal)

    def test_layer_signals_layer_filter(self) -> None:
        out = self.server._dispatch_tool(
            "wallfacer_layer_signals", {"workspace": _BENCHMARK, "layer": "code"}
        )
        for signal in out["signals"]:
            self.assertEqual(signal["layer"], "code")

    def test_exposure_corridors_returns_corridors(self) -> None:
        out = self.server._dispatch_tool(
            "wallfacer_exposure_corridors", {"workspace": _BENCHMARK}
        )
        self.assertIn("corridor_count", out)
        self.assertIn("confluent_count", out)
        self.assertIsInstance(out["corridors"], list)
        self.assertGreaterEqual(out["corridor_count"], 1)
        for corridor in out["corridors"]:
            self.assertIn("corridor_id", corridor)
            self.assertIn("is_confluent", corridor)

    def test_exposure_corridors_confluent_only(self) -> None:
        out = self.server._dispatch_tool(
            "wallfacer_exposure_corridors",
            {"workspace": _BENCHMARK, "confluent_only": True},
        )
        for corridor in out["corridors"]:
            self.assertTrue(corridor["is_confluent"])

    def test_unconsumed_signals_summary(self) -> None:
        out = self.server._dispatch_tool(
            "wallfacer_unconsumed_signals", {"workspace": _BENCHMARK}
        )
        for key in (
            "total_signals",
            "consumed_signals",
            "unconsumed_signals",
            "caps",
            "total_by_layer",
            "unconsumed_signal_ids",
        ):
            self.assertIn(key, out)

    def test_context_query_on_non_code_workspace(self) -> None:
        out = self.server._dispatch_tool(
            "wallfacer_context_query", {"workspace": _NON_CODE}
        )
        self.assertIn("layers", out)
        self.assertIn("unconsumed_signals", out)
        self.assertIn("coverage", out)
        self.assertTrue(out["layers"])

    def test_context_query_layer_filter(self) -> None:
        out = self.server._dispatch_tool(
            "wallfacer_context_query", {"workspace": _BENCHMARK, "layer": "cloud"}
        )
        self.assertEqual(set(out["layers"]), {"cloud"})


if __name__ == "__main__":
    unittest.main()
