"""CLI-level tests for the LLM-driven `run` pipeline.

`run --use-llm --verify --close` must keep the deterministic verification and
closure stages: the collaboration phase only contributes gate evidence, while the
deterministic stage guarantees that every unverified gate is replayed with the
chain's canonical exploit payload and that closure is proven inside the sandbox.
"""

from __future__ import annotations

import contextlib
import io
import json
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from wallfacer.cli import main as cli_main
from wallfacer.cli.render import _serialize_chain
from wallfacer.models import AttackChain, ExploitHypothesis
from wallfacer.workspace.runs import _serialize_chain as _serialize_chain_for_run

_BENCHMARK_DIR = Path(__file__).resolve().parent.parent / "examples" / "orders-benchmark"


class _NoopLLMClient:
    """LLM double that never requests tools, so the strategist proposes no probes."""

    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Return a content-only completion so the agent loop terminates immediately."""
        return {"content": "No actionable probe proposed.", "tool_calls": [], "usage": {}}


class LlmRunPipelineTests(unittest.TestCase):
    """The LLM pipeline must still verify and close chains deterministically."""

    def test_run_with_llm_still_verifies_and_closes_chains(self) -> None:
        buf = io.StringIO()
        with patch(
            "wallfacer.cli.commands.run._build_llm_client",
            return_value=_NoopLLMClient(),
        ), contextlib.redirect_stdout(buf):
            code = cli_main(
                [
                    "run",
                    "--workspace",
                    str(_BENCHMARK_DIR),
                    "--use-llm",
                    "--verify",
                    "--close",
                    "--format",
                    "json",
                ]
            )
        self.assertEqual(code, 0)
        payload = json.loads(buf.getvalue())
        statuses = {c["chain_id"]: c["status"] for c in payload["chains"]}
        self.assertEqual(statuses["orders-benchmark:sink-diag-cmd:pruned-p1"], "mitigated")
        self.assertEqual(statuses["orders-benchmark:sink-sqli-orders:1"], "closed")
        self.assertEqual(statuses["orders-benchmark:sink-sqli-orders:2"], "closed")
        for chain in payload["chains"]:
            if "sqli" not in chain["chain_id"]:
                continue
            waf = next(g for g in chain["gates"] if g["gate_id"] == "gate-p3-waf")
            self.assertEqual(waf["verdict"], "bypassed")
            # S5-3: orders-benchmark uses LocalRuleSandbox (L0), which MUST NOT emit sandbox_confirmed.
            self.assertEqual(waf["verification_level"], "static_analysis")
            self.assertTrue(chain["closure_evidences"])


class ChainSerializationTests(unittest.TestCase):
    """Audit artifacts must expose the canonical exploit payload of every chain."""

    def _chain(self) -> AttackChain:
        return AttackChain(
            chain_id="c-serial",
            target_node_id="sink-1",
            path_node_ids=["sink-1"],
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="SQLi",
                vector="GET /api/orders",
                entry_point="/api/orders",
                minimal_payload='{"id":"1\\u0027 OR 1=1--"}',
                expected_indicator="sink_execution_canary",
            ),
        )

    def test_render_serializer_includes_exploit_hypothesis(self) -> None:
        payload = _serialize_chain(self._chain())
        hypothesis = payload["exploit_hypothesis"]
        self.assertIsNotNone(hypothesis)
        self.assertEqual(hypothesis["minimal_payload"], '{"id":"1\\u0027 OR 1=1--"}')
        self.assertEqual(hypothesis["entry_point"], "/api/orders")

    def test_run_artifact_serializer_includes_exploit_hypothesis(self) -> None:
        payload = _serialize_chain_for_run(self._chain())
        self.assertIsNotNone(payload["exploit_hypothesis"])
        self.assertEqual(payload["exploit_hypothesis"]["vuln_type"], "SQLi")

    def test_chain_without_hypothesis_serializes_none(self) -> None:
        chain = AttackChain(chain_id="c-empty", target_node_id="sink-1", path_node_ids=["sink-1"])
        self.assertIsNone(_serialize_chain(chain)["exploit_hypothesis"])
        self.assertIsNone(_serialize_chain_for_run(chain)["exploit_hypothesis"])


if __name__ == "__main__":
    unittest.main()
