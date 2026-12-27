"""Regression tests for Round 12 pstack fixes: MCP closure integrity, stateful replay/store, assert_refute safety."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from wallfacer.agentcore.confinement import ToolInputError
from wallfacer.cli.mcp.assert_refute import handle_assert_link
from wallfacer.cli.mcp.stateful_store import persist_stateful_state, stateful_findings_path
from wallfacer.cli.mcp.verification_tools import handle_close_chain
from wallfacer.closure.stateful import _step_blocked
from wallfacer.graph import SecurityGraph, default_graph_snapshot_path, save_graph_snapshot
from wallfacer.models import (
    AttackChain,
    ChainStep,
    ControlLayer,
    Evidence,
    NodeType,
    ProofOfClosureResult,
    RemediationOption,
    SandboxReplayResult,
    SecurityNode,
)
from wallfacer.workspace import LocalWorkspaceManager


class _FakeServer:
    def __init__(self, ws_dir: Path) -> None:
        self._ws_dir = ws_dir
        self._manager = LocalWorkspaceManager()
        self._cve_runner_factory = None

    def _resolve_workspace_path(self, raw: str) -> Path:
        return self._ws_dir.resolve()

    def _resolve_declared_container(self, ws: Any, raw: Any) -> str:
        return ""

    def _overlay_stateful_findings(self, ws: Any, store: SecurityGraph) -> None:
        return None


class PstackRound12Tests(unittest.TestCase):
    def test_handle_close_chain_rejects_mismatched_failed_control_and_unexecuted_replay(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws_dir = Path(td)
            code_dir = ws_dir / "repos" / "app"
            code_dir.mkdir(parents=True)
            (ws_dir / "wallfacer.yaml").write_text(
                json.dumps(
                    {
                        "project_id": "p1",
                        "name": "P1",
                        "repo_paths": ["repos/app"],
                        "sources": [],
                    }
                ),
                encoding="utf-8",
            )
            srv = _FakeServer(ws_dir)
            chain = AttackChain(
                chain_id="c1",
                target_node_id="tgt",
                path_node_ids=["a", "tgt"],
                project_id="p1",
            )
            ev = Evidence(source="s", location="l", summary="ok")
            rem = RemediationOption(
                layer=ControlLayer.WAF,
                title="fix",
                action_type="waf_virtual_patch",
                estimated_cost="low",
            )

            class _BadSandbox:
                def __init__(self, proof: ProofOfClosureResult) -> None:
                    self._proof = proof

                def verify_closure(self, ch: AttackChain, rem: Any) -> ProofOfClosureResult:
                    return self._proof

                def close(self) -> None:
                    return None

            cases = [
                ProofOfClosureResult(
                    chain_id="other",
                    remediation=rem,
                    closed=True,
                    control_passed=True,
                    replay_result=SandboxReplayResult(
                        chain_id="other",
                        gate_id="gate-waf",
                        probe_executed=True,
                        waf_blocked=True,
                        sink_triggered=False,
                    ),
                    evidences=(ev,),
                ),
                ProofOfClosureResult(
                    chain_id="c1",
                    remediation=rem,
                    closed=True,
                    control_passed=False,
                    replay_result=SandboxReplayResult(
                        chain_id="c1",
                        gate_id="gate-waf",
                        probe_executed=True,
                        waf_blocked=True,
                        sink_triggered=False,
                    ),
                    evidences=(ev,),
                ),
                ProofOfClosureResult(
                    chain_id="c1",
                    remediation=rem,
                    closed=True,
                    control_passed=True,
                    replay_result=SandboxReplayResult(
                        chain_id="c1",
                        gate_id="gate-waf",
                        probe_executed=False,
                        waf_blocked=False,
                        sink_triggered=True,
                    ),
                    evidences=(ev,),
                ),
            ]
            for proof in cases:
                with (
                    mock.patch(
                        "wallfacer.cli.mcp.verification_tools.WorkspacePipelineService.deduce",
                        return_value=[chain],
                    ),
                    mock.patch(
                        "wallfacer.cli.mcp.verification_tools.resolve_build_workspace_sandbox",
                        return_value=lambda *a, _p=proof, **kw: _BadSandbox(_p),
                    ),
                ):
                    with self.assertRaises(ValueError):
                        handle_close_chain(
                            srv,
                            {
                                "workspace": str(ws_dir),
                                "chain_id": "c1",
                                "apply_sandbox": True,
                                "require_control_check": False,
                            },
                        )

    def test_assert_link_rejects_non_finite_or_out_of_range_confidence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws_dir = Path(td)
            (ws_dir / "app.py").write_text("x = 1\n", encoding="utf-8")
            (ws_dir / "wallfacer.yaml").write_text(
                json.dumps({"project_id": "p1", "name": "P1", "sources": []}),
                encoding="utf-8",
            )
            store = SecurityGraph()
            store.upsert_node(SecurityNode("a", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "a", project_id="p1"))
            store.upsert_node(SecurityNode("b", NodeType.CODE_SINK, ControlLayer.CODE, "b", project_id="p1"))
            save_graph_snapshot(store, default_graph_snapshot_path(ws_dir), project_id="p1")
            srv = _FakeServer(ws_dir)
            for bad in (float("nan"), float("inf"), -0.1, 1.5):
                with self.assertRaises(ToolInputError):
                    handle_assert_link(
                        srv,
                        {
                            "workspace": str(ws_dir),
                            "source_id": "a",
                            "target_id": "b",
                            "relation": "CALLS",
                            "confidence": bad,
                            "anchor": {"layer": "code", "ref": "app.py:1-1", "quote": "x = 1"},
                        },
                    )

    def test_assert_link_does_not_swallow_malformed_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws_dir = Path(td)
            (ws_dir / "wallfacer.yaml").write_text(":::invalid: [yaml\n", encoding="utf-8")
            srv = _FakeServer(ws_dir)
            with self.assertRaises((ValueError, KeyError)):
                handle_assert_link(
                    srv,
                    {
                        "workspace": str(ws_dir),
                        "source_id": "a",
                        "target_id": "b",
                        "relation": "CALLS",
                        "anchor": {"layer": "code", "ref": "app.py:1-1", "quote": "x"},
                    },
                )

    def test_persist_stateful_state_refuses_to_overwrite_corrupt_or_mismatched_store(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws_dir = Path(td)
            ws = type("WS", (), {"root_dir": str(ws_dir), "project_id": "p1"})()
            path = stateful_findings_path(ws)
            path.parent.mkdir(parents=True, exist_ok=True)
            node = SecurityNode("obs:1", NodeType.RUNTIME_OBSERVATION, ControlLayer.CODE, "o", project_id="p1")
            lock = threading.Lock()

            path.write_text("{corrupt json", encoding="utf-8")
            with self.assertRaises(ValueError):
                persist_stateful_state(ws, lock, [node])

            path.write_text(json.dumps({"project_id": "other-proj", "findings": []}), encoding="utf-8")
            with self.assertRaises(ValueError):
                persist_stateful_state(ws, lock, [node])

    def test_step_blocked_requires_all_receipts_blocked(self) -> None:
        step = ChainStep(
            step_id="s1",
            node_id="n1",
            receipt_ids=("r1", "r2"),
        )
        blocked_partial, reason_partial = _step_blocked(
            step, blocked_receipt_ids=("r1",), blocked_node_ids=()
        )
        self.assertFalse(blocked_partial)
        self.assertEqual(reason_partial, "receipt_not_blocked")

        blocked_all, reason_all = _step_blocked(
            step, blocked_receipt_ids=("r1", "r2"), blocked_node_ids=()
        )
        self.assertTrue(blocked_all)
        self.assertEqual(reason_all, "receipt_blocked")


if __name__ == "__main__":
    unittest.main()
