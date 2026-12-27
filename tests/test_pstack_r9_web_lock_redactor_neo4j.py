"""Regression tests for Round 9 pstack fixes: web lock + LiteralSecretRedactor, Neo4j/custom store review revalidation."""

from __future__ import annotations

import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any

from wallfacer.models import (
    ControlLayer,
    NodeType,
    ReviewStatus,
    SecurityNode,
)
from wallfacer.service.review_queue import invalidate_stale_reviews
from wallfacer.web import WEB_API_ROUTES
from wallfacer.web.server import WorkbenchState


class _MinimalStoreNoSetters:
    def __init__(self, nodes: list[SecurityNode]) -> None:
        self._nodes = nodes

    def list_nodes(self, project_id: str = "default") -> list[SecurityNode]:
        return list(self._nodes)

    def list_edges(self, project_id: str = "default") -> list[Any]:
        return []


class _CustomStoreWithSetters:
    def __init__(self, nodes: list[SecurityNode]) -> None:
        self._nodes = {n.node_id: n for n in nodes}
        self.reverted: list[tuple[str, ReviewStatus]] = []

    def list_nodes(self, project_id: str = "default") -> list[SecurityNode]:
        return list(self._nodes.values())

    def list_edges(self, project_id: str = "default") -> list[Any]:
        return []

    def set_node_review_status(
        self,
        node_id: str,
        review_status: ReviewStatus,
        *,
        project_id: str = "default",
        extra_attributes: dict[str, Any] | None = None,
    ) -> SecurityNode | None:
        self.reverted.append((node_id, review_status))
        return self._nodes.get(node_id)


class PstackRound9Tests(unittest.TestCase):
    def test_invalidate_stale_reviews_flags_skipped_and_uses_store_setters(self) -> None:
        stale_node = SecurityNode(
            node_id="ep:1",
            node_type=NodeType.CODE_ENDPOINT,
            layer=ControlLayer.CODE,
            name="ep",
            review_status=ReviewStatus.REFUTED,
            layered_anchors=({"kind": "code_quote", "ref": "missing.py:1-1", "quote": "x"},),
        )
        with tempfile.TemporaryDirectory() as td:
            skipped = invalidate_stale_reviews(
                _MinimalStoreNoSetters([stale_node]), Path(td), project_id="p"  # type: ignore[arg-type]
            )
            self.assertTrue(skipped.get("revalidation_skipped"))
            self.assertEqual(skipped["reverted_node_count"], 0)

            custom = _CustomStoreWithSetters([stale_node])
            res = invalidate_stale_reviews(custom, Path(td), project_id="p")  # type: ignore[arg-type]
            self.assertNotIn("revalidation_skipped", res)
            self.assertEqual(res["reverted_node_count"], 1)
            self.assertEqual(custom.reverted, [("ep:1", ReviewStatus.UNREVIEWED)])

    def test_workbench_state_redacts_env_local_and_sandbox_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ws_dir = Path(td)
            (ws_dir / "wallfacer.yaml").write_text(
                '{"project_id": "redact-ws", "name": "Redact WS", "sources": []}\n',
                encoding="utf-8",
            )
            (ws_dir / ".env.local").write_text("WALLFACER_TARGET_TOKEN=env_secret_987654321\n", encoding="utf-8")
            state = WorkbenchState()
            ws = state.register_workspace_dir(str(ws_dir))
            redacted = state.redact_payload(
                {"summary": "leaked env_secret_987654321 here"},
                project_id=ws.project_id,
            )
            self.assertNotIn("env_secret_987654321", redacted["summary"])

    def test_workbench_per_project_lock_serializes_without_blocking_reads(self) -> None:
        state = WorkbenchState()
        lock_a = state._get_project_lock("proj-a")
        lock_b = state._get_project_lock("proj-b")
        self.assertIs(lock_a, state._get_project_lock("proj-a"))
        self.assertIsNot(lock_a, lock_b)

        acquired = threading.Event()
        released = threading.Event()

        def _hold() -> None:
            with lock_a:
                acquired.set()
                released.wait(timeout=2.0)

        t = threading.Thread(target=_hold)
        t.start()
        self.assertTrue(acquired.wait(timeout=1.0))
        start = time.monotonic()
        self.assertEqual(state.list_workspaces(), [])
        self.assertLess(time.monotonic() - start, 0.5)
        released.set()
        t.join(timeout=2.0)

    def test_web_api_routes_includes_live_endpoints(self) -> None:
        pairs = {(m, p) for m, p, _ in WEB_API_ROUTES}
        self.assertIn(("GET", "/api/connectors/catalog"), pairs)
        self.assertIn(("GET", "/api/workspaces/{project_id}/choke-points"), pairs)
        self.assertIn(("POST", "/api/workspaces/{project_id}/bindings"), pairs)
        self.assertIn(("POST", "/api/workspaces/{project_id}/align"), pairs)


if __name__ == "__main__":
    unittest.main()
