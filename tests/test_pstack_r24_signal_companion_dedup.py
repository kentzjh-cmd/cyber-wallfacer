"""Regression tests for pstack Round 24: companion vuln:sink dedup & CALLS confidence warning."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from wallfacer.agentcore import RegexRedactor
from wallfacer.agentcore.code_write_tools import RecordCodeFindingTool
from wallfacer.deduction.signals import enumerate_risk_signals
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    ControlLayer,
    EdgeOrigin,
    NodeType,
    RelationType,
    ReviewStatus,
    SecurityEdge,
    SecurityNode,
)


class TestSignalCompanionVulnDedup(unittest.TestCase):
    def test_active_code_sink_companion_vuln_emits_only_code_sink_signal(self) -> None:
        store = SecurityGraph()
        store.upsert_node(
            SecurityNode(
                node_id="sink:abc:idor",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="editComment",
                project_id="p",
                attributes={"file": "comments.js", "line": 10},
            )
        )
        store.upsert_node(
            SecurityNode(
                node_id="vuln:sink:abc:idor",
                node_type=NodeType.VULNERABILITY,
                layer=ControlLayer.CODE,
                name="IDOR",
                project_id="p",
            )
        )
        store.upsert_edge(
            SecurityEdge(
                source_id="sink:abc:idor",
                target_id="vuln:sink:abc:idor",
                relation=RelationType.HAS_VULNERABILITY,
                origin=EdgeOrigin.LLM_INFERRED,
                confidence=0.8,
                project_id="p",
            )
        )

        signals = enumerate_risk_signals(store, "p")
        self.assertEqual([s.subject_node_id for s in signals], ["sink:abc:idor"])
        self.assertEqual(signals[0].signal_kind, "code_sink")

    def test_refuted_code_sink_companion_vuln_emits_zero_signals(self) -> None:
        store = SecurityGraph()
        store.upsert_node(
            SecurityNode(
                node_id="sink:ref:1",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="fp",
                project_id="p",
                review_status=ReviewStatus.REFUTED,
            )
        )
        store.upsert_node(
            SecurityNode(
                node_id="vuln:sink:ref:1",
                node_type=NodeType.VULNERABILITY,
                layer=ControlLayer.CODE,
                name="IDOR",
                project_id="p",
                review_status=ReviewStatus.CONFIRMED,
            )
        )
        store.upsert_edge(
            SecurityEdge(
                source_id="sink:ref:1",
                target_id="vuln:sink:ref:1",
                relation=RelationType.HAS_VULNERABILITY,
                origin=EdgeOrigin.LLM_INFERRED,
                confidence=0.8,
                project_id="p",
            )
        )

        self.assertEqual(enumerate_risk_signals(store, "p"), [])

    def test_container_cve_and_standalone_vuln_still_emit_signals(self) -> None:
        store = SecurityGraph()
        store.upsert_node(
            SecurityNode(
                node_id="ctr:app:1.0",
                node_type=NodeType.CONTAINER,
                layer=ControlLayer.HOST,
                name="app:1.0",
                project_id="p",
            )
        )
        store.upsert_node(
            SecurityNode(
                node_id="cve:CVE-2024-0001",
                node_type=NodeType.VULNERABILITY,
                layer=ControlLayer.HOST,
                name="CVE-2024-0001",
                project_id="p",
                attributes={"severity": "HIGH"},
            )
        )
        store.upsert_edge(
            SecurityEdge(
                source_id="ctr:app:1.0",
                target_id="cve:CVE-2024-0001",
                relation=RelationType.HAS_VULNERABILITY,
                origin=EdgeOrigin.DETERMINISTIC,
                confidence=1.0,
                project_id="p",
            )
        )
        store.upsert_node(
            SecurityNode(
                node_id="vuln:standalone",
                node_type=NodeType.VULNERABILITY,
                layer=ControlLayer.CODE,
                name="standalone",
                project_id="p",
                attributes={"severity": "CRITICAL"},
            )
        )

        ids = {s.subject_node_id for s in enumerate_risk_signals(store, "p")}
        self.assertEqual(ids, {"cve:CVE-2024-0001", "vuln:standalone"})


class TestRecordCodeFindingConfidenceWarning(unittest.TestCase):
    def test_warns_when_linked_calls_confidence_below_default_threshold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            app = ws / "app.py"
            app.write_text("def handle(req):\n    os.system(req.cmd)\n", encoding="utf-8")
            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    node_id="ep:post:/run",
                    node_type=NodeType.CODE_ENDPOINT,
                    layer=ControlLayer.CODE,
                    name="POST /run",
                    project_id="p",
                    attributes={"file": "app.py", "line": 1},
                )
            )
            tool = RecordCodeFindingTool(
                store=store,
                project_id="p",
                workspace_root=ws,
                redactor=RegexRedactor(),
                allowed_roots=(ws,),
            )

            low = tool.execute(
                {
                    "file_path": "app.py",
                    "start_line": 2,
                    "end_line": 2,
                    "vuln_type": "cmd_injection",
                    "sink_name": "os.system",
                    "summary": "command injection",
                    "endpoint_node_id": "ep:post:/run",
                    "confidence": 0.72,
                    "evidence_refs": ["app.py:2-2"],
                }
            )
            self.assertIn("warning", low)
            self.assertIn("0.75", low["warning"])
            self.assertAlmostEqual(low["confidence"], 0.72, places=2)

            high = tool.execute(
                {
                    "file_path": "app.py",
                    "start_line": 2,
                    "end_line": 2,
                    "vuln_type": "cmd_injection",
                    "sink_name": "os.system",
                    "summary": "command injection confirmed",
                    "endpoint_node_id": "ep:post:/run",
                    "confidence": 0.85,
                    "evidence_refs": ["app.py:2-2"],
                }
            )
            self.assertNotIn("warning", high)


if __name__ == "__main__":
    unittest.main()
