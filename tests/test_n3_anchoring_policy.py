"""N3-4 tests: M16-B anchoring policy thresholds and layered gating rules."""

from __future__ import annotations

import tempfile
import unittest

from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    ControlLayer,
    EvidenceGrade,
    NodeType,
    SecurityNode,
    WorkspaceConfig,
)
from wallfacer.service.anchoring_policy import (
    ANCHORING_POLICY_SCHEMA_VERSION,
    DEFAULT_ANCHORING_POLICY,
    evaluate_anchoring_policy,
    resolve_anchoring_policy,
)
from wallfacer.service.gaps import analyze_workspace_gaps
from wallfacer.workspace import LocalWorkspaceManager


def _obs(node_id: str, grade: str, *, layer: str = "", project_id: str = "default") -> SecurityNode:
    attrs = {"evidence_grade": grade}
    if layer:
        attrs["anchor_layer"] = layer
    return SecurityNode(
        node_id=node_id,
        node_type=NodeType.RUNTIME_OBSERVATION,
        layer=ControlLayer.CODE,
        name=node_id,
        attributes=attrs,
        project_id=project_id,
    )


class AnchoringPolicyTests(unittest.TestCase):
    def test_defaults_are_configurable_and_clamped(self) -> None:
        default = resolve_anchoring_policy()
        self.assertEqual(default.min_anchoring_rate, DEFAULT_ANCHORING_POLICY["min_anchoring_rate"])
        custom = resolve_anchoring_policy({"min_anchoring_rate": 0.9, "layers": ["code"]})
        self.assertEqual(custom.min_anchoring_rate, 0.9)
        self.assertEqual(custom.layers, ("code",))
        clamped = resolve_anchoring_policy({"min_anchoring_rate": 5})
        self.assertEqual(clamped.min_anchoring_rate, 1.0)
        junk = resolve_anchoring_policy({"min_anchoring_rate": "not-a-number"})
        self.assertEqual(junk.min_anchoring_rate, 0.5)

    def test_policy_passes_when_no_observations(self) -> None:
        report = evaluate_anchoring_policy([])
        self.assertEqual(report["schema_version"], ANCHORING_POLICY_SCHEMA_VERSION)
        self.assertTrue(report["policy_ok"])
        self.assertIsNone(report["white_box_anchoring_rate"])
        self.assertEqual(report["violations"], [])

    def test_rate_below_threshold_raises_violation(self) -> None:
        nodes = [
            _obs("o1", EvidenceGrade.OBSERVED.value),
            _obs("o2", EvidenceGrade.OBSERVED.value),
            _obs("o3", EvidenceGrade.CODE_ANCHORED.value, layer="code"),
        ]
        report = evaluate_anchoring_policy(nodes)
        self.assertFalse(report["policy_ok"])
        self.assertEqual(report["violations"][0]["rule"], "min_anchoring_rate")
        self.assertAlmostEqual(report["white_box_anchoring_rate"], 0.3333, places=3)

    def test_require_layered_anchor_flags_receipt_only_observations(self) -> None:
        nodes = [
            _obs("o1", EvidenceGrade.CODE_ANCHORED.value, layer="code"),
            _obs("o2", EvidenceGrade.OBSERVED.value),
        ]
        policy = resolve_anchoring_policy({"min_anchoring_rate": 0.0, "require_layered_anchor": True})
        report = evaluate_anchoring_policy(nodes, policy=policy)
        self.assertFalse(report["policy_ok"])
        self.assertEqual(report["violations"][0]["rule"], "require_layered_anchor")
        self.assertIn("o2", report["receipt_only_observation_ids"])

    def test_refuted_observations_do_not_count_toward_rate(self) -> None:
        nodes = [
            _obs("o1", EvidenceGrade.CODE_ANCHORED.value, layer="code"),
            _obs("o2", EvidenceGrade.REFUTED.value),
        ]
        report = evaluate_anchoring_policy(nodes)
        self.assertTrue(report["policy_ok"])
        self.assertEqual(report["white_box_anchoring_rate"], 1.0)
        self.assertEqual(report["observations_by_grade"]["refuted"], 1)

    def test_gaps_reports_anchoring_policy_gap_when_violated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = SecurityGraph()
            store.upsert_node(_obs("o1", EvidenceGrade.OBSERVED.value, project_id="p1"))
            store.upsert_node(_obs("o2", EvidenceGrade.OBSERVED.value, project_id="p1"))
            store.upsert_node(
                _obs("o3", EvidenceGrade.CODE_ANCHORED.value, layer="code", project_id="p1")
            )
            ws = WorkspaceConfig(
                project_id="p1",
                name="p1",
                root_dir=tmp,
            )
            report = analyze_workspace_gaps(LocalWorkspaceManager(), store, ws)
            self.assertIn("anchoring_policy", report)
            self.assertFalse(report["anchoring_policy"]["policy_ok"])
            categories = {g["category"] for g in report["gaps"]}
            self.assertIn("anchoring_policy", categories)

    def test_workspace_option_overrides_threshold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = SecurityGraph()
            store.upsert_node(_obs("o1", EvidenceGrade.OBSERVED.value, project_id="p1"))
            store.upsert_node(
                _obs("o2", EvidenceGrade.CODE_ANCHORED.value, layer="code", project_id="p1")
            )
            ws = WorkspaceConfig(project_id="p1", name="p1", root_dir=tmp)
            ws.verification.options["anchoring_policy"] = {"min_anchoring_rate": 0.2}
            report = analyze_workspace_gaps(LocalWorkspaceManager(), store, ws)
            self.assertTrue(report["anchoring_policy"]["policy_ok"])
            self.assertEqual(report["anchoring_policy"]["policy"]["min_anchoring_rate"], 0.2)

    def test_layered_anchors_are_mechanically_verified_by_policy(self) -> None:
        valid_node = _obs("o-valid", EvidenceGrade.CODE_ANCHORED.value)
        valid_node.attributes["layered_anchors"] = [
            {
                "layer": "runtime",
                "window_start": "2026-01-01T00:00:00Z",
                "window_end": "2026-01-01T00:05:00Z",
                "ref": "edr-window:1",
            }
        ]
        res_ok = evaluate_anchoring_policy([valid_node])
        self.assertTrue(res_ok["policy_ok"])
        self.assertEqual(res_ok["verified_layered_anchors"], 1)
        self.assertEqual(res_ok["anchors_by_layer"].get("runtime"), 1)

        bad_node = _obs("o-bad", EvidenceGrade.CODE_ANCHORED.value)
        bad_node.attributes["layered_anchors"] = [
            {
                "layer": "runtime",
                "window_start": "2026-01-01T00:10:00Z",
                "window_end": "2026-01-01T00:05:00Z",
                "ref": "edr-window:bad",
            }
        ]
        res_bad = evaluate_anchoring_policy([bad_node])
        self.assertFalse(res_bad["policy_ok"])
        self.assertTrue(any(v["rule"] == "layered_anchor_invalid" for v in res_bad["violations"]))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
