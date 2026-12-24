"""Zero-token tests for N1-1b: all-layer RiskSignal projection, ranking, caps, and default switch.

These tests pin the N1-1b contract from PRD §6.1 / ARCH §4.2-§4.3:

1. signals are projected across exposure/identity/baseline/CVE/EDR/WAF/code layers;
2. signals are deduplicated by `dedupe_key`;
3. ranking is driven by reachability to a high-value target plus impact level,
   and per-layer caps are a volume safeguard on top of that ranking;
4. every signal capped out is reported in `unconsumed_signals`;
5. a workspace with no code layer still yields ranked chains;
6. the pipeline defaults to `deduce_all_signals()` while `deduce_all_sinks()` stays available.
"""

from __future__ import annotations

import json
import unittest

from wallfacer.deduction import WallbreakerDeductionEngine
from wallfacer.deduction.signals import (
    DEFAULT_SIGNAL_CAPS,
    enumerate_risk_signals,
    rank_signals,
    unconsumed_signal_summary,
)
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    ControlLayer,
    ImpactLevel,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
)
from wallfacer.service import WorkspacePipelineService
from wallfacer.workspace import LocalWorkspaceManager


def _node(node_id: str, node_type: NodeType, layer: ControlLayer, **attrs: object) -> SecurityNode:
    return SecurityNode(
        node_id=node_id,
        node_type=node_type,
        layer=layer,
        name=node_id,
        attributes=dict(attrs),
        project_id="p",
    )


def _edge(src: str, dst: str, rel: RelationType) -> SecurityEdge:
    return SecurityEdge(source_id=src, target_id=dst, relation=rel, project_id="p")


def _store_with_entry_and_crown_jewel() -> SecurityGraph:
    store = SecurityGraph()
    store.upsert_node(_node("entry", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, public_exposed=True))
    store.upsert_node(_node("ep", NodeType.CODE_ENDPOINT, ControlLayer.CODE))
    store.upsert_node(_node("sink", NodeType.CODE_SINK, ControlLayer.CODE, active=True))
    store.upsert_node(
        _node("crown", NodeType.CROWN_JEWEL, ControlLayer.CLOUD, sensitivity="critical")
    )
    store.upsert_edge(_edge("entry", "ep", RelationType.EXPOSES))
    store.upsert_edge(_edge("ep", "sink", RelationType.CALLS))
    store.upsert_edge(_edge("sink", "crown", RelationType.CAN_ACCESS))
    return store


class SignalEnumerationTests(unittest.TestCase):
    def test_signals_are_projected_across_layers(self) -> None:
        store = SecurityGraph()
        store.upsert_node(_node("entry", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, public_exposed=True))
        store.upsert_node(_node("sink", NodeType.CODE_SINK, ControlLayer.CODE, active=True))
        store.upsert_node(
            _node("iam", NodeType.IAM_ROLE, ControlLayer.CLOUD, is_admin=True)
        )
        store.upsert_node(
            _node("waf", NodeType.WAF_POLICY, ControlLayer.WAF, mode="detection_only")
        )
        store.upsert_node(_node("edr", NodeType.EDR_POLICY, ControlLayer.EDR, mode="detect_only"))
        store.upsert_node(
            _node("baseline", NodeType.BASELINE_CONTROL, ControlLayer.HOST, status="failed")
        )
        store.upsert_node(_node("cve", NodeType.VULNERABILITY, ControlLayer.CODE, severity="HIGH"))
        store.upsert_node(
            _node("auth", NodeType.CODE_ENDPOINT, ControlLayer.CODE, auth_required=False)
        )

        signals = enumerate_risk_signals(store, "p")
        layers = {s.layer for s in signals}
        kinds = {s.signal_kind for s in signals}
        self.assertIn(ControlLayer.CLOUD, layers)
        self.assertIn(ControlLayer.CODE, layers)
        self.assertIn(ControlLayer.WAF, layers)
        self.assertIn(ControlLayer.EDR, layers)
        self.assertIn(ControlLayer.HOST, layers)
        self.assertIn("exposure", kinds)
        self.assertIn("code_sink", kinds)
        self.assertIn("identity", kinds)
        self.assertIn("waf", kinds)
        self.assertIn("edr", kinds)
        self.assertIn("baseline", kinds)
        self.assertIn("vulnerability", kinds)

    def test_signals_are_deduplicated_by_dedupe_key(self) -> None:
        store = SecurityGraph()
        store.upsert_node(_node("sink", NodeType.CODE_SINK, ControlLayer.CODE, active=True))
        signals = enumerate_risk_signals(store, "p")
        dedupe_keys = [s.dedupe_key for s in signals]
        self.assertEqual(len(dedupe_keys), len(set(dedupe_keys)))

    def test_low_confidence_edges_do_not_contribute_reachability(self) -> None:
        store = _store_with_entry_and_crown_jewel()
        for edge in list(store.list_edges(project_id="p")):
            store.upsert_edge(
                SecurityEdge(
                    source_id=edge.source_id,
                    target_id=edge.target_id,
                    relation=edge.relation,
                    confidence=0.3,
                    project_id="p",
                )
            )
        signals = enumerate_risk_signals(store, "p", min_confidence=0.9)
        for signal in signals:
            self.assertEqual(signal.high_value_target_ids, ())
            self.assertEqual(signal.reachability_score, 0)

    def test_signal_to_dict_is_json_serializable(self) -> None:
        store = _store_with_entry_and_crown_jewel()
        signals = enumerate_risk_signals(store, "p")
        self.assertTrue(signals)
        json.dumps([s.to_dict() for s in signals])


class SignalRankingAndCapTests(unittest.TestCase):
    def test_reachability_to_high_value_target_drives_ranking(self) -> None:
        store = _store_with_entry_and_crown_jewel()
        store.upsert_node(_node("orphan", NodeType.CODE_SINK, ControlLayer.CODE, active=True))
        signals = enumerate_risk_signals(store, "p")
        ranked = rank_signals(signals).ranked
        reachable = [s for s in ranked if s.high_value_target_ids]
        self.assertTrue(reachable)
        self.assertGreater(reachable[0].reachability_score, 0)
        # The reachable sink outranks the orphan sink of the same kind/layer.
        self.assertEqual(ranked[0].subject_node_id, "sink")

    def test_signal_without_high_value_target_is_capped_at_medium(self) -> None:
        store = SecurityGraph()
        store.upsert_node(_node("sink", NodeType.CODE_SINK, ControlLayer.CODE, active=True))
        signals = enumerate_risk_signals(store, "p")
        self.assertTrue(signals)
        for signal in signals:
            self.assertLessEqual(signal.impact_level, ImpactLevel.MEDIUM)

    def test_per_layer_caps_bound_consumed_signals(self) -> None:
        store = SecurityGraph()
        for idx in range(5):
            store.upsert_node(
                _node(f"sink-{idx}", NodeType.CODE_SINK, ControlLayer.CODE, active=True)
            )
        signals = enumerate_risk_signals(store, "p")
        ranking = rank_signals(signals, caps={"code": 2})
        self.assertEqual(len(ranking.ranked), 2)
        self.assertEqual(len(ranking.unconsumed), 3)

    def test_unconsumed_signals_summary_reports_overflow(self) -> None:
        store = SecurityGraph()
        for idx in range(5):
            store.upsert_node(
                _node(f"sink-{idx}", NodeType.CODE_SINK, ControlLayer.CODE, active=True)
            )
        summary = unconsumed_signal_summary(store, "p", caps={"code": 2})
        self.assertEqual(summary["consumed_signals"], 2)
        self.assertEqual(summary["unconsumed_signals"], 3)
        self.assertEqual(len(summary["unconsumed_signal_ids"]), 3)
        self.assertEqual(summary["unconsumed_by_layer"]["code"], 3)

    def test_default_caps_cover_every_consumed_layer(self) -> None:
        for layer in ("code", "cloud", "identity", "baseline", "edr", "waf"):
            self.assertIn(layer, DEFAULT_SIGNAL_CAPS)
            self.assertGreater(DEFAULT_SIGNAL_CAPS[layer], 0)


class SignalFirstDefaultTests(unittest.TestCase):
    def _service_and_store(self):
        ws = LocalWorkspaceManager().load_workspace("examples/orders-benchmark")
        store = SecurityGraph()
        service = WorkspacePipelineService()
        service.sync_and_align(ws, store, persist=False)
        return ws, store, service

    def test_pipeline_defaults_to_signal_first(self) -> None:
        ws, store, service = self._service_and_store()
        chains = service.deduce(ws, store)
        chain_ids = {c.chain_id for c in chains}
        # Legacy code-sink chains stay present ...
        self.assertIn("orders-benchmark:sink-sqli-orders:1", chain_ids)
        # ... and corridor chains from high-value targets are added by default.
        self.assertGreater(len(chains), 3)
        self.assertTrue(any(":corridor:" in cid for cid in chain_ids))

    def test_sink_only_mode_stays_available(self) -> None:
        ws, store, service = self._service_and_store()
        chains = service.deduce(ws, store, detect_mode="sinks")
        chain_ids = {c.chain_id for c in chains}
        self.assertIn("orders-benchmark:sink-sqli-orders:1", chain_ids)
        self.assertFalse(any(":corridor:" in cid for cid in chain_ids))

    def test_unknown_detect_mode_raises(self) -> None:
        ws, store, service = self._service_and_store()
        with self.assertRaises(ValueError):
            service.deduce(ws, store, detect_mode="bogus")

    def test_deduce_all_sinks_engine_entry_point_is_compatible(self) -> None:
        ws, store, service = self._service_and_store()
        chains = WallbreakerDeductionEngine().deduce_all_sinks(store, project_id=ws.project_id)
        chain_ids = {c.chain_id for c in chains}
        self.assertIn("orders-benchmark:sink-sqli-orders:1", chain_ids)

    def test_workspace_without_code_layer_yields_ranked_chains(self) -> None:
        store = SecurityGraph()
        store.upsert_node(_node("entry", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, public_exposed=True))
        store.upsert_node(
            _node("iam", NodeType.IAM_ROLE, ControlLayer.CLOUD, policy_allow_wildcard=True)
        )
        store.upsert_node(
            _node("crown", NodeType.CROWN_JEWEL, ControlLayer.CLOUD, sensitivity="critical")
        )
        store.upsert_edge(_edge("entry", "iam", RelationType.EXPOSES))
        store.upsert_edge(_edge("iam", "crown", RelationType.CAN_ACCESS))

        signals = enumerate_risk_signals(store, "p")
        self.assertTrue(signals)
        ranked = rank_signals(signals)
        self.assertTrue(ranked.ranked)
        chains = WallbreakerDeductionEngine().deduce_all_signals(
            store, project_id="p", crown_jewel_ids=("crown",)
        )
        self.assertTrue(chains)

    def test_deduce_all_signals_prunes_superseded_leaf_chains_from_store(self) -> None:
        store = SecurityGraph()
        store.upsert_node(_node("entry", NodeType.NETWORK_ENTRY, ControlLayer.CLOUD, public_exposed=True))
        store.upsert_node(_node("sink-1", NodeType.CODE_SINK, ControlLayer.CODE))
        store.upsert_node(_node("vuln-1", NodeType.VULNERABILITY, ControlLayer.CODE))
        store.upsert_edge(_edge("entry", "sink-1", RelationType.EXPOSES))
        store.upsert_edge(_edge("sink-1", "vuln-1", RelationType.EXPOSES))

        chains = WallbreakerDeductionEngine().deduce_all_signals(store, project_id="p")
        stored = store.list_chains(project_id="p")
        self.assertEqual(
            sorted(c.chain_id for c in chains),
            sorted(c.chain_id for c in stored),
        )

    def test_pure_admin_iam_is_context_not_exposure_defect(self) -> None:
        from wallfacer.models import AnchorRole

        store = SecurityGraph()
        store.upsert_node(
            _node(
                "net-int",
                NodeType.NETWORK_ENTRY,
                ControlLayer.CLOUD,
                public_exposed=False,
                cidr="10.0.0.0/8",
            )
        )
        store.upsert_node(
            _node(
                "iam-admin",
                NodeType.IAM_ROLE,
                ControlLayer.IDENTITY,
                is_admin=True,
                permissions=["*"],
                mfa_required=True,
                trust_policy_restricted=True,
            )
        )
        store.upsert_node(
            _node("crown", NodeType.CROWN_JEWEL, ControlLayer.CLOUD, sensitivity="critical")
        )
        store.upsert_edge(_edge("net-int", "iam-admin", RelationType.ALLOWS_TRAFFIC))
        store.upsert_edge(_edge("iam-admin", "crown", RelationType.CAN_ACCESS))

        signals = enumerate_risk_signals(store, "p")
        iam_sigs = [s for s in signals if s.subject_node_id == "iam-admin"]
        self.assertEqual(len(iam_sigs), 1)
        self.assertEqual(iam_sigs[0].anchor_role, AnchorRole.TERMINAL_HIGH_VALUE)
        self.assertEqual(iam_sigs[0].condition, "iam_privileged_context")

        # Pure admin role on internal network with MFA+restricted trust does not trigger confluence.
        engine = WallbreakerDeductionEngine()
        corridors = engine.deduce_exposure_corridors(store, project_id="p", crown_jewel_ids=("crown",))
        self.assertEqual(len(corridors), 1)
        self.assertFalse(corridors[0].is_confluent)
        self.assertEqual(engine.deduce_from_crown_jewels(store, project_id="p", crown_jewel_ids=("crown",)), [])

        # Adding an explicit posture defect (missing MFA) marks it EXPOSURE_DEFECT and triggers confluence.
        store.upsert_node(
            _node(
                "iam-admin",
                NodeType.IAM_ROLE,
                ControlLayer.IDENTITY,
                is_admin=True,
                permissions=["*"],
                mfa_required=False,
                trust_policy_restricted=True,
            )
        )
        signals2 = enumerate_risk_signals(store, "p")
        iam_sigs2 = [s for s in signals2 if s.subject_node_id == "iam-admin"]
        self.assertEqual(iam_sigs2[0].anchor_role, AnchorRole.EXPOSURE_DEFECT)
        self.assertEqual(iam_sigs2[0].condition, "iam_missing_mfa")
        corridors2 = engine.deduce_exposure_corridors(store, project_id="p", crown_jewel_ids=("crown",))
        self.assertTrue(corridors2[0].is_confluent)


if __name__ == "__main__":
    unittest.main()
