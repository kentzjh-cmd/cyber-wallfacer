"""N4-0 tests: per-layer context freshness, cross-layer time-drift gap, per-layer pruning invalidation.

Pins the N4-0 contract from PRD §6.10 / ARCH §3.4, §5.7, §9.2 L13:

1. every layer carries collection-time metadata (per-source snapshot timestamp
   and collection mode, offline snapshot vs. live read-only pull);
2. when the spread between layer timestamps exceeds the configured threshold,
   the run reports a **cross-layer time-drift gap** and ``effective`` gate
   claims on the skewed layers degrade to ``configured`` (they can no longer
   prune, mitigate or close);
3. pruning invalidation is keyed on per-layer collection timestamps, so
   re-collecting one layer invalidates only the conclusions that depend on it.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from wallfacer.agentcore.layer_freshness import (
    DEFAULT_MAX_TIME_DRIFT_SECONDS,
    LAYER_FRESHNESS_SCHEMA_VERSION,
    LayerSnapshot,
    collect_layer_snapshots,
    degrade_gates_on_skewed_layers,
    evaluate_layer_freshness,
    invalidate_pruning_for_layers,
    parse_timestamp,
    resolve_freshness_policy,
    stale_layers_for_path,
)
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    ControlGate,
    ControlLayer,
    EpistemicState,
    GateVerdict,
    NodeType,
    SecurityNode,
    WorkspaceConfig,
)
from wallfacer.service.gaps import analyze_workspace_gaps
from wallfacer.workspace import LocalWorkspaceManager
from wallfacer.workspace.runs import invalidate_stale_pruning_decisions

_T0 = "2026-01-01T00:00:00+00:00"
_T1 = "2026-01-01T00:10:00+00:00"  # 600s later, below the 3600s default
_T2 = "2026-01-01T03:00:00+00:00"  # 10800s later, above the default


def _node(node_id: str, layer: ControlLayer, collected_at: str, **attrs: object) -> SecurityNode:
    return SecurityNode(
        node_id=node_id,
        node_type=NodeType.NETWORK_ENTRY,
        layer=layer,
        name=node_id,
        attributes={"collected_at": collected_at, "collection_mode": "offline_snapshot", **attrs},
        project_id="p1",
    )


class LayerFreshnessModuleTests(unittest.TestCase):
    def test_timestamp_parsing_accepts_z_and_offset(self) -> None:
        self.assertIsNotNone(parse_timestamp("2026-01-01T00:00:00Z"))
        self.assertIsNotNone(parse_timestamp("2026-01-01T00:00:00+00:00"))
        self.assertIsNone(parse_timestamp(""))
        self.assertIsNone(parse_timestamp("not-a-timestamp"))

    def test_default_threshold_is_configurable(self) -> None:
        default = resolve_freshness_policy()
        self.assertEqual(default["max_time_drift_seconds"], DEFAULT_MAX_TIME_DRIFT_SECONDS)
        custom = resolve_freshness_policy({"max_time_drift_seconds": 120})
        self.assertEqual(custom["max_time_drift_seconds"], 120.0)
        junk = resolve_freshness_policy({"max_time_drift_seconds": "nope"})
        self.assertEqual(junk["max_time_drift_seconds"], DEFAULT_MAX_TIME_DRIFT_SECONDS)
        negative = resolve_freshness_policy({"max_time_drift_seconds": -5})
        self.assertEqual(negative["max_time_drift_seconds"], DEFAULT_MAX_TIME_DRIFT_SECONDS)

    def test_collect_layer_snapshots_groups_by_layer_and_source(self) -> None:
        nodes = [
            _node("n1", ControlLayer.CODE, _T0, source_id="src-code"),
            _node("n2", ControlLayer.CODE, _T1, source_id="src-code"),
            _node("n3", ControlLayer.CLOUD, _T0, source_id="src-cloud"),
        ]
        snaps = collect_layer_snapshots(nodes)
        by_layer = {s.layer: s for s in snaps}
        self.assertEqual(set(by_layer), {"code", "cloud"})
        # The most recent timestamp for the source wins.
        self.assertEqual(by_layer["code"].collected_at, _T1)
        self.assertEqual(by_layer["code"].node_count, 2)
        self.assertEqual(by_layer["code"].mode, "offline_snapshot")

    def test_nodes_without_collected_at_are_ignored(self) -> None:
        legacy = SecurityNode(
            node_id="legacy",
            node_type=NodeType.NETWORK_ENTRY,
            layer=ControlLayer.CLOUD,
            name="legacy",
            attributes={},
            project_id="p1",
        )
        self.assertEqual(collect_layer_snapshots([legacy]), [])

    def test_freshness_report_is_ok_when_within_threshold(self) -> None:
        report = evaluate_layer_freshness(
            [
                LayerSnapshot("code", _T0),
                LayerSnapshot("cloud", _T1),
            ]
        )
        self.assertEqual(report["schema_version"], LAYER_FRESHNESS_SCHEMA_VERSION)
        self.assertTrue(report["policy_ok"])
        self.assertEqual(report["measured_time_drift_seconds"], 600.0)
        self.assertEqual(report["skewed_layers"], [])

    def test_freshness_report_flags_time_drift_beyond_threshold(self) -> None:
        report = evaluate_layer_freshness(
            [
                LayerSnapshot("code", _T0),
                LayerSnapshot("cloud", _T2),
            ]
        )
        self.assertFalse(report["policy_ok"])
        self.assertEqual(report["measured_time_drift_seconds"], 10800.0)
        self.assertEqual(report["oldest_layer"], "code")
        self.assertEqual(report["newest_layer"], "cloud")
        self.assertTrue(report["skewed_layers"])

    def test_single_layer_never_drifts(self) -> None:
        report = evaluate_layer_freshness([LayerSnapshot("code", _T0)])
        self.assertTrue(report["policy_ok"])
        self.assertEqual(report["measured_time_drift_seconds"], 0.0)

    def test_stale_layers_for_path_returns_empty_within_threshold(self) -> None:
        self.assertEqual(
            stale_layers_for_path({"code": _T0, "cloud": _T1}),
            [],
        )
        # A tightened threshold makes the same 600s spread a drift.
        self.assertEqual(
            stale_layers_for_path({"code": _T0, "cloud": _T1}, threshold_seconds=60),
            ["cloud", "code"],
        )

    def test_stale_layers_for_path_flags_skewed_layers(self) -> None:
        skewed = stale_layers_for_path({"code": _T0, "cloud": _T2})
        self.assertEqual(skewed, ["cloud", "code"])

    def test_degrade_gates_on_skewed_layers_downgrades_effective_claims(self) -> None:
        gate = ControlGate(
            gate_id="gate-waf",
            layer=ControlLayer.WAF,
            description="waf gate",
            verdict=GateVerdict.BLOCKED,
            epistemic_state=EpistemicState.EFFECTIVE,
        )
        degraded = degrade_gates_on_skewed_layers(
            [gate],
            layer_timestamps={"waf": _T0, "cloud": _T2},
        )
        self.assertEqual(degraded, ["gate-waf"])
        self.assertEqual(gate.epistemic_state, EpistemicState.CONFIGURED)

    def test_degrade_gates_leaves_non_skewed_layers_alone(self) -> None:
        gate = ControlGate(
            gate_id="gate-waf",
            layer=ControlLayer.WAF,
            description="waf gate",
            verdict=GateVerdict.BLOCKED,
            epistemic_state=EpistemicState.EFFECTIVE,
        )
        degraded = degrade_gates_on_skewed_layers(
            [gate],
            layer_timestamps={"waf": _T0, "cloud": _T1},
        )
        self.assertEqual(degraded, [])
        self.assertEqual(gate.epistemic_state, EpistemicState.EFFECTIVE)

    def test_verified_gates_are_not_degraded(self) -> None:
        from wallfacer.models import VerificationLevel

        gate = ControlGate(
            gate_id="gate-verified",
            layer=ControlLayer.WAF,
            description="verified gate",
            verdict=GateVerdict.BLOCKED,
            verification_level=VerificationLevel.SANDBOX_CONFIRMED,
        )
        degraded = degrade_gates_on_skewed_layers(
            [gate],
            layer_timestamps={"waf": _T0, "cloud": _T2},
        )
        self.assertEqual(degraded, [])


class LayerPruningInvalidationTests(unittest.TestCase):
    def _chains_payload(self, layers: tuple[str, ...]) -> list[dict[str, object]]:
        return [
            {
                "chain_id": "chain-a",
                "pruning_decision": {
                    "gate_id": "gate-p1-lateral",
                    "epistemic_state": "effective",
                    "scope": "prod",
                    "layers": list(layers),
                },
            }
        ]

    def test_per_layer_timestamps_drift_invalidates_dependent_decision(self) -> None:
        invalid = invalidate_pruning_for_layers(
            self._chains_payload(("cloud",)),
            layer_timestamps={"code": _T0, "cloud": _T2},
        )
        self.assertEqual(invalid, ["chain-a"])

    def test_per_layer_timestamps_within_threshold_keep_decision(self) -> None:
        invalid = invalidate_pruning_for_layers(
            self._chains_payload(("cloud",)),
            layer_timestamps={"code": _T0, "cloud": _T1},
        )
        self.assertEqual(invalid, [])

    def test_recollecting_one_layer_invalidates_only_dependent_decisions(self) -> None:
        # Both decisions were taken at the same synchronized snapshot; cloud was
        # then re-collected 3 hours later.  Only the cloud-dependent decision
        # is invalidated — the code-dependent one is untouched (PRD §6.10).
        payload = [
            {
                "chain_id": "chain-cloud",
                "pruning_decision": {
                    "layers": ["cloud"],
                    "layer_timestamps": {"cloud": _T0},
                },
            },
            {
                "chain_id": "chain-code",
                "pruning_decision": {
                    "layers": ["code"],
                    "layer_timestamps": {"code": _T0},
                },
            },
        ]
        invalid = invalidate_pruning_for_layers(
            payload, layer_timestamps={"code": _T0, "cloud": _T2}
        )
        self.assertEqual(invalid, ["chain-cloud"])

    def test_decision_without_layer_attribution_is_invalidated_when_drifted(self) -> None:
        payload = [{"chain_id": "chain-x", "pruning_decision": {"gate_id": "g"}}]
        invalid = invalidate_pruning_for_layers(
            payload, layer_timestamps={"code": _T0, "cloud": _T2}
        )
        self.assertEqual(invalid, ["chain-x"])

    def test_runs_invalidate_helper_accepts_layer_timestamps(self) -> None:
        payload = [
            {
                "chain_id": "chain-a",
                "pruning_decision": {
                    "alignment_fingerprint": "1:2:3",
                    "snapshot_fingerprint": "1:2",
                    "layers": ["cloud"],
                },
            }
        ]
        invalid = invalidate_stale_pruning_decisions(
            payload,
            alignment_fingerprint="1:2:3",
            snapshot_fingerprint="1:2",
            layer_timestamps={"code": _T0, "cloud": _T2},
        )
        self.assertEqual(invalid, ["chain-a"])

    def test_runs_invalidate_helper_is_unchanged_without_layer_timestamps(self) -> None:
        payload = [
            {
                "chain_id": "chain-a",
                "pruning_decision": {
                    "alignment_fingerprint": "1:2:3",
                    "snapshot_fingerprint": "1:2",
                    "layers": ["cloud"],
                },
            }
        ]
        self.assertEqual(
            invalidate_stale_pruning_decisions(
                payload,
                alignment_fingerprint="1:2:3",
                snapshot_fingerprint="1:2",
            ),
            [],
        )


class LayerFreshnessGapTests(unittest.TestCase):
    def test_gaps_report_layer_freshness_payload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = SecurityGraph()
            store.upsert_node(_node("n1", ControlLayer.CODE, _T0, source_id="src-code"))
            store.upsert_node(_node("n2", ControlLayer.CLOUD, _T1, source_id="src-cloud"))
            ws = WorkspaceConfig(project_id="p1", name="p1", root_dir=tmp)
            report = analyze_workspace_gaps(LocalWorkspaceManager(), store, ws)
            self.assertIn("layer_freshness", report)
            self.assertTrue(report["layer_freshness"]["policy_ok"])
            categories = {g["category"] for g in report["gaps"]}
            self.assertNotIn("cross_layer_time_drift", categories)

    def test_time_drift_gap_emitted_beyond_threshold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = SecurityGraph()
            store.upsert_node(_node("n1", ControlLayer.CODE, _T0, source_id="src-code"))
            store.upsert_node(_node("n2", ControlLayer.CLOUD, _T2, source_id="src-cloud"))
            ws = WorkspaceConfig(project_id="p1", name="p1", root_dir=tmp)
            report = analyze_workspace_gaps(LocalWorkspaceManager(), store, ws)
            self.assertFalse(report["layer_freshness"]["policy_ok"])
            drift_gaps = [
                g for g in report["gaps"] if g["category"] == "cross_layer_time_drift"
            ]
            self.assertEqual(len(drift_gaps), 1)
            self.assertEqual(drift_gaps[0]["gap_id"], "gap-cross-layer-time-drift")
            self.assertIn("skewed_layers", drift_gaps[0]["details"])

    def test_workspace_option_overrides_threshold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = SecurityGraph()
            store.upsert_node(_node("n1", ControlLayer.CODE, _T0, source_id="src-code"))
            store.upsert_node(_node("n2", ControlLayer.CLOUD, _T1, source_id="src-cloud"))
            ws = WorkspaceConfig(project_id="p1", name="p1", root_dir=tmp)
            ws.verification.options["freshness"] = {"max_time_drift_seconds": 60}
            report = analyze_workspace_gaps(LocalWorkspaceManager(), store, ws)
            self.assertFalse(report["layer_freshness"]["policy_ok"])
            categories = {g["category"] for g in report["gaps"]}
            self.assertIn("cross_layer_time_drift", categories)


class LayerFreshnessSyncStampingTests(unittest.TestCase):
    """``sync_sources()`` stamps per-source ``collected_at`` and ``collection_mode`` (PRD §6.10)."""

    def _build_workspace(self, root: Path) -> WorkspaceConfig:
        manager = LocalWorkspaceManager()
        ws = manager.init_workspace(str(root), "freshness-lab", "freshness-lab")
        (root / "sources" / "waf").mkdir(parents=True, exist_ok=True)
        (root / "sources" / "waf" / "main.conf").write_text(
            "SecRuleEngine DetectionOnly\n", encoding="utf-8"
        )
        (root / "sources" / "cloud").mkdir(parents=True, exist_ok=True)
        (root / "sources" / "cloud" / "netpol.yaml").write_text(
            "apiVersion: networking.k8s.io/v1\n"
            "kind: NetworkPolicy\n"
            "metadata:\n"
            "  name: orders-deny-egress\n"
            "  namespace: prod\n"
            "spec:\n"
            "  podSelector: {}\n"
            "  policyTypes: [Egress]\n"
            "  egress: []\n",
            encoding="utf-8",
        )
        from wallfacer.models import ConnectorMode, ControlLayer, DataSourceConfig

        ws.sources = [
            DataSourceConfig(
                source_id="src-waf",
                layer=ControlLayer.WAF,
                provider="coraza",
                mode=ConnectorMode.OFFLINE_SNAPSHOT,
                location=str(root / "sources" / "waf"),
                options={"policy_id": "waf-main", "service": "orders", "collected_at": _T0},
            ),
            DataSourceConfig(
                source_id="src-cloud",
                layer=ControlLayer.CLOUD,
                provider="iac",
                mode=ConnectorMode.OFFLINE_SNAPSHOT,
                location=str(root / "sources" / "cloud"),
                options={"collected_at": _T2},
            ),
        ]
        manager._save_manifest(ws)
        return manager.load_workspace(str(root))

    def test_sync_stamps_collected_at_and_collection_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = self._build_workspace(Path(tmp))
            manager = LocalWorkspaceManager()
            store = SecurityGraph()
            manager.sync_sources(ws, store=store, persist=False)
            nodes = store.list_nodes(project_id=ws.project_id)
            self.assertTrue(nodes)
            for node in nodes:
                self.assertIn("collected_at", node.attributes)
                self.assertEqual(node.attributes["collection_mode"], "offline_snapshot")
            waf_nodes = [n for n in nodes if n.attributes.get("source_id") == "src-waf"]
            cloud_nodes = [n for n in nodes if n.attributes.get("source_id") == "src-cloud"]
            self.assertTrue(waf_nodes and cloud_nodes)
            self.assertEqual(waf_nodes[0].attributes["collected_at"], _T0)
            self.assertEqual(cloud_nodes[0].attributes["collected_at"], _T2)

    def test_sync_with_skewed_sources_reports_time_drift_gap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = self._build_workspace(Path(tmp))
            manager = LocalWorkspaceManager()
            store = SecurityGraph()
            manager.sync_sources(ws, store=store, persist=False)
            report = analyze_workspace_gaps(manager, store, ws)
            self.assertFalse(report["layer_freshness"]["policy_ok"])
            self.assertEqual(report["layer_freshness"]["oldest_layer"], "waf")
            self.assertEqual(report["layer_freshness"]["newest_layer"], "cloud")
            categories = {g["category"] for g in report["gaps"]}
            self.assertIn("cross_layer_time_drift", categories)

    def test_deduction_degrades_effective_gate_on_skewed_layer_and_stops_pruning(self) -> None:
        from wallfacer.deduction import WallbreakerDeductionEngine
        from wallfacer.models import ChainStatus, GateVerdict, RelationType, SecurityEdge

        # Build a low-impact command-injection sink protected by an online EDR in block mode.
        def _make_store(edr_ts: str, code_ts: str) -> SecurityGraph:
            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    node_id="net-pub",
                    node_type=NodeType.NETWORK_ENTRY,
                    layer=ControlLayer.CLOUD,
                    name="net-pub",
                    attributes={"public_exposed": True, "collected_at": code_ts},
                    project_id="p",
                )
            )
            store.upsert_node(
                SecurityNode(
                    node_id="ep-diag",
                    node_type=NodeType.CODE_ENDPOINT,
                    layer=ControlLayer.CODE,
                    name="GET /diag",
                    attributes={"collected_at": code_ts},
                    project_id="p",
                )
            )
            store.upsert_node(
                SecurityNode(
                    node_id="sink-cmd",
                    node_type=NodeType.CODE_SINK,
                    layer=ControlLayer.CODE,
                    name="os.system",
                    attributes={"vuln_type": "cmdi", "active": True, "collected_at": code_ts},
                    project_id="p",
                )
            )
            store.upsert_node(
                SecurityNode(
                    node_id="ctr-app",
                    node_type=NodeType.CONTAINER,
                    layer=ControlLayer.HOST,
                    name="ctr-app",
                    attributes={"collected_at": code_ts},
                    project_id="p",
                )
            )
            store.upsert_node(
                SecurityNode(
                    node_id="edr-agent",
                    node_type=NodeType.EDR_AGENT,
                    layer=ControlLayer.EDR,
                    name="edr-agent",
                    attributes={"agent_status": "online", "collected_at": edr_ts},
                    project_id="p",
                )
            )
            store.upsert_node(
                SecurityNode(
                    node_id="edr-policy",
                    node_type=NodeType.EDR_POLICY,
                    layer=ControlLayer.EDR,
                    name="edr-policy",
                    attributes={
                        "policy_mode": "block",
                        "covered_tactics": ["execution", "lateral_movement", "privilege_escalation"],
                        "collected_at": edr_ts,
                    },
                    project_id="p",
                )
            )
            store.upsert_edge(SecurityEdge("net-pub", "ep-diag", RelationType.EXPOSES, project_id="p"))
            store.upsert_edge(SecurityEdge("ep-diag", "sink-cmd", RelationType.CALLS, project_id="p"))
            store.upsert_edge(SecurityEdge("sink-cmd", "ctr-app", RelationType.DEPLOYED_ON, project_id="p"))
            store.upsert_edge(SecurityEdge("ctr-app", "edr-agent", RelationType.MONITORED_BY, project_id="p"))
            store.upsert_edge(SecurityEdge("edr-agent", "edr-policy", RelationType.DETECTED_BY, project_id="p"))
            return store

        engine = WallbreakerDeductionEngine()

        # 1. Fresh layers (same timestamp): EDR gate stays effective and P1 early-prunes.
        fresh_chains = engine.deduce_chains(_make_store(_T0, _T0), "sink-cmd", project_id="p")
        self.assertEqual(len(fresh_chains), 1)
        self.assertTrue(fresh_chains[0].chain_id.endswith(":pruned-p1"))
        self.assertEqual(fresh_chains[0].status, ChainStatus.MITIGATED)
        self.assertTrue(fresh_chains[0].is_blocked)

        # 2. Skewed EDR layer (_T0 vs _T2 = 2h > 1h threshold): EDR gate degrades to
        # configured, does NOT early-prune, and chain is NOT marked MITIGATED.
        skewed_chains = engine.deduce_chains(_make_store(_T0, _T2), "sink-cmd", project_id="p")
        self.assertEqual(len(skewed_chains), 1)
        self.assertFalse(skewed_chains[0].chain_id.endswith(":pruned-p1"))
        self.assertNotEqual(skewed_chains[0].status, ChainStatus.MITIGATED)
        self.assertFalse(skewed_chains[0].is_blocked)
        edr_gates = [g for g in skewed_chains[0].gates if g.layer == ControlLayer.EDR]
        self.assertTrue(edr_gates)
        self.assertEqual(edr_gates[0].verdict, GateVerdict.BLOCKED)
        self.assertEqual(edr_gates[0].resolved_epistemic_state, EpistemicState.CONFIGURED)
        self.assertFalse(edr_gates[0].resolved_epistemic_state.allows_prune)

    def test_runs_snapshot_and_blackboard_clone_preserve_freshness_degraded_and_scope(self) -> None:
        from wallfacer.deduction.blackboard import _clone_gate
        from wallfacer.models import AttackChain, Evidence, GateApplicability, KillChainStage
        from wallfacer.workspace.runs import _serialize_chain

        gate = ControlGate(
            gate_id="gate-edr-1",
            layer=ControlLayer.EDR,
            stage=KillChainStage.LATERAL_MOVEMENT,
            description="EDR block on skewed snapshot",
            verdict=GateVerdict.BLOCKED,
            applicability=GateApplicability.APPLICABLE,
            scope="prod-cluster",
            freshness_degraded=True,
            evidences=[Evidence("edr", "edr-policy", "mode=block")],
        )
        cloned = _clone_gate(gate)
        self.assertTrue(cloned.freshness_degraded)
        self.assertEqual(cloned.scope, "prod-cluster")
        self.assertEqual(cloned.resolved_epistemic_state, EpistemicState.CONFIGURED)

        chain = AttackChain(
            chain_id="p:chain-1",
            target_node_id="sink-1",
            anchor_node_id="sink-1",
            path_node_ids=["ep-1", "sink-1"],
            gates=[gate],
            project_id="p",
        )
        serialized = _serialize_chain(chain)
        gate_payload = serialized["gates"][0]
        self.assertTrue(gate_payload["freshness_degraded"])
        self.assertEqual(gate_payload["scope"], "prod-cluster")
        self.assertEqual(gate_payload["epistemic_state"], "configured")

    def test_pipeline_deduce_passes_drift_threshold_without_mutating_shared_engine(self) -> None:
        from unittest.mock import patch

        from wallfacer.deduction.engine import WallbreakerDeductionEngine
        from wallfacer.models import VerificationConfig
        from wallfacer.service.pipeline import WorkspacePipelineService

        engine = WallbreakerDeductionEngine(max_time_drift_seconds=3600.0)
        service = WorkspacePipelineService(engine=engine)
        ws = WorkspaceConfig(
            project_id="p-drift",
            name="p-drift",
            root_dir=".",
            verification=VerificationConfig(
                options={"freshness": {"max_time_drift_seconds": 120.0}}
            ),
        )
        store = SecurityGraph()
        seen_thresholds: list[float | None] = []

        def _capture_signals(
            _store: object,
            project_id: str = "default",
            *,
            caps: object = None,
            crown_jewel_ids: object = (),
            max_time_drift_seconds: float | None = None,
        ) -> list[object]:
            # Shared engine attribute must remain untouched during execution.
            self.assertEqual(engine.max_time_drift_seconds, 3600.0)
            seen_thresholds.append(max_time_drift_seconds)
            return []

        with patch.object(engine, "deduce_all_signals", side_effect=_capture_signals):
            service.deduce(ws, store)

        self.assertEqual(seen_thresholds, [120.0])
        self.assertEqual(engine.max_time_drift_seconds, 3600.0)

    def test_batch_deduction_caches_layer_timestamps_once(self) -> None:
        from unittest.mock import patch

        from wallfacer.deduction.engine import WallbreakerDeductionEngine
        from wallfacer.models import RelationType, SecurityEdge

        store = SecurityGraph()
        store.upsert_node(
            SecurityNode(
                "net-pub",
                NodeType.NETWORK_ENTRY,
                ControlLayer.CLOUD,
                "public",
                attributes={"public_exposed": True, "collected_at": _T0},
                project_id="p",
            )
        )
        for idx in (1, 2):
            store.upsert_node(
                SecurityNode(
                    f"ep-{idx}",
                    NodeType.CODE_ENDPOINT,
                    ControlLayer.CODE,
                    f"/api/{idx}",
                    attributes={"route": f"/api/{idx}", "collected_at": _T0},
                    project_id="p",
                )
            )
            store.upsert_node(
                SecurityNode(
                    f"sink-{idx}",
                    NodeType.CODE_SINK,
                    ControlLayer.CODE,
                    f"sink-{idx}",
                    attributes={"vuln_type": "cmd_injection", "collected_at": _T0},
                    project_id="p",
                )
            )
            store.upsert_edge(SecurityEdge("net-pub", f"ep-{idx}", RelationType.EXPOSES, project_id="p"))
            store.upsert_edge(SecurityEdge(f"ep-{idx}", f"sink-{idx}", RelationType.CALLS, project_id="p"))

        engine = WallbreakerDeductionEngine()
        original_collect = engine._collect_layer_timestamps
        with patch.object(
            engine, "_collect_layer_timestamps", side_effect=original_collect
        ) as mock_collect:
            chains = engine.deduce_all_sinks(store, project_id="p")

        self.assertEqual(len(chains), 2)
        self.assertEqual(mock_collect.call_count, 1)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
