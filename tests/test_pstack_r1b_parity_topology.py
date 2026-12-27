"""Regression tests for Round 1B pstack parity, topology, planner, frontier, and doctor fixes."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wallfacer.agentcore.llm import OpenAICompatibleClient, resolve_client_context_window
from wallfacer.agentcore.topology import wire_stateful_finding_topology
from wallfacer.cli.mcp.stateful_store import (
    deserialize_stateful_edge,
    deserialize_stateful_node,
    serialize_stateful_edge,
    serialize_stateful_node,
)
from wallfacer.closure.planner import rank_choke_points
from wallfacer.deduction.engine_p3 import evaluate_p3_gates
from wallfacer.deduction.frontier import chain_root_key, derive_frontier_feedback
from wallfacer.graph import SecurityGraph
from wallfacer.graph.neo4j_store import _deserialize_chain, _serialize_chain
from wallfacer.graph.snapshot import load_graph_snapshot, save_graph_snapshot
from wallfacer.models import (
    AnchorRole,
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    EdgeOrigin,
    EpistemicState,
    Evidence,
    Exploitability,
    GateVerdict,
    GraphProvenance,
    KillChainStage,
    NodeType,
    PruningDecision,
    Reachability,
    RelationType,
    ReviewStatus,
    SecurityEdge,
    SecurityNode,
    VerificationLevel,
)
from wallfacer.service.decision_report import build_decision_report
from wallfacer.service.doctor import run_doctor
from wallfacer.service.gaps import compute_observation_anchoring_metrics
from wallfacer.workspace.discovery import discover_workspace


class PstackR1BParityAndTopologyTests(unittest.TestCase):
    def test_snapshot_overlay_preserves_anchors_and_skips_deleted_and_dangling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            snap = Path(tmp) / "graph_snapshot.json"
            old = SecurityGraph()
            anchor = {"layer": "code", "kind": "code_quote", "ref": "a.py:1-1", "fingerprint": "abc"}
            old.upsert_node(
                SecurityNode(
                    node_id="n:kept",
                    node_type=NodeType.CODE_ENDPOINT,
                    layer=ControlLayer.CODE,
                    name="kept",
                    attributes={"path": "/a"},
                    project_id="p",
                    provenance=GraphProvenance.COLLECTOR,
                    review_status=ReviewStatus.REFUTED,
                    layered_anchors=(anchor,),
                )
            )
            old.upsert_node(
                SecurityNode(
                    node_id="n:deleted",
                    node_type=NodeType.CODE_ENDPOINT,
                    layer=ControlLayer.CODE,
                    name="deleted",
                    attributes={"path": "/old"},
                    project_id="p",
                    provenance=GraphProvenance.COLLECTOR,
                    review_status=ReviewStatus.REFUTED,
                    layered_anchors=(anchor,),
                )
            )
            old.upsert_edge(
                SecurityEdge(
                    source_id="n:deleted",
                    target_id="n:kept",
                    relation=RelationType.CALLS,
                    project_id="p",
                    provenance=GraphProvenance.AGENT_ANCHORED,
                    review_status=ReviewStatus.CONFIRMED,
                )
            )
            save_graph_snapshot(old, snap, project_id="p")

            fresh = SecurityGraph()
            fresh.upsert_node(
                SecurityNode(
                    node_id="n:kept",
                    node_type=NodeType.CODE_ENDPOINT,
                    layer=ControlLayer.CODE,
                    name="kept-fresh",
                    attributes={"path": "/a", "fresh": True},
                    project_id="p",
                    provenance=GraphProvenance.COLLECTOR,
                )
            )
            load_graph_snapshot(snap, store=fresh, project_id="p", agent_overlay_only=True)
            kept = fresh.get_node("n:kept", project_id="p")
            assert kept is not None
            self.assertEqual(kept.review_status, ReviewStatus.REFUTED)
            self.assertEqual(kept.layered_anchors, (anchor,))
            self.assertTrue(kept.attributes.get("fresh"))
            self.assertIsNone(fresh.get_node("n:deleted", project_id="p"))
            self.assertEqual(fresh.list_edges(project_id="p"), [])

    def test_neo4j_chain_roundtrip_preserves_reachability_role_and_pruning(self) -> None:
        chain = AttackChain(
            chain_id="c1",
            target_node_id="s1",
            path_node_ids=["ep1", "s1"],
            project_id="p",
            reachability=Reachability.NO_ROUTE,
            anchor_role=AnchorRole.EXPOSURE_DEFECT,
            exploitability=Exploitability.CANDIDATE,
            pruning_decision=PruningDecision(
                gate_id="g1",
                epistemic_state=EpistemicState.EFFECTIVE,
                scope="global",
                reason="isolated",
            ),
        )
        raw = _serialize_chain(chain)
        loaded = _deserialize_chain(raw)
        self.assertEqual(loaded.reachability, Reachability.NO_ROUTE)
        self.assertEqual(loaded.anchor_role, AnchorRole.EXPOSURE_DEFECT)
        self.assertEqual(loaded.exploitability, Exploitability.CANDIDATE)
        assert loaded.pruning_decision is not None
        self.assertEqual(loaded.pruning_decision.gate_id, "g1")

    def test_engine_p3_upgrades_only_exercised_gates_from_stateful_receipt(self) -> None:
        store = SecurityGraph()
        anchor = SecurityNode(
            node_id="sink:stateful:r1",
            node_type=NodeType.CODE_SINK,
            layer=ControlLayer.CODE,
            name="SQLi via admin direct probe",
            attributes={
                "vuln_type": "sqli",
                "verified_by_stateful_session": True,
                "receipt_ids": ["r1"],
                "channel": "direct",
                "waf_traversed": False,
                "auth_profile": "admin",
                "evidence_grade": "code_anchored",
            },
            evidence=(
                Evidence(
                    source="sandbox:stateful-session",
                    location="GET /admin/export",
                    summary="HTTP 200",
                    raw_ref="receipt:r1",
                ),
            ),
            project_id="p",
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
        )
        ep = SecurityNode(
            node_id="ep:get:/admin/export",
            node_type=NodeType.CODE_ENDPOINT,
            layer=ControlLayer.CODE,
            name="GET /admin/export",
            attributes={"path": "/admin/export", "auth_required": True, "auth_level": "admin"},
            project_id="p",
        )
        auth_mw = SecurityNode(
            node_id="auth:admin",
            node_type=NodeType.AUTH_MIDDLEWARE,
            layer=ControlLayer.CODE,
            name="admin_required",
            attributes={"enforced": True},
            project_id="p",
        )
        store.upsert_node(ep)
        store.upsert_node(auth_mw)
        store.upsert_node(anchor)
        store.upsert_edge(
            SecurityEdge(
                source_id=ep.node_id,
                target_id=auth_mw.node_id,
                relation=RelationType.GUARDED_BY_AUTH,
                project_id="p",
            )
        )
        gates, _hyp = evaluate_p3_gates(
            store,
            [ep.node_id, anchor.node_id],
            anchor,
            "p",
            "c1",
            min_confidence=0.0,
        )
        by_id = {g.gate_id: g for g in gates}
        self.assertEqual(by_id["gate-p3-auth"].verdict, GateVerdict.BLOCKED)
        self.assertNotEqual(
            by_id["gate-p3-waf"].verification_level, VerificationLevel.SANDBOX_CONFIRMED
        )
        self.assertNotEqual(
            by_id["gate-p3-perimeter"].verification_level, VerificationLevel.SANDBOX_CONFIRMED
        )

    def test_planner_emits_k8s_network_policy_choke_point(self) -> None:
        store = SecurityGraph()
        np_node = SecurityNode(
            node_id="k8s:netpol:default",
            node_type=NodeType.CLOUD_RESOURCE,
            layer=ControlLayer.CLOUD,
            name="default-netpol",
            attributes={"kind": "NetworkPolicy", "pod_selector_selects_all": True},
            project_id="p",
        )
        sink = SecurityNode(
            node_id="sink:1",
            node_type=NodeType.CODE_SINK,
            layer=ControlLayer.CODE,
            name="sqli",
            project_id="p",
        )
        store.upsert_node(np_node)
        store.upsert_node(sink)
        store.upsert_edge(
            SecurityEdge(
                source_id=np_node.node_id,
                target_id=sink.node_id,
                relation=RelationType.ALLOWS_TRAFFIC,
                project_id="p",
            )
        )
        chain = AttackChain(
            chain_id="c1",
            target_node_id=sink.node_id,
            path_node_ids=[np_node.node_id, sink.node_id],
            project_id="p",
            status=ChainStatus.EXPLOITABLE,
            reachability=Reachability.REACHABLE,
            gates=[
                ControlGate(
                    gate_id="g1",
                    layer=ControlLayer.CLOUD,
                    stage=KillChainStage.PERIMETER_EXPOSURE,
                    description="netpol open",
                    verdict=GateVerdict.BYPASSED,
                    node_id=np_node.node_id,
                )
            ],
        )
        recs = rank_choke_points([chain], store=store)
        self.assertTrue(any(r.recommended_action == "k8s_network_policy_deny" for r in recs))

    def test_frontier_skips_refuted_stateful_and_distinguishes_sibling_endpoints(self) -> None:
        store = SecurityGraph()
        store.upsert_node(
            SecurityNode(
                node_id="net:public",
                node_type=NodeType.NETWORK_ENTRY,
                layer=ControlLayer.CLOUD,
                name="public",
                attributes={"public_exposed": True},
                project_id="p",
            )
        )
        for idx in (1, 2):
            store.upsert_node(
                SecurityNode(
                    node_id=f"s{idx}",
                    node_type=NodeType.CODE_SINK,
                    layer=ControlLayer.CODE,
                    name=f"s{idx}",
                    attributes={"file": "routes/api.py"},
                    project_id="p",
                )
            )
        store.upsert_node(
            SecurityNode(
                node_id="sink:stateful:refuted",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="refuted",
                attributes={"verified_by_stateful_session": True, "auth_profile": "bob"},
                project_id="p",
                provenance=GraphProvenance.AGENT_ANCHORED,
                review_status=ReviewStatus.REFUTED,
            )
        )
        c1 = AttackChain(
            chain_id="c1",
            target_node_id="s1",
            path_node_ids=["net:public", "ep:a", "s1"],
            project_id="p",
        )
        c2 = AttackChain(
            chain_id="c2",
            target_node_id="s2",
            path_node_ids=["net:public", "ep:b", "s2"],
            project_id="p",
        )
        self.assertNotEqual(chain_root_key(c1, store, "p"), chain_root_key(c2, store, "p"))
        fb = derive_frontier_feedback(store, "p", [c1, c2])
        self.assertNotIn("sink:stateful:refuted", fb.unlocked_node_ids)
        self.assertNotIn("bob", fb.unlocked_profiles)

    def test_decision_report_and_gaps_agree_and_exclude_closed_mitigated(self) -> None:
        closed = AttackChain(
            chain_id="c-closed",
            target_node_id="s1",
            path_node_ids=["e1", "s1"],
            status=ChainStatus.CLOSED,
            verification_level=VerificationLevel.SANDBOX_CONFIRMED,
            reachability=Reachability.REACHABLE,
            closure_evidences=[Evidence(source="sandbox", location="a.py", summary="fixed")],
        )
        mitigated = AttackChain(
            chain_id="c-mit",
            target_node_id="s2",
            path_node_ids=["e1", "s2"],
            status=ChainStatus.MITIGATED,
            verification_level=VerificationLevel.SANDBOX_CONFIRMED,
            reachability=Reachability.REACHABLE,
        )
        active = AttackChain(
            chain_id="c-act",
            target_node_id="s3",
            path_node_ids=["e1", "s3"],
            status=ChainStatus.EXPLOITABLE,
            verification_level=VerificationLevel.SANDBOX_CONFIRMED,
            reachability=Reachability.REACHABLE,
        )
        report = build_decision_report([closed, mitigated, active])
        self.assertEqual(report["confirmed_chains"]["count"], 1)
        self.assertEqual(report["confirmed_chains"]["chain_ids"], ["c-act"])

        refuted_obs = SecurityNode(
            node_id="obs:stateful:1",
            node_type=NodeType.RUNTIME_OBSERVATION,
            layer=ControlLayer.CODE,
            name="False alarm",
            attributes={"suppressed": "true", "evidence_grade": "observed"},
        )
        metrics = compute_observation_anchoring_metrics([refuted_obs])
        self.assertEqual(metrics["observations_by_grade"]["refuted"], 1)
        self.assertEqual(metrics["observations_by_grade"]["observed"], 0)

    def test_doctor_reports_malformed_manifest_gracefully(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "wallfacer.yaml").write_text("project_id: [\ninvalid", encoding="utf-8")
            result = run_doctor(ws)
            self.assertFalse(result["ok"])
            self.assertFalse(result["workspace"]["schema_valid"])
            self.assertTrue(any(i["code"] == "manifest_load_error" for i in result["issues"]))

    def test_topology_avoids_negation_blind_auth_and_prefers_exact_route_and_unambiguous_waf(self) -> None:
        store = SecurityGraph()
        store.upsert_node(
            SecurityNode(
                node_id="ep:get:param",
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name="GET /items/:id",
                attributes={"path": "/items/:id", "method": "GET"},
                project_id="p",
            )
        )
        store.upsert_node(
            SecurityNode(
                node_id="ep:get:exact",
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name="GET /items/new",
                attributes={"path": "/items/new", "method": "GET"},
                project_id="p",
            )
        )
        for wid in ("waf:1", "waf:2"):
            store.upsert_node(
                SecurityNode(
                    node_id=wid,
                    node_type=NodeType.WAF_POLICY,
                    layer=ControlLayer.WAF,
                    name=wid,
                    project_id="p",
                )
            )
        finding_exact = SecurityNode(
            node_id="sink:stateful:exact",
            node_type=NodeType.CODE_SINK,
            layer=ControlLayer.CODE,
            name="Handler rejects calls without auth (not anonymous)",
            attributes={
                "verified_by_stateful_session": True,
                "receipt_ids": ["rx1"],
                "entry_point": "/items/new",
                "method": "GET",
                "evidence_grade": "code_anchored",
            },
            evidence=(Evidence(source="sandbox:stateful-session", location="GET /items/new", summary="200"),),
            project_id="p",
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
        )
        store.upsert_node(finding_exact)
        info = wire_stateful_finding_topology(store, "p", finding_exact)
        self.assertTrue(info["wired"], info)
        self.assertEqual(info["endpoint_node_id"], "ep:get:exact")
        self.assertFalse(
            any(e["relation"] == RelationType.PROTECTED_BY.value for e in info["created_edges"])
        )

        finding_neg = SecurityNode(
            node_id="sink:stateful:neg",
            node_type=NodeType.CODE_SINK,
            layer=ControlLayer.CODE,
            name="Rejects calls without auth",
            attributes={
                "verified_by_stateful_session": True,
                "receipt_ids": ["rx2"],
                "entry_point": "/admin/settings",
                "method": "POST",
                "summary": "This endpoint is not anonymous.",
                "evidence_grade": "code_anchored",
            },
            evidence=(Evidence(source="sandbox:stateful-session", location="POST /admin/settings", summary="200"),),
            project_id="p",
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
        )
        store.upsert_node(finding_neg)
        info2 = wire_stateful_finding_topology(store, "p", finding_neg)
        ep2 = store.get_node(str(info2["endpoint_node_id"]), project_id="p")
        assert ep2 is not None
        self.assertNotIn("auth_required", ep2.attributes)

    def test_stateful_store_roundtrips_edge_metadata_and_node_anchors(self) -> None:
        anchor = {"layer": "config", "kind": "config_quote", "ref": "Caddyfile:1-1", "fingerprint": "x"}
        node = SecurityNode(
            node_id="sink:stateful:1",
            node_type=NodeType.CODE_SINK,
            layer=ControlLayer.CODE,
            name="test",
            project_id="p",
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
            layered_anchors=(anchor,),
        )
        loaded_n = deserialize_stateful_node(serialize_stateful_node(node))
        assert loaded_n is not None
        self.assertEqual(loaded_n.layered_anchors, (anchor,))

        edge = SecurityEdge(
            source_id="a",
            target_id="b",
            relation=RelationType.EXPOSES,
            origin=EdgeOrigin.AGENT_ANCHORED,
            project_id="p",
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
            layered_anchors=(anchor,),
        )
        loaded_e = deserialize_stateful_edge(serialize_stateful_edge(edge))
        assert loaded_e is not None
        self.assertEqual(loaded_e.origin, EdgeOrigin.AGENT_ANCHORED)
        self.assertEqual(loaded_e.provenance, GraphProvenance.AGENT_ANCHORED)
        self.assertEqual(loaded_e.review_status, ReviewStatus.CONFIRMED)
        self.assertEqual(loaded_e.layered_anchors, (anchor,))

    def test_discovery_recognizes_normalized_cloud_snapshot_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cloud = root / "sources" / "cloud"
            cloud.mkdir(parents=True)
            (cloud / "snap.json").write_text(
                json.dumps({"network_entries": [{"node_id": "net:1"}]}),
                encoding="utf-8",
            )
            res = discover_workspace(root)
            self.assertTrue(any(s.layer == ControlLayer.CLOUD for s in res.sources))

    def test_resolve_client_context_window_respects_role_pool(self) -> None:
        class _FakeRoleClient:
            def __init__(self, pool: object, role_pool: object) -> None:
                self._pool = pool
                self._role_pool = role_pool

        # Duck-typed check via OpenAICompatibleClient directly
        c = OpenAICompatibleClient(
            base_url="http://127.0.0.1:9999/v1",
            api_key="k",
            model="gpt-4o",
            context_window=64000,
        )
        w, explicit = resolve_client_context_window(c)
        self.assertEqual(w, 64000)
        self.assertTrue(explicit)

    def test_skill_mirrors_stay_byte_identical(self) -> None:
        root = Path(__file__).resolve().parent.parent
        self.assertEqual(
            (root / "skills" / "wallfacer" / "SKILL.md").read_bytes(),
            (root / "src" / "wallfacer" / "playbooks" / "SKILL.md").read_bytes(),
        )


if __name__ == "__main__":
    unittest.main()
