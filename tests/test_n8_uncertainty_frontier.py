"""Unit tests for N8-2 UncertaintyItem frontier, equivalence folding, evidence packet, and deduce_subgraph."""

from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path

from wallfacer.deduction.evidence_packet import assemble_evidence_packet
from wallfacer.deduction.frontier import (
    broadcast_representative_verdict,
    build_uncertainty_frontier,
    equivalence_class_key,
    fold_equivalence_classes,
)
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    Evidence,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
    VerificationLevel,
)
from wallfacer.service.pipeline import WorkspacePipelineService
from wallfacer.workspace import WorkspaceConfig


def _build_n7_209_fixture() -> tuple[SecurityGraph, list[AttackChain]]:
    store = SecurityGraph()
    pid = "n7-209"
    waf = SecurityNode("waf-main", NodeType.WAF_POLICY, ControlLayer.WAF, "waf-main", {"mode": "block"}, project_id=pid)
    auth = SecurityNode("auth-jwt", NodeType.AUTH_MIDDLEWARE, ControlLayer.CODE, "jwt-auth", project_id=pid)
    store.upsert_node(waf)
    store.upsert_node(auth)
    chains: list[AttackChain] = []

    # 149 CVE chains sharing package scope and 3 severities / 2 reachability states.
    for i in range(149):
        sev = ("CRITICAL", "HIGH", "MEDIUM")[i % 3]
        reach = ("reachable_in_code", "unused_in_code")[i % 2]
        vid = f"cve-node-{i}"
        store.upsert_node(
            SecurityNode(
                vid,
                NodeType.VULNERABILITY,
                ControlLayer.HOST,
                f"CVE-2026-{i}",
                {"severity": sev, "reachability_status": reach},
                project_id=pid,
            )
        )
        chains.append(
            AttackChain(
                chain_id=f"{pid}:cve:pkg-{i}:CVE-2026-{i}:cve",
                project_id=pid,
                target_node_id=vid,
                path_node_ids=[vid],
                gates=[ControlGate(gate_id="gate-cve-precondition", stage=KillChainStage.INITIAL_ACCESS, layer=ControlLayer.HOST, verdict=GateVerdict.PARTIAL, description="static")],
            )
        )

    # 60 route/sink chains across 4 route prefixes, 2 vuln types, sharing auth & WAF.
    prefixes = ("/rest/products", "/api/users", "/api/orders", "/support/logs")
    vtypes = ("sqli", "xss")
    for i in range(60):
        pref = prefixes[i % len(prefixes)]
        vt = vtypes[i % len(vtypes)]
        ep_id = f"ep:{pref}/item-{i}"
        sink_id = f"sink-{i}"
        store.upsert_node(SecurityNode(ep_id, NodeType.CODE_ENDPOINT, ControlLayer.CODE, ep_id, {"path": f"{pref}/item-{i}"}, project_id=pid))
        store.upsert_node(SecurityNode(sink_id, NodeType.CODE_SINK, ControlLayer.CODE, sink_id, {"vuln_type": vt}, project_id=pid))
        chains.append(
            AttackChain(
                chain_id=f"{pid}:sink:{sink_id}",
                project_id=pid,
                target_node_id=sink_id,
                path_node_ids=[waf.node_id, auth.node_id, ep_id, sink_id],
                exploit_hypothesis=ExploitHypothesis(vuln_type=vt, vector="HTTP", entry_point=f"{pref}/item-{i}"),
                gates=[ControlGate(gate_id="gate-p3-waf", stage=KillChainStage.WAF_BYPASS, layer=ControlLayer.WAF, verdict=GateVerdict.PARTIAL, description="waf", node_id=waf.node_id)],
            )
        )
    return store, chains


class TestUncertaintyFrontierAndFolding(unittest.TestCase):
    def test_209_chain_folding_compresses_at_least_60_pct(self) -> None:
        store, chains = _build_n7_209_fixture()
        self.assertEqual(len(chains), 209)
        groups = fold_equivalence_classes(chains, store, project_id="n7-209")
        compression = 1.0 - (len(groups) / len(chains))
        self.assertGreaterEqual(compression, 0.60, f"expected >=60% compression, got {compression:.2%}")
        self.assertEqual(sum(1 + len(g.sibling_ids) for g in groups), 209)

    def test_unrouted_sinks_across_files_are_not_folded(self) -> None:
        store = SecurityGraph()
        pid = "unrouted"
        sinks = [
            ("sink-a", "routes/search.ts", "sqli", None),
            ("sink-b", "routes/login.ts", "sqli", None),
            ("sink-c", "routes/search.ts", "sqli", "/rest/products/search"),
        ]
        chains: list[AttackChain] = []
        for sid, fpath, vt, hint_ep in sinks:
            store.upsert_node(
                SecurityNode(
                    sid,
                    NodeType.CODE_SINK,
                    ControlLayer.CODE,
                    sid,
                    {"file": fpath, "vuln_type": vt},
                    project_id=pid,
                )
            )
            chains.append(
                AttackChain(
                    chain_id=f"{pid}:sink:{sid}:no-route",
                    project_id=pid,
                    target_node_id=sid,
                    path_node_ids=[sid],
                    exploit_hypothesis=ExploitHypothesis(vuln_type=vt, vector="HTTP", entry_point=hint_ep or ""),
                )
            )
        groups = fold_equivalence_classes(chains, store, project_id=pid)
        self.assertEqual(len(groups), 3, "unrouted sinks lacking CODE_ENDPOINT/INGRESS_ROUTE must stay independent")
        for g in groups:
            self.assertEqual(g.sibling_ids, ())

    def test_build_uncertainty_frontier_emits_all_four_kinds(self) -> None:
        store = SecurityGraph()
        pid = "demo"
        # 1. unaligned_island
        store.upsert_node(SecurityNode("ing-orphan", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, "orphan", project_id=pid))
        # 2. unrouted_sink
        store.upsert_node(SecurityNode("sink-noroute", NodeType.CODE_SINK, ControlLayer.CODE, "s-nr", {"vuln_type": "sqli"}, project_id=pid))
        # 3. unverified_gate
        store.upsert_node(SecurityNode("ep-1", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "/api/a", {"path": "/api/a"}, project_id=pid))
        store.upsert_node(SecurityNode("sink-routed", NodeType.CODE_SINK, ControlLayer.CODE, "s-r", {"vuln_type": "sqli"}, project_id=pid))
        # 4. unproven_cve
        store.upsert_node(SecurityNode("vuln-1", NodeType.VULNERABILITY, ControlLayer.HOST, "CVE-1", {"severity": "CRITICAL"}, project_id=pid))
        chains = [
            AttackChain(f"{pid}:sink:noroute:no-route", "sink-noroute", ["sink-noroute"], project_id=pid),
            AttackChain(f"{pid}:sink:routed", "sink-routed", ["ep-1", "sink-routed"], project_id=pid),
            AttackChain(f"{pid}:cve:pkg:CVE-1:cve", "vuln-1", ["vuln-1"], project_id=pid),
        ]
        items = build_uncertainty_frontier(store, chains, project_id=pid)
        by_kind = {it.kind: it for it in items}
        self.assertEqual(set(by_kind), {"unaligned_island", "unrouted_sink", "unverified_gate", "unproven_cve"})
        self.assertEqual(by_kind["unaligned_island"].mode, "TOPOLOGY")
        self.assertEqual(by_kind["unrouted_sink"].mode, "REACHABILITY")
        self.assertEqual(by_kind["unverified_gate"].mode, "VERIFICATION")
        self.assertEqual(by_kind["unproven_cve"].mode, "VERIFICATION")

    def test_broadcast_parity_raw_ref_guard_and_drift_split(self) -> None:
        store, chains = _build_n7_209_fixture()
        route_chains = [c for c in chains if ":sink:" in c.chain_id]
        key_a = equivalence_class_key(route_chains[0], store, "n7-209")
        same_group = [c for c in route_chains if equivalence_class_key(c, store, "n7-209") == key_a]
        rep, sibs = same_group[0], same_group[1:]
        drifted = sibs[-1]

        # Empty raw_ref MUST be rejected.
        with self.assertRaises(ValueError):
            broadcast_representative_verdict(rep, sibs, raw_ref="", gate_id="gate-p3-waf", verdict=GateVerdict.BYPASSED)

        # Mutate representative and drifted sibling; compare against direct per-chain verdict.
        res = broadcast_representative_verdict(
            rep,
            sibs,
            raw_ref="receipt:rcpt-abc123",
            gate_id="gate-p3-waf",
            verdict=GateVerdict.BYPASSED,
            verification_level=VerificationLevel.SANDBOX_CONFIRMED,
            store=store,
            project_id="n7-209",
            drifted_chain_ids=[drifted.chain_id],
        )
        self.assertEqual(res.split_for_recheck, (drifted.chain_id,))
        self.assertEqual(drifted.gates[0].verdict, GateVerdict.PARTIAL)
        for sib in sibs[:-1]:
            self.assertIn(sib.chain_id, res.broadcast_chain_ids)
            self.assertEqual(sib.gates[0].verdict, GateVerdict.BYPASSED)
            self.assertEqual(sib.status, ChainStatus.EXPLOITABLE)
            self.assertEqual(sib.verification_level, VerificationLevel.SANDBOX_CONFIRMED)
            self.assertEqual(sib.gates[0].evidences[-1].raw_ref, "receipt:rcpt-abc123")


class TestEvidencePacketAndSubgraphDeduce(unittest.TestCase):
    def test_assemble_evidence_packet_confinement_and_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "routes" / "search.ts"
            src.parent.mkdir(parents=True)
            src.write_text(
                "\n".join(f"// line {i}" if i != 40 else "const token = 'sk-1234567890abcdef12345678'; db.query(q)" for i in range(1, 80)),
                encoding="utf-8",
            )
            (root / ".env").write_text("SECRET=should_never_leak", encoding="utf-8")

            store = SecurityGraph()
            pid = "pkt"
            waf = SecurityNode("waf-1", NodeType.WAF_POLICY, ControlLayer.WAF, "waf-1", {"mode": "block", "pattern": "union"}, project_id=pid)
            ep = SecurityNode("ep-1", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "/search", {"path": "/search"}, project_id=pid)
            sink = SecurityNode("sink-1", NodeType.CODE_SINK, ControlLayer.CODE, "sqli-search", {"file": "routes/search.ts", "line": 40, "vuln_type": "sqli"}, evidence=(Evidence("sarif", "routes/search.ts:40", "sqli"),), project_id=pid)
            for n in (waf, ep, sink):
                store.upsert_node(n)
            store.upsert_edge(SecurityEdge("ep-1", "sink-1", RelationType.CALLS, project_id=pid))
            store.upsert_edge(SecurityEdge("ep-1", "waf-1", RelationType.PROTECTED_BY, project_id=pid))

            item = build_uncertainty_frontier(store, [AttackChain("c1", "sink-1", ["waf-1", "ep-1", "sink-1"], project_id=pid)], project_id=pid)[0]
            pkt = assemble_evidence_packet(
                store, item, project_id=pid,
                chain=AttackChain("c1", "sink-1", ["waf-1", "ep-1", "sink-1"], project_id=pid),
                workspace_root=root, auth_profiles=["anonymous", "user"],
                auth_profile_tiers={"anonymous": "anonymous", "user": "low_priv"},
            )
            self.assertIsNotNone(pkt.sink_code_window)
            assert pkt.sink_code_window is not None
            self.assertEqual(pkt.sink_code_window["start_line"], 10)
            self.assertEqual(pkt.sink_code_window["end_line"], 70)
            self.assertNotIn("sk-1234567890abcdef12345678", pkt.sink_code_window["content"])
            self.assertTrue(any(p["node_id"] == "waf-1" for p in pkt.perimeter_configs))
            self.assertIn("Preloaded Round-0 Evidence Packet", pkt.render_user_message())

            # .env confinement check
            env_sink = SecurityNode("sink-env", NodeType.CODE_SINK, ControlLayer.CODE, "env", {"file": ".env", "line": 1}, project_id=pid)
            store.upsert_node(env_sink)
            env_item = build_uncertainty_frontier(store, [AttackChain("c-env", "sink-env", ["sink-env"], project_id=pid)], project_id=pid)[0]
            env_pkt = assemble_evidence_packet(store, env_item, project_id=pid, workspace_root=root)
            self.assertIsNone(env_pkt.sink_code_window)

    def test_deduce_subgraph_refreshes_local_chains_in_ms(self) -> None:
        store = SecurityGraph()
        pid = "subg"
        ws = WorkspaceConfig(project_id=pid, name="subg", root_dir=Path.cwd())
        ep = SecurityNode("ep:get:/a", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "/a", {"path": "/a"}, project_id=pid)
        sink = SecurityNode("sink:a", NodeType.CODE_SINK, ControlLayer.CODE, "sqli", {"vuln_type": "sqli"}, project_id=pid)
        other = SecurityNode("sink:b", NodeType.CODE_SINK, ControlLayer.CODE, "xss", {"vuln_type": "xss"}, project_id=pid)
        for n in (ep, sink, other):
            store.upsert_node(n)
        store.upsert_edge(SecurityEdge("ep:get:/a", "sink:a", RelationType.CALLS, project_id=pid))

        svc = WorkspacePipelineService()
        t0 = time.perf_counter()
        refreshed = svc.deduce_subgraph(ws, store, ["ep:get:/a"])
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.assertTrue(any(c.target_node_id == "sink:a" for c in refreshed))
        self.assertFalse(any(c.target_node_id == "sink:b" for c in refreshed))
        self.assertLess(elapsed_ms, 200.0)


if __name__ == "__main__":
    unittest.main()
