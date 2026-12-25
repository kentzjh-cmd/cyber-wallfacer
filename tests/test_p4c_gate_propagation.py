"""P4-C tests: controlled sibling-gate batch propagation and PR #148 P2 hardening."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from wallfacer.agentcore import ToolInputError
from wallfacer.agentcore.code_write_tools import _resolve_enclosing_endpoints
from wallfacer.agentcore.confinement import verify_code_anchor
from wallfacer.agentcore.graph_tools import RecordGateVerdictTool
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
    SecurityNode,
    VerificationLevel,
)


def _make_chain(
    chain_id: str,
    *,
    entry_id: str,
    target_id: str,
    gate_node_id: str | None,
    gate_id: str = "gate-p3-waf",
    layer: ControlLayer = ControlLayer.WAF,
    verdict: GateVerdict = GateVerdict.PARTIAL,
    verification_level: VerificationLevel = VerificationLevel.STATIC_ANALYSIS,
    status: ChainStatus = ChainStatus.NEEDS_SANDBOX_CHECK,
) -> AttackChain:
    chain = AttackChain(
        chain_id=chain_id,
        project_id="dolibarr",
        target_node_id=target_id,
        anchor_node_id=target_id,
        path_node_ids=[entry_id, target_id],
        status=status,
        verification_level=verification_level,
        gates=[
            ControlGate(
                gate_id=gate_id,
                layer=layer,
                stage=KillChainStage.WAF_BYPASS if layer == ControlLayer.WAF else KillChainStage.INITIAL_ACCESS,
                description="Pending check",
                verdict=verdict,
                verification_level=verification_level,
                node_id=gate_node_id,
                evidences=[
                    Evidence(source="static", location=chain_id, summary="Initial posture")
                ],
            )
        ],
    )
    return chain


class TestP4CSiblingGatePropagation(unittest.TestCase):
    """Verify sibling-gate batch propagation cuts redundant calls while preserving guardrails."""

    def test_propagate_to_sibling_chains_batches_shared_control_gate_in_one_call(self) -> None:
        store = SecurityGraph()
        pid = "dolibarr"

        # Seed 10 sibling chains sharing the exact same control node 'waf-caddy-dav'
        # plus 1 unrelated chain with a different control node and 1 CLOSED chain.
        for idx in range(10):
            store.upsert_node(
                SecurityNode(
                    node_id=f"sink:dav:{idx}",
                    node_type=NodeType.CODE_SINK,
                    layer=ControlLayer.CODE,
                    name=f"dav-sink-{idx}",
                    attributes={"file": "htdocs/dav/fileserver.php"},
                    project_id=pid,
                )
            )
            store.save_chain(
                _make_chain(
                    f"dolibarr:dav:{idx}",
                    entry_id="proxy:caddy:/dav",
                    target_id=f"sink:dav:{idx}",
                    gate_node_id="waf-caddy-dav",
                )
            )

        # Unrelated chain on different gate node and entry
        store.upsert_node(
            SecurityNode(
                node_id="sink:admin:1",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="admin-sink",
                attributes={"file": "htdocs/admin/other.php"},
                project_id=pid,
            )
        )
        store.save_chain(
            _make_chain(
                "dolibarr:unrelated:1",
                entry_id="proxy:caddy:/admin",
                target_id="sink:admin:1",
                gate_node_id="waf-caddy-admin",
            )
        )

        # Sibling already sandbox_confirmed BYPASSED must never be overwritten to BLOCKED
        store.save_chain(
            _make_chain(
                "dolibarr:dav:already-bypassed",
                entry_id="proxy:caddy:/dav",
                target_id="sink:dav:0",
                gate_node_id="waf-caddy-dav",
                verdict=GateVerdict.BYPASSED,
                verification_level=VerificationLevel.SANDBOX_CONFIRMED,
                status=ChainStatus.EXPLOITABLE,
            )
        )

        verified_gates = {("dolibarr:dav:0", "gate-p3-waf"): {GateVerdict.BLOCKED}}
        tool = RecordGateVerdictTool(store, pid, verified_sandbox_gates=verified_gates)

        out = tool.execute(
            {
                "chain_id": "dolibarr:dav:0",
                "gate_id": "gate-p3-waf",
                "layer": "waf",
                "stage": "waf_bypass",
                "verdict": "blocked",
                "verification_level": "sandbox_confirmed",
                "node_id": "waf-caddy-dav",
                "description": "WebDAV module disabled (HTTP 200 disabled banner)",
                "evidences": [
                    {
                        "source": "live-target-probe",
                        "location": "http://127.0.0.1:18080/dav/fileserver.php",
                        "summary": 'WebDAV disabled banner quote="disabled"',
                    }
                ],
                "propagate_to_sibling_chains": True,
            }
        )

        # 1 call stamped the primary + all 9 eligible siblings (10x reduction!)
        self.assertEqual(out["chain_status"], "mitigated")
        self.assertEqual(out["propagated_count"], 9)
        self.assertEqual(len(out["propagated_chain_ids"]), 9)
        self.assertNotIn("dolibarr:unrelated:1", out["propagated_chain_ids"])
        self.assertNotIn("dolibarr:dav:already-bypassed", out["propagated_chain_ids"])

        # Verify persisted state of propagated siblings, unrelated chain, and protected bypassed chain
        for idx in range(10):
            ch = store.get_chain(f"dolibarr:dav:{idx}", project_id=pid)
            assert ch is not None
            self.assertEqual(ch.status, ChainStatus.MITIGATED)
            self.assertEqual(ch.gates[0].verification_level, VerificationLevel.SANDBOX_CONFIRMED)

        unrelated = store.get_chain("dolibarr:unrelated:1", project_id=pid)
        assert unrelated is not None
        self.assertEqual(unrelated.status, ChainStatus.NEEDS_SANDBOX_CHECK)

        bypassed = store.get_chain("dolibarr:dav:already-bypassed", project_id=pid)
        assert bypassed is not None
        self.assertEqual(bypassed.gates[0].verdict, GateVerdict.BYPASSED)
        self.assertEqual(bypassed.status, ChainStatus.EXPLOITABLE)

    def test_waf_gate_never_broadcasts_across_different_routes_or_vuln_types_on_global_policy(
        self,
    ) -> None:
        store = SecurityGraph()
        pid = "app"
        global_waf_id = "waf:coraza:default"

        def _seed(
            cid: str, entry: str, target: str, file_path: str, vuln_type: str
        ) -> None:
            store.upsert_node(
                SecurityNode(
                    node_id=target,
                    node_type=NodeType.CODE_SINK,
                    layer=ControlLayer.CODE,
                    name=target,
                    attributes={"file": file_path, "vuln_type": vuln_type},
                    project_id=pid,
                )
            )
            ch = _make_chain(
                cid,
                entry_id=entry,
                target_id=target,
                gate_node_id=global_waf_id,
            )
            ch.project_id = pid
            ch.exploit_hypothesis = ExploitHypothesis(
                vuln_type=vuln_type,
                vector=f"GET {entry}",
                entry_point=entry,
            )
            store.save_chain(ch)

        # Primary: /api/a SQLi
        _seed("app:a:sqli:1", "ep:get:/api/a", "sink:a:sqli:1", "src/a.py", "SQLi")
        # Eligible sibling: same entry /api/a AND same normalized vuln_type (SQLi) in helper file
        _seed("app:a:sqli:2", "ep:get:/api/a", "sink:a:sqli:2", "src/a_helper.py", "sql_injection")
        # Ineligible #1: same global WAF_POLICY, DIFFERENT route /api/b (SSRF)
        _seed("app:b:ssrf:1", "ep:get:/api/b", "sink:b:ssrf:1", "src/b.py", "SSRF")
        # Ineligible #2: same entry /api/a, DIFFERENT vuln_type (XSS) & different file
        _seed("app:a:xss:1", "ep:get:/api/a", "sink:a:xss:1", "src/a_render.py", "XSS")
        # Ineligible #3: same entry /api/a AND SAME file src/a.py, but DIFFERENT vuln_type (XSS)
        _seed("app:a:xss:samefile", "ep:get:/api/a", "sink:a:xss:samefile", "src/a.py", "XSS")

        verified_gates = {("app:a:sqli:1", "gate-p3-waf"): {GateVerdict.BLOCKED}}
        tool = RecordGateVerdictTool(store, pid, verified_sandbox_gates=verified_gates)

        out = tool.execute(
            {
                "chain_id": "app:a:sqli:1",
                "gate_id": "gate-p3-waf",
                "layer": "waf",
                "stage": "waf_bypass",
                "verdict": "blocked",
                "verification_level": "sandbox_confirmed",
                "node_id": global_waf_id,
                "description": "Coraza CRS 942100 blocked SQLi on /api/a",
                "evidences": [
                    {
                        "source": "live-target-probe",
                        "location": "http://127.0.0.1:8080/api/a",
                        "summary": 'WAF 403 quote="403 Forbidden"',
                    }
                ],
                "propagate_to_sibling_chains": True,
            }
        )

        # ONLY app:a:sqli:2 (same entry + same SQLi vuln_type) is propagated;
        # /api/b (different route) and /api/a XSS (different vuln_type) MUST NOT be stamped!
        self.assertEqual(out["propagated_chain_ids"], ["app:a:sqli:2"])

        b_ssrf = store.get_chain("app:b:ssrf:1", project_id=pid)
        assert b_ssrf is not None
        self.assertEqual(b_ssrf.status, ChainStatus.NEEDS_SANDBOX_CHECK)
        self.assertEqual(b_ssrf.gates[0].verdict, GateVerdict.PARTIAL)

        a_xss = store.get_chain("app:a:xss:1", project_id=pid)
        assert a_xss is not None
        self.assertEqual(a_xss.status, ChainStatus.NEEDS_SANDBOX_CHECK)
        self.assertEqual(a_xss.gates[0].verdict, GateVerdict.PARTIAL)

        a_xss_samefile = store.get_chain("app:a:xss:samefile", project_id=pid)
        assert a_xss_samefile is not None
        self.assertEqual(a_xss_samefile.status, ChainStatus.NEEDS_SANDBOX_CHECK)
        self.assertEqual(a_xss_samefile.gates[0].verdict, GateVerdict.PARTIAL)

        a_sqli2 = store.get_chain("app:a:sqli:2", project_id=pid)
        assert a_sqli2 is not None
        self.assertEqual(a_sqli2.status, ChainStatus.MITIGATED)
        self.assertEqual(a_sqli2.gates[0].verdict, GateVerdict.BLOCKED)

    def test_resolve_enclosing_endpoints_ignores_malformed_non_numeric_line_attrs(self) -> None:
        store = SecurityGraph()
        store.upsert_node(
            SecurityNode(
                node_id="ep:bad-line",
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name="GET /bad",
                attributes={"file": "app/controller.py", "line": "unknown", "end_line": "n/a"},
                project_id="p",
            )
        )
        store.upsert_node(
            SecurityNode(
                node_id="ep:good-line",
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name="GET /good",
                attributes={"file": "app/controller.py", "handler_start_line": 10, "handler_end_line": 30},
                project_id="p",
            )
        )
        matched = _resolve_enclosing_endpoints(store, "p", "app/controller.py", 15, 20)
        self.assertEqual([n.node_id for n in matched], ["ep:good-line"])

    def test_verify_code_anchor_allows_nested_sources_dir_but_rejects_top_level_sources(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            nested_cfg = root / "src" / "main" / "resources" / "sources" / "app.yml"
            nested_cfg.parent.mkdir(parents=True)
            nested_cfg.write_text("druid:\n  stat-view-servlet:\n    enabled: true\n", encoding="utf-8")

            top_snapshot = root / "sources" / "waf" / "rules.yml"
            top_snapshot.parent.mkdir(parents=True)
            top_snapshot.write_text("rules:\n  - id: 99001\n", encoding="utf-8")

            refs, _evs, _rel, start, end = verify_code_anchor(
                ["src/main/resources/sources/app.yml:1-3"],
                roots=(root,),
                code_quotes={"src/main/resources/sources/app.yml:1-3": "enabled: true"},
            )
            self.assertEqual(len(refs), 1)
            self.assertEqual((start, end), (1, 3))

            with self.assertRaises(ToolInputError):
                verify_code_anchor(
                    ["sources/waf/rules.yml:1-2"],
                    roots=(root,),
                    code_quotes={"sources/waf/rules.yml:1-2": "id: 99001"},
                )


if __name__ == "__main__":
    unittest.main()
