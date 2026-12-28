"""P4-C tests: controlled sibling-gate batch propagation and PR #148 P2 hardening."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any

from wallfacer.agentcore import AgentGuardrailError, RegexRedactor, ToolInputError
from wallfacer.agentcore.code_write_tools import RecordCodeFindingTool
from wallfacer.agentcore.graph_tools import QueryGraphTool, RecordGateVerdictTool
from wallfacer.agentcore.tools import build_wallbreaker_tools
from wallfacer.graph import SecurityGraph
from wallfacer.guardrails.confinement import verify_code_anchor
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    Evidence,
    ExploitHypothesis,
    GateVerdict,
    GraphProvenance,
    KillChainStage,
    NodeType,
    RelationType,
    ReviewStatus,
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

    def test_record_code_finding_ignores_malformed_non_numeric_endpoint_line_attrs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            (root / "app").mkdir(parents=True)
            source = root / "app" / "controller.py"
            source.write_text(
                "\n".join(f"line {idx}" for idx in range(1, 31)) + "\n", encoding="utf-8"
            )
            canonical = "repo/app/controller.py"

            def _bad_endpoint() -> SecurityNode:
                return SecurityNode(
                    node_id="ep:bad-line",
                    node_type=NodeType.CODE_ENDPOINT,
                    layer=ControlLayer.CODE,
                    name="GET /bad",
                    attributes={"file": canonical, "line": "unknown", "end_line": "n/a"},
                    project_id="p",
                )

            def _good_endpoint() -> SecurityNode:
                return SecurityNode(
                    node_id="ep:good-line",
                    node_type=NodeType.CODE_ENDPOINT,
                    layer=ControlLayer.CODE,
                    name="GET /good",
                    attributes={
                        "file": canonical,
                        "handler_start_line": 10,
                        "handler_end_line": 30,
                    },
                    project_id="p",
                )

            def _record(store: SecurityGraph) -> dict[str, Any]:
                tool = RecordCodeFindingTool(store, "p", root, RegexRedactor())
                return tool.execute(
                    {
                        "file_path": "app/controller.py",
                        "start_line": 15,
                        "end_line": 20,
                        "vuln_type": "SQLi",
                        "sink_name": "cursor.execute",
                        "summary": "Unparameterized SQL built from request data",
                        "evidence_refs": ["app/controller.py:15-20"],
                    }
                )

            # 1. Only a malformed endpoint exists: it must not be linked to the finding.
            malformed_only = SecurityGraph()
            malformed_only.upsert_node(_bad_endpoint())
            out_bad = _record(malformed_only)
            self.assertIsNone(out_bad["endpoint_node_id"])
            self.assertNotIn("linked_endpoint_ids", out_bad)
            self.assertEqual(
                [
                    edge
                    for edge in malformed_only.list_edges(project_id="p")
                    if edge.relation == RelationType.CALLS
                ],
                [],
            )

            # 2. With a well-formed endpoint present, the finding links to it and the
            #    malformed endpoint stays unlinked.
            mixed = SecurityGraph()
            mixed.upsert_node(_bad_endpoint())
            mixed.upsert_node(_good_endpoint())
            out_mixed = _record(mixed)
            self.assertEqual(out_mixed["endpoint_node_id"], "ep:good-line")
            calls = [
                edge
                for edge in mixed.list_edges(project_id="p")
                if edge.relation == RelationType.CALLS
            ]
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0].source_id, "ep:good-line")
            self.assertEqual(calls[0].target_id, out_mixed["sink_id"])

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


def _make_chain_review_batch1_guardrails(chain_id: str = "c-1") -> AttackChain:
    return AttackChain(
        chain_id,
        "sink-1",
        ["net-1", "ing-1", "ep-1", "sink-1"],
        gates=[
            ControlGate(
                gate_id="gate-p3-waf",
                layer=ControlLayer.WAF,
                stage=KillChainStage.WAF_BYPASS,
                description="WAF control",
                verdict=GateVerdict.PARTIAL,
                verification_level=VerificationLevel.STATIC_ANALYSIS,
            )
        ],
        exploit_hypothesis=ExploitHypothesis(
            vuln_type="SQLi",
            vector="query",
            entry_point="/api/items",
            minimal_payload="' OR '1'='1",
            expected_indicator="SQLITE_ERROR",
        ),
    )


class GateVerdictReplayGuardTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_wallbreaker_record_gate_verdict_requires_session_sandbox_replay(self) -> None:
        class _BypassLocalSandbox:
            def replay_chain(self, ch: AttackChain) -> Any:
                from wallfacer.models import SandboxReplayResult

                return SandboxReplayResult(
                    chain_id=ch.chain_id,
                    gate_id="gate-p3-waf",
                    waf_blocked=False,
                    sink_triggered=True,
                    http_status=200,
                    evidences=(Evidence("sandbox", "/api/items", "bypassed"),),
                    probe_executed=True,
                )

        graph = SecurityGraph()
        chain = _make_chain_review_batch1_guardrails()
        graph.save_chain(chain)
        with tempfile.TemporaryDirectory() as tmp:
            tools = {
                t.name: t
                for t in build_wallbreaker_tools(
                    graph,
                    "default",
                    tmp,
                    sandbox=_BypassLocalSandbox(),  # type: ignore[arg-type]
                )
            }
            record_tool = tools["record_gate_verdict"]
            replay_tool = tools["replay_in_sandbox"]

            # Cannot mark sandbox_confirmed before replay_in_sandbox actually ran
            with self.assertRaises(AgentGuardrailError):
                record_tool.execute(
                    {
                        "chain_id": "c-1",
                        "gate_id": "gate-p3-waf",
                        "layer": "waf",
                        "stage": "waf_bypass",
                        "verdict": "bypassed",
                        "verification_level": "sandbox_confirmed",
                        "description": "Forged sandbox verdict",
                        "evidences": [{"source": "sandbox", "location": "fake", "summary": "forged"}],
                    }
                )

            replay_tool.execute({"chain_id": "c-1"})

            # Contradicting verdict (BLOCKED when replay observed BYPASSED) is still rejected
            with self.assertRaises(AgentGuardrailError):
                record_tool.execute(
                    {
                        "chain_id": "c-1",
                        "gate_id": "gate-p3-waf",
                        "layer": "waf",
                        "stage": "waf_bypass",
                        "verdict": "blocked",
                        "verification_level": "sandbox_confirmed",
                        "description": "Contradicts replay",
                        "evidences": [{"source": "sandbox", "location": "fake", "summary": "wrong"}],
                    }
                )

            ok = record_tool.execute(
                {
                    "chain_id": "c-1",
                    "gate_id": "gate-p3-waf",
                    "layer": "waf",
                    "stage": "waf_bypass",
                    "verdict": "bypassed",
                    "verification_level": "sandbox_confirmed",
                    "description": "Observed bypass",
                    "evidences": [{"source": "sandbox", "location": "/api/items", "summary": "http 200"}],
                }
            )
            self.assertEqual(ok["verdict"], "bypassed")


class GateVerdictToolSchemaTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_record_gate_verdict_schema_has_enums(self) -> None:
        props = RecordGateVerdictTool.input_schema["properties"]
        self.assertEqual(props["layer"]["enum"], [e.value for e in ControlLayer])
        self.assertEqual(props["stage"]["enum"], [e.value for e in KillChainStage])
        self.assertEqual(props["verdict"]["enum"], [e.value for e in GateVerdict])
        self.assertEqual(
            props["verification_level"]["enum"], [e.value for e in VerificationLevel]
        )

    def test_record_gate_verdict_unverified_raises_recoverable_tool_input_error(self) -> None:
        store = SecurityGraph()
        store.save_chain(
            AttackChain(
                chain_id="p:c1",
                target_node_id="sink:1",
                path_node_ids=["entry", "sink:1"],
                project_id="p",
            )
        )
        tool = RecordGateVerdictTool(store, "p", verified_sandbox_gates={})
        with self.assertRaises(ToolInputError) as ctx:
            tool.execute(
                {
                    "chain_id": "p:c1",
                    "gate_id": "gate-p3-waf",
                    "layer": "waf",
                    "stage": "waf_bypass",
                    "verdict": "blocked",
                    "verification_level": "sandbox_confirmed",
                    "description": "claimed without session replay",
                    "evidences": [{"source": "s", "location": "l", "summary": "x"}],
                }
            )
        self.assertIsInstance(ctx.exception, AgentGuardrailError)
        self.assertIn("poll_sandbox_probes", str(ctx.exception))

    def test_record_gate_verdict_layer_change_is_recoverable(self) -> None:
        store = SecurityGraph()
        store.save_chain(
            AttackChain(
                chain_id="p:c2",
                target_node_id="sink:2",
                path_node_ids=["entry", "sink:2"],
                gates=[
                    ControlGate(
                        gate_id="gate-p3-waf",
                        layer=ControlLayer.WAF,
                        stage=KillChainStage.WAF_BYPASS,
                        description="waf gate",
                        verdict=GateVerdict.UNKNOWN,
                    )
                ],
                project_id="p",
            )
        )
        tool = RecordGateVerdictTool(store, "p")
        with self.assertRaises(ToolInputError) as ctx:
            tool.execute(
                {
                    "chain_id": "p:c2",
                    "gate_id": "gate-p3-waf",
                    "layer": "code",
                    "stage": "waf_bypass",
                    "verdict": "blocked",
                    "verification_level": "static_analysis",
                    "description": "wrong layer",
                    "evidences": [{"source": "s", "location": "l", "summary": "x"}],
                }
            )
        self.assertIsInstance(ctx.exception, AgentGuardrailError)
        self.assertIn("separate gate_id", str(ctx.exception))

    def test_record_gate_verdict_evidence_failures_are_recoverable(self) -> None:
        store = SecurityGraph()
        store.save_chain(
            AttackChain(
                chain_id="p:ev",
                target_node_id="sink:ev",
                path_node_ids=["entry", "sink:ev"],
                project_id="p",
            )
        )
        tool = RecordGateVerdictTool(
            store,
            "p",
            receipt_resolver=lambda ref: "HTTP 200 OK body=ADMIN" if ref == "receipt:r1" else None,
        )
        # Missing evidences must raise ToolInputError (subclass of AgentGuardrailError).
        with self.assertRaises(ToolInputError) as ctx_empty:
            tool.execute(
                {
                    "chain_id": "p:ev",
                    "gate_id": "gate-code",
                    "layer": "code",
                    "stage": "privilege_escalation",
                    "verdict": "bypassed",
                    "verification_level": "static_analysis",
                    "description": "missing evidence",
                    "evidences": [],
                }
            )
        self.assertIsInstance(ctx_empty.exception, AgentGuardrailError)
        self.assertIn("Evidence", str(ctx_empty.exception))

        # Unknown receipt_id must raise recoverable ToolInputError.
        with self.assertRaises(ToolInputError) as ctx_missing:
            tool.execute(
                {
                    "chain_id": "p:ev",
                    "gate_id": "gate-code",
                    "layer": "code",
                    "stage": "privilege_escalation",
                    "verdict": "bypassed",
                    "verification_level": "static_analysis",
                    "description": "unknown receipt",
                    "evidences": [
                        {
                            "source": "sandbox",
                            "location": "GET /admin",
                            "summary": 'quote="ADMIN"',
                            "raw_ref": "receipt:does-not-exist",
                        }
                    ],
                }
            )
        self.assertIn("unknown receipt", str(ctx_missing.exception))

        # Mismatched verbatim quote must raise recoverable ToolInputError.
        with self.assertRaises(ToolInputError) as ctx_quote:
            tool.execute(
                {
                    "chain_id": "p:ev",
                    "gate_id": "gate-code",
                    "layer": "code",
                    "stage": "privilege_escalation",
                    "verdict": "bypassed",
                    "verification_level": "static_analysis",
                    "description": "bad quote",
                    "evidences": [
                        {
                            "source": "sandbox",
                            "location": "GET /admin",
                            "summary": 'quote="WRONG_QUOTE"',
                            "raw_ref": "receipt:r1",
                        }
                    ],
                }
            )
        self.assertIn("WRONG_QUOTE", str(ctx_quote.exception))

    def test_record_gate_verdict_evidence_schema_and_aliases(self) -> None:
        store = SecurityGraph()
        chain = AttackChain(
            chain_id="p:c:1",
            target_node_id="sink:1",
            anchor_node_id="sink:1",
            path_node_ids=["ep:1", "sink:1"],
            project_id="p",
            gates=[
                ControlGate(
                    gate_id="gate-p3-perimeter",
                    layer=ControlLayer.CLOUD,
                    stage=KillChainStage.PERIMETER_EXPOSURE,
                    description="perimeter",
                    verdict=GateVerdict.UNKNOWN,
                )
            ],
            status=ChainStatus.NEEDS_SANDBOX_CHECK,
        )
        store.save_chain(chain)
        tool = RecordGateVerdictTool(store, "p")

        ev_schema = tool.input_schema["properties"]["evidences"]
        self.assertIn("items", ev_schema)
        self.assertIn("summary", ev_schema["items"]["properties"])
        self.assertIn("quote=", ev_schema["items"]["properties"]["raw_ref"]["description"])

        # QueryGraphTool supports provenance and node_id_prefix filtering
        store.upsert_node(
            SecurityNode(
                node_id="sink:stateful:rcpt-demo",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="Stateful finding",
                provenance=GraphProvenance.AGENT_ANCHORED,
                review_status=ReviewStatus.CONFIRMED,
                project_id="p",
            )
        )
        store.upsert_node(
            SecurityNode(
                node_id="sink:sast:1",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="SAST finding",
                provenance=GraphProvenance.COLLECTOR,
                project_id="p",
            )
        )
        qtool = QueryGraphTool(store, "p", RegexRedactor())
        qres = qtool.execute({"provenance": "agent_anchored", "node_id_prefix": "sink:stateful:"})
        self.assertEqual(qres["total_count"], 1)
        self.assertEqual(qres["nodes"][0]["node_id"], "sink:stateful:rcpt-demo")
        self.assertEqual(qres["nodes"][0]["provenance"], "agent_anchored")

        # Missing summary raises descriptive message instead of raw KeyError('summary')
        with self.assertRaises(ToolInputError) as ctx:
            tool.execute(
                {
                    "chain_id": "p:c:1",
                    "gate_id": "gate-p3-perimeter",
                    "layer": "cloud",
                    "stage": "perimeter_exposure",
                    "verdict": "blocked",
                    "verification_level": "static_analysis",
                    "description": "blocked by lock",
                    "evidences": [{"source": "test", "location": "/install"}],
                }
            )
        self.assertIn("non-empty 'summary' string", str(ctx.exception))

        # Common alias 'note' is accepted cleanly
        res = tool.execute(
            {
                "chain_id": "p:c:1",
                "gate_id": "gate-p3-perimeter",
                "layer": "cloud",
                "stage": "perimeter_exposure",
                "verdict": "blocked",
                "verification_level": "static_analysis",
                "description": "blocked by lock",
                "evidences": [
                    {"source": "code-audit", "location": "inc.php:317", "note": "install.lock enforced"}
                ],
            }
        )
        self.assertEqual(res["verdict"], "blocked")


if __name__ == "__main__":
    unittest.main()
