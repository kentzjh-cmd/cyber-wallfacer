"""Regression tests for Phase 2 (N6) adversarial least-resistance greedy frontier."""

from __future__ import annotations

import json
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from wallfacer.agentcore import RegexRedactor, ScriptedLLMClient, ToolInputError
from wallfacer.agentcore.code_tools import ReadCodeContextTool
from wallfacer.agentcore.graph_tools import GetPriorityFrontierTool
from wallfacer.agentcore.session_tools import (
    AnchorRuntimeObservationTool,
    RecordStatefulFindingTool,
    SandboxDiffRequestTool,
    SandboxHttpRequestTool,
    build_session_tools,
)
from wallfacer.agentcore.tools import build_wallbreaker_tools
from wallfacer.deduction.agent_engine import WallbreakerAgentEngine
from wallfacer.deduction.code_audit import CodeAuditAgent
from wallfacer.deduction.context_brief import (
    build_cross_layer_brief,
    classify_auth_profile_tier,
)
from wallfacer.deduction.frontier import (
    derive_frontier_feedback,
    rank_frontier_chains,
)
from wallfacer.graph import SecurityGraph
from wallfacer.guardrails.confinement import CodeAuditSessionState
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    ExploitHypothesis,
    GateVerdict,
    GraphProvenance,
    KillChainStage,
    NodeType,
    RelationType,
    ReviewStatus,
    SecurityEdge,
    SecurityNode,
    VerificationLevel,
)
from wallfacer.sandbox.http_session import SandboxHttpSession
from wallfacer.sandbox.probe_profile import ProbeResponse


def _make_chain(
    chain_id: str,
    entry_id: str,
    target_id: str,
    *,
    status: ChainStatus = ChainStatus.NEEDS_SANDBOX_CHECK,
    gates: tuple[ControlGate, ...] = (),
    hypothesis: ExploitHypothesis | None = None,
) -> AttackChain:
    return AttackChain(
        chain_id=chain_id,
        project_id="proj-p2",
        target_node_id=target_id,
        path_node_ids=[entry_id, target_id],
        gates=list(gates),
        status=status,
        exploit_hypothesis=hypothesis,
    )


@dataclass
class _StubRecord:
    receipt_id: str
    status_code: int
    body_snippet: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "raw_ref": f"receipt:{self.receipt_id}",
            "status_code": self.status_code,
            "body_snippet": self.body_snippet,
        }


class _StubHttpSession:
    def __init__(self, responses: dict[str, _StubRecord]) -> None:
        self._responses = responses
        self._steps = 0
        self._max_steps = 20

    @property
    def max_steps(self) -> int:
        return self._max_steps

    @property
    def steps_used(self) -> int:
        return self._steps

    def request(self, **kwargs: Any) -> _StubRecord:
        self._steps += 1
        profile = str(kwargs.get("auth_profile") or "anonymous")
        if profile not in self._responses:
            raise ValueError(f"Unknown auth_profile: {profile}")
        return self._responses[profile]

    def reset(self, *, session_id: str | None = None) -> dict[str, Any]:
        return {"reset": session_id or "all"}

    def receipt_resolver(self) -> Any:
        return lambda _rid: None

    def replay_closure(self, **_kwargs: Any) -> dict[str, Any]:
        return {"closed": False}


def _audit_payload(llm: ScriptedLLMClient, index: int) -> dict[str, Any]:
    """Return the audit context payload the agent sent to the model in batch *index*."""
    content = str(llm.recorded_messages[index][-1]["content"])
    start = content.index('{"project_id"')
    payload, _ = json.JSONDecoder().raw_decode(content[start:])
    return dict(payload)


class TestGreedyFrontierScheduler(unittest.TestCase):
    def setUp(self) -> None:
        self.store = SecurityGraph()
        self.project_id = "proj-p2"

    def test_pre_auth_anchored_high_impact_outranks_privileged_unknown(self) -> None:
        self.store.upsert_node(
            SecurityNode(
                node_id="ep:open",
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name="/public/upload",
                project_id=self.project_id,
                attributes={"auth_required": False},
            )
        )
        self.store.upsert_node(
            SecurityNode(
                node_id="ep:admin",
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name="/admin/debug",
                project_id=self.project_id,
                attributes={"auth_required": True},
            )
        )
        self.store.upsert_node(
            SecurityNode(
                node_id="sink:rce",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="write_file",
                project_id=self.project_id,
                provenance=GraphProvenance.AGENT_ANCHORED,
                attributes={"vuln_type": "CODE_EXEC", "file": "app/upload.php"},
            )
        )
        self.store.upsert_node(
            SecurityNode(
                node_id="sink:unknown",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="unknown",
                project_id=self.project_id,
                attributes={},
            )
        )

        c_low_res = _make_chain(
            "chain:low-res",
            "ep:open",
            "sink:rce",
            hypothesis=ExploitHypothesis(
                vuln_type="CODE_EXEC",
                vector="POST /public/upload",
                entry_point="/public/upload",
                minimal_payload="probe",
            ),
        )
        c_high_res = _make_chain("chain:high-res", "ep:admin", "sink:unknown")

        ranked = rank_frontier_chains(
            [c_high_res, c_low_res],
            self.store,
            project_id=self.project_id,
        )
        self.assertEqual([r.chain.chain_id for r in ranked], ["chain:low-res", "chain:high-res"])
        self.assertGreater(ranked[0].score, ranked[1].score)
        self.assertIn("pre_auth_or_open", ranked[0].resistance_tags)
        self.assertIn("agent_anchored", ranked[0].resistance_tags)

    def test_root_key_diversity_caps_duplicate_variants_in_top_window(self) -> None:
        self.store.upsert_node(
            SecurityNode(
                node_id="sink:a",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="sink_a",
                project_id=self.project_id,
                provenance=GraphProvenance.AGENT_ANCHORED,
                attributes={"vuln_type": "CODE_EXEC", "file": "a.php"},
            )
        )
        self.store.upsert_node(
            SecurityNode(
                node_id="sink:b",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="sink_b",
                project_id=self.project_id,
                attributes={"vuln_type": "IDOR", "file": "b.php"},
            )
        )
        chains = [
            _make_chain("c:a1", "ep:1", "sink:a"),
            _make_chain("c:a2", "ep:1", "sink:a"),
            _make_chain("c:a3", "ep:1", "sink:a"),
            _make_chain("c:b1", "ep:2", "sink:b"),
        ]
        ranked = rank_frontier_chains(
            chains,
            self.store,
            project_id=self.project_id,
            max_per_root=2,
            limit=3,
        )
        ids = [r.chain.chain_id for r in ranked]
        self.assertIn("c:b1", ids)
        self.assertEqual(ids.count("c:a3"), 0)

    def test_dynamic_dead_end_pruning_and_foothold_unlock(self) -> None:
        self.store.upsert_node(
            SecurityNode(
                node_id="sink:shared",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="shared",
                project_id=self.project_id,
                attributes={"vuln_type": "IDOR", "file": "mod/x.php"},
            )
        )
        self.store.upsert_node(
            SecurityNode(
                node_id="sink:other",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="other",
                project_id=self.project_id,
                attributes={"vuln_type": "IDOR", "file": "mod/y.php"},
            )
        )
        blocked_gate = ControlGate(
            gate_id="gate:waf",
            layer=ControlLayer.WAF,
            stage=KillChainStage.WAF_BYPASS,
            verdict=GateVerdict.BLOCKED,
            verification_level=VerificationLevel.SANDBOX_CONFIRMED,
            description="WAF blocked in sandbox",
        )
        c_mitigated = _make_chain(
            "c:dead",
            "ep:x",
            "sink:shared",
            status=ChainStatus.MITIGATED,
            gates=(blocked_gate,),
        )
        c_sibling = _make_chain("c:sibling", "ep:x", "sink:shared")
        c_unlocked = _make_chain("c:unlocked", "ep:foothold", "sink:other")
        self.store.upsert_node(
            SecurityNode(
                node_id="obs:stateful:1",
                node_type=NodeType.VULNERABILITY,
                layer=ControlLayer.CODE,
                name="exposed_route",
                project_id=self.project_id,
                provenance=GraphProvenance.AGENT_ANCHORED,
                attributes={"endpoint_node_id": "ep:foothold", "stateful_verified": True},
            )
        )
        for c in (c_mitigated, c_sibling, c_unlocked):
            self.store.save_chain(c)

        fb = derive_frontier_feedback(
            self.store,
            self.project_id,
            [c_mitigated, c_sibling, c_unlocked],
        )
        self.assertIn("ep:x->mod/x.php", fb.blocked_root_keys)
        self.assertIn("ep:foothold", fb.unlocked_node_ids)

        ranked = rank_frontier_chains(
            [c_mitigated, c_sibling, c_unlocked],
            self.store,
            project_id=self.project_id,
            feedback=fb,
        )
        self.assertEqual([r.chain.chain_id for r in ranked], ["c:unlocked", "c:sibling"])
        self.assertIn("unlocked_by_foothold", ranked[0].resistance_tags)
        self.assertIn("pruned_sibling_dead_end", ranked[1].resistance_tags)


class TestPhase2ToolsAndWiring(unittest.TestCase):
    def test_get_priority_frontier_tool_with_provider(self) -> None:
        store = SecurityGraph()
        chain = _make_chain("c:1", "ep:1", "sink:1")
        store.save_chain(chain)
        tool = GetPriorityFrontierTool(
            store,
            "proj-p2",
            frontier_provider=lambda **kw: {
                "project_id": kw["project_id"],
                "returned": 1,
                "frontier": [{"chain_id": "c:1", "frontier_score": 4.2}],
            },
        )
        out = tool.execute({"limit": 5})
        self.assertEqual(out["returned"], 1)
        self.assertEqual(out["frontier"][0]["chain_id"], "c:1")

        with self.assertRaises(ToolInputError):
            tool.execute({"exclude_chain_ids": "not-a-list"})

    def test_sandbox_diff_request_and_extract_fields(self) -> None:
        stub = _StubHttpSession(
            {
                "admin": _StubRecord("rcpt-admin", 200, json.dumps({"id": 42, "secret": "ok"})),
                "user_a": _StubRecord("rcpt-user", 200, json.dumps({"id": 42})),
                "anonymous": _StubRecord("rcpt-anon", 403, "Forbidden token=abc123"),
            }
        )
        diff_tool = SandboxDiffRequestTool(stub)
        diff_out = diff_tool.execute(
            {"method": "GET", "path": "/api/items/42", "profiles": ["admin", "user_a", "anonymous"]}
        )
        self.assertTrue(diff_out["status_diverged"])
        self.assertEqual(diff_out["status_codes"]["admin"], 200)
        self.assertEqual(diff_out["status_codes"]["anonymous"], 403)
        self.assertEqual(diff_out["per_profile"]["admin"]["receipt_id"], "rcpt-admin")
        self.assertEqual(diff_out["per_profile"]["admin"]["raw_ref"], "receipt:rcpt-admin")
        self.assertEqual(diff_out["json_missing_keys_by_profile"]["user_a"], ["secret"])

        with self.assertRaises(ToolInputError):
            diff_tool.execute({"path": "/api/items/42", "profiles": ["only_one"]})

        with self.assertRaises(ToolInputError):
            diff_tool.execute({"path": "/api/items/42", "profiles": ["admin", "admin"]})

        req_tool = SandboxHttpRequestTool(stub)
        req_out = req_tool.execute(
            {
                "path": "/api/items/42",
                "auth_profile": "admin",
                "extract_fields": {"item_id": "json:id"},
            }
        )
        self.assertEqual(req_out["extracted_fields"]["item_id"], 42)

        req_out_re = req_tool.execute(
            {
                "path": "/api/items/42",
                "auth_profile": "anonymous",
                "extract_fields": {"tok": "regex:token=([a-z0-9]+)"},
            }
        )
        self.assertEqual(req_out_re["extracted_fields"]["tok"], "abc123")

        tool_names = {t.name for t in build_session_tools(stub)}
        self.assertIn("sandbox_diff_request", tool_names)

    def test_wallbreaker_tools_and_stage3_prompt_use_frontier(self) -> None:
        store = SecurityGraph()
        tools = build_wallbreaker_tools(
            store=store,
            project_id="proj-p2",
            workspace_root=".",
            frontier_provider=lambda **_kw: {"frontier": []},
        )
        self.assertIn("get_priority_frontier", {t.name for t in tools})

        gate = ControlGate(
            gate_id="gate:waf",
            layer=ControlLayer.WAF,
            stage=KillChainStage.WAF_BYPASS,
            verdict=GateVerdict.BYPASSED,
            verification_level=VerificationLevel.SANDBOX_CONFIRMED,
            description="WAF bypassed in sandbox",
        )
        chain = _make_chain("c:1", "ep:1", "sink:1", gates=(gate,))
        llm = ScriptedLLMClient(
            [{"content": "stage3 done", "tool_calls": [], "usage": {"total_tokens": 5}}]
        )
        engine = WallbreakerAgentEngine(llm_client=llm, workspace_root=".")
        engine.deduce_with_report(store, project_id="proj-p2", initial_chains=[chain])
        prompt = str(llm.recorded_messages[0][-1]["content"])
        self.assertIn("frontier_score", prompt)
        self.assertIn("resistance_tags", prompt)

    def test_code_audit_batches_group_targets_by_shared_resource(self) -> None:
        project_id = "proj-p2"
        store = SecurityGraph()
        for node_id, file in (
            ("ep:a1", "svc/orders.py"),
            ("ep:a2", "svc/orders.py"),
            ("ep:b1", "svc/users.py"),
        ):
            store.upsert_node(
                SecurityNode(
                    node_id=node_id,
                    node_type=NodeType.CODE_ENDPOINT,
                    layer=ControlLayer.CODE,
                    name=node_id,
                    project_id=project_id,
                    attributes={"file": file},
                )
            )

        def _run(group_by_resource: bool) -> tuple[list[dict[str, Any]], int]:
            llm = ScriptedLLMClient(
                [
                    {"content": "done", "tool_calls": [], "usage": {"total_tokens": 5}},
                    {"content": "done", "tool_calls": [], "usage": {"total_tokens": 5}},
                    {"content": "done", "tool_calls": [], "usage": {"total_tokens": 5}},
                ]
            )
            with tempfile.TemporaryDirectory() as tmp:
                report = CodeAuditAgent(
                    llm_client=llm,
                    workspace_root=tmp,
                    batch_size=4,
                    group_by_resource=group_by_resource,
                ).audit(store, project_id=project_id)
            batches = [_audit_payload(llm, index) for index in range(len(report.agent_runs))]
            return batches, len(report.agent_runs)

        grouped, group_count = _run(True)
        # Targets that share one source resource are audited in the same batch,
        # and a different resource gets its own batch.
        self.assertEqual(group_count, 2)
        batch_of: dict[str, int] = {}
        files_of: dict[str, str] = {}
        for index, payload in enumerate(grouped):
            batch_files = set()
            for target in payload["audit_targets"]:
                batch_of[str(target["target_id"])] = index
                files_of[str(target["target_id"])] = str(target.get("file") or "")
                batch_files.add(str(target.get("file") or ""))
            self.assertEqual(len(batch_files), 1, f"batch {index} mixes resources")
        self.assertEqual(files_of["ep:a1"], "svc/orders.py")
        self.assertEqual(files_of["ep:a2"], "svc/orders.py")
        self.assertEqual(files_of["ep:b1"], "svc/users.py")
        self.assertEqual(batch_of["ep:a1"], batch_of["ep:a2"])
        self.assertNotEqual(batch_of["ep:a1"], batch_of["ep:b1"])

        # Without resource grouping the same targets fit into a single batch.
        _ungrouped, ungrouped_count = _run(False)
        self.assertEqual(ungrouped_count, 1)


    def test_role_tier_classification_and_frontier_ordering(self) -> None:
        self.assertEqual(classify_auth_profile_tier("anonymous"), ("anonymous", False))
        self.assertEqual(classify_auth_profile_tier("sales"), ("low_priv", False))
        self.assertEqual(classify_auth_profile_tier("admin"), ("privileged", True))
        self.assertEqual(
            classify_auth_profile_tier("custom_op", {"tier": "low_priv", "is_baseline_oracle": False}),
            ("low_priv", False),
        )

        store = SecurityGraph()
        project_id = "proj-tiers"
        store.upsert_node(
            SecurityNode(
                node_id="ep:open",
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name="/public",
                project_id=project_id,
                attributes={"auth_required": False},
            )
        )
        store.upsert_node(
            SecurityNode(
                node_id="ep:user",
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name="/member/item",
                project_id=project_id,
                attributes={"auth_required": True, "auth_level": "authenticated"},
            )
        )
        store.upsert_node(
            SecurityNode(
                node_id="ep:admin",
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name="/admin/settings",
                project_id=project_id,
                attributes={"auth_required": True, "auth_level": "admin"},
            )
        )
        store.upsert_node(
            SecurityNode(
                node_id="sink:idor",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="handler",
                project_id=project_id,
                attributes={"vuln_type": "IDOR", "file": "handler.py"},
            )
        )

        brief = build_cross_layer_brief(
            store,
            project_id=project_id,
            auth_profiles={
                "admin": {"tier": "privileged"},
                "user_a": {"tier": "low_priv"},
                "user_b": {"tier": "low_priv"},
            },
        )
        self.assertEqual(
            dict(brief.auth_profile_tiers),
            {"admin": "privileged", "user_a": "low_priv", "user_b": "low_priv"},
        )
        self.assertEqual(brief.baseline_oracle_profiles, ("admin",))

        c_open = AttackChain(
            chain_id="c:open",
            project_id=project_id,
            target_node_id="sink:idor",
            path_node_ids=("ep:open", "sink:idor"),
            status=ChainStatus.NEEDS_SANDBOX_CHECK,
        )
        c_user = AttackChain(
            chain_id="c:user",
            project_id=project_id,
            target_node_id="sink:idor",
            path_node_ids=("ep:user", "sink:idor"),
            status=ChainStatus.NEEDS_SANDBOX_CHECK,
        )
        c_admin = AttackChain(
            chain_id="c:admin",
            project_id=project_id,
            target_node_id="sink:idor",
            path_node_ids=("ep:admin", "sink:idor"),
            status=ChainStatus.NEEDS_SANDBOX_CHECK,
        )
        ranked = rank_frontier_chains(
            [c_admin, c_user, c_open],
            store,
            project_id=project_id,
            available_auth_profiles=brief.available_auth_profiles,
            auth_profile_tiers=dict(brief.auth_profile_tiers),
        )
        self.assertEqual([r.chain.chain_id for r in ranked], ["c:open", "c:user", "c:admin"])
        self.assertIn("pre_auth_or_open", ranked[0].resistance_tags)
        self.assertIn("low_priv_foothold", ranked[1].resistance_tags)
        self.assertIn("privileged_oracle_only", ranked[2].resistance_tags)


class StatefulFootholdFrontierFeedbackTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_stateful_finding_unlocks_linked_endpoint_in_frontier_feedback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "app.py"
            src.write_text("def handle():\n    return 'UNAUTH_OK'\n", encoding="utf-8")

            store = SecurityGraph()
            store.upsert_node(
                SecurityNode(
                    node_id="ep:test",
                    node_type=NodeType.CODE_ENDPOINT,
                    layer=ControlLayer.CODE,
                    name="GET /test",
                    attributes={"path": "/test", "method": "GET"},
                    project_id="p",
                )
            )

            def fake_req(
                method: str,
                base_url: str,
                entry_point: str,
                params: dict[str, str],
                headers: dict[str, str],
                body: str | None,
                host_header: str = "",
                timeout: int = 15,
            ) -> ProbeResponse:
                _ = (method, params, headers, body, host_header, timeout)
                return ProbeResponse(
                    status=200,
                    headers={},
                    body="UNAUTH_OK",
                    url=f"{base_url}{entry_point}",
                )

            session = SandboxHttpSession(waf_base_url="http://127.0.0.1:18080", requester=fake_req)
            step = session.request(method="GET", path="/test", auth_profile="anonymous")
            code_session = CodeAuditSessionState()
            ReadCodeContextTool(root, RegexRedactor(), session=code_session).execute(
                {"path": f"{root.name}/app.py", "start_line": 1, "end_line": 2}
            )

            tool = RecordStatefulFindingTool(
                session,
                store=store,
                project_id="p",
                code_roots=[root],
                code_session=code_session,
            )
            self.assertIn("OMIT", tool.input_schema["properties"]["code_quotes"]["description"])
            anchor_tool = AnchorRuntimeObservationTool(
                store=store, project_id="p", code_roots=[root], code_session=code_session
            )
            self.assertIn("OMIT", anchor_tool.input_schema["properties"]["code_quotes"]["description"])

            res = tool.execute(
                {
                    "title": "Unauth test route",
                    "vuln_type": "AUTH_BYPASS",
                    "summary": "Reachable anonymously",
                    "receipt_ids": [step.receipt_id],
                    "entry_point": "/test",
                    "evidence_refs": [f"{root.name}/app.py:1-2"],
                }
            )
            self.assertEqual(res["endpoint_node_id"], "ep:test")
            node = store.get_node(res["node_id"], project_id="p")
            self.assertIsNotNone(node)
            assert node is not None
            self.assertEqual(node.attributes.get("endpoint_node_id"), "ep:test")

            feedback = derive_frontier_feedback(store, "p", [])
            self.assertIn(res["node_id"], feedback.unlocked_node_ids)
            self.assertIn("ep:test", feedback.unlocked_node_ids)

            # Also verify incoming CALLS edge unlocks endpoint even without attribute
            store.upsert_node(
                SecurityNode(
                    node_id="ep:edge-only",
                    node_type=NodeType.CODE_ENDPOINT,
                    layer=ControlLayer.CODE,
                    name="GET /edge-only",
                    project_id="p",
                )
            )
            store.upsert_node(
                SecurityNode(
                    node_id="sink:custom:1",
                    node_type=NodeType.CODE_SINK,
                    layer=ControlLayer.CODE,
                    name="Custom stateful sink",
                    attributes={"verified_by_stateful_session": True},
                    provenance=GraphProvenance.AGENT_ANCHORED,
                    review_status=ReviewStatus.CONFIRMED,
                    project_id="p",
                )
            )
            store.upsert_edge(
                SecurityEdge(
                    source_id="ep:edge-only",
                    target_id="sink:custom:1",
                    relation=RelationType.CALLS,
                    project_id="p",
                )
            )
            feedback2 = derive_frontier_feedback(store, "p", [])
            self.assertIn("sink:custom:1", feedback2.unlocked_node_ids)
            self.assertIn("ep:edge-only", feedback2.unlocked_node_ids)


if __name__ == "__main__":
    unittest.main()
