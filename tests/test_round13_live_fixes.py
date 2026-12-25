"""Regression tests for Round 13 live-fire exercise defects."""

from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path
from typing import Any

from wallfacer.agentcore import RegexRedactor, ToolInputError
from wallfacer.agentcore.code_tools import ReadCodeContextTool
from wallfacer.agentcore.confinement import CodeAuditSessionState
from wallfacer.agentcore.graph_tools import QueryGraphTool, RecordGateVerdictTool
from wallfacer.agentcore.probe_tools import PollSandboxProbesTool, SubmitSandboxProbeTool
from wallfacer.agentcore.session_tools import (
    AnchorRuntimeObservationTool,
    RecordStatefulFindingTool,
    SandboxDiffRequestTool,
)
from wallfacer.deduction.frontier import derive_frontier_feedback
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlGate,
    ControlLayer,
    Evidence,
    ExecutionObservation,
    ExploitHypothesis,
    GateVerdict,
    GraphProvenance,
    KillChainStage,
    NodeType,
    ObservationOutcome,
    RelationType,
    ReviewStatus,
    SandboxReplayResult,
    SandboxTier,
    SecurityEdge,
    SecurityNode,
)
from wallfacer.sandbox.http_session import DEFAULT_SESSION_MAX_STEPS, SandboxHttpSession
from wallfacer.sandbox.probe_dispatcher import AsyncProbeDispatcher
from wallfacer.sandbox.probe_profile import (
    ProbeResponse,
    _validate_sink_spec,
    evaluate_sink,
)


class _DummySandbox:
    """Minimal sandbox stub for AsyncProbeDispatcher tests."""

    def replay_task(self, chain: AttackChain, task: Any, cancel_event: Any = None) -> ExecutionObservation:
        _ = (chain, cancel_event)
        return ExecutionObservation(
            task_id=task.task_id,
            chain_id=task.chain_id,
            gate_id=task.gate_id,
            outcome=ObservationOutcome.BLOCKED,
            replay_result=SandboxReplayResult(
                chain_id=task.chain_id,
                gate_id=task.gate_id,
                waf_blocked=True,
                sink_triggered=False,
                http_status=403,
                probe_executed=True,
                sandbox_tier=SandboxTier.LAB,
            ),
            evidences=(
                Evidence(
                    source="live-target-probe:waf",
                    location="http://127.0.0.1:18080/test",
                    summary="blocked 403",
                ),
            ),
            project_id=task.project_id,
        )


class Round13LiveFixesTests(unittest.TestCase):
    def test_default_session_max_steps_aligned_with_agent_budget(self) -> None:
        self.assertGreaterEqual(DEFAULT_SESSION_MAX_STEPS, 200)

    def test_session_record_captures_true_length_and_hash_for_large_html(self) -> None:
        prefix = "<html><head>" + ("x" * 5000) + "</head><body>"
        bodies = {
            "anonymous": prefix + "<form>Login Form</form></body></html>",
            "admin": prefix + "<section>Admin Security Controls " + ("y" * 4000) + "</section></body></html>",
        }

        def fake_requester(
            method: str,
            base_url: str,
            entry_point: str,
            params: dict[str, str],
            headers: dict[str, str],
            body: str | None,
            host_header: str = "",
            timeout: int = 15,
        ) -> ProbeResponse:
            _ = (method, params, body, host_header, timeout)
            role = "admin" if "X-Role" in headers and headers["X-Role"] == "admin" else "anonymous"
            return ProbeResponse(
                status=200,
                headers={"Content-Type": "text/html"},
                body=bodies[role],
                url=f"{base_url}{entry_point}",
            )

        class _RoleHeaderProvider:
            def get_headers(self, profile: str | None = None, *, force_refresh: bool = False) -> dict[str, str]:
                _ = force_refresh
                return {"X-Role": str(profile or "anonymous")}

            def can_refresh(self, profile: str | None = None) -> bool:
                _ = profile
                return False

            def secret_values(self) -> tuple[str, ...]:
                return ()

        session = SandboxHttpSession(
            waf_base_url="http://127.0.0.1:18080",
            auth_provider=_RoleHeaderProvider(),  # type: ignore[arg-type]
            requester=fake_requester,
        )
        diff_tool = SandboxDiffRequestTool(session)
        out = diff_tool.execute(
            {"path": "/admin/security.php", "profiles": ["anonymous", "admin"]}
        )
        self.assertEqual(out["status_codes"], {"anonymous": 200, "admin": 200})
        self.assertFalse(out["status_diverged"])
        self.assertTrue(out["body_diverged"])
        self.assertEqual(out["content_lengths"]["anonymous"], len(bodies["anonymous"]))
        self.assertEqual(out["content_lengths"]["admin"], len(bodies["admin"]))
        self.assertGreater(out["length_spread"], 3000)
        self.assertTrue(out["diff_beyond_snippet"])
        self.assertIsNone(out["first_diff_offset"])

        # Also test divergence past 400 chars but inside 4096-byte snippet.
        short_prefix = "<html><head>" + ("a" * 600) + "</head><body>"
        bodies["anonymous"] = short_prefix + "LOGIN_REQUIRED</body></html>"
        bodies["admin"] = short_prefix + "ADMIN_DASHBOARD_OK</body></html>"
        out2 = diff_tool.execute(
            {"path": "/admin/panel.php", "profiles": ["anonymous", "admin"]}
        )
        self.assertTrue(out2["body_diverged"])
        self.assertFalse(out2["diff_beyond_snippet"])
        self.assertIsNotNone(out2["first_diff_offset"])
        self.assertGreaterEqual(out2["first_diff_offset"], 600)
        self.assertIn("LOGIN_REQUIRED", out2["diff_excerpts"]["anonymous"])
        self.assertIn("ADMIN_DASHBOARD_OK", out2["diff_excerpts"]["admin"])
        expected_hash = hashlib.sha256(bodies["admin"].encode("utf-8")).hexdigest()[:16]
        self.assertEqual(out2["per_profile"]["admin"]["body_sha256"], expected_hash)

    def test_body_regex_accepts_pattern_alias_and_value(self) -> None:
        resp = ProbeResponse(
            status=200,
            headers={},
            body="<h1>Documentation and examples for theme</h1>",
            url="http://127.0.0.1:18080/admin/tools/ui/components/test_buttons.php",
        )
        spec_pattern = {
            "type": "body_regex",
            "pattern": "Documentation and examples for theme|test_buttons",
        }
        self.assertIsNone(_validate_sink_spec(spec_pattern))
        matched, detail = evaluate_sink(spec_pattern, resp)
        self.assertTrue(matched, detail)

        spec_value = {"type": "body_regex", "value": "Documentation and examples"}
        self.assertIsNone(_validate_sink_spec(spec_value))
        matched_val, _ = evaluate_sink(spec_value, resp)
        self.assertTrue(matched_val)

        spec_empty = {"type": "body_regex", "pattern": ""}
        self.assertIsNotNone(_validate_sink_spec(spec_empty))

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

    def test_poll_sandbox_probes_deduplicates_delivered_terminal_jobs(self) -> None:
        store = SecurityGraph()
        chain = AttackChain(
            chain_id="p:c:poll",
            target_node_id="sink:1",
            anchor_node_id="sink:1",
            path_node_ids=["ep:1", "sink:1"],
            project_id="p",
            exploit_hypothesis=ExploitHypothesis("SQLi", "HTTP", "/test", "1'"),
            status=ChainStatus.NEEDS_SANDBOX_CHECK,
        )
        store.save_chain(chain)
        verified: dict[tuple[str, str], set[GateVerdict]] = {}
        with AsyncProbeDispatcher(_DummySandbox(), max_workers=2) as dispatcher:  # type: ignore[arg-type]
            submit_tool = SubmitSandboxProbeTool(store, "p", dispatcher)
            poll_tool = PollSandboxProbesTool(store, "p", dispatcher, verified_sandbox_gates=verified)

            self.assertIn("waf_bypass", submit_tool.input_schema["properties"]["stage"]["description"])
            sub = submit_tool.execute({"chain_id": "p:c:poll", "gate_id": "gate-p3-waf"})
            job_id = sub["job_id"]

            first = poll_tool.execute({"timeout": 5.0})
            self.assertEqual(len(first["jobs"]), 1)
            self.assertEqual(first["jobs"][0]["job_id"], job_id)

            # Second poll without job_ids skips already-delivered terminal job
            second = poll_tool.execute({"timeout": 0.1})
            self.assertEqual(second["jobs"], [])

            # Explicit job_ids or include_delivered=True still retrieves it
            explicit = poll_tool.execute({"job_ids": [job_id], "timeout": 0.1})
            self.assertEqual(len(explicit["jobs"]), 1)
            reinclude = poll_tool.execute({"include_delivered": True, "timeout": 0.1})
            self.assertEqual(len(reinclude["jobs"]), 1)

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
