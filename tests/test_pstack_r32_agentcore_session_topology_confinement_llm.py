"""Round 32 regression tests: session_tools, topology, confinement, and LLM client hardening."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
import urllib.error
from pathlib import Path
from typing import Any
from unittest import mock

from wallfacer.agentcore import RegexRedactor, ToolInputError
from wallfacer.agentcore.confinement import resolve_confined_path, verify_code_anchor
from wallfacer.agentcore.llm import (
    LLMProviderError,
    ModelPool,
    ModelProvider,
    OpenAICompatibleClient,
    RoleScopedClient,
    _classify_status,
    is_live_network_llm_client,
    resolve_client_context_window,
)
from wallfacer.agentcore.session_tools import (
    AnchorRuntimeObservationTool,
    RecordStatefulFindingTool,
    RefuteRuntimeObservationTool,
    ReplayStatefulClosureTool,
)
from wallfacer.agentcore.topology import (
    _find_matching_endpoint,
    _find_matching_ingress,
    _select_app_container,
    wire_stateful_finding_topology,
)
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    ControlLayer,
    EdgeOrigin,
    Evidence,
    EvidenceGrade,
    GraphProvenance,
    NodeType,
    RelationType,
    ReviewStatus,
    SecurityNode,
)
from wallfacer.sandbox.http_session import StatefulClosureReplayResult
from wallfacer.sandbox.receipt import HttpReceipt


def _make_receipt(
    rid: str = "rcpt-0001",
    *,
    method: str = "GET",
    url: str = "http://127.0.0.1:8080/api/orders/1",
    status: int = 200,
    auth_profile: str = "anonymous",
) -> HttpReceipt:
    return HttpReceipt(
        receipt_id=rid,
        method=method,
        url=url,
        request_headers=(),
        request_body="",
        status_code=status,
        response_headers=(),
        response_body_snippet="ok",
        channel="waf",
    )


class _StubSession:
    def __init__(self, receipts: dict[str, HttpReceipt], *, closed: bool = True) -> None:
        self._receipts = receipts
        self._closed = closed
        self.replay_calls = 0

    @property
    def max_steps(self) -> int:
        return 10

    @property
    def steps_used(self) -> int:
        return self.replay_calls

    def receipt_resolver(self) -> Any:
        return lambda rid: self._receipts.get(
            rid[len("receipt:") :] if rid.startswith("receipt:") else rid
        )

    def replay_closure(self, **_kwargs: Any) -> StatefulClosureReplayResult:
        self.replay_calls += 1
        return StatefulClosureReplayResult(
            closed=self._closed,
            attack_blocked=self._closed,
            control_passed=True,
            attack_receipt_ids=("rcpt-replay-1",),
            benign_receipt_ids=("rcpt-benign-1",),
            summary="replayed",
            evidences=(
                Evidence(
                    source="sandbox:stateful-closure-replay",
                    location="GET /api/orders/1#attack-1",
                    summary="HTTP 403",
                    raw_ref="receipt:rcpt-replay-1",
                ),
            ),
        )


class Round32SessionToolsTests(unittest.TestCase):
    def test_refutation_lifecycle_blocks_bypass_and_cascades_to_sink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            code = root / "app.py"
            code.write_text("def handle_order(oid):\n    return db.get(oid)\n", encoding="utf-8")
            store = SecurityGraph()
            pid = "r32-refute"
            rcpt = _make_receipt("rcpt-r1")
            sess = _StubSession({"rcpt-r1": rcpt})

            # 1. Observation refuted via refute_item (ReviewStatus.REFUTED without evidence_grade='refuted')
            store.upsert_node(
                SecurityNode(
                    node_id="obs:stateful:rcpt-r1",
                    node_type=NodeType.RUNTIME_OBSERVATION,
                    layer=ControlLayer.CODE,
                    name="refuted obs",
                    attributes={"entry_point": "/api/orders/1", "method": "GET", "receipt_ids": ["rcpt-r1"]},
                    project_id=pid,
                    review_status=ReviewStatus.REFUTED,
                )
            )
            anchor = AnchorRuntimeObservationTool(store=store, project_id=pid, code_roots=(root,))
            with self.assertRaises(ToolInputError):
                anchor.execute(
                    {
                        "observation_id": "obs:stateful:rcpt-r1",
                        "evidence_refs": ["app.py:1-2"],
                        "code_quotes": {"app.py:1-2": "def handle_order(oid):"},
                    }
                )

            # 2. RecordStatefulFindingTool with evidence_refs rejects sibling refuted obs
            rec = RecordStatefulFindingTool(sess, store=store, project_id=pid, code_roots=(root,))  # type: ignore[arg-type]
            with self.assertRaises(ToolInputError):
                rec.execute(
                    {
                        "title": "Re-report anchored",
                        "vuln_type": "idor",
                        "summary": "should fail",
                        "receipt_ids": ["rcpt-r1"],
                        "evidence_refs": ["app.py:1-2"],
                        "code_quotes": {"app.py:1-2": "def handle_order(oid):"},
                    }
                )

            # 3. Anchor refuses to overwrite a REFUTED target sink
            store.upsert_node(
                SecurityNode(
                    node_id="obs:stateful:rcpt-r2",
                    node_type=NodeType.RUNTIME_OBSERVATION,
                    layer=ControlLayer.CODE,
                    name="obs 2",
                    attributes={"entry_point": "/api/orders/2", "method": "GET", "receipt_ids": ["rcpt-r2"]},
                    project_id=pid,
                )
            )
            store.upsert_node(
                SecurityNode(
                    node_id="sink:stateful:rcpt-r2",
                    node_type=NodeType.CODE_SINK,
                    layer=ControlLayer.CODE,
                    name="refuted sink",
                    project_id=pid,
                    review_status=ReviewStatus.REFUTED,
                )
            )
            with self.assertRaises(ToolInputError):
                anchor.execute(
                    {
                        "observation_id": "obs:stateful:rcpt-r2",
                        "evidence_refs": ["app.py:1-2"],
                        "code_quotes": {"app.py:1-2": "def handle_order(oid):"},
                    }
                )

            # 4. RefuteRuntimeObservationTool cascades refutation to promoted sink
            rcpt3 = _make_receipt("rcpt-r3")
            sess3 = _StubSession({"rcpt-r3": rcpt3})
            store.upsert_node(
                SecurityNode(
                    node_id="obs:stateful:rcpt-r3",
                    node_type=NodeType.RUNTIME_OBSERVATION,
                    layer=ControlLayer.CODE,
                    name="obs 3",
                    attributes={"promoted_node_id": "sink:stateful:rcpt-r3"},
                    project_id=pid,
                )
            )
            store.upsert_node(
                SecurityNode(
                    node_id="sink:stateful:rcpt-r3",
                    node_type=NodeType.CODE_SINK,
                    layer=ControlLayer.CODE,
                    name="sink 3",
                    attributes={"evidence_grade": EvidenceGrade.CODE_ANCHORED.value},
                    project_id=pid,
                    review_status=ReviewStatus.CONFIRMED,
                )
            )
            refute = RefuteRuntimeObservationTool(sess3, store=store, project_id=pid, code_roots=(root,))  # type: ignore[arg-type]
            out = refute.execute(
                {
                    "observation_id": "obs:stateful:rcpt-r3",
                    "rationale": "False positive after code review",
                    "receipt_ids": ["rcpt-r3"],
                }
            )
            self.assertEqual(out["cascaded_sink_id"], "sink:stateful:rcpt-r3")
            cascaded = store.get_node("sink:stateful:rcpt-r3", project_id=pid)
            assert cascaded is not None
            self.assertIs(cascaded.review_status, ReviewStatus.REFUTED)
            self.assertTrue(cascaded.attributes.get("suppressed"))

    def test_edge_provenance_entry_redaction_and_replay_closure_binding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "app.py").write_text("def approve():\n    return True\n", encoding="utf-8")
            store = SecurityGraph()
            pid = "r32-edge"
            store.upsert_node(
                SecurityNode(
                    node_id="ep:post:approve",
                    node_type=NodeType.CODE_ENDPOINT,
                    layer=ControlLayer.CODE,
                    name="POST /api/orders/1",
                    attributes={"path": "/api/orders/1", "methods": ["GET"]},
                    project_id=pid,
                )
            )
            rcpt = _make_receipt("rcpt-e1")
            sess = _StubSession({"rcpt-e1": rcpt})
            rec = RecordStatefulFindingTool(sess, store=store, project_id=pid, code_roots=(root,))  # type: ignore[arg-type]
            fake_sk = "sk-" + "1234567890abcdef1234"
            res = rec.execute(
                {
                    "title": "Token leak in entry point",
                    "vuln_type": "idor",
                    "summary": "s",
                    "entry_point": f"/api/orders/1?api_key={fake_sk}",
                    "receipt_ids": ["rcpt-e1"],
                    "evidence_refs": ["app.py:1-2"],
                    "code_quotes": {"app.py:1-2": "def approve():"},
                }
            )
            sink = store.get_node(res["node_id"], project_id=pid)
            assert sink is not None
            self.assertNotIn(fake_sk, str(sink.attributes.get("entry_point")))

            calls_edges = [e for e in store.list_edges(pid) if e.relation == RelationType.CALLS]
            self.assertTrue(calls_edges)
            for edge in calls_edges:
                self.assertEqual(edge.origin, EdgeOrigin.AGENT_ANCHORED)
                self.assertEqual(edge.provenance, GraphProvenance.AGENT_ANCHORED)
                self.assertEqual(edge.review_status, ReviewStatus.CONFIRMED)

            # ReplayStatefulClosureTool rejects non-list input, pre-checks finding & attack binding
            replay = ReplayStatefulClosureTool(sess, store=store, project_id=pid)  # type: ignore[arg-type]
            with self.assertRaises(ToolInputError):
                replay.execute({"finding_id": res["node_id"], "attack_receipt_ids": "rcpt-e1"})

            mismatch = replay.execute(
                {
                    "finding_id": res["node_id"],
                    "attack_steps": [{"method": "GET", "path": "/nonexistent"}],
                }
            )
            self.assertFalse(mismatch["closure_eligible"])
            self.assertEqual(mismatch["closure_reason"], "attack_mismatch")
            self.assertEqual(sess.replay_calls, 0)

            ok = replay.execute(
                {
                    "finding_id": res["node_id"],
                    "attack_receipt_ids": ["rcpt-e1"],
                }
            )
            self.assertTrue(ok["closure_eligible"])
            self.assertEqual(sess.replay_calls, 1)
            updated_sink = store.get_node(res["node_id"], project_id=pid)
            assert updated_sink is not None
            self.assertTrue(any(ev.raw_ref == "receipt:rcpt-replay-1" for ev in updated_sink.evidence))


class Round32TopologyTests(unittest.TestCase):
    def test_endpoint_priority_container_tokens_ingress_isolation_and_provenance(self) -> None:
        # 1. Deterministic collector template beats ep:agent: exact route; refuted skipped
        nodes = [
            SecurityNode(
                node_id="ep:agent:get:exact",
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name="GET /api/orders/42",
                attributes={"path": "/api/orders/42", "method": "GET"},
                project_id="p",
            ),
            SecurityNode(
                node_id="ep:get:/api/orders/{id}",
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name="GET /api/orders/{id}",
                attributes={"path": "/api/orders/{id}", "method": "GET"},
                project_id="p",
            ),
            SecurityNode(
                node_id="ep:refuted",
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name="GET /api/orders/42",
                attributes={"path": "/api/orders/42", "method": "GET"},
                review_status=ReviewStatus.REFUTED,
                project_id="p",
            ),
        ]
        matched = _find_matching_endpoint(nodes, "GET", "/api/orders/42")
        assert matched is not None
        self.assertEqual(matched.node_id, "ep:get:/api/orders/{id}")

        # 2. _select_app_container rejects single-char/generic substring false match & ambiguous repos
        ctrs = [
            SecurityNode("ctr:/repos/one", NodeType.CONTAINER, ControlLayer.HOST, "one", {"service": "api"}, project_id="p"),
            SecurityNode("ctr:/repos/payment-service", NodeType.CONTAINER, ControlLayer.HOST, "pay", {"service": "billing"}, project_id="p"),
        ]
        self.assertIsNone(_select_app_container(ctrs, "a/api/view.py"))
        picked = _select_app_container(ctrs, "billing/charge.py")
        assert picked is not None
        self.assertEqual(picked.node_id, "ctr:/repos/payment-service")

        # 3. _find_matching_ingress does not fall through across config files and normalizes trailing slash
        ing_other = SecurityNode(
            "ing:default",
            NodeType.INGRESS_ROUTE,
            ControlLayer.CLOUD,
            "default /",
            {"path": "/", "config_file": "proxy/default.conf"},
            project_id="p",
            provenance=GraphProvenance.COLLECTOR,
        )
        ing_api = SecurityNode(
            "ing:api",
            NodeType.INGRESS_ROUTE,
            ControlLayer.CLOUD,
            "api /api/",
            {"path": "/api/", "config_file": "proxy/admin.conf"},
            project_id="p",
            provenance=GraphProvenance.COLLECTOR,
        )
        self.assertIsNone(_find_matching_ingress([ing_other], "/admin", config_file="proxy/admin.conf"))
        found_api = _find_matching_ingress([ing_other, ing_api], "/api", config_file="proxy/admin.conf")
        assert found_api is not None
        self.assertEqual(found_api.node_id, "ing:api")

        # 4. Existing collector INGRESS_ROUTE keeps COLLECTOR provenance; 401 anonymous doesn't stamp auth_required=False
        g = SecurityGraph()
        g.upsert_node(ing_api)
        finding = SecurityNode(
            node_id="sink:stateful:anon401",
            node_type=NodeType.CODE_SINK,
            layer=ControlLayer.CODE,
            name="Admin config leak",
            attributes={
                "verified_by_stateful_session": True,
                "receipt_ids": ["r401"],
                "entry_point": "/api/admin",
                "method": "GET",
                "auth_profile": "anonymous",
                "last_status_code": 401,
                "evidence_grade": "code_anchored",
                "file": "proxy/admin.conf",
                "line": 12,
            },
            evidence=(Evidence("sandbox:stateful-session", "GET /api/admin", "401", raw_ref="receipt:r401"),),
            project_id="p",
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
        )
        g.upsert_node(finding)
        info = wire_stateful_finding_topology(g, "p", finding)
        ing_after = g.get_node("ing:api", project_id="p")
        assert ing_after is not None
        self.assertEqual(ing_after.provenance, GraphProvenance.COLLECTOR)
        ep_after = g.get_node(str(info["endpoint_node_id"]), project_id="p")
        assert ep_after is not None
        self.assertNotIn("auth_required", ep_after.attributes)


class Round32ConfinementAndLlmTests(unittest.TestCase):
    def test_confinement_snapshot_bypass_most_specific_root_and_quote_len(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            sources = ws / "sources"
            repo = ws / "repos" / "app"
            sources.mkdir(parents=True)
            repo.mkdir(parents=True)
            waf_snap = sources / "waf.json"
            waf_snap.write_text('{"rules": []}\n', encoding="utf-8")
            auth_py = repo / "auth.py"
            auth_py.write_text("{ } ;\ndef ok_func():\n    return True\n", encoding="utf-8")

            roots = (ws.resolve(), sources.resolve(), repo.resolve())
            # Most-specific nested root chosen for absolute path
            _cand, matched = resolve_confined_path(roots, str(auth_py))
            self.assertEqual(matched, repo.resolve())

            # Snapshot under ws/sources must be rejected even when ws/sources is a root
            with self.assertRaises(ToolInputError):
                verify_code_anchor(
                    ["sources/waf.json:1-1"],
                    roots=roots,
                    code_quotes={"sources/waf.json:1-1": '{"rules": []}'},
                )

            # Dict-shaped ref works; whitespace-padded "{ } ;" (3 non-ws chars) rejected
            with self.assertRaises(ToolInputError):
                verify_code_anchor(
                    [{"path": "auth.py", "start_line": 1, "end_line": 1}],
                    roots=roots,
                    code_quotes={"auth.py:1-1": "{ } ;"},
                )
            refs, *_ = verify_code_anchor(
                [{"path": "auth.py", "start_line": 2, "end_line": 3}],
                roots=roots,
                code_quotes={"auth.py:2-3": "def ok_func():"},
            )
            self.assertEqual(refs, ("app/auth.py:2-3",))

    def test_llm_classify_3xx_redactor_role_window_overflow_and_retries(self) -> None:
        self.assertEqual(_classify_status(302), "provider_fault")

        # Custom RegexRedactor still gets opaque api_key literal redaction; short key "dev" doesn't poison
        opaque_key = "opaque-relay-" + "secret-99887766"
        c_opaque = OpenAICompatibleClient(
            "http://127.0.0.1:9999",
            "gpt-4o",
            api_key=opaque_key,
            redactor=RegexRedactor(),
        )
        self.assertNotIn(
            opaque_key,
            c_opaque._redactor.redact_text(f"boom {opaque_key}"),
        )
        c_short = OpenAICompatibleClient("http://127.0.0.1:9999", "gpt-4o", api_key="dev")
        self.assertEqual(c_short._redactor.redact_text("device failed"), "device failed")

        # RoleScopedClient inspects only role-eligible providers
        p_big = ModelProvider(
            provider_id="planner",
            client=OpenAICompatibleClient("http://127.0.0.1:9001", "gemini-2.5", context_window=1_000_000),
            roles=frozenset({"planner"}),
        )
        p_small = ModelProvider(
            provider_id="worker",
            client=OpenAICompatibleClient("http://127.0.0.1:9002", "gpt-3.5-turbo", context_window=16_000),
            roles=frozenset({"worker"}),
        )
        pool = ModelPool([p_big, p_small])
        planner_scoped = RoleScopedClient(pool, "planner")
        self.assertEqual(resolve_client_context_window(planner_scoped)[0], 1_000_000)
        self.assertTrue(is_live_network_llm_client(planner_scoped))

        # HTTP 429 with context overflow -> failure_kind='request', retryable=False (no cooldown poison)
        overflow_err = urllib.error.HTTPError(
            "http://127.0.0.1:9001/v1/chat/completions",
            429,
            "Too Many Requests",
            None,  # type: ignore[arg-type]
            io.BytesIO(b'{"error": {"message": "maximum context length exceeded"}}'),
        )
        c_ov = OpenAICompatibleClient(
            "http://127.0.0.1:9001",
            "gpt-4o",
            stream=False,
            max_retries=2,
            retry_backoff_seconds=0.0,
        )
        with mock.patch("urllib.request.urlopen", side_effect=overflow_err):
            with self.assertRaises(LLMProviderError) as ctx:
                c_ov.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(ctx.exception.failure_kind, "request")
        self.assertFalse(ctx.exception.retryable)
        self.assertTrue(ctx.exception.is_context_overflow)

        # Invalid JSON and empty choices retry inside the loop before succeeding
        class _FakeResp:
            def __init__(self, payload: bytes) -> None:
                self._payload = payload

            def read(self, _n: int = -1) -> bytes:
                return self._payload

            def __enter__(self) -> _FakeResp:
                return self

            def __exit__(self, *_a: object) -> None:
                return None

        c_retry = OpenAICompatibleClient(
            "http://127.0.0.1:9001",
            "gpt-4o",
            stream=False,
            max_retries=3,
            retry_backoff_seconds=0.0,
        )
        valid_body = json.dumps({"choices": [{"message": {"role": "assistant", "content": "ok"}}]}).encode("utf-8")
        with mock.patch(
            "urllib.request.urlopen",
            side_effect=[
                _FakeResp(b"<html>proxy hiccup</html>"),
                _FakeResp(b'{"choices": []}'),
                _FakeResp(valid_body),
            ],
        ) as m_open:
            out = c_retry.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(m_open.call_count, 3)
        self.assertEqual(out["content"], "ok")


if __name__ == "__main__":
    unittest.main()
