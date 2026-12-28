"""Unit tests for VerificationContext-driven controlled live probe synthesis (S3-5)."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from wallfacer.agentcore.graph_tools import ReplayInSandboxTool
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ControlGate,
    ControlLayer,
    EdrProfile,
    EntryContract,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    NodeType,
    ObservationOutcome,
    RelationType,
    SecurityEdge,
    SecurityNode,
    SinkCriteria,
    VerificationConfig,
    VerificationContext,
    VerificationLevel,
    VerificationTask,
    VerificationTaskKind,
    WafProfile,
    WafRuleSummary,
    WorkspaceConfig,
)
from wallfacer.sandbox import build_workspace_sandbox
from wallfacer.sandbox.live import (
    SYNTHESIS_CANARY_TOKEN,
    LiveHttpSandbox,
    LiveProbe,
    LiveProbeProfile,
    ProbeResponse,
    UnsafeTargetURLError,
    is_destructive_payload,
    load_probe_profile,
    synthesize_live_probe,
)
from wallfacer.sandbox.live_probe import resolve_static_probe_overrides
from wallfacer.sandbox.probe_profile import evaluate_sink, validate_sink_spec


def _profile(
    *,
    allow_synthesis: bool = True,
    max_synthesized_probes: int = 20,
    probes: tuple[LiveProbe, ...] = (),
    default_block_markers: tuple[str, ...] = (),
) -> LiveProbeProfile:
    return LiveProbeProfile(
        profile_id="synth-test",
        waf_base_url="http://127.0.0.1:8080",
        direct_base_url="http://127.0.0.1:18080",
        waf_host_header="app.local",
        probes=probes,
        default_block_markers=default_block_markers,
        allow_synthesis=allow_synthesis,
        max_synthesized_probes=max_synthesized_probes,
    )


def _context(
    *,
    chain_id: str = "chain-1",
    external_path: str = "/edge/orders/search",
    backend_path: str = "/orders/search",
    allowed_methods: tuple[str, ...] = ("GET",),
    parameter_hints: tuple[str, ...] = ("query:q",),
    vuln_type: str = "SQLi",
    expected_indicator: str = "sink_execution_canary",
) -> VerificationContext:
    return VerificationContext(
        chain_id=chain_id,
        project_id="proj-1",
        entry=EntryContract(
            external_path=external_path,
            backend_path=backend_path,
            allowed_methods=allowed_methods,
            parameter_hints=parameter_hints,
            endpoint_node_id="ep:orders:search",
        ),
        waf=WafProfile(
            policy_ids=("waf-1",),
            effective_mode="block",
            matching_rule_ids=("942100",),
            rules=(
                WafRuleSummary(
                    rule_id="942100",
                    node_id="rule:942100",
                    action="deny",
                    covers_target_vuln=True,
                ),
            ),
        ),
        edr=EdrProfile(enforcement_mode="none"),
        sink=SinkCriteria(
            sink_node_id="sink:1",
            vuln_type=vuln_type,
            expected_indicator=expected_indicator,
        ),
    )


def _chain_with_graph(
    *,
    external_prefix: str = "/edge",
    rewrite_target: str = "/",
    backend_path: str = "/orders/search",
    methods: list[str] | None = None,
    query_params: list[str] | None = None,
    vuln_type: str = "SQLi",
    hypothesis_entry: str = "/orders/search",
) -> tuple[SecurityGraph, AttackChain]:
    graph = SecurityGraph()
    pid = "proj-synth"
    ingress = SecurityNode(
        node_id="ing:edge",
        node_type=NodeType.INGRESS_ROUTE,
        layer=ControlLayer.CLOUD,
        name="nginx-edge",
        attributes={"path_prefix": external_prefix, "rewrite_target": rewrite_target},
        project_id=pid,
    )
    endpoint = SecurityNode(
        node_id="ep:search",
        node_type=NodeType.CODE_ENDPOINT,
        layer=ControlLayer.CODE,
        name="orders.search",
        attributes={
            "path": backend_path,
            "methods": methods if methods is not None else ["GET"],
            "query_params": query_params if query_params is not None else ["q"],
        },
        project_id=pid,
    )
    sink = SecurityNode(
        node_id="sink:sqli",
        node_type=NodeType.CODE_SINK,
        layer=ControlLayer.CODE,
        name="sql_exec",
        attributes={"vuln_type": vuln_type, "file": "app.py", "line": 42},
        project_id=pid,
    )
    for node in (ingress, endpoint, sink):
        graph.add_node(node)
    graph.add_edge(
        SecurityEdge(
            source_id="ing:edge",
            target_id="ep:search",
            relation=RelationType.ALLOWS_TRAFFIC,
            project_id=pid,
        )
    )
    graph.add_edge(
        SecurityEdge(
            source_id="ep:search",
            target_id="sink:sqli",
            relation=RelationType.CALLS,
            project_id=pid,
        )
    )
    chain = AttackChain(
        chain_id="chain:sqli:1",
        target_node_id="sink:sqli",
        anchor_node_id="sink:sqli",
        path_node_ids=["ing:edge", "ep:search", "sink:sqli"],
        project_id=pid,
        exploit_hypothesis=ExploitHypothesis(
            entry_point=hypothesis_entry,
            vector="HTTP probe",
            vuln_type=vuln_type,
        ),
    )
    return graph, chain


class ProbeSynthesisContractTests(unittest.TestCase):
    """Pure contract checks for ``synthesize_live_probe`` and safety guardrails."""

    def test_uses_compiled_external_path_and_effective_waf_defaults(self) -> None:
        base_probe = LiveProbe(
            probe_id="existing-1",
            vuln_type="SQLi",
            entry_point="/other",
            block_markers=("slg-title", "safeline"),
            event_id_pattern=r"slg-event:([a-f0-9]+)",
        )
        profile = _profile(probes=(base_probe,))
        ctx = _context(
            external_path="/api-gateway/v2/orders/search",
            backend_path="/orders/search",
            allowed_methods=("GET",),
            parameter_hints=("query:filter",),
            vuln_type="SQLi",
        )
        # Hypothesis carries stale backend path; context.entry.external_path wins.
        hyp = ExploitHypothesis(entry_point="/orders/search", vector="sqli", vuln_type="SQLi")
        res = synthesize_live_probe(context=ctx, profile=profile, hypothesis=hyp)
        self.assertIsNotNone(res.probe)
        assert res.probe is not None
        self.assertTrue(res.probe.probe_id.startswith("synth:sqli:"))
        self.assertEqual(res.probe.entry_point, "/api-gateway/v2/orders/search")
        self.assertEqual(res.probe.method, "GET")
        self.assertEqual(res.probe.params, {"filter": "' OR '1'='1"})
        self.assertEqual(res.probe.block_markers, ("slg-title", "safeline"))
        self.assertEqual(res.probe.event_id_pattern, r"slg-event:([a-f0-9]+)")

    def test_carrier_placements_json_body_xml_header_cookie_and_path(self) -> None:
        profile = _profile(default_block_markers=("slg-title",))

        # 1. JSON carrier
        json_ctx = _context(
            external_path="/api/orders",
            allowed_methods=("POST",),
            parameter_hints=("json:filter",),
        )
        res_json = synthesize_live_probe(
            context=json_ctx,
            profile=profile,
            overrides={"json": {"limit": 10}},
        )
        assert res_json.probe is not None
        self.assertEqual(res_json.probe.method, "POST")
        self.assertEqual(res_json.probe.headers.get("Content-Type"), "application/json")
        self.assertEqual(
            json.loads(res_json.probe.body or "{}"),
            {"limit": 10, "filter": "' OR '1'='1"},
        )

        # 2. Form body carrier
        form_ctx = _context(
            external_path="/api/login",
            allowed_methods=("POST",),
            parameter_hints=("body:username",),
        )
        res_form = synthesize_live_probe(context=form_ctx, profile=profile)
        assert res_form.probe is not None
        self.assertEqual(res_form.probe.method, "POST")
        self.assertEqual(res_form.probe.headers.get("Content-Type"), "application/x-www-form-urlencoded")
        self.assertIn("username=", res_form.probe.body or "")

        # 3. XXE XML body carrier
        xxe_ctx = _context(
            external_path="/api/xml",
            allowed_methods=("POST",),
            parameter_hints=(),
            vuln_type="XXE",
        )
        res_xxe = synthesize_live_probe(context=xxe_ctx, profile=profile)
        assert res_xxe.probe is not None
        self.assertEqual(res_xxe.probe.headers.get("Content-Type"), "application/xml")
        self.assertIn(SYNTHESIS_CANARY_TOKEN, res_xxe.probe.body or "")

        # 4. Header carrier
        hdr_ctx = _context(
            external_path="/api/profile",
            allowed_methods=("GET",),
            parameter_hints=("header:X-Forwarded-Host",),
            vuln_type="XSS",
        )
        res_hdr = synthesize_live_probe(context=hdr_ctx, profile=profile)
        assert res_hdr.probe is not None
        self.assertIn(SYNTHESIS_CANARY_TOKEN, res_hdr.probe.headers["X-Forwarded-Host"])

        # 5. Cookie carrier
        ck_ctx = _context(
            external_path="/api/session",
            allowed_methods=("GET",),
            parameter_hints=("cookie:session_pref",),
            vuln_type="SSTI",
        )
        res_ck = synthesize_live_probe(
            context=ck_ctx,
            profile=profile,
            overrides={"cookies": {"theme": "dark"}},
        )
        assert res_ck.probe is not None
        cookie_val = res_ck.probe.headers.get("Cookie", "")
        self.assertIn("theme=dark", cookie_val)
        self.assertIn("session_pref={{7*7}}", cookie_val)

        # 6. Path placeholders: target placeholder vs extra placeholder fallback ("1")
        path_ctx = _context(
            external_path="/api/tenants/{tenant_id}/files/<path:subpath>",
            allowed_methods=("GET",),
            parameter_hints=("path:subpath",),
            vuln_type="Path Traversal",
        )
        res_path = synthesize_live_probe(context=path_ctx, profile=profile)
        assert res_path.probe is not None
        self.assertEqual(res_path.probe.entry_point, "/api/tenants/1/files/../../../etc/passwd")

        colon_ctx = _context(
            external_path="/api/users/:id/orders",
            allowed_methods=("GET",),
            parameter_hints=("path:id",),
            vuln_type="SQLi",
        )
        res_colon = synthesize_live_probe(context=colon_ctx, profile=profile)
        assert res_colon.probe is not None
        self.assertTrue(res_colon.probe.entry_point.startswith("/api/users/"))
        self.assertTrue(res_colon.probe.entry_point.endswith("/orders"))
        self.assertNotIn(":id", res_colon.probe.entry_point)

    def test_method_constraints_and_destructive_or_unsafe_inputs_rejected(self) -> None:
        profile = _profile()

        # DELETE rejected even if allowed on endpoint
        del_ctx = _context(allowed_methods=("DELETE",))
        res_del = synthesize_live_probe(context=del_ctx, profile=profile)
        self.assertIsNone(res_del.probe)
        self.assertEqual(res_del.reason, "unsafe_method_for_synthesis")

        # Override method outside allowed_methods rejected
        get_ctx = _context(allowed_methods=("GET",))
        res_mismatch = synthesize_live_probe(
            context=get_ctx,
            profile=profile,
            overrides={"method": "POST"},
        )
        self.assertIsNone(res_mismatch.probe)
        self.assertEqual(res_mismatch.reason, "method_not_allowed")

        # Destructive SQL / OS payloads (raw, URL-encoded, inside params/json) rejected
        for payload in (
            "'; DROP TABLE users;--",
            "1; DELETE FROM orders",
            "$(rm -rf /tmp/data)",
            "%3B%20drop%20table%20orders",
        ):
            with self.subTest(payload=payload):
                self.assertIsNotNone(is_destructive_payload(payload))
                res_bad = synthesize_live_probe(
                    context=get_ctx,
                    profile=profile,
                    overrides={"payload": payload},
                )
                self.assertIsNone(res_bad.probe)
                self.assertEqual(res_bad.reason, "destructive_payload_rejected")

        res_bad_json = synthesize_live_probe(
            context=_context(allowed_methods=("POST",), parameter_hints=("json:q",)),
            profile=profile,
            overrides={"json": {"nested": {"cmd": "rm -rf /"}}},
        )
        self.assertIsNone(res_bad_json.probe)
        self.assertEqual(res_bad_json.reason, "destructive_payload_rejected")

        # Authority injection & CRLF injection rejected
        for bad_path in ("//evil.com/pwn", "@evil.com/pwn", "https://evil.com/pwn", "relative/path"):
            res_entry = synthesize_live_probe(
                context=_context(external_path=bad_path),
                profile=profile,
            )
            self.assertIsNone(res_entry.probe)
            self.assertEqual(res_entry.reason, "invalid_entry_point")

        res_crlf = synthesize_live_probe(
            context=get_ctx,
            profile=profile,
            overrides={"headers": {"X-Test": "ok\r\nEvil: 1"}},
        )
        self.assertIsNone(res_crlf.probe)
        self.assertEqual(res_crlf.reason, "invalid_header_value")

        # Unknown vuln_type without explicit payload cannot synthesize blindly
        unknown_ctx = _context(vuln_type="Unknown")
        res_unknown = synthesize_live_probe(context=unknown_ctx, profile=profile)
        self.assertIsNone(res_unknown.probe)
        self.assertEqual(res_unknown.reason, "unsupported_vuln_type_for_synthesis")

    def test_sink_predicate_precedence_and_profile_default_markers(self) -> None:
        profile = _profile(default_block_markers=("waf-block-banner",))
        ctx_indicator = _context(vuln_type="SQLi", expected_indicator="CUSTOM_DB_ERR")

        # Explicit sink override wins over expected_indicator and template
        res_override = synthesize_live_probe(
            context=ctx_indicator,
            profile=profile,
            overrides={"sink": {"type": "json_min_items", "path": "rows", "value": 3}},
        )
        assert res_override.probe is not None
        self.assertEqual(res_override.probe.sink, {"type": "json_min_items", "path": "rows", "value": 3})

        # Non-default context.sink.expected_indicator wins over template (with regex metacharacters escaped)
        res_ind = synthesize_live_probe(context=ctx_indicator, profile=profile)
        assert res_ind.probe is not None
        self.assertEqual(res_ind.probe.sink, {"type": "body_regex", "value": "CUSTOM_DB_ERR"})

        ctx_meta = _context(vuln_type="SQLi", expected_indicator="sqlite3.Error[1]")
        res_meta = synthesize_live_probe(context=ctx_meta, profile=profile)
        assert res_meta.probe is not None
        self.assertEqual(res_meta.probe.sink, {"type": "body_regex", "value": r"sqlite3\.Error\[1\]"})

        # Otherwise template / canary predicate applies
        ctx_default = _context(vuln_type="Unknown")
        res_canary = synthesize_live_probe(
            context=ctx_default,
            profile=profile,
            overrides={"payload": f"probe:{SYNTHESIS_CANARY_TOKEN}"},
        )
        assert res_canary.probe is not None
        self.assertEqual(res_canary.probe.sink, {"type": "body_regex", "value": SYNTHESIS_CANARY_TOKEN})


class LiveSandboxSynthesisIntegrationTests(unittest.TestCase):
    """Integration checks across LiveHttpSandbox, load_probe_profile, and factory."""

    def test_default_sandbox_keeps_synthesis_disabled(self) -> None:
        graph, chain = _chain_with_graph()
        profile = _profile(allow_synthesis=False)
        sandbox = LiveHttpSandbox(graph, project_id="proj-synth", profile=profile)
        self.assertFalse(sandbox.allow_synthesis)

        replay = sandbox.replay_chain(chain)
        self.assertFalse(replay.probe_executed)

        task = VerificationTask(
            intent_id="t-no-synth",
            chain_id=chain.chain_id,
            gate_id="gate-p3-waf",
            stage=KillChainStage.WAF_BYPASS,
            kind=VerificationTaskKind.GATE_VERIFY,
            hypothesis=chain.exploit_hypothesis,
        )
        obs = sandbox.replay_task(chain, task)
        self.assertEqual(obs.outcome, ObservationOutcome.INCONCLUSIVE)
        self.assertEqual(obs.runtime_artifacts["reason"], "no_probe_match")
        self.assertFalse(obs.runtime_artifacts["probe_synthesized"])

    def test_synthesized_probe_executes_for_task_chain_gate_closure_and_respects_budget(self) -> None:
        graph, chain = _chain_with_graph(
            external_prefix="/edge",
            rewrite_target="/",
            backend_path="/orders/search",
            query_params=["keyword"],
        )
        profile = _profile(
            allow_synthesis=True,
            max_synthesized_probes=2,
            default_block_markers=("slg-title",),
        )
        sandbox = LiveHttpSandbox(graph, project_id="proj-synth", profile=profile)
        seen_calls: list[tuple[str, str, str, dict[str, str]]] = []

        def fake_request(
            method: str,
            base_url: str,
            entry_point: str,
            params: dict[str, str],
            headers: dict[str, str],
            body: str | None,
            **kwargs: Any,
        ) -> ProbeResponse:
            seen_calls.append((method, base_url, entry_point, dict(params)))
            url = f"{base_url}{entry_point}"
            if base_url.endswith(":8080"):
                return ProbeResponse(url=url, status=403, body="<title id='slg-title'>blocked event_id: abcd1234</title>")
            return ProbeResponse(url=url, status=200, body="SQLITE_ERROR near syntax")

        sandbox._request = fake_request  # type: ignore[method-assign]

        # 1. replay_task executes synthesized probe on /edge/orders/search?keyword=...
        task1 = VerificationTask(
            intent_id="t-synth-1",
            chain_id=chain.chain_id,
            gate_id="gate-p3-waf",
            stage=KillChainStage.WAF_BYPASS,
            kind=VerificationTaskKind.GATE_VERIFY,
            hypothesis=chain.exploit_hypothesis,
        )
        obs1 = sandbox.replay_task(chain, task1)
        self.assertEqual(obs1.outcome, ObservationOutcome.BLOCKED)
        self.assertTrue(obs1.runtime_artifacts["probe_synthesized"])
        self.assertEqual(obs1.runtime_artifacts["entry_point"], "/edge/orders/search")
        self.assertEqual(obs1.runtime_artifacts["payload_tested"], {"keyword": "' OR '1'='1"})
        self.assertEqual(obs1.runtime_artifacts["synthesized_probes_executed"], 1)
        self.assertTrue(any(ev.source == "live-target-probe:synthesized" for ev in obs1.evidences))
        self.assertEqual(len(seen_calls), 2)
        self.assertEqual(seen_calls[0][2], "/edge/orders/search")

        # 2. verify_gate consumes budget slot #2
        gate = ControlGate(
            gate_id="gate-p3-waf",
            layer=ControlLayer.WAF,
            stage=KillChainStage.WAF_BYPASS,
            description="WAF check",
            verdict=GateVerdict.UNKNOWN,
        )
        sandbox.verify_gate(chain, gate)
        self.assertEqual(gate.verdict, GateVerdict.BLOCKED)
        self.assertEqual(gate.verification_level, VerificationLevel.SANDBOX_CONFIRMED)
        self.assertEqual(sandbox.synthesized_probes_executed, 2)

        # 3. 3rd synthesized task hits circuit breaker with ZERO extra HTTP requests
        calls_before = len(seen_calls)
        task3 = VerificationTask(
            intent_id="t-synth-3",
            chain_id=chain.chain_id,
            gate_id="gate-p3-waf",
            stage=KillChainStage.WAF_BYPASS,
            kind=VerificationTaskKind.GATE_VERIFY,
            hypothesis=chain.exploit_hypothesis,
        )
        obs3 = sandbox.replay_task(chain, task3)
        self.assertEqual(obs3.outcome, ObservationOutcome.INCONCLUSIVE)
        self.assertEqual(obs3.runtime_artifacts["reason"], "synthesis_budget_exhausted")
        self.assertFalse(obs3.runtime_artifacts["probe_synthesized"])
        self.assertIsNotNone(obs3.replay_result)
        assert obs3.replay_result is not None
        self.assertFalse(obs3.replay_result.probe_executed)
        self.assertEqual(len(seen_calls), calls_before)

    def test_static_probe_precedence_and_destructive_override_rejection(self) -> None:
        graph, chain = _chain_with_graph()
        static_probe = LiveProbe(
            probe_id="static-sqli",
            vuln_type="SQLi",
            entry_point="/orders/search",
            params={"q": "' OR '1'='1"},
            sink={"type": "body_regex", "value": "SQLITE_ERROR"},
        )
        profile = _profile(probes=(static_probe,), allow_synthesis=True)
        sandbox = LiveHttpSandbox(graph, project_id="proj-synth", profile=profile)
        called = 0

        def fake_request(*args: Any, **kwargs: Any) -> ProbeResponse:
            nonlocal called
            called += 1
            return ProbeResponse(url="http://127.0.0.1", status=200, body="SQLITE_ERROR")

        sandbox._request = fake_request  # type: ignore[method-assign]

        # Destructive override rejected even for matched static probe
        bad_task = VerificationTask(
            intent_id="t-destructive",
            chain_id=chain.chain_id,
            gate_id="gate-p3-waf",
            stage=KillChainStage.WAF_BYPASS,
            hypothesis=chain.exploit_hypothesis,
            probe_overrides={"payload": "'; DROP TABLE users;--"},
        )
        bad_obs = sandbox.replay_task(chain, bad_task)
        self.assertEqual(bad_obs.outcome, ObservationOutcome.INCONCLUSIVE)
        self.assertEqual(bad_obs.runtime_artifacts["reason"], "destructive_payload_rejected")
        self.assertEqual(called, 0)

        # Benign task uses static probe without consuming synthesis budget
        good_task = VerificationTask(
            intent_id="t-static",
            chain_id=chain.chain_id,
            gate_id="gate-p3-waf",
            stage=KillChainStage.WAF_BYPASS,
            hypothesis=chain.exploit_hypothesis,
        )
        good_obs = sandbox.replay_task(chain, good_task)
        self.assertEqual(good_obs.outcome, ObservationOutcome.TRIGGERED)
        self.assertFalse(good_obs.runtime_artifacts["probe_synthesized"])
        self.assertEqual(good_obs.runtime_artifacts["probe_id"], "static-sqli")
        self.assertEqual(sandbox.synthesized_probes_executed, 0)

    def test_profile_loader_and_factory_forward_synthesis_options(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profile_file = root / "probes.json"
            profile_file.write_text(
                json.dumps(
                    {
                        "profile_id": "synth-json",
                        "allow_synthesis": True,
                        "max_synthesized_probes": 7,
                        "waf": {
                            "base_url": "http://127.0.0.1:8080",
                            "blocked_status": [403, 429],
                            "block_markers": ["slg-title"],
                            "event_id_pattern": "id:([0-9a-f]+)",
                        },
                        "direct": {"base_url": "http://127.0.0.1:18080"},
                        "probes": [],
                    }
                ),
                encoding="utf-8",
            )
            loaded = load_probe_profile(profile_file)
            self.assertTrue(loaded.allow_synthesis)
            self.assertEqual(loaded.max_synthesized_probes, 7)
            self.assertEqual(loaded.default_blocked_status, (403, 429))
            self.assertEqual(loaded.default_block_markers, ("slg-title",))
            self.assertEqual(loaded.default_event_id_pattern, "id:([0-9a-f]+)")

            ws = WorkspaceConfig(
                project_id="ws-synth",
                name="Synth WS",
                root_dir=str(root),
                verification=VerificationConfig(
                    sandbox="live",
                    probe_profile="probes.json",
                    options={"allow_synthesis": False, "max_synthesized_probes": 3},
                ),
            )
            sb = build_workspace_sandbox(SecurityGraph(), ws)
            self.assertIsInstance(sb, LiveHttpSandbox)
            assert isinstance(sb, LiveHttpSandbox)
            self.assertFalse(sb.allow_synthesis)
            self.assertEqual(sb.max_synthesized_probes, 3)

    def test_loopback_http_server_e2e_synthesized_probe_and_ssrf_guard(self) -> None:
        waf_state = {"block": True}

        class _WafHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                if waf_state["block"]:
                    body = b"<title id='slg-title'>blocked event_id: deadbeef12</title>"
                    self.send_response(403)
                else:
                    body = json.dumps({"ok": True}).encode()
                    self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        class _DirectHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def do_GET(self) -> None:
                qs = parse_qs(urlsplit(self.path).query)
                q_val = (qs.get("q") or [""])[0]
                if "OR '1'='1" in q_val:
                    status = 500
                    body = b"SQLITE_ERROR: near '1': syntax error"
                else:
                    status = 200
                    body = b"empty"
                self.send_response(status)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        waf_srv = HTTPServer(("127.0.0.1", 0), _WafHandler)
        direct_srv = HTTPServer(("127.0.0.1", 0), _DirectHandler)
        t_waf = threading.Thread(target=waf_srv.serve_forever, daemon=True)
        t_direct = threading.Thread(target=direct_srv.serve_forever, daemon=True)
        t_waf.start()
        t_direct.start()
        try:
            graph, chain = _chain_with_graph(
                external_prefix="/edge",
                rewrite_target="/",
                backend_path="/items",
                query_params=["q"],
            )
            profile = LiveProbeProfile(
                profile_id="loopback-e2e",
                waf_base_url=f"http://127.0.0.1:{waf_srv.server_port}",
                direct_base_url=f"http://127.0.0.1:{direct_srv.server_port}",
                default_block_markers=("slg-title",),
                allow_synthesis=True,
            )
            sandbox = LiveHttpSandbox(graph, project_id="proj-synth", profile=profile)
            task = VerificationTask(
                intent_id="t-e2e",
                chain_id=chain.chain_id,
                gate_id="gate-p3-waf",
                stage=KillChainStage.WAF_BYPASS,
                hypothesis=chain.exploit_hypothesis,
            )

            blocked_obs = sandbox.replay_task(chain, task)
            self.assertEqual(blocked_obs.outcome, ObservationOutcome.BLOCKED)
            assert blocked_obs.replay_result is not None
            self.assertTrue(blocked_obs.replay_result.waf_blocked)
            self.assertTrue(blocked_obs.replay_result.sink_triggered)
            self.assertEqual(blocked_obs.replay_result.matched_rule_ids, ("event:deadbeef12",))

            waf_state["block"] = False
            bypassed_obs = sandbox.replay_task(chain, task)
            self.assertEqual(bypassed_obs.outcome, ObservationOutcome.TRIGGERED)
            assert bypassed_obs.replay_result is not None
            self.assertFalse(bypassed_obs.replay_result.waf_blocked)
            self.assertTrue(bypassed_obs.replay_result.sink_triggered)

            with self.assertRaises(UnsafeTargetURLError):
                LiveHttpSandbox(
                    graph,
                    project_id="proj-synth",
                    profile=LiveProbeProfile(
                        profile_id="bad",
                        waf_base_url="https://prod.example.com",
                        direct_base_url=f"http://127.0.0.1:{direct_srv.server_port}",
                    ),
                )
        finally:
            waf_srv.shutdown()
            direct_srv.shutdown()
            waf_srv.server_close()
            direct_srv.server_close()

    def test_wire_bytes_url_and_double_url_encoding_across_carriers(self) -> None:
        captured: list[dict[str, Any]] = []

        class _CaptureHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:
                return

            def _handle(self, method: str) -> None:
                length = int(self.headers.get("Content-Length") or "0")
                raw_body = self.rfile.read(length) if length > 0 else b""
                captured.append(
                    {
                        "method": method,
                        "path": self.path,
                        "body": raw_body,
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                    }
                )
                body = b"{}"
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                self._handle("GET")

            def do_POST(self) -> None:
                self._handle("POST")

        waf_srv = HTTPServer(("127.0.0.1", 0), _CaptureHandler)
        direct_srv = HTTPServer(("127.0.0.1", 0), _CaptureHandler)
        t_waf = threading.Thread(target=waf_srv.serve_forever, daemon=True)
        t_direct = threading.Thread(target=direct_srv.serve_forever, daemon=True)
        t_waf.start()
        t_direct.start()
        try:
            base_kwargs = {
                "waf_base_url": f"http://127.0.0.1:{waf_srv.server_port}",
                "direct_base_url": f"http://127.0.0.1:{direct_srv.server_port}",
                "allow_synthesis": True,
                "max_synthesized_probes": 30,
            }

            def _run_synth(
                *,
                backend_path: str,
                methods: list[str],
                query_params: list[str] | None = None,
                extra_attrs: dict[str, Any] | None = None,
                vuln_type: str = "SQLi",
                overrides: dict[str, Any],
            ) -> dict[str, Any]:
                captured.clear()
                graph, chain = _chain_with_graph(
                    external_prefix="/edge",
                    rewrite_target="/",
                    backend_path=backend_path,
                    methods=methods,
                    query_params=query_params or [],
                    vuln_type=vuln_type,
                )
                if extra_attrs:
                    ep = graph.get_node("ep:search", project_id="proj-synth")
                    assert ep is not None
                    ep.attributes.update(extra_attrs)
                sandbox = LiveHttpSandbox(
                    graph,
                    project_id="proj-synth",
                    profile=LiveProbeProfile(profile_id="wire-test", **base_kwargs),
                )
                task = VerificationTask(
                    intent_id="t-wire",
                    chain_id=chain.chain_id,
                    gate_id="gate-p3-waf",
                    stage=KillChainStage.WAF_BYPASS,
                    hypothesis=chain.exploit_hypothesis,
                    probe_overrides=overrides,
                )
                sandbox.replay_task(chain, task)
                self.assertGreaterEqual(len(captured), 1)
                return captured[0]

            # 1. Query carrier: single %27 for url, %2527 for double_url
            q_url = _run_synth(
                backend_path="/search",
                methods=["GET"],
                query_params=["q"],
                overrides={"payload": "' OR 1=1", "encoding": "url"},
            )
            self.assertIn("%27", q_url["path"])
            self.assertNotIn("%2527", q_url["path"])

            q_dbl = _run_synth(
                backend_path="/search",
                methods=["GET"],
                query_params=["q"],
                overrides={"payload": "' OR 1=1", "encoding": "double_url"},
            )
            self.assertIn("%2527", q_dbl["path"])
            self.assertNotIn("%252527", q_dbl["path"])

            # 2. Form body carrier: urlencode once on transport
            f_url = _run_synth(
                backend_path="/login",
                methods=["POST"],
                extra_attrs={"body_params": ["username"]},
                overrides={"carrier": "body", "payload": "' OR 1=1", "encoding": "url"},
            )
            self.assertIn(b"%27", f_url["body"])
            self.assertNotIn(b"%2527", f_url["body"])

            f_dbl = _run_synth(
                backend_path="/login",
                methods=["POST"],
                extra_attrs={"body_params": ["username"]},
                overrides={"carrier": "body", "payload": "' OR 1=1", "encoding": "double_url"},
            )
            self.assertIn(b"%2527", f_dbl["body"])
            self.assertNotIn(b"%252527", f_dbl["body"])

            # 3. Path carrier (non-path-traversal: SQLi quoted once in _substitute_path_params)
            p_url = _run_synth(
                backend_path="/users/:id/orders",
                methods=["GET"],
                extra_attrs={"path_params": ["id"]},
                overrides={"carrier": "path", "param": "id", "payload": "' OR 1=1", "encoding": "url"},
            )
            self.assertIn("/users/%27", p_url["path"])
            self.assertNotIn("%2527", p_url["path"])

            p_dbl = _run_synth(
                backend_path="/users/:id/orders",
                methods=["GET"],
                extra_attrs={"path_params": ["id"]},
                overrides={"carrier": "path", "param": "id", "payload": "' OR 1=1", "encoding": "double_url"},
            )
            self.assertIn("/users/%2527", p_dbl["path"])
            self.assertNotIn("%252527", p_dbl["path"])

            # 4. Path carrier (Path Traversal: emitted verbatim by _substitute_path_params)
            pt_url = _run_synth(
                backend_path="/files/{subpath}",
                methods=["GET"],
                extra_attrs={"path_params": ["subpath"]},
                vuln_type="Path Traversal",
                overrides={"carrier": "path", "param": "subpath", "payload": "../etc/passwd", "encoding": "url"},
            )
            self.assertIn("..%2Fetc%2Fpasswd", pt_url["path"])
            self.assertNotIn("%252F", pt_url["path"])

            pt_dbl = _run_synth(
                backend_path="/files/{subpath}",
                methods=["GET"],
                extra_attrs={"path_params": ["subpath"]},
                vuln_type="Path Traversal",
                overrides={"carrier": "path", "param": "subpath", "payload": "../etc/passwd", "encoding": "double_url"},
            )
            self.assertIn("..%252Fetc%252Fpasswd", pt_dbl["path"])
            self.assertNotIn("%25252F", pt_dbl["path"])

            # 5. JSON body, XML body, and Header carriers: pre-encoded once or twice
            j_url = _run_synth(
                backend_path="/api/orders",
                methods=["POST"],
                overrides={"carrier": "json", "param": "q", "payload": "' OR 1=1", "encoding": "url"},
            )
            self.assertEqual(json.loads(j_url["body"].decode("utf-8"))["q"], "%27%20OR%201%3D1")

            j_dbl = _run_synth(
                backend_path="/api/orders",
                methods=["POST"],
                overrides={"carrier": "json", "param": "q", "payload": "' OR 1=1", "encoding": "double_url"},
            )
            self.assertEqual(json.loads(j_dbl["body"].decode("utf-8"))["q"], "%2527%2520OR%25201%253D1")

            x_url = _run_synth(
                backend_path="/api/xml",
                methods=["POST"],
                vuln_type="XXE",
                overrides={"carrier": "body", "payload": "' OR 1=1", "encoding": "url"},
            )
            self.assertEqual(x_url["body"], b"%27%20OR%201%3D1")

            h_url = _run_synth(
                backend_path="/api/hdr",
                methods=["GET"],
                extra_attrs={"header_params": ["X-Filter"]},
                overrides={"carrier": "header", "param": "X-Filter", "payload": "' OR 1=1", "encoding": "url"},
            )
            self.assertEqual(h_url["headers"]["x-filter"], "%27%20OR%201%3D1")

            # 6. Static probe override with encoding="url" / "double_url"
            static_probe = LiveProbe(
                probe_id="static-q",
                vuln_type="SQLi",
                entry_point="/edge/search",
                params={"q": "test"},
            )
            graph, chain = _chain_with_graph(
                external_prefix="/edge",
                rewrite_target="/",
                backend_path="/search",
                query_params=["q"],
            )
            static_sandbox = LiveHttpSandbox(
                graph,
                project_id="proj-synth",
                profile=LiveProbeProfile(
                    profile_id="wire-static",
                    probes=(static_probe,),
                    **base_kwargs,
                ),
            )
            captured.clear()
            static_sandbox.replay_task(
                chain,
                VerificationTask(
                    intent_id="t-static-url",
                    chain_id=chain.chain_id,
                    gate_id="gate-p3-waf",
                    stage=KillChainStage.WAF_BYPASS,
                    hypothesis=ExploitHypothesis(entry_point="/edge/search", vector="HTTP", vuln_type="SQLi"),
                    probe_overrides={"payload": "' OR 1=1", "encoding": "url"},
                ),
            )
            self.assertIn("%27", captured[0]["path"])
            self.assertNotIn("%2527", captured[0]["path"])

            captured.clear()
            static_sandbox.replay_task(
                chain,
                VerificationTask(
                    intent_id="t-static-dbl",
                    chain_id=chain.chain_id,
                    gate_id="gate-p3-waf",
                    stage=KillChainStage.WAF_BYPASS,
                    hypothesis=ExploitHypothesis(entry_point="/edge/search", vector="HTTP", vuln_type="SQLi"),
                    probe_overrides={"payload": "' OR 1=1", "encoding": "double_url"},
                ),
            )
            self.assertIn("%2527", captured[0]["path"])
            self.assertNotIn("%252527", captured[0]["path"])
        finally:
            waf_srv.shutdown()
            direct_srv.shutdown()
            waf_srv.server_close()
            direct_srv.server_close()

    def test_static_probe_override_guardrails_aligned_with_synthesis(self) -> None:
        graph, chain = _chain_with_graph(
            external_prefix="/edge",
            rewrite_target="/",
            backend_path="/orders/search",
        )
        concrete_probe = LiveProbe(
            probe_id="static-concrete",
            vuln_type="SQLi",
            entry_point="/edge/orders/search",
            params={"q": "' OR '1'='1"},
        )
        wildcard_probe = LiveProbe(
            probe_id="static-wildcard",
            vuln_type="SQLi",
            entry_point="*",
            wildcard=True,
            params={"q": "' OR '1'='1"},
        )
        called = 0

        def fake_request(*args: Any, **kwargs: Any) -> ProbeResponse:
            nonlocal called
            called += 1
            return ProbeResponse(url="http://127.0.0.1", status=200, body="ok")

        # Concrete static probe checks method, entry_point, headers/cookies destructive payloads
        sandbox = LiveHttpSandbox(
            graph,
            project_id="proj-synth",
            profile=_profile(probes=(concrete_probe,), allow_synthesis=False),
        )
        sandbox._request = fake_request  # type: ignore[method-assign]

        hyp = ExploitHypothesis(entry_point="/edge/orders/search", vector="HTTP", vuln_type="SQLi")
        cases = (
            ("unsafe_method", {"method": "DELETE"}, "unsafe_method_for_synthesis"),
            ("authority_entry", {"entry_point": "//evil.com/pwn"}, "invalid_entry_point"),
            ("scheme_entry", {"entry_point": "https://evil.com/pwn"}, "invalid_entry_point"),
            ("relative_entry", {"entry_point": "relative/path"}, "invalid_entry_point"),
            ("destructive_header", {"headers": {"X-Test": "'; DROP TABLE users;--"}}, "destructive_payload_rejected"),
            ("destructive_cookie", {"cookies": {"pref": "$(rm -rf /tmp/x)"}}, "destructive_payload_rejected"),
        )
        for name, overrides, expected_reason in cases:
            with self.subTest(case=name):
                obs = sandbox.replay_task(
                    chain,
                    VerificationTask(
                        intent_id=f"t-{name}",
                        chain_id=chain.chain_id,
                        gate_id="gate-p3-waf",
                        stage=KillChainStage.WAF_BYPASS,
                        hypothesis=hyp,
                        probe_overrides=overrides,
                    ),
                )
                self.assertEqual(obs.outcome, ObservationOutcome.INCONCLUSIVE)
                self.assertEqual(obs.runtime_artifacts["reason"], expected_reason)
                assert obs.replay_result is not None
                self.assertFalse(obs.replay_result.probe_executed)

        # Wildcard static probe also rejects unsafe hypothesis.entry_point cleanly
        wc_sandbox = LiveHttpSandbox(
            graph,
            project_id="proj-synth",
            profile=_profile(probes=(wildcard_probe,), allow_synthesis=False),
        )
        wc_sandbox._request = fake_request  # type: ignore[method-assign]
        obs_wc = wc_sandbox.replay_task(
            chain,
            VerificationTask(
                intent_id="t-wc-bad-entry",
                chain_id=chain.chain_id,
                gate_id="gate-p3-waf",
                stage=KillChainStage.WAF_BYPASS,
                hypothesis=ExploitHypothesis(entry_point="//evil.com/x", vector="HTTP", vuln_type="SQLi"),
            ),
        )
        self.assertEqual(obs_wc.outcome, ObservationOutcome.INCONCLUSIVE)
        self.assertEqual(obs_wc.runtime_artifacts["reason"], "invalid_entry_point")
        assert obs_wc.replay_result is not None
        self.assertFalse(obs_wc.replay_result.probe_executed)
        self.assertEqual(called, 0)

    def test_non_query_payload_tested_redaction_and_preflight_dedup(self) -> None:
        graph, chain = _chain_with_graph(
            external_prefix="/edge",
            rewrite_target="/",
            backend_path="/orders/search",
            methods=["GET", "POST"],
        )
        profile = _profile(allow_synthesis=True, default_block_markers=("slg-title",))
        sandbox = LiveHttpSandbox(graph, project_id="proj-synth", profile=profile)

        def fake_waf_block(
            method: str,
            base_url: str,
            entry_point: str,
            params: dict[str, str],
            headers: dict[str, str],
            body: str | None,
            **kwargs: Any,
        ) -> ProbeResponse:
            url = f"{base_url}{entry_point}"
            if base_url.endswith(":8080"):
                return ProbeResponse(
                    url=url,
                    status=403,
                    body="<title id='slg-title'>blocked event_id: abcd1234</title>",
                )
            return ProbeResponse(url=url, status=500, body="SQLITE_ERROR near syntax")

        sandbox._request = fake_waf_block  # type: ignore[method-assign]

        # JSON carrier populates payload_tested
        ep = graph.get_node("ep:search", project_id="proj-synth")
        assert ep is not None
        ep.attributes["body_params"] = []
        ep.attributes["query_params"] = []

        json_overrides = {"carrier": "json", "param": "filter", "payload": "' OR '1'='1", "method": "POST"}
        json_task = VerificationTask(
            intent_id="t-json-1",
            chain_id=chain.chain_id,
            gate_id="gate-p3-waf",
            stage=KillChainStage.WAF_BYPASS,
            hypothesis=ExploitHypothesis(
                entry_point="/edge/orders/search",
                vector="POST HTTP probe",
                vuln_type="SQLi",
                minimal_payload="' OR '1'='1",
            ),
            probe_overrides=json_overrides,
        )
        obs_json = sandbox.replay_task(chain, json_task)
        self.assertEqual(obs_json.outcome, ObservationOutcome.BLOCKED)
        self.assertEqual(obs_json.runtime_artifacts["payload_tested"], "' OR '1'='1")

        # Header carrier populates redacted payload_tested too
        hdr_overrides = {
            "carrier": "header",
            "param": "X-Probe",
            "payload": "Bearer stub-token-aaa ' OR 1=1",
            "method": "GET",
        }
        hdr_task = VerificationTask(
            intent_id="t-hdr-1",
            chain_id=chain.chain_id,
            gate_id="gate-p3-waf",
            stage=KillChainStage.WAF_BYPASS,
            hypothesis=ExploitHypothesis(
                entry_point="/edge/orders/search",
                vector="GET header probe",
                vuln_type="SQLi",
                minimal_payload="Bearer stub-token-aaa ' OR 1=1",
            ),
            probe_overrides=hdr_overrides,
        )
        obs_hdr = sandbox.replay_task(chain, hdr_task)
        self.assertEqual(
            obs_hdr.runtime_artifacts["payload_tested"],
            "Bearer [REDACTED_TOKEN] ' OR 1=1",
        )

        # Form body, cookie, path, and static body-only probe also produce non-empty payload_tested
        form_obs = sandbox.replay_task(
            chain,
            VerificationTask(
                intent_id="t-form",
                chain_id=chain.chain_id,
                gate_id="gate-p3-waf",
                stage=KillChainStage.WAF_BYPASS,
                hypothesis=ExploitHypothesis(entry_point="/edge/orders/search", vector="POST", vuln_type="SQLi"),
                probe_overrides={"carrier": "body", "param": "user", "payload": "admin' --", "method": "POST"},
            ),
        )
        self.assertEqual(form_obs.runtime_artifacts["payload_tested"], "admin' --")

        raw_body_obs = sandbox.replay_task(
            chain,
            VerificationTask(
                intent_id="t-raw-body",
                chain_id=chain.chain_id,
                gate_id="gate-p3-waf",
                stage=KillChainStage.WAF_BYPASS,
                hypothesis=ExploitHypothesis(entry_point="/edge/orders/search", vector="POST", vuln_type="SQLi"),
                probe_overrides={"carrier": "body", "body": "raw=Bearer stub-token-bbb", "method": "POST"},
            ),
        )
        self.assertEqual(raw_body_obs.runtime_artifacts["payload_tested"], "raw=Bearer [REDACTED_TOKEN]")

        cookie_obs = sandbox.replay_task(
            chain,
            VerificationTask(
                intent_id="t-cookie",
                chain_id=chain.chain_id,
                gate_id="gate-p3-waf",
                stage=KillChainStage.WAF_BYPASS,
                hypothesis=ExploitHypothesis(entry_point="/edge/orders/search", vector="GET", vuln_type="SQLi"),
                probe_overrides={"carrier": "cookie", "param": "prefs", "payload": "' OR '2'='2", "method": "GET"},
            ),
        )
        self.assertEqual(cookie_obs.runtime_artifacts["payload_tested"], "' OR '2'='2")

        # Path carrier also records payload_tested
        path_graph, path_chain = _chain_with_graph(
            external_prefix="/edge",
            rewrite_target="/",
            backend_path="/items/{item_id}",
            methods=["GET"],
        )
        path_ep = path_graph.get_node("ep:search", project_id="proj-synth")
        assert path_ep is not None
        path_ep.attributes["query_params"] = []
        path_ep.attributes["path_params"] = ["item_id"]
        path_sb = LiveHttpSandbox(path_graph, project_id="proj-synth", profile=profile)
        path_sb._request = fake_waf_block  # type: ignore[method-assign]
        path_obs = path_sb.replay_task(
            path_chain,
            VerificationTask(
                intent_id="t-path",
                chain_id=path_chain.chain_id,
                gate_id="gate-p3-waf",
                stage=KillChainStage.WAF_BYPASS,
                hypothesis=ExploitHypothesis(
                    entry_point="/edge/items/{item_id}",
                    vector="GET path",
                    vuln_type="SQLi",
                ),
                probe_overrides={"carrier": "path", "param": "item_id", "payload": "' OR '3'='3"},
            ),
        )
        self.assertEqual(path_obs.runtime_artifacts["payload_tested"], "' OR '3'='3")

        static_body_probe = LiveProbe(
            probe_id="static-body",
            vuln_type="SQLi",
            entry_point="/edge/orders/search",
            method="POST",
            params={},
            body='{"q":"Bearer stub-token-ccc"}',
        )
        static_sb = LiveHttpSandbox(
            graph,
            project_id="proj-synth",
            profile=_profile(probes=(static_body_probe,), allow_synthesis=False),
        )
        static_sb._request = fake_waf_block  # type: ignore[method-assign]
        static_obs = static_sb.replay_task(
            chain,
            VerificationTask(
                intent_id="t-static-body",
                chain_id=chain.chain_id,
                gate_id="gate-p3-waf",
                stage=KillChainStage.WAF_BYPASS,
                hypothesis=ExploitHypothesis(entry_point="/edge/orders/search", vector="POST", vuln_type="SQLi"),
            ),
        )
        self.assertEqual(static_obs.runtime_artifacts["payload_tested"], '{"q":"Bearer [REDACTED_TOKEN]"}')


class StaticProbeOverrideValidationTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_resolve_static_probe_overrides_rejects_unsafe_inputs(self) -> None:
        probe = LiveProbe(
            probe_id="p1",
            vuln_type="SQLI",
            entry_point="/api/orders",
            method="GET",
            params={"id": "1' OR 1=1--"},
        )
        # Destructive payload rejected
        res, _, reason, _ = resolve_static_probe_overrides(probe, None, {}, "DROP TABLE")
        self.assertIsNone(res)
        self.assertEqual(reason, "destructive_payload_rejected")

        # Invalid entry point rejected
        res, _, reason, _ = resolve_static_probe_overrides(
            probe, None, {"entry_point": "http://evil.example/ssrf"}, None
        )
        self.assertIsNone(res)
        self.assertEqual(reason, "invalid_entry_point")

        # Unsafe HTTP method rejected
        res, _, reason, _ = resolve_static_probe_overrides(
            probe, None, {"method": "DELETE"}, None
        )
        self.assertIsNone(res)
        self.assertEqual(reason, "unsafe_method_for_synthesis")

        # Invalid header value (CRLF) rejected
        res, _, reason, _ = resolve_static_probe_overrides(
            probe, None, {"headers": {"X-Test": "ok\r\nInjected: 1"}}, None
        )
        self.assertIsNone(res)
        self.assertEqual(reason, "invalid_header_value")


class DestructivePayloadGuardTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_is_destructive_payload_blocks_mysql_exec_comments_and_unicode(self) -> None:
        for payload in (
            "/*!50000DROP*/ TABLE users",
            "DR/**/OP TABLE users",
            r"\u0044ROP TABLE users",
            r"dr\u006fp table users",
        ):
            with self.subTest(payload=payload):
                self.assertIsNotNone(is_destructive_payload(payload))

    def test_destructive_payload_blocks_plus_spaces_comments_and_entry_point_query(self) -> None:
        self.assertIsNotNone(is_destructive_payload("q=DROP+TABLE+users"))
        self.assertIsNotNone(is_destructive_payload("DROP/**/TABLE/**/users"))

        graph = SecurityGraph()
        chain = AttackChain(
            "c-1",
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
        graph.save_chain(chain)
        profile = LiveProbeProfile(
            profile_id="p1",
            waf_base_url="http://127.0.0.1:8080",
            direct_base_url="http://127.0.0.1:18080",
            probes=(
                LiveProbe(
                    probe_id="sql-1",
                    vuln_type="SQLi",
                    entry_point="/api/items",
                    sink={"type": "body_regex", "value": "SQLITE_ERROR"},
                ),
            ),
        )
        sb = LiveHttpSandbox(profile=profile, store=graph, allow_synthesis=True)
        task = VerificationTask(
            intent_id="t-destr",
            chain_id="c-1",
            gate_id="gate-p3-waf",
            kind=VerificationTaskKind.GATE_VERIFY,
            probe_overrides={"entry_point": "/api/items?q=DROP%20TABLE%20users"},
        )
        obs = sb.replay_task(chain, task)
        self.assertEqual(obs.outcome, ObservationOutcome.INCONCLUSIVE)
        self.assertEqual(obs.runtime_artifacts["reason"], "destructive_payload_rejected")


class ReplayProbeExecutedHintTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_replay_in_sandbox_exposes_probe_executed_false_hint(self) -> None:
        from types import SimpleNamespace

        store = SecurityGraph()
        store.save_chain(
            AttackChain(
                chain_id="p:noprobe",
                target_node_id="sink:np",
                path_node_ids=["entry", "sink:np"],
                project_id="p",
            )
        )

        class _NoProbeSandbox:
            def replay_chain(self, chain: AttackChain) -> object:
                return SimpleNamespace(
                    chain_id=chain.chain_id,
                    gate_id="gate-p3-waf",
                    probe_executed=False,
                    waf_blocked=False,
                    sink_triggered=False,
                    http_status=None,
                    matched_rule_ids=(),
                    evidences=(),
                )

        res = ReplayInSandboxTool(store, "p", _NoProbeSandbox()).execute(  # type: ignore[arg-type]
            {"chain_id": "p:noprobe"}
        )
        self.assertFalse(res["probe_executed"])
        self.assertIn("verdict='unknown'", res["note"])


class SinkBodyRegexAliasTests(unittest.TestCase):
    """Regression tests for this domain."""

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
        self.assertIsNone(validate_sink_spec(spec_pattern))
        matched, detail = evaluate_sink(spec_pattern, resp)
        self.assertTrue(matched, detail)

        spec_value = {"type": "body_regex", "value": "Documentation and examples"}
        self.assertIsNone(validate_sink_spec(spec_value))
        matched_val, _ = evaluate_sink(spec_value, resp)
        self.assertTrue(matched_val)

        spec_empty = {"type": "body_regex", "pattern": ""}
        self.assertIsNotNone(validate_sink_spec(spec_empty))


if __name__ == "__main__":
    unittest.main()
