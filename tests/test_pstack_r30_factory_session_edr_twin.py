"""Round 30 regression tests: factory URL precedence, HTTP session, EDR attribution, TwinSandbox."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any

from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ControlGate,
    ControlLayer,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    NodeType,
    RelationType,
    RemediationOption,
    SecurityEdge,
    SecurityNode,
    VerificationConfig,
    WorkspaceConfig,
)
from wallfacer.sandbox import (
    LiveHttpSandbox,
    SandboxHttpSession,
    TwinHttpServer,
    TwinSandbox,
    WafRuleShim,
    build_workspace_http_session,
    build_workspace_sandbox,
    validate_twin_contract,
)
from wallfacer.sandbox.edr_observer import resolve_edr_target, resolve_workload_edr_agent
from wallfacer.sandbox.probe_profile import ProbeResponse
from wallfacer.sandbox.receipt import HttpReceiptStore
from wallfacer.sandbox.twin.waf_shim import (
    build_waf_shim,
    parse_secrule_line,
)


class _StubAuthProvider:
    """Minimal auth provider stub supporting initial cookie headers and 401 refresh."""

    def __init__(self, initial_cookie: str, refreshed_cookie: str) -> None:
        self._initial = initial_cookie
        self._refreshed = refreshed_cookie
        self.refresh_calls = 0

    def secret_values(self) -> tuple[str, ...]:
        return (self._initial, self._refreshed)

    def can_refresh(self, profile: str | None = None) -> bool:
        return True

    def has_profile(self, profile: str | None = None) -> bool:
        return True

    def get_headers(self, profile: str | None = None, *, force_refresh: bool = False) -> dict[str, str]:
        if force_refresh:
            self.refresh_calls += 1
            return {"Cookie": f"sid={self._refreshed}"}
        return {"Cookie": f"sid={self._initial}"}


class Round30FactoryTests(unittest.TestCase):
    def _write_profile(self, ws_dir: Path, *, secrets: list[str] | None = None) -> None:
        probes_dir = ws_dir / "probes"
        probes_dir.mkdir(parents=True, exist_ok=True)
        payload: dict[str, Any] = {
            "profile_id": "swap-test",
            "waf": {"base_url": "http://127.0.0.1:15001", "host_header": "orig.local"},
            "direct": {"base_url": "http://127.0.0.1:18001"},
            "timeout": 22,
            "probes": [],
        }
        if secrets:
            payload["secrets"] = secrets
        (probes_dir / "p.probes.json").write_text(json.dumps(payload), encoding="utf-8")

    def test_options_override_probe_profile_uniformly_and_preserve_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "ws"
            ws_dir.mkdir()
            self._write_profile(ws_dir, secrets=["top-secret-token-value-9999"])
            ws = WorkspaceConfig(
                project_id="r30-swap",
                name="R30 Swap",
                root_dir=str(ws_dir),
                verification=VerificationConfig(
                    sandbox="live",
                    probe_profile="probes/p.probes.json",
                    options={
                        "waf_base_url": "http://127.0.0.1:15999",
                        "direct_base_url": "http://127.0.0.1:18999",
                        "timeout": 7,
                    },
                ),
            )
            sb = build_workspace_sandbox(SecurityGraph(), ws)
            sess = build_workspace_http_session(ws)
            self.assertIsInstance(sb, LiveHttpSandbox)
            assert isinstance(sb, LiveHttpSandbox)
            self.assertEqual(sb._profile.waf_base_url, "http://127.0.0.1:15999")
            self.assertEqual(sb._profile.direct_base_url, "http://127.0.0.1:18999")
            self.assertEqual(sb._profile.waf_host_header, "orig.local")
            self.assertEqual(sb._profile.timeout, 7)

            self.assertEqual(sess.waf_base_url, "http://127.0.0.1:15999")
            self.assertEqual(sess.direct_base_url, "http://127.0.0.1:18999")
            self.assertEqual(sess._waf_host_header, "orig.local")
            self.assertEqual(sess._timeout, 7)

    def test_missing_probe_profile_raises_in_both_builders(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "ws"
            ws_dir.mkdir()
            ws = WorkspaceConfig(
                project_id="r30-missing",
                name="R30 Missing",
                root_dir=str(ws_dir),
                verification=VerificationConfig(
                    sandbox="live",
                    probe_profile="probes/does-not-exist.json",
                    options={
                        "waf_base_url": "http://127.0.0.1:15999",
                        "direct_base_url": "http://127.0.0.1:18999",
                    },
                ),
            )
            with self.assertRaises(FileNotFoundError):
                build_workspace_sandbox(SecurityGraph(), ws)
            with self.assertRaises(FileNotFoundError):
                build_workspace_http_session(ws)


class Round30HttpSessionTests(unittest.TestCase):
    def test_short_set_cookie_does_not_poison_redactor_and_path_secret_is_redacted(self) -> None:
        def _req(
            method: str,
            base_url: str,
            path: str,
            *_args: Any,
            **_kwargs: Any,
        ) -> ProbeResponse:
            return ProbeResponse(
                url=f"{base_url}{path}",
                status=200,
                body="user_id=123",
                headers={"Set-Cookie": "v=1; Path=/"},
            )

        with tempfile.TemporaryDirectory() as tmp:
            sess = SandboxHttpSession(
                direct_base_url="http://127.0.0.1:18080",
                receipt_store=HttpReceiptStore(Path(tmp) / "receipts"),
                requester=_req,  # type: ignore[arg-type]
                secret_values=("supersecret123456",),
            )
            step = sess.request(method="GET", path="/reset?api_key=supersecret123456")
            self.assertEqual(step.body_snippet, "user_id=123")
            self.assertIn("127.0.0.1:18080", step.url)
            self.assertNotIn("supersecret123456", step.path)
            self.assertNotIn("supersecret123456", step.url)

            # replay_closure must still see "user_id=123" (not mangled by cookie v=1)
            res = sess.replay_closure(
                attack_steps=[{"method": "GET", "path": "/reset?api_key=supersecret123456"}],
                attack_indicator_quote="user_id=123",
            )
            self.assertFalse(res.closed)
            self.assertFalse(res.attack_blocked)
            for ev in res.evidences:
                self.assertNotIn("supersecret123456", ev.location)

    def test_destructive_guardrail_checks_keys_and_path_template_splices(self) -> None:
        calls = 0

        def _req(*_args: Any, **_kwargs: Any) -> ProbeResponse:
            nonlocal calls
            calls += 1
            return ProbeResponse(url="http://127.0.0.1:18080/ok", status=200, body="ok")

        sess = SandboxHttpSession(
            direct_base_url="http://127.0.0.1:18080",
            requester=_req,  # type: ignore[arg-type]
        )
        with self.assertRaises(ValueError):
            sess.request(path="/search", params={"DROP TABLE users;--": "1"})
        with self.assertRaises(ValueError):
            sess.request(path="/search", headers={"DROP TABLE users": "1"})
        with self.assertRaises(ValueError):
            sess.request(path="/api/{a}%20table%20users", params={"a": "DROP"})
        self.assertEqual(calls, 0)

    def test_cookie_merge_precedence_for_rotated_jar_and_401_refresh(self) -> None:
        seen_cookies: list[str] = []
        mode = {"step": 0}

        def _req(
            method: str,
            base_url: str,
            path: str,
            params: dict[str, str],
            headers: dict[str, str],
            *_args: Any,
            **_kwargs: Any,
        ) -> ProbeResponse:
            seen_cookies.append(headers.get("Cookie", ""))
            mode["step"] += 1
            if mode["step"] == 1:
                return ProbeResponse(
                    url=f"{base_url}{path}",
                    status=200,
                    body="rotated",
                    headers={"Set-Cookie": "sid=rotated-cookie-token-9999; Path=/"},
                )
            if mode["step"] == 3:
                return ProbeResponse(url=f"{base_url}{path}", status=401, body="expired")
            return ProbeResponse(url=f"{base_url}{path}", status=200, body="ok")

        auth = _StubAuthProvider("initial-cookie-token-1111", "refreshed-cookie-token-2222")
        sess = SandboxHttpSession(
            direct_base_url="http://127.0.0.1:18080",
            auth_provider=auth,  # type: ignore[arg-type]
            requester=_req,  # type: ignore[arg-type]
        )
        sess.request(path="/step1", auth_profile="user")
        sess.request(path="/step2", auth_profile="user")
        # Step 2 must send rotated jar cookie, NOT stale initial auth_provider cookie.
        self.assertIn("rotated-cookie-token-9999", seen_cookies[1])

        # Step 3 gets 401 -> refresh must override stale jar cookie.
        sess.request(path="/step3", auth_profile="user")
        self.assertEqual(auth.refresh_calls, 1)
        self.assertIn("refreshed-cookie-token-2222", seen_cookies[-1])

    def test_replay_closure_checks_header_indicators_and_intermediate_step_errors(self) -> None:
        step_counter = {"n": 0}

        def _req_header(
            method: str,
            base_url: str,
            path: str,
            *_args: Any,
            **_kwargs: Any,
        ) -> ProbeResponse:
            return ProbeResponse(
                url=f"{base_url}{path}",
                status=302,
                body="",
                headers={"Location": "https://evil.example/phish"},
            )

        def _req_mid_fail(
            method: str,
            base_url: str,
            path: str,
            *_args: Any,
            **_kwargs: Any,
        ) -> ProbeResponse:
            step_counter["n"] += 1
            if step_counter["n"] == 1:
                return ProbeResponse(url=f"{base_url}{path}", status=502, body="bad gateway")
            return ProbeResponse(url=f"{base_url}{path}", status=401, body="unauthorized")

        with tempfile.TemporaryDirectory() as tmp:
            sess_hdr = SandboxHttpSession(
                direct_base_url="http://127.0.0.1:18080",
                receipt_store=HttpReceiptStore(Path(tmp) / "r1"),
                requester=_req_header,  # type: ignore[arg-type]
            )
            res_hdr = sess_hdr.replay_closure(
                attack_steps=[{"method": "GET", "path": "/redirect?next=https://evil.example/phish"}],
                attack_indicator_quote="Location: https://evil.example/phish",
            )
            self.assertFalse(res_hdr.closed)
            self.assertFalse(res_hdr.attack_blocked)

            sess_mid = SandboxHttpSession(
                direct_base_url="http://127.0.0.1:18080",
                receipt_store=HttpReceiptStore(Path(tmp) / "r2"),
                requester=_req_mid_fail,  # type: ignore[arg-type]
            )
            res_mid = sess_mid.replay_closure(
                attack_steps=[
                    {"method": "POST", "path": "/login"},
                    {"method": "GET", "path": "/admin"},
                ],
                attack_indicator_quote="ADMIN_SECRET",
            )
            self.assertFalse(res_mid.closed)
            self.assertFalse(res_mid.attack_blocked)


class Round30EdrAttributionTests(unittest.TestCase):
    def test_two_hop_container_to_host_to_agent_resolves(self) -> None:
        g = SecurityGraph()
        pid = "r30-edr"
        sink = SecurityNode(node_id="sink:1", project_id=pid, node_type=NodeType.CODE_SINK, layer=ControlLayer.CODE, name="s")
        ctr = SecurityNode(node_id="ctr:1", project_id=pid, node_type=NodeType.CONTAINER, layer=ControlLayer.HOST, name="ctr")
        host = SecurityNode(node_id="host:1", project_id=pid, node_type=NodeType.HOST, layer=ControlLayer.HOST, name="h1")
        agent = SecurityNode(
            node_id="agent:1",
            project_id=pid,
            node_type=NodeType.EDR_AGENT,
            layer=ControlLayer.EDR,
            name="a1",
            attributes={"agent_id": "wazuh-001", "host": "10.0.0.1"},
        )
        for n in (sink, ctr, host, agent):
            g.upsert_node(n)
        g.upsert_edge(SecurityEdge(source_id="sink:1", target_id="ctr:1", relation=RelationType.DEPLOYED_ON, project_id=pid))
        g.upsert_edge(SecurityEdge(source_id="ctr:1", target_id="host:1", relation=RelationType.DEPLOYED_ON, project_id=pid))
        g.upsert_edge(SecurityEdge(source_id="host:1", target_id="agent:1", relation=RelationType.MONITORED_BY, project_id=pid))

        chain = AttackChain(chain_id="c1", project_id=pid, target_node_id="sink:1", anchor_node_id="sink:1", path_node_ids=["sink:1"])
        self.assertEqual(resolve_workload_edr_agent(g, chain), ("wazuh-001", "10.0.0.1"))

    def test_blast_radius_fallback_does_not_cross_mix_host_and_agent(self) -> None:
        g = SecurityGraph()
        pid = "r30-edr-mix"
        host = SecurityNode(
            node_id="ctr:unrelated",
            project_id=pid,
            node_type=NodeType.HOST,
            layer=ControlLayer.HOST,
            name="other-host",
            attributes={"ip": "172.21.0.5"},
        )
        agent = SecurityNode(
            node_id="wazuh-agent-004",
            project_id=pid,
            node_type=NodeType.EDR_AGENT,
            layer=ControlLayer.EDR,
            name="agent-004",
            attributes={"agent_id": "wazuh-agent-004", "host": "172.21.0.3"},
        )
        g.upsert_node(host)
        g.upsert_node(agent)

        chain = AttackChain(
            chain_id="c2",
            project_id=pid,
            target_node_id="sink:x",
            path_node_ids=["sink:x"],
            blast_radius_node_ids=["ctr:unrelated", "wazuh-agent-004"],
        )
        self.assertEqual(resolve_edr_target(g, chain), ("wazuh-agent-004", "172.21.0.3"))


class Round30TwinTests(unittest.TestCase):
    def test_waf_shim_escaped_quotes_and_empty_graph_policy_mode(self) -> None:
        rule = parse_secrule_line(
            'SecRule ARGS "@rx [\'\\"]|union\\s+select" "id:942100,deny"',
            fallback_id="fb",
        )
        self.assertIsNotNone(rule)
        assert rule is not None
        self.assertEqual(rule.rule_id, "942100")
        shim = WafRuleShim(rules=[rule], mode="block")
        self.assertTrue(
            shim.evaluate(method="GET", path="/s", query="q='", headers={}, body="").blocked
        )
        self.assertTrue(
            shim.evaluate(method="GET", path="/s", query='q="', headers={}, body="").blocked
        )

        g = SecurityGraph()
        g.upsert_node(
            SecurityNode(
                node_id="waf:pol",
                project_id="p-pol",
                node_type=NodeType.WAF_POLICY,
                layer=ControlLayer.WAF,
                name="pol",
                attributes={"mode": "detect_only"},
            )
        )
        shim_pol = build_waf_shim(
            g,
            "p-pol",
            contract_rules=('SecRule ARGS "@rx union" "id:1,deny"',),
            contract_mode="block",
        )
        self.assertEqual(shim_pol.mode, "detect_only")

    def test_twin_patch_preview_multiline_and_no_false_pass_on_broken_rule(self) -> None:
        contract = validate_twin_contract(
            {
                "contract_id": "r30-overlay",
                "routes": [
                    {
                        "path": "/search",
                        "methods": ["GET"],
                        "param_carrier": "query",
                        "param_name": "q",
                        "sink": {
                            "type": "body_regex",
                            "trigger_pattern": "union",
                            "canary_status": 500,
                            "canary_body": "SQLITE_ERROR: syntax",
                        },
                    }
                ],
            }
        )
        chain = AttackChain(
            chain_id="c-r30",
            project_id="p",
            target_node_id="s",
            path_node_ids=["s"],
            gates=[
                ControlGate(
                    gate_id="gate-p3-waf",
                    stage=KillChainStage.WAF_BYPASS,
                    layer=ControlLayer.WAF,
                    description="waf",
                    verdict=GateVerdict.UNKNOWN,
                )
            ],
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="SQLi",
                vector="http_query",
                entry_point="/search",
                minimal_payload="union select 1",
            ),
        )
        with TwinSandbox(SecurityGraph(), project_id="p", contract=contract) as twin:
            # Comment-prefixed real rule compiles properly
            real_rem = RemediationOption(
                layer=ControlLayer.WAF,
                action_type="virtual_patch",
                title="real rule",
                estimated_cost="low",
                patch_preview='# Virtual patch\nSecRule ARGS "@rx union" "id:999,deny"',
            )
            self.assertTrue(twin.verify_closure(chain, real_rem).closed)

            # Broken/comment-only non-empty patch_preview must NOT trigger catch-all false-pass
            broken_rem = RemediationOption(
                layer=ControlLayer.WAF,
                action_type="virtual_patch",
                title="broken rule",
                estimated_cost="low",
                patch_preview="# TODO write rule later",
            )
            self.assertFalse(twin.verify_closure(chain, broken_rem).closed)

    def test_server_stop_before_start_daemon_threads_and_log_cap(self) -> None:
        contract = validate_twin_contract({"contract_id": "srv-test", "routes": [{"path": "/ping"}]})
        srv = TwinHttpServer(contract=contract, waf_shim=WafRuleShim())
        self.assertTrue(srv._server.daemon_threads)
        # Must return promptly without deadlocking
        done = threading.Event()

        def _stopper() -> None:
            srv.stop()
            srv.stop()  # idempotent
            done.set()

        t = threading.Thread(target=_stopper, daemon=True)
        t.start()
        self.assertTrue(done.wait(timeout=2.0), "TwinHttpServer.stop() deadlocked before start()")

        # Log cap at 1000
        srv2 = TwinHttpServer(contract=contract, waf_shim=WafRuleShim())
        try:
            for i in range(1050):
                srv2._handle_request(
                    method="GET",
                    raw_path=f"/direct/ping?i={i}",
                    query=f"i={i}",
                    headers={},
                    body="",
                )
            self.assertEqual(len(srv2.request_log), 1000)
        finally:
            srv2.stop()


if __name__ == "__main__":
    unittest.main()
