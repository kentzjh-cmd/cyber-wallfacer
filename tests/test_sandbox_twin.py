"""Unit tests for the L1 in-process TwinSandbox and authenticated probe support (S1-1..S1-7)."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ControlGate,
    ControlLayer,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    NodeType,
    ObservationOutcome,
    RemediationOption,
    SandboxTier,
    SecurityNode,
    VerificationConfig,
    VerificationLevel,
    VerificationTask,
    VerificationTaskKind,
    WorkspaceConfig,
)
from wallfacer.sandbox import (
    MockEdrControlPlane,
    TwinContractError,
    TwinHttpServer,
    TwinSandbox,
    WafRuleShim,
    build_workspace_sandbox,
    load_probe_profile,
    resolve_sandbox_backend,
    validate_twin_contract,
)
from wallfacer.sandbox.twin.waf_shim import compile_rule_strings

_JUICE_PROFILE_PATH = (
    Path(__file__).resolve().parent.parent
    / "examples"
    / "juice-shop-lab"
    / "probes"
    / "juice-shop.probes.json"
)


def _sample_chain(
    *,
    entry_point: str = "/rest/products/search",
    vuln_type: str = "SQLi",
    payload: str = "' OR '1'='1",
) -> AttackChain:
    gate = ControlGate(
        gate_id="gate-p3-waf",
        stage=KillChainStage.WAF_BYPASS,
        layer=ControlLayer.WAF,
        description="WAF SQLi gate",
        verdict=GateVerdict.UNKNOWN,
    )
    return AttackChain(
        chain_id="chain-twin-1",
        project_id="demo",
        target_node_id="sink-1",
        anchor_node_id="sink-1",
        path_node_ids=["ep-1", "sink-1"],
        gates=[gate],
        exploit_hypothesis=ExploitHypothesis(
            vuln_type=vuln_type,
            vector="http_query",
            entry_point=entry_point,
            minimal_payload=payload,
        ),
    )


class TwinContractValidationTests(unittest.TestCase):
    def test_valid_contract_loads_cleanly(self) -> None:
        contract = validate_twin_contract(
            {
                "contract_id": "orders-twin",
                "waf_mode": "block",
                "waf_rules": [
                    'SecRule ARGS "@rx (?:union|select|\\bor\\b)" "id:942100,phase:2,deny,status:403"'
                ],
                "rewrites": [{"pattern": "/v1", "replacement": "/api", "kind": "prefix"}],
                "routes": [
                    {
                        "path": "/api/orders",
                        "methods": ["GET"],
                        "param_carrier": "query",
                        "param_name": "q",
                        "auth": {"scheme": "bearer", "expected_value": "secret-token"},
                        "sink": {
                            "type": "json_min_items",
                            "trigger_pattern": "or",
                            "json_path": "data",
                            "json_item_count": 7,
                        },
                    }
                ],
            }
        )
        self.assertEqual(contract.contract_id, "orders-twin")
        self.assertEqual(len(contract.routes), 1)
        self.assertEqual(contract.routes[0].auth.scheme, "bearer")  # type: ignore[union-attr]

    def test_invalid_contract_reports_exact_field_path(self) -> None:
        with self.assertRaises(TwinContractError) as ctx:
            validate_twin_contract(
                {
                    "contract_id": "bad-method",
                    "routes": [{"path": "/api/orders", "methods": ["BOGUS"]}],
                }
            )
        self.assertEqual(ctx.exception.field_path, "routes[0].methods[0]")

        with self.assertRaises(TwinContractError) as ctx2:
            validate_twin_contract(
                {
                    "contract_id": "bad-rewrite",
                    "routes": [{"path": "/api/orders"}],
                    "rewrites": [{"pattern": "[unclosed", "replacement": "/x", "kind": "regex"}],
                }
            )
        self.assertEqual(ctx2.exception.field_path, "rewrites[0].pattern")

    def test_server_rejects_non_loopback_host(self) -> None:
        contract = validate_twin_contract(
            {"contract_id": "loopback-only", "routes": [{"path": "/ping"}]}
        )
        with self.assertRaises(ValueError):
            TwinHttpServer(contract=contract, waf_shim=WafRuleShim(), host="0.0.0.0")  # noqa: S104


class TwinSandboxBehaviorTests(unittest.TestCase):
    def test_juice_shop_probe_profile_drives_twin_isomorphically(self) -> None:
        """S1-7: Real live profile drives TwinSandbox without schema changes."""
        profile = load_probe_profile(_JUICE_PROFILE_PATH, allow_remote=True)
        store = SecurityGraph()
        chain = _sample_chain()

        # 1. With no WAF rules -> WAF passes, direct & waf sink triggers -> BYPASSED
        with TwinSandbox(store, project_id="demo", profile=profile) as twin:
            gate = chain.gates[0]
            twin.verify_gate(chain, gate)
            self.assertEqual(gate.verdict, GateVerdict.BYPASSED)
            # S1-3 guardrail: Twin MUST NEVER emit SANDBOX_CONFIRMED.
            self.assertNotEqual(gate.verification_level, VerificationLevel.SANDBOX_CONFIRMED)
            self.assertTrue(all(ev.source.startswith("twin-") for ev in gate.evidences))

            # 2. Mutating rule snapshot immediately flips twin decision to BLOCKED!
            twin.waf_shim.set_rules(
                compile_rule_strings(
                    ['SecRule ARGS "@rx (?:\'|\\bor\\b)" "id:942100,phase:2,deny,status:403"']
                ),
                mode="block",
            )
            replay = twin.replay_chain(chain)
            self.assertEqual(replay.sandbox_tier, SandboxTier.TWIN)
            self.assertTrue(replay.waf_blocked)
            self.assertTrue(replay.sink_triggered)
            self.assertTrue(all(ev.source.startswith("twin-") for ev in replay.evidences))

    def test_twin_closure_verification_via_waf_overlay_and_code_patch(self) -> None:
        profile = load_probe_profile(_JUICE_PROFILE_PATH, allow_remote=True)
        store = SecurityGraph()
        chain = _sample_chain()
        waf_rem = RemediationOption(
            layer=ControlLayer.WAF,
            action_type="waf_virtual_patch",
            title="Block SQLi tautology at WAF",
            estimated_cost="low",
            patch_preview='SecRule ARGS "@rx (?:\'\\s*or\\s*\')" "id:990001,deny"',
        )
        code_rem = RemediationOption(
            layer=ControlLayer.CODE,
            action_type="parameterize_query",
            title="Parameterize search query",
            estimated_cost="medium",
            patch_preview="Use parameterized SQL query",
        )
        with TwinSandbox(store, project_id="demo", profile=profile) as twin:
            waf_proof = twin.verify_closure(chain, waf_rem)
            self.assertTrue(waf_proof.closed)
            self.assertIsNotNone(waf_proof.replay_result)
            self.assertEqual(waf_proof.replay_result.sandbox_tier, SandboxTier.TWIN)  # type: ignore[union-attr]
            self.assertTrue(all(ev.source.startswith("twin-") for ev in waf_proof.evidences))

            # Overlays must be cleaned up after closure verification.
            after_cleanup = twin.replay_chain(chain)
            self.assertFalse(after_cleanup.waf_blocked)

            code_proof = twin.verify_closure(chain, code_rem)
            self.assertTrue(code_proof.closed)

    def test_rewrite_and_authenticated_endpoint_behavior(self) -> None:
        contract = validate_twin_contract(
            {
                "contract_id": "auth-rewrite-twin",
                "rewrites": [{"pattern": "/public", "replacement": "/internal", "kind": "prefix"}],
                "routes": [
                    {
                        "path": "/internal/search",
                        "methods": ["GET"],
                        "param_carrier": "query",
                        "param_name": "q",
                        "auth": {
                            "scheme": "bearer",
                            "header": "Authorization",
                            "expected_prefix": "Bearer ",
                            "expected_value": "blue-team-canary-jwt",
                            "reject_status": 401,
                        },
                        "sink": {
                            "type": "body_regex",
                            "trigger_pattern": "or",
                            "canary_status": 500,
                            "canary_body": "SQLITE_ERROR: near syntax",
                        },
                    }
                ],
            }
        )
        store = SecurityGraph()
        store.upsert_node(
            SecurityNode(
                node_id="ep-1",
                project_id="demo",
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name="GET /internal/search",
                attributes={"path": "/internal/search", "methods": ["GET"], "params": ["q"]},
            )
        )
        store.upsert_node(
            SecurityNode(
                node_id="sink-1",
                project_id="demo",
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name="raw_sql",
                attributes={"vuln_type": "SQLi"},
            )
        )
        chain = _sample_chain(entry_point="/internal/search")

        # 1. Without auth credentials -> NOT falsely marked BLOCKED; returns UNKNOWN / INCONCLUSIVE!
        with TwinSandbox(store, project_id="demo", contract=contract) as twin_unauth:
            gate = chain.gates[0]
            twin_unauth.verify_gate(chain, gate)
            self.assertEqual(gate.verdict, GateVerdict.UNKNOWN)

        # 2. With secret-safe auth_headers -> auth passes, sink triggers -> BYPASSED!
        chain_auth = _sample_chain(entry_point="/internal/search")
        with TwinSandbox(
            store,
            project_id="demo",
            contract=contract,
            auth_headers={"Authorization": "Bearer blue-team-canary-jwt"},
        ) as twin_auth:
            gate_auth = chain_auth.gates[0]
            twin_auth.verify_gate(chain_auth, gate_auth)
            self.assertEqual(gate_auth.verdict, GateVerdict.BYPASSED)
            # Credential must never leak into evidence summaries.
            for ev in gate_auth.evidences:
                self.assertNotIn("blue-team-canary-jwt", ev.summary)

    def test_undeclared_stage_returns_inconclusive_and_edr_observer_works(self) -> None:
        contract = validate_twin_contract(
            {
                "contract_id": "stage-guard",
                "routes": [{"path": "/api/ping"}],
                "supported_stages": ["waf_bypass"],
            }
        )
        chain = _sample_chain(entry_point="/api/ping")
        task = VerificationTask(
            intent_id="t-lat",
            chain_id=chain.chain_id,
            gate_id="gate-p1-lateral",
            stage=KillChainStage.LATERAL_MOVEMENT,
            kind=VerificationTaskKind.GATE_VERIFY,
        )
        edr_plane = MockEdrControlPlane()
        edr_plane.register_agent("agent-01", host="app-1")
        with TwinSandbox(
            SecurityGraph(), project_id="demo", contract=contract, edr_observer=edr_plane
        ) as twin:
            obs = twin.replay_task(chain, task)
            self.assertEqual(obs.outcome, ObservationOutcome.INCONCLUSIVE)
            self.assertEqual(obs.runtime_artifacts["sandbox_tier"], SandboxTier.TWIN.value)
            self.assertIn(KillChainStage.EDR_EVASION, twin.supported_stages)

    def test_factory_builds_twin_sandbox_with_env_auth_headers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            contract_path = Path(tmp) / "twin.json"
            contract_path.write_text(
                '{"contract_id":"factory-twin","routes":[{"path":"/api/items"}]}',
                encoding="utf-8",
            )
            ws = WorkspaceConfig(
                project_id="demo",
                name="demo",
                root_dir=tmp,
                verification=VerificationConfig(
                    sandbox="twin",
                    options={
                        "twin_contract": "twin.json",
                        "auth_headers_env": {"Authorization": "WALLFACER_TEST_TOKEN"},
                    },
                ),
            )
            with mock.patch.dict(os.environ, {"WALLFACER_TEST_TOKEN": "Bearer demo-env-token"}):
                sb = build_workspace_sandbox(SecurityGraph(), ws)
                try:
                    self.assertIsInstance(sb, TwinSandbox)
                    self.assertEqual(resolve_sandbox_backend(sb), "twin")
                    assert isinstance(sb, TwinSandbox)
                    self.assertEqual(sb._auth_headers.get("Authorization"), "Bearer demo-env-token")
                finally:
                    if isinstance(sb, TwinSandbox):
                        sb.close()

    def test_twin_sandbox_requires_contract_or_profile(self) -> None:
        with self.assertRaises(ValueError):
            TwinSandbox(SecurityGraph(), project_id="demo")

    def test_twin_http_server_carriers_rewrites_methods_and_errors(self) -> None:
        import urllib.error
        import urllib.request

        contract = validate_twin_contract(
            {
                "contract_id": "carrier-coverage",
                "rewrites": [
                    {"kind": "regex", "pattern": r"^/v1/(.*)$", "replacement": r"/api/\1"}
                ],
                "routes": [
                    {
                        "path": "/api/json",
                        "methods": ["POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
                        "param_carrier": "json",
                        "param_name": "q",
                        "sink": {
                            "type": "canary_echo",
                            "trigger_pattern": "evil",
                            "canary_status": 200,
                        },
                    },
                    {
                        "path": "/api/form",
                        "methods": ["POST"],
                        "param_carrier": "body",
                        "param_name": "cmd",
                        "sink": {
                            "type": "body_regex",
                            "trigger_pattern": "whoami",
                            "canary_status": 200,
                            "canary_body": "uid=0(root)",
                        },
                    },
                    {
                        "path": "/api/hdr",
                        "methods": ["GET"],
                        "param_carrier": "header",
                        "param_name": "X-Inject",
                        "sink": {
                            "type": "canary_echo",
                            "trigger_pattern": "probe",
                            "canary_status": 200,
                        },
                    },
                    {
                        "path": "/api/cookie",
                        "methods": ["GET"],
                        "param_carrier": "cookie",
                        "param_name": "sid",
                        "sink": {
                            "type": "canary_echo",
                            "trigger_pattern": "bad",
                            "canary_status": 200,
                        },
                    },
                    {
                        "path": "/api/path",
                        "methods": ["GET"],
                        "param_carrier": "path",
                        "param_name": "p",
                        "sink": {
                            "type": "canary_echo",
                            "trigger_pattern": "api/path",
                            "canary_status": 200,
                        },
                    },
                ],
            }
        )
        with TwinSandbox(SecurityGraph(), project_id="demo", contract=contract) as twin:
            self.assertEqual(twin.contract.contract_id, "carrier-coverage")
            self.assertIsNotNone(twin.waf_shim)
            base = f"http://127.0.0.1:{twin.server.port}"

            # Bad prefix -> 404
            with self.assertRaises(urllib.error.HTTPError) as ctx_prefix:
                urllib.request.urlopen(f"{base}/unknown/api/json", timeout=3)
            self.assertEqual(ctx_prefix.exception.code, 404)

            # Unknown route -> 404
            with self.assertRaises(urllib.error.HTTPError) as ctx_404:
                urllib.request.urlopen(f"{base}/direct/api/missing", timeout=3)
            self.assertEqual(ctx_404.exception.code, 404)

            # Wrong method -> 405
            with self.assertRaises(urllib.error.HTTPError) as ctx_405:
                urllib.request.urlopen(f"{base}/direct/api/json", timeout=3)
            self.assertEqual(ctx_405.exception.code, 405)

            # Regex rewrite + JSON carrier via POST
            req_json = urllib.request.Request(
                f"{base}/waf/v1/json",
                data=b'{"q":"evil-canary"}',
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req_json, timeout=3) as resp:
                self.assertEqual(resp.status, 200)
                self.assertIn("WALLFACER_TWIN_CANARY:evil-canary", resp.read().decode("utf-8"))

            # Invalid JSON fallback + PUT / PATCH / DELETE / HEAD / OPTIONS dispatch
            for method in ("PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"):
                req = urllib.request.Request(
                    f"{base}/direct/api/json",
                    data=b"evil-raw" if method in ("PUT", "PATCH") else None,
                    method=method,
                )
                with urllib.request.urlopen(req, timeout=3) as resp:
                    self.assertEqual(resp.status, 200)

            # Form body carrier
            req_form = urllib.request.Request(
                f"{base}/direct/api/form",
                data=b"cmd=whoami",
                method="POST",
            )
            with urllib.request.urlopen(req_form, timeout=3) as resp:
                self.assertEqual(resp.read().decode("utf-8"), "uid=0(root)")

            # Header carrier
            req_hdr = urllib.request.Request(
                f"{base}/direct/api/hdr",
                headers={"X-Inject": "probe-123"},
                method="GET",
            )
            with urllib.request.urlopen(req_hdr, timeout=3) as resp:
                self.assertIn("WALLFACER_TWIN_CANARY:probe-123", resp.read().decode("utf-8"))

            # Cookie carrier
            req_cookie = urllib.request.Request(
                f"{base}/direct/api/cookie",
                headers={"Cookie": "sid=bad-session"},
                method="GET",
            )
            with urllib.request.urlopen(req_cookie, timeout=3) as resp:
                self.assertIn("bad-session", resp.read().decode("utf-8"))

            # Path carrier
            with urllib.request.urlopen(f"{base}/direct/api/path", timeout=3) as resp:
                self.assertIn("/api/path", resp.read().decode("utf-8"))

            self.assertGreaterEqual(len(twin.server.request_log), 10)

    def test_twin_verify_gate_edr_modes_replay_probe_and_fallback_waf_overlay(self) -> None:
        from wallfacer.sandbox.edr_plane import EdrAlertObservation
        from wallfacer.sandbox.live import LiveProbe, LiveProbeProfile

        contract = validate_twin_contract(
            {
                "contract_id": "gate-edr-coverage",
                "routes": [
                    {
                        "path": "/api/search",
                        "methods": ["GET"],
                        "param_carrier": "query",
                        "param_name": "q",
                        "sink": {
                            "type": "canary_echo",
                            "trigger_pattern": "UNION|OR 1=1",
                            "canary_status": 200,
                        },
                    }
                ],
            }
        )
        profile = LiveProbeProfile(
            profile_id="edr-prof",
            waf_base_url="http://127.0.0.1:1/waf",
            direct_base_url="http://127.0.0.1:1/direct",
            probes=(
                LiveProbe(
                    probe_id="sqli-search",
                    vuln_type="SQLi",
                    entry_point="/api/search",
                    method="GET",
                    params={"q": "' OR 1=1--"},
                    sink={"type": "body_regex", "value": "WALLFACER_TWIN_CANARY"},
                ),
            ),
        )

        class _StubObserver:
            def __init__(self, obs: EdrAlertObservation) -> None:
                self._obs = obs

            def query_alerts(
                self,
                window_start: object,
                window_end: object,
                *,
                agent_id: str = "",
                host: str = "",
            ) -> EdrAlertObservation:
                return self._obs

        scenarios = [
            (
                EdrAlertObservation(
                    window_start="2026-01-01T00:00:00Z",
                    window_end="2026-01-01T00:01:00Z",
                    alerts_found=1,
                    enforced=True,
                    matched_rule_ids=("5710",),
                ),
                GateVerdict.BLOCKED,
            ),
            (
                EdrAlertObservation(
                    window_start="2026-01-01T00:00:00Z",
                    window_end="2026-01-01T00:01:00Z",
                    alerts_found=1,
                    enforced=False,
                    matched_rule_ids=("5710",),
                ),
                GateVerdict.PARTIAL,
            ),
            (
                EdrAlertObservation(
                    window_start="2026-01-01T00:00:00Z",
                    window_end="2026-01-01T00:01:00Z",
                    alerts_found=0,
                    enforced=False,
                ),
                GateVerdict.BYPASSED,
            ),
            (
                EdrAlertObservation(
                    window_start="2026-01-01T00:00:00Z",
                    window_end="2026-01-01T00:01:00Z",
                    alerts_found=0,
                    enforced=False,
                    query_error="indexer timeout",
                ),
                GateVerdict.UNKNOWN,
            ),
        ]
        edr_store = SecurityGraph()
        edr_store.upsert_node(
            SecurityNode(
                node_id="edr-agent-twin",
                node_type=NodeType.EDR_AGENT,
                layer=ControlLayer.EDR,
                name="twin-agent",
                attributes={"agent_id": "edr-agent-twin", "host": "127.0.0.1"},
                project_id="demo",
            )
        )
        for obs, expected_verdict in scenarios:
            with TwinSandbox(
                edr_store,
                project_id="demo",
                contract=contract,
                profile=profile,
                edr_observer=_StubObserver(obs),
            ) as twin:
                chain = _sample_chain(entry_point="/api/search", payload="' OR 1=1--")
                chain.blast_radius_node_ids = ["edr-agent-twin"]
                edr_gate = ControlGate(
                    gate_id="gate-p1-edr",
                    layer=ControlLayer.EDR,
                    description="edr check",
                    verdict=GateVerdict.UNKNOWN,
                    stage=KillChainStage.EDR_EVASION,
                    priority=1,
                )
                twin.verify_gate(chain, edr_gate)
                self.assertEqual(edr_gate.verdict, expected_verdict)
                self.assertEqual(edr_gate.verification_level, VerificationLevel.STATIC_ANALYSIS)

                # Undeclared stage gate -> UNKNOWN
                lat_gate = ControlGate(
                    gate_id="gate-p1-lat",
                    layer=ControlLayer.IDENTITY,
                    description="lat check",
                    verdict=GateVerdict.PARTIAL,
                    stage=KillChainStage.LATERAL_MOVEMENT,
                    priority=1,
                )
                twin.verify_gate(chain, lat_gate)
                self.assertEqual(lat_gate.verdict, GateVerdict.UNKNOWN)

                # Direct replay_probe
                direct_res = twin.replay_probe(profile.probes[0])
                self.assertTrue(direct_res.probe_executed)
                self.assertTrue(direct_res.sink_triggered)
                self.assertEqual(direct_res.sandbox_tier, SandboxTier.TWIN)

                # WAF closure with empty patch_preview uses built-in fallback rule
                rem = RemediationOption(
                    layer=ControlLayer.WAF,
                    title="Enable default SQLi rule",
                    action_type="waf_default_rule",
                    estimated_cost="low",
                    patch_preview="",
                )
                closure = twin.verify_closure(chain, rem)
                self.assertTrue(closure.closed)
                self.assertTrue(closure.replay_result.waf_blocked)


class WafShimTransformTests(unittest.TestCase):
    def test_removecomments_strips_block_comments_and_avoids_redos(self) -> None:
        import time

        from wallfacer.sandbox.twin.waf_shim import CompiledWafRule, _apply_transforms

        self.assertEqual(
            _apply_transforms("SELECT/*c1*/1/*multi\nline*/FROM/*c2*/t", ("removecomments",)),
            "SELECT 1 FROM t",
        )
        self.assertEqual(
            _apply_transforms("/*a/*b*/tail", ("t:removecomments",)),
            " tail",
        )
        self.assertEqual(
            _apply_transforms("prefix/*unclosed", ("removecomments",)),
            "prefix/*unclosed",
        )
        # Adversarial ReDoS input: many unclosed comment openers must complete in linear time.
        adversarial = "/*" + "a/*" * 20_000
        started = time.monotonic()
        result = _apply_transforms(adversarial, ("removecomments",))
        elapsed = time.monotonic() - started
        self.assertEqual(result, adversarial)
        self.assertLess(elapsed, 0.5)

        shim = WafRuleShim(
            rules=[
                CompiledWafRule(
                    rule_id="942100",
                    pattern=r"union\s+select",
                    transforms=("url_decode", "removecomments", "lowercase"),
                )
            ],
            mode="block",
        )
        decision = shim.evaluate(
            method="GET",
            path="/api/items",
            query="q=UNION/*bypass*/SELECT",
            headers={},
            body="",
        )
        self.assertTrue(decision.blocked)
        self.assertEqual(decision.matched_rule_ids, ("942100",))


if __name__ == "__main__":
    unittest.main()
