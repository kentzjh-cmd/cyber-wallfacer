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
            task_id="t-lat",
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


if __name__ == "__main__":
    unittest.main()
