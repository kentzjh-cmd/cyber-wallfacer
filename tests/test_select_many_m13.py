"""Unit tests for M13-4 bounded select_many, role-diff primacy, and variant verdicts."""

from __future__ import annotations

import unittest

from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ControlGate,
    ControlLayer,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
)
from wallfacer.sandbox.live import (
    LiveHttpSandbox,
    LiveProbe,
    LiveProbeProfile,
    ProbeResponse,
    evaluate_variant_probe_verdict,
)
from wallfacer.sandbox.probe_profile import MAX_SELECT_MANY_PROBES


def _probe(
    probe_id: str,
    *,
    vuln_type: str = "SQLi",
    entry_point: str = "/api/orders",
    wildcard: bool = False,
    auth_profile: str = "",
    baseline_auth_profile: str = "",
) -> LiveProbe:
    return LiveProbe(
        probe_id=probe_id,
        vuln_type=vuln_type,
        entry_point=entry_point,
        method="GET",
        wildcard=wildcard,
        auth_profile=auth_profile,
        baseline_auth_profile=baseline_auth_profile,
    )


class SelectManyAndVariantVerdictTests(unittest.TestCase):
    """Verify M13-4 bounded candidate selection and variant payload verdict invariants."""

    def test_select_many_caps_candidates_at_max_limit(self) -> None:
        probes = tuple(_probe(f"p-{i}") for i in range(8))
        profile = LiveProbeProfile(
            profile_id="cap-test",
            waf_base_url="http://127.0.0.1:8080",
            direct_base_url="http://127.0.0.1:8081",
            probes=probes,
        )
        hyp = ExploitHypothesis(
            vuln_type="SQLi",
            vector="query",
            entry_point="/api/orders",
            expected_indicator="canary",
        )
        default_matches = profile.select_many(hyp)
        self.assertEqual(len(default_matches), 3)

        max_matches = profile.select_many(hyp, max_probes=20)
        self.assertEqual(len(max_matches), MAX_SELECT_MANY_PROBES)
        self.assertEqual([p.probe_id for p in max_matches], ["p-0", "p-1", "p-2", "p-3", "p-4"])

        sandbox = LiveHttpSandbox(store=SecurityGraph(), profile=profile)
        self.assertEqual(
            [p.probe_id for p in sandbox.select_candidate_probes(hyp, max_probes=4)],
            ["p-0", "p-1", "p-2", "p-3"],
        )

    def test_idor_and_auth_bypass_prioritize_baseline_auth_profile_role_diff(self) -> None:
        for vuln_type in ("IDOR", "AUTH_BYPASS"):
            plain = _probe("plain", vuln_type=vuln_type, entry_point="/api/profile/42")
            role_diff = _probe(
                "role-diff",
                vuln_type=vuln_type,
                entry_point="/api/profile/42",
                auth_profile="user_b",
                baseline_auth_profile="user_a",
            )
            profile = LiveProbeProfile(
                profile_id=f"role-diff-{vuln_type}",
                waf_base_url="http://127.0.0.1:8080",
                direct_base_url="http://127.0.0.1:8081",
                probes=(plain, role_diff),
            )
            hyp = ExploitHypothesis(
                vuln_type=vuln_type,
                vector="idor",
                entry_point="/api/profile/42",
                expected_indicator="owner_data",
            )
            matches = profile.select_many(hyp, max_probes=3)
            self.assertEqual([p.probe_id for p in matches], ["role-diff", "plain"])
            primary = profile.select(hyp)
            self.assertIsNotNone(primary)
            assert primary is not None
            self.assertEqual(primary.probe_id, "role-diff")

    def test_variant_payload_may_confirm_bypassed_but_never_blocked(self) -> None:
        # Variant confirms BYPASSED even if primary was BLOCKED or UNKNOWN.
        self.assertEqual(
            evaluate_variant_probe_verdict(GateVerdict.UNKNOWN, GateVerdict.BYPASSED),
            GateVerdict.BYPASSED,
        )
        self.assertEqual(
            evaluate_variant_probe_verdict(GateVerdict.BLOCKED, GateVerdict.BYPASSED),
            GateVerdict.BYPASSED,
        )
        # Variant BLOCKED must NEVER promote UNKNOWN to BLOCKED.
        self.assertEqual(
            evaluate_variant_probe_verdict(GateVerdict.UNKNOWN, GateVerdict.BLOCKED),
            GateVerdict.UNKNOWN,
        )
        # Primary BLOCKED stays BLOCKED if variant is also BLOCKED or UNKNOWN.
        self.assertEqual(
            evaluate_variant_probe_verdict(GateVerdict.BLOCKED, GateVerdict.BLOCKED),
            GateVerdict.BLOCKED,
        )
        self.assertEqual(
            evaluate_variant_probe_verdict(GateVerdict.BLOCKED, GateVerdict.UNKNOWN),
            GateVerdict.BLOCKED,
        )
        # Primary BYPASSED is never downgraded by a variant.
        self.assertEqual(
            evaluate_variant_probe_verdict(GateVerdict.BYPASSED, GateVerdict.BLOCKED),
            GateVerdict.BYPASSED,
        )

    def test_live_sandbox_replay_chain_confirms_bypass_via_variant_probe(self) -> None:
        p1 = LiveProbe(
            probe_id="sqli-primary",
            vuln_type="SQLi",
            entry_point="/api/orders",
            method="GET",
            params={"q": "' OR 1=1--"},
            sink={"type": "body_regex", "value": "sql_canary"},
        )
        p2 = LiveProbe(
            probe_id="sqli-variant",
            vuln_type="SQLi",
            entry_point="/api/orders",
            method="GET",
            params={"q": "/*!50000OR*/ 1=1"},
            sink={"type": "body_regex", "value": "sql_canary"},
        )
        profile = LiveProbeProfile(
            profile_id="variant-bypass",
            waf_base_url="http://127.0.0.1:8080",
            direct_base_url="http://127.0.0.1:8081",
            probes=(p1, p2),
        )
        chain = AttackChain(
            chain_id="chain-variant-1",
            target_node_id="sink-1",
            path_node_ids=["sink-1"],
            gates=[
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    description="WAF gate",
                    verdict=GateVerdict.UNKNOWN,
                )
            ],
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="SQLi",
                vector="query",
                entry_point="/api/orders",
                expected_indicator="sql_canary",
            ),
        )

        class _StubLiveSandbox(LiveHttpSandbox):
            def __init__(self) -> None:
                super().__init__(store=SecurityGraph(), profile=profile)
                self.seen_params: list[str] = []

            def _request(
                self,
                method: str,
                base_url: str,
                entry_point: str,
                params: dict[str, str],
                headers: dict[str, str],
                body: str | None,
                host_header: str = "",
                timeout: int = 15,
            ) -> ProbeResponse:
                q = params.get("q", "")
                self.seen_params.append(f"{base_url}:{q}")
                if "8080" in base_url and "OR 1=1--" in q:
                    return ProbeResponse(
                        status=403, body="blocked by waf", headers={}, url=base_url
                    )
                return ProbeResponse(
                    status=200, body="ok sql_canary", headers={}, url=base_url
                )

        sandbox = _StubLiveSandbox()
        replay = sandbox.replay_chain(chain)
        self.assertTrue(replay.probe_executed)
        self.assertFalse(replay.waf_blocked)
        self.assertTrue(replay.sink_triggered)
        self.assertTrue(any(ev.source == "live-target-probe:variant" for ev in replay.evidences))
        # Variant probe should be recorded so prefer_recorded replays the winning variant.
        sandbox.seen_params.clear()
        recorded_replay = sandbox.replay_chain(chain, prefer_recorded=True)
        self.assertTrue(recorded_replay.sink_triggered)
        self.assertTrue(all("/*!50000OR*/" in call for call in sandbox.seen_params))

    def test_live_sandbox_replay_chain_never_promotes_unknown_primary_to_blocked(self) -> None:
        p1 = LiveProbe(
            probe_id="sqli-primary-err",
            vuln_type="SQLi",
            entry_point="/api/orders",
            method="GET",
            params={"q": "primary_payload"},
            sink={"type": "body_regex", "value": "sql_canary"},
        )
        p2 = LiveProbe(
            probe_id="sqli-variant-blocked",
            vuln_type="SQLi",
            entry_point="/api/orders",
            method="GET",
            params={"q": "variant_payload"},
            sink={"type": "body_regex", "value": "sql_canary"},
        )
        profile = LiveProbeProfile(
            profile_id="variant-no-promote",
            waf_base_url="http://127.0.0.1:8080",
            direct_base_url="http://127.0.0.1:8081",
            probes=(p1, p2),
        )
        chain = AttackChain(
            chain_id="chain-variant-2",
            target_node_id="sink-2",
            path_node_ids=["sink-2"],
            gates=[
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    description="WAF gate",
                    verdict=GateVerdict.UNKNOWN,
                )
            ],
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="SQLi",
                vector="query",
                entry_point="/api/orders",
                expected_indicator="sql_canary",
            ),
        )

        class _StubLiveSandbox(LiveHttpSandbox):
            def __init__(self) -> None:
                super().__init__(store=SecurityGraph(), profile=profile)

            def _request(
                self,
                method: str,
                base_url: str,
                entry_point: str,
                params: dict[str, str],
                headers: dict[str, str],
                body: str | None,
                host_header: str = "",
                timeout: int = 15,
            ) -> ProbeResponse:
                q = params.get("q", "")
                if q == "primary_payload":
                    return ProbeResponse(
                        status=0, body="", headers={}, url=base_url, error="timeout"
                    )
                return ProbeResponse(
                    status=403, body="blocked by waf", headers={}, url=base_url
                )

        sandbox = _StubLiveSandbox()
        replay = sandbox.replay_chain(chain)
        self.assertFalse(replay.probe_executed)
        self.assertFalse(replay.waf_blocked)
        self.assertFalse(replay.sink_triggered)


if __name__ == "__main__":
    unittest.main()
