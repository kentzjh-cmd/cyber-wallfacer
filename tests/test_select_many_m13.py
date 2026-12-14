"""Unit tests for M13-4 bounded select_many, role-diff primacy, and variant verdicts."""

from __future__ import annotations

import unittest

from wallfacer.graph import SecurityGraph
from wallfacer.models import ExploitHypothesis, GateVerdict
from wallfacer.sandbox.live import (
    LiveHttpSandbox,
    LiveProbe,
    LiveProbeProfile,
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


if __name__ == "__main__":
    unittest.main()
