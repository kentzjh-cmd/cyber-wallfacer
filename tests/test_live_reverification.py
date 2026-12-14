"""Regression test for the re-verification of a live-verified chain.

A chain that was verified once keeps the live evidence of that run, whose
receipts belong to the receipt store of that run. A second verification must
replace that evidence instead of keeping it: the guardrail resolves every
receipt reference of the gate against the receipt store of the current run and
would reject the whole verdict with "unknown receipt".
"""

from __future__ import annotations

import unittest

from wallfacer.models import (
    AttackChain,
    ControlGate,
    ControlLayer,
    Evidence,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    VerificationLevel,
)
from wallfacer.sandbox.live import (
    LiveHttpSandbox,
    LiveProbe,
    LiveProbeProfile,
    ProbeResponse,
)


class LiveReverificationTests(unittest.TestCase):
    """A second live verification replaces the evidence of the first one."""

    def _sandbox(self) -> LiveHttpSandbox:
        profile = LiveProbeProfile(
            profile_id="test",
            waf_base_url="http://127.0.0.1:8080",
            direct_base_url="http://127.0.0.1:18080",
            probes=(
                LiveProbe(
                    probe_id="idor",
                    vuln_type="IDOR",
                    entry_point="/system/notice/{noticeId}",
                    params={"noticeId": "1"},
                    sink={"type": "body_regex", "value": "noticeContent"},
                ),
            ),
        )
        sandbox = LiveHttpSandbox(None, project_id="test", profile=profile)

        def fake_request(method, base_url, entry_point, params, headers, body, **kwargs):
            url = f"{base_url}{entry_point}"
            if base_url.endswith(":8080"):
                return ProbeResponse(url=url, status=200, body="passthrough")
            return ProbeResponse(url=url, status=200, body="noticeContent")

        sandbox._request = fake_request  # type: ignore[method-assign]
        return sandbox

    def _chain(self) -> AttackChain:
        return AttackChain(
            chain_id="test:chain:1",
            target_node_id="sink:idor",
            anchor_node_id="sink:idor",
            path_node_ids=["sink:idor"],
            project_id="test",
            exploit_hypothesis=ExploitHypothesis(
                entry_point="/system/notice/{noticeId}",
                vector="HTTP probe",
                vuln_type="IDOR",
            ),
        )

    def _gate(self) -> ControlGate:
        return ControlGate(
            gate_id="gate-p3-waf",
            layer=ControlLayer.WAF,
            stage=KillChainStage.WAF_BYPASS,
            description="candidate rules matched",
            verdict=GateVerdict.PARTIAL,
            evidences=[
                Evidence(
                    source="waf-secrule",
                    location="waf-1",
                    summary="Matched candidate rules",
                ),
            ],
        )

    def test_stale_live_evidence_of_an_earlier_run_is_replaced(self) -> None:
        sandbox = self._sandbox()
        chain = self._chain()
        gate = self._gate()
        gate.evidences.append(
            Evidence(
                source="live-target-probe:waf",
                location="older run",
                summary="WAF entry answered 403",
                raw_ref="receipt:rcpt-of-the-older-run",
            )
        )
        sandbox.verify_gate(chain, gate)

        stale = [
            ev
            for ev in gate.evidences
            if str(ev.raw_ref or "") == "receipt:rcpt-of-the-older-run"
        ]
        self.assertEqual(stale, [])
        self.assertTrue(
            any(str(ev.source).startswith("live-target-probe") for ev in gate.evidences)
        )
        self.assertEqual(gate.verification_level, VerificationLevel.SANDBOX_CONFIRMED)
        self.assertEqual(gate.verdict, GateVerdict.BYPASSED)

    def test_sink_match_on_a_plain_body_is_enough_for_the_verdict(self) -> None:
        """The verdict follows the sink match, not a parsable JSON body.

        The probe body is a plain string, so the gate must still be confirmed by
        the sink regex of the profile instead of requiring a JSON document.
        """
        sandbox = self._sandbox()
        chain = self._chain()
        gate = self._gate()
        sandbox.verify_gate(chain, gate)
        self.assertTrue(gate.evidences)
        self.assertTrue(
            any(str(ev.source).startswith("live-target-probe") for ev in gate.evidences)
        )
        self.assertEqual(gate.verdict, GateVerdict.BYPASSED)
        self.assertEqual(gate.verification_level, VerificationLevel.SANDBOX_CONFIRMED)


if __name__ == "__main__":
    unittest.main()
