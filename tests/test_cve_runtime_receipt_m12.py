"""Negative regression tests for the M12 runtime-verdict and receipt defects.

Covered defects:

* A Docker daemon / host permission failure must not be reported as a runtime
  BLOCKED verdict of the target EDR (it is an infrastructure failure of the
  verifier).
* An UNKNOWN (inconclusive) verdict must never be stamped SANDBOX_CONFIRMED.
* A live HTTP receipt must mask the literal secret values of the workspace
  secret environment before it is persisted.
* A receipt-backed evidence must carry a verbatim quote of the receipt corpus.
"""

from __future__ import annotations

import json
import re
import tempfile
import unittest
from collections.abc import Sequence
from pathlib import Path
from unittest.mock import patch

from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ControlGate,
    ControlLayer,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    NodeType,
    SecurityNode,
    VerificationLevel,
)
from wallfacer.sandbox import (
    CommandResult,
    CveRuntimeVerifier,
    HttpReceiptStore,
    LiveHttpSandbox,
    LiveProbe,
    LiveProbeProfile,
)
from wallfacer.sandbox.live import ProbeResponse

_DAEMON_DENIED_STDERR = (
    "permission denied while trying to connect to the Docker daemon socket at "
    "unix:///var/run/docker.sock. Is the docker daemon running?"
)
_QUOTE_RE = re.compile(r'quote="([^"]+)"')


class _ScriptedRuntimeRunner:
    """Deterministic in-memory RuntimeCommandRunner for unit tests."""

    def __init__(
        self,
        *,
        p1: CommandResult,
        p2: CommandResult,
        p3: CommandResult,
    ) -> None:
        self._p1 = p1
        self._p2 = p2
        self._p3 = p3

    @property
    def target_label(self) -> str:
        return "docker:sandbox-app"

    def run(self, argv: Sequence[str], *, timeout: float = 10.0) -> CommandResult:
        del timeout
        joined = " ".join(str(a) for a in argv)
        if "wallfacer-edr-canary" in joined:
            return self._p1
        if "ROOTFS_WRITABLE" in joined:
            return self._p2
        return self._p3


def _result(exit_code: int, stdout: str = "", stderr: str = "") -> CommandResult:
    return CommandResult(
        command=("sh", "-c", "..."),
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
    )


def _cve_store_and_chain(project_id: str = "proj-m12") -> tuple[SecurityGraph, AttackChain]:
    """Build a minimal CVE chain whose package query runs inside the sandbox."""
    store = SecurityGraph()
    store.upsert_node(
        SecurityNode(
            node_id="cve:CVE-2023-0001",
            node_type=NodeType.VULNERABILITY,
            layer=ControlLayer.HOST,
            name="CVE-2023-0001",
            attributes={
                "cve_id": "CVE-2023-0001",
                "pkg": "requests",
                "pkg_type": "pip",
                "installed_version": "2.28.0",
                "fixed_version": "2.31.0",
            },
            project_id=project_id,
        )
    )
    chain = AttackChain(
        chain_id=f"{project_id}:cve:CVE-2023-0001:1",
        target_node_id="cve:CVE-2023-0001",
        path_node_ids=["cve:CVE-2023-0001"],
        project_id=project_id,
    )
    return store, chain


def _gate(chain: AttackChain, gate_id: str) -> ControlGate:
    for gate in chain.gates:
        if gate.gate_id == gate_id:
            return gate
    raise AssertionError(f"gate {gate_id} missing from {[g.gate_id for g in chain.gates]}")


class DockerInfrastructureFailureTests(unittest.TestCase):
    """Defect 1: a Docker daemon failure is not a runtime block."""

    def test_p1_docker_daemon_permission_denied_is_unknown_not_blocked(self) -> None:
        store, chain = _cve_store_and_chain()
        runner = _ScriptedRuntimeRunner(
            p1=_result(1, stderr=_DAEMON_DENIED_STDERR),
            p2=_result(1, stderr=_DAEMON_DENIED_STDERR),
            p3=_result(1, stderr=_DAEMON_DENIED_STDERR),
        )
        result = CveRuntimeVerifier(runner).verify_chain(store, chain)

        self.assertEqual(result.p1_edr_verdict, GateVerdict.UNKNOWN)
        p1_gate = _gate(chain, "gate-p1-edr")
        self.assertEqual(p1_gate.verdict, GateVerdict.UNKNOWN)
        self.assertIn("unreachable", p1_gate.description.lower())
        self.assertIn("could not be executed", p1_gate.description.lower())
        # The daemon error text must be carried by the evidence.
        self.assertTrue(
            any("docker daemon socket" in ev.summary.lower() for ev in p1_gate.evidences),
            [ev.summary for ev in p1_gate.evidences],
        )
        # No gate may claim a runtime block for an unreachable runtime.
        self.assertNotEqual(result.p2_persistence_verdict, GateVerdict.BLOCKED)
        self.assertNotEqual(result.p3_cve_verdict, GateVerdict.BLOCKED)

    def test_p1_daemon_failure_with_block_exit_code_is_still_unknown(self) -> None:
        store, chain = _cve_store_and_chain()
        denied = "Got permission denied while trying to connect to the Docker daemon socket"
        runner = _ScriptedRuntimeRunner(
            p1=_result(126, stderr=denied),
            p2=_result(126, stderr=denied),
            p3=_result(126, stderr=denied),
        )
        result = CveRuntimeVerifier(runner).verify_chain(store, chain)
        self.assertEqual(result.p1_edr_verdict, GateVerdict.UNKNOWN)

    def test_p1_genuine_in_container_block_is_still_blocked(self) -> None:
        store, chain = _cve_store_and_chain()
        runner = _ScriptedRuntimeRunner(
            p1=_result(1, stderr="sh: 1: /app/canary: Operation not permitted"),
            p2=_result(
                0,
                stdout=(
                    "1000\n"
                    "Uid:\t1000\t1000\t1000\t1000\n"
                    "CapEff:\t0000000000000000\n"
                    "NoNewPrivs:\t1\n"
                    "ROOTFS_WRITABLE=false\n"
                ),
            ),
            p3=_result(0, stdout="2.32.3"),
        )
        result = CveRuntimeVerifier(runner).verify_chain(store, chain)
        self.assertEqual(result.p1_edr_verdict, GateVerdict.BLOCKED)
        self.assertEqual(_gate(chain, "gate-p1-edr").verdict, GateVerdict.BLOCKED)

    def test_p1_in_container_permission_denied_is_still_blocked(self) -> None:
        store, chain = _cve_store_and_chain()
        runner = _ScriptedRuntimeRunner(
            p1=_result(1, stderr="sh: 1: /app/canary: Permission denied"),
            p2=_result(1, stderr="sh: 1: /app/canary: Permission denied"),
            p3=_result(1, stderr="sh: 1: /app/canary: Permission denied"),
        )
        result = CveRuntimeVerifier(runner).verify_chain(store, chain)
        self.assertEqual(result.p1_edr_verdict, GateVerdict.BLOCKED)


class VerificationLevelHonestyTests(unittest.TestCase):
    """Defect 2: an UNKNOWN verdict is never stamped SANDBOX_CONFIRMED."""

    def test_inconclusive_probe_gate_is_not_sandbox_confirmed(self) -> None:
        store, chain = _cve_store_and_chain()
        runner = _ScriptedRuntimeRunner(
            p1=_result(3),
            p2=_result(3),
            p3=_result(3),
        )
        result = CveRuntimeVerifier(runner).verify_chain(store, chain)

        p1_gate = _gate(chain, "gate-p1-edr")
        self.assertEqual(p1_gate.verdict, GateVerdict.UNKNOWN)
        self.assertNotEqual(p1_gate.verification_level, VerificationLevel.SANDBOX_CONFIRMED)
        self.assertEqual(p1_gate.verification_level, VerificationLevel.STATIC_ANALYSIS)

        p2_gate = _gate(chain, "gate-p2-persistence")
        self.assertEqual(p2_gate.verdict, GateVerdict.UNKNOWN)
        self.assertNotEqual(p2_gate.verification_level, VerificationLevel.SANDBOX_CONFIRMED)

        p3_gate = _gate(chain, "gate-cve-precondition")
        self.assertEqual(p3_gate.verdict, GateVerdict.UNKNOWN)
        self.assertNotEqual(p3_gate.verification_level, VerificationLevel.SANDBOX_CONFIRMED)

        # The chain must not claim sandbox confirmation when nothing executed.
        self.assertNotEqual(result.verification_level, VerificationLevel.SANDBOX_CONFIRMED)
        self.assertNotEqual(chain.verification_level, VerificationLevel.SANDBOX_CONFIRMED)

    def test_executed_probe_keeps_sandbox_confirmed_level(self) -> None:
        store, chain = _cve_store_and_chain()
        runner = _ScriptedRuntimeRunner(
            p1=_result(0, stdout="wallfacer-edr-canary-abc\nuid=0(root) gid=0(root)\n"),
            p2=_result(
                0,
                stdout=(
                    "0\n"
                    "Uid:\t0\t0\t0\t0\n"
                    "CapEff:\t00000000a80425fb\n"
                    "NoNewPrivs:\t0\n"
                    "ROOTFS_WRITABLE=true\n"
                ),
            ),
            p3=_result(0, stdout="2.28.0\n"),
        )
        result = CveRuntimeVerifier(runner).verify_chain(store, chain)
        self.assertEqual(result.p1_edr_verdict, GateVerdict.BYPASSED)
        self.assertEqual(
            _gate(chain, "gate-p1-edr").verification_level,
            VerificationLevel.SANDBOX_CONFIRMED,
        )
        self.assertEqual(result.verification_level, VerificationLevel.SANDBOX_CONFIRMED)


class LiveReceiptRedactionTests(unittest.TestCase):
    """Defect 3 and the receipt quote contract."""

    # An opaque workspace value that no credential pattern recognises, so only
    # the literal masker can remove it.
    _OPAQUE_LITERAL = "ws-literal-9c4e07b3"

    def _sandbox(self, receipts_dir: Path) -> tuple[LiveHttpSandbox, HttpReceiptStore]:
        store = HttpReceiptStore(receipts_dir)
        profile = LiveProbeProfile(
            profile_id="m12-receipt",
            waf_base_url="http://127.0.0.1:8080",
            direct_base_url="http://127.0.0.1:18080",
            probes=(
                LiveProbe(
                    probe_id="sqli-search",
                    vuln_type="SQLi",
                    entry_point="/rest/products/search",
                    method="GET",
                    params={"q": "test"},
                    sink={"type": "status_in", "value": [200]},
                ),
            ),
            secret_values=(self._OPAQUE_LITERAL,),
        )
        sandbox = LiveHttpSandbox(
            SecurityGraph(),
            project_id="proj-m12",
            profile=profile,
            secret_values=(self._OPAQUE_LITERAL,),
            receipt_store=store,
        )
        return sandbox, store

    def _chain(self) -> AttackChain:
        return AttackChain(
            chain_id="proj-m12:chain:1",
            target_node_id="sink:sqli",
            path_node_ids=["sink:sqli"],
            project_id="proj-m12",
            exploit_hypothesis=ExploitHypothesis(
                vuln_type="SQLi",
                vector="HTTP probe",
                entry_point="/rest/products/search",
                minimal_payload="' OR 1=1--",
            ),
        )

    @staticmethod
    def _fake_request(
        method: str,
        base_url: str,
        entry_point: str,
        params: dict[str, str],
        headers: dict[str, str],
        body: str | None,
        timeout: int = 15,
        **kwargs: object,
    ) -> ProbeResponse:
        _ = (method, params, headers, body, timeout, kwargs)
        return ProbeResponse(
            url=f"{base_url}{entry_point}",
            status=200,
            body=json.dumps({"payload": LiveReceiptRedactionTests._OPAQUE_LITERAL}),
        )

    def test_persisted_receipt_masks_literal_workspace_secret(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            receipts_dir = Path(tmpdir) / "receipts"
            sandbox, store = self._sandbox(receipts_dir)
            chain = self._chain()

            with patch.object(sandbox, "_request", side_effect=self._fake_request):
                replay = sandbox.replay_chain(chain)

            self.assertTrue(replay.probe_executed)
            files = sorted(receipts_dir.glob("*.json"))
            self.assertTrue(files, "no receipt was persisted")
            for path in files:
                text = path.read_text(encoding="utf-8")
                self.assertNotIn(self._OPAQUE_LITERAL, text)
                self.assertIn("[REDACTED_SECRET]", text)

            # The in-memory receipt must be masked as well.
            for receipt in store.list_receipts():
                self.assertNotIn(self._OPAQUE_LITERAL, receipt.response_body_snippet)

    def test_receipt_backed_evidence_carries_verbatim_quote(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            receipts_dir = Path(tmpdir) / "receipts"
            sandbox, store = self._sandbox(receipts_dir)
            chain = self._chain()

            with patch.object(sandbox, "_request", side_effect=self._fake_request):
                replay = sandbox.replay_chain(chain)

            corpora = [receipt.searchable_response_text() for receipt in store.list_receipts()]
            self.assertTrue(corpora)
            quoted = [ev for ev in replay.evidences if "quote=" in ev.summary]
            self.assertTrue(quoted, [ev.summary for ev in replay.evidences])
            for evidence in quoted:
                for quote in _QUOTE_RE.findall(evidence.summary):
                    self.assertTrue(
                        any(quote in corpus for corpus in corpora),
                        f"quote {quote!r} is not verbatim in the receipt corpus",
                    )

    @staticmethod
    def _waf_event_id_request(
        method: str,
        base_url: str,
        entry_point: str,
        params: dict[str, str],
        headers: dict[str, str],
        body: str | None,
        timeout: int = 15,
        **kwargs: object,
    ) -> ProbeResponse:
        """Return a SafeLine CE style block: HTTP 403 plus a WAF event id."""
        _ = (method, params, headers, body, timeout, kwargs)
        url = base_url + entry_point
        if base_url.startswith("http://127.0.0.1:8080"):
            return ProbeResponse(
                url=url,
                status=403,
                body="event_id: deadbeef1234 blocked",
                headers={"X-SafeLine-Event": "deadbeef1234"},
            )
        return ProbeResponse(url=url, status=200, body="{}", headers={})

    def test_waf_event_id_with_receipts_stays_verifiable(self) -> None:
        """A WAF that answers with an event id must not break the receipt guard."""
        with tempfile.TemporaryDirectory() as tmpdir:
            receipts_dir = Path(tmpdir) / "receipts"
            sandbox, store = self._sandbox(receipts_dir)
            chain = self._chain()
            gate = ControlGate(
                gate_id="gate-p3-waf",
                layer=ControlLayer.WAF,
                stage=KillChainStage.WAF_BYPASS,
                node_id="sink:sqli",
                description="WAF block observed",
                verdict=GateVerdict.UNKNOWN,
            )

            with patch.object(sandbox, "_request", side_effect=self._waf_event_id_request):
                verified = sandbox.verify_gate(chain, gate)

            self.assertEqual(verified.verdict, GateVerdict.BLOCKED)
            waf_evidence = [ev for ev in verified.evidences if ev.source.endswith(":waf")]
            self.assertTrue(waf_evidence)
            for evidence in waf_evidence:
                quotes = _QUOTE_RE.findall(evidence.summary)
                self.assertTrue(quotes, evidence.summary)
            receipt_evidences = [
                ev for ev in verified.evidences if (ev.raw_ref or "").startswith("receipt:")
            ]
            for evidence in receipt_evidences:
                quotes = _QUOTE_RE.findall(evidence.summary)
                self.assertTrue(quotes, evidence.summary)
                corpus = store.resolve_corpus(evidence.raw_ref or "")
                self.assertIsNotNone(corpus)
                assert corpus is not None
                for quote in quotes:
                    self.assertIn(quote, corpus)

    def test_verify_gate_accepts_receipt_backed_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            receipts_dir = Path(tmpdir) / "receipts"
            sandbox, store = self._sandbox(receipts_dir)
            chain = self._chain()
            gate = ControlGate(
                gate_id="gate-p3-waf",
                layer=ControlLayer.WAF,
                stage=KillChainStage.WAF_BYPASS,
                node_id="sink:sqli",
                description="WAF pass-through observed",
                verdict=GateVerdict.UNKNOWN,
            )

            with patch.object(sandbox, "_request", side_effect=self._fake_request):
                verified = sandbox.verify_gate(chain, gate)

            self.assertIn(verified.verdict, (GateVerdict.BLOCKED, GateVerdict.BYPASSED))
            receipt_evidences = [
                ev for ev in verified.evidences if (ev.raw_ref or "").startswith("receipt:")
            ]
            self.assertTrue(receipt_evidences)
            for evidence in receipt_evidences:
                quotes = _QUOTE_RE.findall(evidence.summary)
                self.assertTrue(quotes, evidence.summary)
                corpus = store.resolve_corpus(evidence.raw_ref or "")
                self.assertIsNotNone(corpus)
                assert corpus is not None
                for quote in quotes:
                    self.assertIn(quote, corpus)


if __name__ == "__main__":
    unittest.main()
