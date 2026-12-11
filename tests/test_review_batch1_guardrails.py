"""Regression tests for Code Review Batch 1 security guardrails & false-closure fixes."""

from __future__ import annotations

import http.server
import json
import os
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any

from wallfacer.agentcore import AgentBudget, AgentGuardrailError, RegexRedactor
from wallfacer.agentcore.code_tools import (
    ListWorkspaceFilesTool,
    SearchCodeTool,
    iter_confined_files,
    normalize_roots,
    resolve_confined_path,
)
from wallfacer.agentcore.config_tools import InspectConfigSectionTool
from wallfacer.agentcore.harness import AgentHarness
from wallfacer.agentcore.strategist_tools import RecordVerifiedGateVerdictTool
from wallfacer.agentcore.tools import build_wallbreaker_tools
from wallfacer.deduction.collaboration import CollaborationBlackboard
from wallfacer.graph import SecurityGraph
from wallfacer.models import (
    AttackChain,
    ConnectorMode,
    ControlGate,
    ControlLayer,
    DataSourceConfig,
    Evidence,
    ExploitHypothesis,
    GateVerdict,
    KillChainStage,
    ObservationOutcome,
    RemediationOption,
    VerificationLevel,
    VerificationTask,
    VerificationTaskKind,
    WorkspaceConfig,
)
from wallfacer.sandbox.live import (
    LiveHttpSandbox,
    LiveProbe,
    LiveProbeProfile,
    ProbeResponse,
    UnsafeTargetURLError,
    evaluate_sink,
    is_destructive_payload,
    validate_target_url,
)
from wallfacer.sandbox.local import LocalRuleSandbox


def _make_chain(chain_id: str = "c-1") -> AttackChain:
    return AttackChain(
        chain_id,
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


class _ScriptedLLM:
    def __init__(self, responses: list[dict[str, Any]]) -> None:
        self._responses = list(responses)
        self.recorded_messages: list[list[dict[str, Any]]] = []

    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        _ = tools
        self.recorded_messages.append([dict(m) for m in messages])
        return self._responses.pop(0)


class Batch1VerdictGuardrailTests(unittest.TestCase):
    def test_strategist_tool_rejects_unverified_waf_static_analysis_claim(self) -> None:
        graph = SecurityGraph()
        chain = _make_chain()
        graph.save_chain(chain)
        bb = CollaborationBlackboard(store=graph)
        bb.register_chain(chain)
        tool = RecordVerifiedGateVerdictTool(bb)

        with self.assertRaises(AgentGuardrailError):
            tool.execute(
                {
                    "chain_id": "c-1",
                    "gate_id": "gate-p3-waf",
                    "layer": "waf",
                    "stage": "waf_bypass",
                    "verdict": "bypassed",
                    "verification_level": "static_analysis",
                    "description": "Claimed bypass without sandbox execution",
                    "evidences": [{"source": "llm", "location": "prompt", "summary": "self-authored"}],
                }
            )

        with self.assertRaises(AgentGuardrailError):
            tool.execute(
                {
                    "chain_id": "c-1",
                    "gate_id": "gate-p3-waf",
                    "layer": "waf",
                    "stage": "waf_bypass",
                    "verdict": "blocked",
                    "description": "Omitted verification_level defaults to static_analysis",
                    "evidences": [{"source": "llm", "location": "prompt", "summary": "self-authored"}],
                }
            )

    def test_wallbreaker_record_gate_verdict_requires_session_sandbox_replay(self) -> None:
        class _BypassLocalSandbox:
            def replay_chain(self, ch: AttackChain) -> Any:
                from wallfacer.models import SandboxReplayResult

                return SandboxReplayResult(
                    chain_id=ch.chain_id,
                    gate_id="gate-p3-waf",
                    waf_blocked=False,
                    sink_triggered=True,
                    http_status=200,
                    evidences=(Evidence("sandbox", "/api/items", "bypassed"),),
                    probe_executed=True,
                )

        graph = SecurityGraph()
        chain = _make_chain()
        graph.save_chain(chain)
        with tempfile.TemporaryDirectory() as tmp:
            tools = {
                t.name: t
                for t in build_wallbreaker_tools(
                    graph,
                    "default",
                    tmp,
                    sandbox=_BypassLocalSandbox(),  # type: ignore[arg-type]
                )
            }
            record_tool = tools["record_gate_verdict"]
            replay_tool = tools["replay_in_sandbox"]

            # Cannot mark sandbox_confirmed before replay_in_sandbox actually ran
            with self.assertRaises(AgentGuardrailError):
                record_tool.execute(
                    {
                        "chain_id": "c-1",
                        "gate_id": "gate-p3-waf",
                        "layer": "waf",
                        "stage": "waf_bypass",
                        "verdict": "bypassed",
                        "verification_level": "sandbox_confirmed",
                        "description": "Forged sandbox verdict",
                        "evidences": [{"source": "sandbox", "location": "fake", "summary": "forged"}],
                    }
                )

            replay_tool.execute({"chain_id": "c-1"})

            # Contradicting verdict (BLOCKED when replay observed BYPASSED) is still rejected
            with self.assertRaises(AgentGuardrailError):
                record_tool.execute(
                    {
                        "chain_id": "c-1",
                        "gate_id": "gate-p3-waf",
                        "layer": "waf",
                        "stage": "waf_bypass",
                        "verdict": "blocked",
                        "verification_level": "sandbox_confirmed",
                        "description": "Contradicts replay",
                        "evidences": [{"source": "sandbox", "location": "fake", "summary": "wrong"}],
                    }
                )

            ok = record_tool.execute(
                {
                    "chain_id": "c-1",
                    "gate_id": "gate-p3-waf",
                    "layer": "waf",
                    "stage": "waf_bypass",
                    "verdict": "bypassed",
                    "verification_level": "sandbox_confirmed",
                    "description": "Observed bypass",
                    "evidences": [{"source": "sandbox", "location": "/api/items", "summary": "http 200"}],
                }
            )
            self.assertEqual(ok["verdict"], "bypassed")

    def test_blackboard_prevents_downgrade_of_sandbox_confirmed_or_closed_chain(self) -> None:
        graph = SecurityGraph()
        chain = _make_chain()
        graph.save_chain(chain)
        bb = CollaborationBlackboard(store=graph)
        bb.register_chain(chain)

        bypassed = ControlGate(
            gate_id="gate-p3-waf",
            layer=ControlLayer.WAF,
            stage=KillChainStage.WAF_BYPASS,
            description="Sandbox proven bypass",
            verdict=GateVerdict.BYPASSED,
            verification_level=VerificationLevel.SANDBOX_CONFIRMED,
            evidences=[Evidence("sandbox", "/api/items", "bypass")],
        )
        bb.apply_verified_gate("c-1", bypassed)

        # Downgrading to STATIC_ANALYSIS fails
        with self.assertRaises(AgentGuardrailError):
            bb.apply_verified_gate(
                "c-1",
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    description="Downgrade attempt",
                    verdict=GateVerdict.BLOCKED,
                    verification_level=VerificationLevel.STATIC_ANALYSIS,
                    evidences=[Evidence("topology", "static", "block")],
                ),
            )

        # Flipping SANDBOX_CONFIRMED BYPASSED back to BLOCKED fails
        with self.assertRaises(AgentGuardrailError):
            bb.apply_verified_gate(
                "c-1",
                ControlGate(
                    gate_id="gate-p3-waf",
                    layer=ControlLayer.WAF,
                    stage=KillChainStage.WAF_BYPASS,
                    description="Overwrite bypass with blocked",
                    verdict=GateVerdict.BLOCKED,
                    verification_level=VerificationLevel.SANDBOX_CONFIRMED,
                    evidences=[Evidence("sandbox", "/api/items", "blocked")],
                ),
            )

        rem = RemediationOption(
            layer=ControlLayer.WAF,
            title="Enable virtual patch",
            action_type="waf_virtual_patch",
            estimated_cost="low",
        )
        bb.mark_chain_closed("c-1", rem, [Evidence("closure", "waf", "verified closed")])
        with self.assertRaises(AgentGuardrailError):
            bb.apply_verified_gate("c-1", bypassed)


class Batch1RedactionTests(unittest.TestCase):
    def test_regex_redactor_masks_quoted_keys_and_sensitive_lists(self) -> None:
        redactor = RegexRedactor()
        raw_json = '{"api_key": "stub-apikey-aaa", "password": "stub-password-bbb"}'
        masked = redactor.redact_text(raw_json)
        self.assertNotIn("stub-apikey-aaa", masked)
        self.assertNotIn("stub-password-bbb", masked)
        self.assertIn("[REDACTED_SECRET]", masked)

        mapped = redactor.redact_mapping({"api_keys": ["stub-k1-aaa", "stub-k2-bbb"]})
        self.assertEqual(mapped["api_keys"], ["[REDACTED_SECRET]", "[REDACTED_SECRET]"])

    def test_harness_redacts_tool_calls_in_llm_history(self) -> None:
        llm = _ScriptedLLM(
            [
                {
                    "content": "Calling tool",
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {
                                "name": "echo",
                                "arguments": json.dumps({"api_key": "stub-secret-value-aaa", "q": "ok"}),
                            },
                        }
                    ],
                },
                {"content": "Done", "tool_calls": []},
            ]
        )

        class _EchoTool:
            name = "echo"
            description = "Echo"
            input_schema = {"type": "object", "properties": {}}

            def execute(self, args: dict[str, Any]) -> dict[str, Any]:
                return {"seen": args}

        AgentHarness(llm, [_EchoTool()], budget=AgentBudget(max_steps=4)).run("sys", "user")
        second_turn_messages = llm.recorded_messages[1]
        assistant_msg = next(m for m in second_turn_messages if m["role"] == "assistant")
        serialized = json.dumps(assistant_msg["tool_calls"])
        self.assertNotIn("stub-secret-value-aaa", serialized)
        self.assertIn("[REDACTED_SECRET]", serialized)

    def test_local_sandbox_redacts_headers_and_payload(self) -> None:
        graph = SecurityGraph()
        chain = _make_chain()
        graph.save_chain(chain)
        sb = LocalRuleSandbox(graph)
        task = VerificationTask(
            intent_id="t-1",
            chain_id="c-1",
            gate_id="gate-p3-waf",
            kind=VerificationTaskKind.GATE_VERIFY,
            hypothesis=ExploitHypothesis(
                vuln_type="SQLi",
                vector="query",
                entry_point="/api/items",
                minimal_payload="api_key=stub-secret-aaa",
                expected_indicator="SQLITE_ERROR",
            ),
            probe_overrides={"headers": {"Authorization": "Bearer stub-bearer-token-bbb"}},
        )
        obs = sb.replay_task(chain, task)
        self.assertNotIn("stub-bearer-token-bbb", json.dumps(obs.runtime_artifacts["headers"]))
        self.assertNotIn("stub-secret-aaa", str(obs.runtime_artifacts["payload_tested"]))


class Batch1ConfinementTests(unittest.TestCase):
    def test_symlink_to_secret_env_is_blocked_in_iter_confined_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = root / ".env.local"
            secret.write_text("OPENAI_API_KEY=stub-secret-aaa\n", encoding="utf-8")
            alias = root / "config-link.txt"
            os.symlink(secret, alias)
            (root / "safe.py").write_text("print('ok')\n", encoding="utf-8")

            roots = normalize_roots(root)
            listed = [rel for _p, rel in iter_confined_files(roots)]
            self.assertNotIn("config-link.txt", " ".join(listed))
            self.assertTrue(any(item.endswith("/safe.py") for item in listed))

            list_tool = ListWorkspaceFilesTool(root)
            files_res = list_tool.execute({})
            self.assertFalse(any("config-link.txt" in p for p in files_res["files"]))

            search_tool = SearchCodeTool(root, RegexRedactor())
            search_res = search_tool.execute({"pattern": "stub-secret-aaa"})
            self.assertEqual(search_res["count"], 0)

    def test_external_single_file_source_does_not_expose_parent_siblings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ws_dir = base / "workspace"
            ext_dir = base / "external-waf"
            ws_dir.mkdir()
            ext_dir.mkdir()
            waf_file = ext_dir / "coraza.conf"
            waf_file.write_text("SecRuleEngine On\n", encoding="utf-8")
            sibling = ext_dir / "sibling-secret.conf"
            sibling.write_text("secret_key=stub-sibling-secret\n", encoding="utf-8")

            roots = normalize_roots(
                ws_dir,
                [ws_dir, waf_file],
            )
            _resolved, _root = resolve_confined_path(roots, str(waf_file))
            with self.assertRaises(AgentGuardrailError):
                resolve_confined_path(roots, str(sibling))

            # InspectConfigSectionTool can inspect the declared file, not its sibling
            tool = InspectConfigSectionTool(ws_dir, RegexRedactor(), allowed_roots=[ws_dir, waf_file])
            res = tool.execute({"path": "coraza.conf"})
            self.assertEqual(res["path"], "coraza.conf")
            with self.assertRaises(AgentGuardrailError):
                tool.execute({"path": str(sibling)})

            # And WorkspaceConfig root collection agrees
            from wallfacer.graph.config_recon import resolve_workspace_config_roots

            ws = WorkspaceConfig(
                project_id="ext-file",
                name="ExtFile",
                root_dir=str(ws_dir),
                sources=[
                    DataSourceConfig(
                        "waf", ControlLayer.WAF, "coraza", mode=ConnectorMode.OFFLINE_SNAPSHOT, location=str(waf_file)
                    )
                ],
            )
            self.assertIn(waf_file.resolve(), resolve_workspace_config_roots(ws))
            self.assertNotIn(ext_dir.resolve(), resolve_workspace_config_roots(ws))


class Batch1LiveSandboxSafetyTests(unittest.TestCase):
    def test_validate_target_url_rejects_metadata_and_link_local_even_with_allow_remote(self) -> None:
        for url in (
            "http://169.254.169.254/latest/meta-data/",
            "http://[fe80::1]/",
            "http://[fd00:ec2::254]/latest/meta-data/",
            "http://0.0.0.0:8080/",
        ):
            with self.subTest(url=url):
                with self.assertRaises(UnsafeTargetURLError):
                    validate_target_url(url, allow_remote=True)

    def test_destructive_payload_blocks_plus_spaces_comments_and_entry_point_query(self) -> None:
        self.assertIsNotNone(is_destructive_payload("q=DROP+TABLE+users"))
        self.assertIsNotNone(is_destructive_payload("DROP/**/TABLE/**/users"))

        graph = SecurityGraph()
        chain = _make_chain()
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

    def test_redirects_are_not_followed_and_url_secrets_are_redacted(self) -> None:
        secondary_hits: list[str] = []

        class _SecondaryHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                secondary_hits.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"internal secret")

            def log_message(self, format: str, *args: Any) -> None:
                _ = (format, args)

        secondary = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SecondaryHandler)
        sec_port = secondary.server_address[1]
        sec_thread = threading.Thread(target=secondary.serve_forever, daemon=True)
        sec_thread.start()

        class _TargetHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                # Always respond with 302 redirect targeting the internal secondary port
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{sec_port}/internal")
                self.end_headers()

            def log_message(self, format: str, *args: Any) -> None:
                _ = (format, args)

        primary = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _TargetHandler)
        pri_port = primary.server_address[1]
        pri_thread = threading.Thread(target=primary.serve_forever, daemon=True)
        pri_thread.start()

        try:
            graph = SecurityGraph()
            chain = _make_chain()
            graph.save_chain(chain)
            profile = LiveProbeProfile(
                profile_id="redir",
                waf_base_url=f"http://127.0.0.1:{pri_port}",
                direct_base_url=f"http://127.0.0.1:{pri_port}",
                probes=(
                    LiveProbe(
                        probe_id="redir-1",
                        vuln_type="SQLi",
                        entry_point="/api/items",
                        params={"api_key": "stub-query-secret-aaa", "q": "'"},
                        sink={"type": "status_in", "value": [302]},
                    ),
                ),
            )
            sb = LiveHttpSandbox(profile=profile, store=graph)
            task = VerificationTask(
                intent_id="t-redir",
                chain_id="c-1",
                gate_id="gate-p3-waf",
                kind=VerificationTaskKind.GATE_VERIFY,
            )
            obs = sb.replay_task(chain, task)
            self.assertEqual(secondary_hits, [])
            self.assertEqual(obs.runtime_artifacts["http_status"], 302)
            self.assertEqual(obs.outcome, ObservationOutcome.BLOCKED)
            # Redacted in payload_tested and Evidence.location
            self.assertNotIn("stub-query-secret-aaa", json.dumps(obs.runtime_artifacts["payload_tested"]))
            for ev in obs.evidences:
                self.assertNotIn("stub-query-secret-aaa", ev.location)
        finally:
            primary.shutdown()
            primary.server_close()
            secondary.shutdown()
            secondary.server_close()

    def test_empty_or_invalid_sink_never_produces_false_blocked_or_closed(self) -> None:
        class _AllowHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, format: str, *args: Any) -> None:
                _ = (format, args)

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _AllowHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            graph = SecurityGraph()
            chain = _make_chain()
            graph.save_chain(chain)
            profile = LiveProbeProfile(
                profile_id="empty-sink",
                waf_base_url=f"http://127.0.0.1:{port}",
                direct_base_url=f"http://127.0.0.1:{port}",
                probes=(
                    LiveProbe(
                        probe_id="no-sink",
                        vuln_type="SQLi",
                        entry_point="/api/items",
                        params={"q": "1"},
                        sink={},
                    ),
                ),
            )
            sb = LiveHttpSandbox(profile=profile, store=graph)
            rem = RemediationOption(
                layer=ControlLayer.WAF,
                title="Patch",
                action_type="waf_virtual_patch",
                estimated_cost="low",
            )
            closure = sb.verify_closure(chain, rem)
            self.assertFalse(closure.closed)
            assert closure.replay_result is not None
            self.assertFalse(closure.replay_result.probe_executed)

            task = VerificationTask(
                intent_id="t-nosink",
                chain_id="c-1",
                gate_id="gate-p3-waf",
                kind=VerificationTaskKind.CLOSURE_REGRESSION,
                probe_overrides={"remediation": {"layer": "waf", "title": "Patch", "action_type": "waf_virtual_patch", "estimated_cost": "low"}},
            )
            obs = sb.replay_task(chain, task)
            self.assertEqual(obs.outcome, ObservationOutcome.INCONCLUSIVE)
            assert obs.replay_result is not None
            self.assertFalse(obs.replay_result.probe_executed)
            self.assertFalse(obs.runtime_artifacts["closure_verified"])
            self.assertTrue(
                any(ev.source == "live-target-probe:closure" for ev in obs.replay_result.evidences)
            )
        finally:
            server.shutdown()
            server.server_close()

    def test_evaluate_sink_handles_invalid_regex_and_blocks_static_sink_override(self) -> None:
        matched, reason = evaluate_sink(
            {"type": "body_regex", "value": "[unclosed"},
            ProbeResponse(url="http://127.0.0.1/x", status=200, body="test"),
        )
        self.assertFalse(matched)
        self.assertIn("invalid sink predicate", reason)

        graph = SecurityGraph()
        chain = _make_chain()
        graph.save_chain(chain)
        profile = LiveProbeProfile(
            profile_id="static",
            waf_base_url="http://127.0.0.1:8080",
            direct_base_url="http://127.0.0.1:18080",
            probes=(
                LiveProbe(
                    probe_id="sql-static",
                    vuln_type="SQLi",
                    entry_point="/api/items",
                    sink={"type": "body_regex", "value": "SQLITE_ERROR"},
                ),
            ),
        )
        sb = LiveHttpSandbox(profile=profile, store=graph)
        obs = sb.replay_task(
            chain,
            VerificationTask(
                intent_id="t-override-sink",
                chain_id="c-1",
                gate_id="gate-p3-waf",
                kind=VerificationTaskKind.GATE_VERIFY,
                probe_overrides={"sink": {"type": "status_in", "value": [200]}},
            ),
        )
        self.assertEqual(obs.outcome, ObservationOutcome.INCONCLUSIVE)
        self.assertEqual(obs.runtime_artifacts["reason"], "static_sink_override_rejected")


if __name__ == "__main__":
    unittest.main()
