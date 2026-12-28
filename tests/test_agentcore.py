"""Unit tests for ARTEX-inspired AgentHarness, Wallbreaker tools, and LLM entity alignment."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from wallfacer.agentcore import (
    AgentBudget,
    AgentGuardrailError,
    AgentHarness,
    LiteralSecretRedactor,
    ReadCodeContextTool,
    RecordGateVerdictTool,
    RegexRedactor,
    ScriptedLLMClient,
    build_wallbreaker_tools,
)
from wallfacer.agentcore.llm import OpenAICompatibleClient
from wallfacer.graph import LLMEntityAligner, SecurityGraph, apply_manual_override
from wallfacer.guardrails.confinement import is_secret_env_file
from wallfacer.models import (
    AttackChain,
    ChainStatus,
    ControlLayer,
    EdgeOrigin,
    NodeType,
    RelationType,
    SecurityNode,
)


class AgentCoreAndAlignmentTests(unittest.TestCase):
    def test_harness_redacts_secrets_and_logs_audit_trail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret_file = root / "config.py"
            secret_file.write_text(
                'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"\n'
                'HEADER = "Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig"\n'
                "def query(x): return x\n",
                encoding="utf-8",
            )
            graph = SecurityGraph()
            graph.upsert_node(
                SecurityNode("ep-1", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "/orders")
            )
            tools = build_wallbreaker_tools(graph, "default", workspace_root=root)

            llm = ScriptedLLMClient(
                [
                    {
                        "content": "",
                        "tool_calls": [
                            {
                                "id": "c1",
                                "function": {
                                    "name": "read_code_context",
                                    "arguments": json.dumps(
                                        {"path": "config.py", "start_line": 1, "end_line": 3}
                                    ),
                                },
                            }
                        ],
                        "usage": {"total_tokens": 120},
                    },
                    {
                        "content": "Completed inspection safely.",
                        "tool_calls": [],
                        "usage": {"total_tokens": 80},
                    },
                ]
            )
            harness = AgentHarness(llm_client=llm, tools=tools)
            result = harness.run("System prompt", "Inspect config.py")

            self.assertEqual(result.steps_used, 2)
            self.assertEqual(result.tool_calls_used, 1)
            self.assertEqual(result.tokens_used, 200)
            self.assertEqual(len(result.audit_log), 1)
            self.assertEqual(result.audit_log[0].evidence_count, 1)

            # Ensure plaintext secrets NEVER reached the LLM history or audit log
            second_turn_dump = json.dumps(llm.recorded_messages[1])
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", second_turn_dump)
            self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", second_turn_dump)
            self.assertIn("[REDACTED_AWS_ACCESS_KEY]", second_turn_dump)
            self.assertIn("[REDACTED_TOKEN]", second_turn_dump)
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", result.audit_log[0].result_summary)

    def test_read_code_context_blocks_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tool = ReadCodeContextTool(workspace_root=tmp, redactor=RegexRedactor())
            with self.assertRaises(AgentGuardrailError):
                tool.execute({"path": "../../etc/passwd"})

    def test_agent_budget_enforcement(self) -> None:
        graph = SecurityGraph()
        tools = build_wallbreaker_tools(graph, "default", workspace_root=".")

        # Exceed max_tokens
        llm_tokens = ScriptedLLMClient(
            [{"content": "done", "tool_calls": [], "usage": {"total_tokens": 500}}]
        )
        with self.assertRaises(AgentGuardrailError):
            AgentHarness(
                llm_tokens, tools, budget=AgentBudget(max_steps=5, max_tool_calls=5, max_tokens=100)
            ).run("sys", "usr")

        # Exceed max_tool_calls
        llm_calls = ScriptedLLMClient(
            [
                {
                    "content": "",
                    "tool_calls": [
                        {"id": "1", "name": "query_graph", "arguments": {}},
                        {"id": "2", "name": "query_graph", "arguments": {}},
                    ],
                    "usage": {"total_tokens": 10},
                }
            ]
        )
        with self.assertRaises(AgentGuardrailError):
            AgentHarness(
                llm_calls, tools, budget=AgentBudget(max_steps=5, max_tool_calls=1, max_tokens=1000)
            ).run("sys", "usr")

        # Exceed max_steps
        llm_steps = ScriptedLLMClient(
            [
                {
                    "content": "",
                    "tool_calls": [{"id": "1", "name": "query_graph", "arguments": {}}],
                    "usage": {"total_tokens": 10},
                }
            ]
        )
        with self.assertRaises(AgentGuardrailError):
            AgentHarness(
                llm_steps, tools, budget=AgentBudget(max_steps=1, max_tool_calls=5, max_tokens=1000)
            ).run("sys", "usr")

    def test_record_gate_verdict_tool_guardrail_and_persistence(self) -> None:
        graph = SecurityGraph()
        chain = AttackChain("c1", "sink-1", ["waf-1", "sink-1"])
        graph.save_chain(chain)
        tool = RecordGateVerdictTool(graph, "default")

        # Rejects pure LLM WAF verdict
        with self.assertRaises(AgentGuardrailError):
            tool.execute(
                {
                    "chain_id": "c1",
                    "gate_id": "g-waf",
                    "layer": "waf",
                    "stage": "waf_bypass",
                    "verdict": "bypassed",
                    "verification_level": "llm_deduced",
                    "description": "Guessed bypass",
                    "evidences": [{"source": "llm", "location": "prompt", "summary": "guess"}],
                }
            )

        # Accepts sandbox-confirmed verdict with evidence
        res = tool.execute(
            {
                "chain_id": "c1",
                "gate_id": "g-waf",
                "layer": "waf",
                "stage": "waf_bypass",
                "verdict": "bypassed",
                "verification_level": "sandbox_confirmed",
                "description": "Sandbox confirmed bypass",
                "evidences": [{"source": "sandbox", "location": "coraza", "summary": "http 200"}],
            }
        )
        self.assertEqual(res["chain_status"], ChainStatus.EXPLOITABLE.value)
        saved = graph.get_chain("c1")
        assert saved is not None
        self.assertEqual(saved.status, ChainStatus.EXPLOITABLE)

    def test_llm_entity_aligner_and_manual_override(self) -> None:
        graph = SecurityGraph()
        graph.upsert_node(
            SecurityNode("ing-1", NodeType.INGRESS_ROUTE, ControlLayer.CLOUD, "/v1/pay")
        )
        graph.upsert_node(
            SecurityNode("ep-1", NodeType.CODE_ENDPOINT, ControlLayer.CODE, "/pay/checkout")
        )
        llm = ScriptedLLMClient(
            [
                {
                    "content": json.dumps(
                        {
                            "edges": [
                                {
                                    "source_id": "ing-1",
                                    "target_id": "ep-1",
                                    "relation": "EXPOSES",
                                    "confidence": 0.85,
                                    "reason": "Rewrite strips /v1 prefix",
                                },
                                {
                                    "source_id": "ghost-id",
                                    "target_id": "ep-1",
                                    "relation": "EXPOSES",
                                    "confidence": 0.9,
                                    "reason": "Nonexistent source must be ignored",
                                },
                                {
                                    "source_id": "ing-1",
                                    "target_id": "ep-1",
                                    "relation": "INVALID_REL",
                                    "confidence": 0.9,
                                    "reason": "Invalid relation must be ignored",
                                },
                            ]
                        }
                    ),
                    "tool_calls": [],
                    "usage": {"total_tokens": 50},
                }
            ]
        )
        aligner = LLMEntityAligner(llm_client=llm, min_confidence=0.7)
        created = aligner.align(graph, project_id="default")
        self.assertEqual(len(created), 1)
        self.assertEqual(created[0].origin, EdgeOrigin.LLM_INFERRED)
        self.assertAlmostEqual(created[0].confidence, 0.85)

        overridden = apply_manual_override(
            graph,
            "ing-1",
            "ep-1",
            RelationType.EXPOSES,
            reason="Confirmed by platform engineer",
            project_id="default",
        )
        self.assertEqual(overridden.origin, EdgeOrigin.MANUAL_OVERRIDE)
        self.assertEqual(overridden.confidence, 1.0)
        self.assertEqual(len(graph.outgoing("ing-1")), 1)


class RedactorSensitiveListTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_regex_redactor_masks_quoted_keys_and_sensitive_lists(self) -> None:
        redactor = RegexRedactor()
        raw_json = '{"api_key": "stub-apikey-aaa", "password": "stub-password-bbb"}'
        masked = redactor.redact_text(raw_json)
        self.assertNotIn("stub-apikey-aaa", masked)
        self.assertNotIn("stub-password-bbb", masked)
        self.assertIn("[REDACTED_SECRET]", masked)

        mapped = redactor.redact_mapping({"api_keys": ["stub-k1-aaa", "stub-k2-bbb"]})
        self.assertEqual(mapped["api_keys"], ["[REDACTED_SECRET]", "[REDACTED_SECRET]"])


class RedactorConfinementHardeningTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_redactor_and_confinement_hardening(self) -> None:
        redactor = RegexRedactor()
        truncated_pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAsecretbody"
        self.assertEqual(redactor.redact_text(truncated_pem), "[REDACTED_PRIVATE_KEY]")
        self.assertNotIn("dXNlcjpwYXNz", redactor.redact_text("Authorization: Basic dXNlcjpwYXNz"))
        self.assertNotIn("s3cr3t", redactor.redact_text("postgres://admin:s3cr3t@db.local/prod"))
        self.assertNotIn("mysecret", redactor.redact_text("token=mysecret"))

        mapped = redactor.redact_mapping(
            {
                "Authorization": "Basic dXNlcjpwYXNz",
                "Cookie": "session=xyz123",
                "api_key": "AKIA1234567890123456:tail_secret",
            }
        )
        self.assertNotIn("dXNlcjpwYXNz", mapped["Authorization"])
        self.assertEqual(mapped["Cookie"], "[REDACTED_SECRET]")
        self.assertEqual(mapped["api_key"], "[REDACTED_SECRET]")

        lit = LiteralSecretRedactor(["secret123", "secret123_prod_key"])
        self.assertEqual(lit.redact_text("val=secret123_prod_key"), "val=[REDACTED_SECRET]")

        client = OpenAICompatibleClient(
            base_url="http://127.0.0.1:9999/v1",
            model="test",
            api_key="opaque-provider-key-xyz",
        )
        self.assertNotIn(
            "opaque-provider-key-xyz",
            client._redactor.redact_text("echo opaque-provider-key-xyz"),
        )

        for secret_file in (".ENV", ".envrc", "server.pem", "tls.key", "id_rsa", ".netrc", ".aws/credentials"):
            with self.subTest(path=secret_file):
                self.assertTrue(is_secret_env_file(Path(secret_file)))
        self.assertFalse(is_secret_env_file(Path(".env.example")))


if __name__ == "__main__":
    unittest.main()
