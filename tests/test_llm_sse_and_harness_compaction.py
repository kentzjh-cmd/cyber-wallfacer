"""Unit tests for PR #119 LLM SSE streaming, stream_options fallback, and harness 400K compaction."""

from __future__ import annotations

import io
import json
import unittest
import urllib.error
from typing import Any
from unittest import mock

from wallfacer.agentcore import AgentBudget, AgentGuardrailError
from wallfacer.agentcore.harness import AgentHarness
from wallfacer.agentcore.llm import LLMProviderError, OpenAICompatibleClient, ScriptedLLMClient


class _FakeHttpResponse:
    """Minimal context-manager HTTP response stub supporting SSE line iteration and read()."""

    def __init__(
        self,
        body: bytes | list[bytes],
        *,
        content_type: str = "text/event-stream",
    ) -> None:
        self._lines = body if isinstance(body, list) else body.splitlines(keepends=True)
        self._raw = b"".join(self._lines)
        self.headers = {"Content-Type": content_type}

    def __enter__(self) -> _FakeHttpResponse:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        return False

    def __iter__(self):
        return iter(self._lines)

    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
            return self._raw
        return self._raw[:n]


def _sse_chunk(obj: dict[str, Any]) -> bytes:
    return f"data: {json.dumps(obj)}\n\n".encode()


class _SequencedReadTool:
    """Read-only tool returning a scripted sequence of payloads."""

    name = "read_file"
    description = "Return a scripted payload"
    input_schema = {"type": "object", "properties": {}}

    def __init__(self, payloads: list[str]) -> None:
        self._payloads = payloads
        self._index = 0

    def execute(self, _args: dict[str, Any]) -> dict[str, Any]:
        payload = self._payloads[min(self._index, len(self._payloads) - 1)]
        self._index += 1
        return {"data": payload}


class OpenAICompatibleSSETests(unittest.TestCase):
    def test_sse_streams_content_tool_calls_and_usage_with_done(self) -> None:
        lines = [
            b": keepalive\n",
            _sse_chunk({"choices": [{"delta": {"content": "Hello "}}]}),
            _sse_chunk({"choices": [{"delta": {"content": "world"}}]}),
            _sse_chunk(
                {
                    "choices": [
                        {
                            "delta": {
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "id": "call_1",
                                        "type": "function",
                                        "function": {"name": "search_", "arguments": '{"q":'},
                                    }
                                ]
                            }
                        }
                    ]
                }
            ),
            _sse_chunk(
                {
                    "choices": [
                        {
                            "delta": {
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "function": {"name": "code", "arguments": '"sql"}'},
                                    }
                                ]
                            },
                            "finish_reason": "tool_calls",
                        }
                    ]
                }
            ),
            _sse_chunk(
                {
                    "choices": [],
                    "usage": {"prompt_tokens": 120, "completion_tokens": 30, "total_tokens": 150},
                }
            ),
            b"data: [DONE]\n\n",
        ]
        client = OpenAICompatibleClient(
            "http://127.0.0.1:9999/v1",
            "test-model",
            max_retries=0,
            retry_backoff_seconds=0.0,
        )
        with mock.patch("urllib.request.urlopen", return_value=_FakeHttpResponse(lines)):
            res = client.complete([{"role": "user", "content": "hi"}])

        self.assertEqual(res["content"], "Hello world")
        self.assertEqual(len(res["tool_calls"]), 1)
        self.assertEqual(res["tool_calls"][0]["id"], "call_1")
        self.assertEqual(res["tool_calls"][0]["function"]["name"], "search_code")
        self.assertEqual(res["tool_calls"][0]["function"]["arguments"], '{"q":"sql"}')
        self.assertEqual(res["usage"]["total_tokens"], 150)

    def test_sse_accepts_finish_reason_without_done_marker(self) -> None:
        lines = [
            _sse_chunk({"choices": [{"delta": {"content": "complete"}, "finish_reason": "stop"}]}),
        ]
        client = OpenAICompatibleClient(
            "http://127.0.0.1:9999/v1",
            "test-model",
            max_retries=0,
            retry_backoff_seconds=0.0,
        )
        with mock.patch("urllib.request.urlopen", return_value=_FakeHttpResponse(lines)):
            res = client.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(res["content"], "complete")

    def test_sse_truncated_mid_tool_call_raises_retryable_and_retries(self) -> None:
        truncated_lines = [
            _sse_chunk(
                {
                    "choices": [
                        {
                            "delta": {
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "id": "call_1",
                                        "function": {"name": "read_file", "arguments": '{"path": "/a'},
                                    }
                                ]
                            }
                        }
                    ]
                }
            ),
            # Stream drops here: no finish_reason, no [DONE]
        ]
        good_lines = [
            _sse_chunk({"choices": [{"delta": {"content": "recovered"}, "finish_reason": "stop"}]}),
            b"data: [DONE]\n\n",
        ]
        client = OpenAICompatibleClient(
            "http://127.0.0.1:9999/v1",
            "test-model",
            max_retries=1,
            retry_backoff_seconds=0.0,
        )
        with mock.patch(
            "urllib.request.urlopen",
            side_effect=[_FakeHttpResponse(truncated_lines), _FakeHttpResponse(good_lines)],
        ) as mocked:
            res = client.complete([{"role": "user", "content": "hi"}])

        self.assertEqual(mocked.call_count, 2)
        self.assertEqual(res["content"], "recovered")

    def test_sse_truncated_stream_fails_after_retries_exhausted(self) -> None:
        truncated_lines = [
            _sse_chunk({"choices": [{"delta": {"content": "partial"}}]}),
        ]
        client = OpenAICompatibleClient(
            "http://127.0.0.1:9999/v1",
            "test-model",
            max_retries=0,
            retry_backoff_seconds=0.0,
        )
        with mock.patch("urllib.request.urlopen", return_value=_FakeHttpResponse(truncated_lines)):
            with self.assertRaises(LLMProviderError) as ctx:
                client.complete([{"role": "user", "content": "hi"}])
        self.assertTrue(ctx.exception.retryable)
        self.assertIn("prematurely", str(ctx.exception))

    def test_sse_empty_stream_raises_retryable_error(self) -> None:
        client = OpenAICompatibleClient(
            "http://127.0.0.1:9999/v1",
            "test-model",
            max_retries=0,
            retry_backoff_seconds=0.0,
        )
        with mock.patch("urllib.request.urlopen", return_value=_FakeHttpResponse([b": comment\n"])):
            with self.assertRaises(LLMProviderError) as ctx:
                client.complete([{"role": "user", "content": "hi"}])
        self.assertTrue(ctx.exception.retryable)

    def test_sse_exceeding_max_response_bytes_is_non_retryable(self) -> None:
        lines = [
            _sse_chunk({"choices": [{"delta": {"content": "x" * 200}, "finish_reason": "stop"}]}),
            b"data: [DONE]\n\n",
        ]
        client = OpenAICompatibleClient(
            "http://127.0.0.1:9999/v1",
            "test-model",
            max_response_bytes=64,
            max_retries=2,
            retry_backoff_seconds=0.0,
        )
        with mock.patch("urllib.request.urlopen", return_value=_FakeHttpResponse(lines)) as mocked:
            with self.assertRaises(LLMProviderError) as ctx:
                client.complete([{"role": "user", "content": "hi"}])
        self.assertFalse(ctx.exception.retryable)
        self.assertEqual(mocked.call_count, 1)

    def test_include_stream_usage_false_omits_stream_options(self) -> None:
        captured_payloads: list[dict[str, Any]] = []

        def fake_urlopen(req: Any, timeout: float = 0.0) -> _FakeHttpResponse:
            captured_payloads.append(json.loads(req.data.decode("utf-8")))
            return _FakeHttpResponse(
                [
                    _sse_chunk({"choices": [{"delta": {"content": "ok"}, "finish_reason": "stop"}]}),
                    b"data: [DONE]\n\n",
                ]
            )

        client = OpenAICompatibleClient(
            "http://127.0.0.1:9999/v1",
            "test-model",
            stream=True,
            include_stream_usage=False,
            max_retries=0,
            retry_backoff_seconds=0.0,
        )
        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            res = client.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(res["content"], "ok")
        self.assertEqual(len(captured_payloads), 1)
        self.assertTrue(captured_payloads[0].get("stream"))
        self.assertNotIn("stream_options", captured_payloads[0])

    def test_stream_options_400_falls_back_once_and_remembers(self) -> None:
        captured_payloads: list[dict[str, Any]] = []

        def fake_urlopen(req: Any, timeout: float = 0.0) -> _FakeHttpResponse:
            body = json.loads(req.data.decode("utf-8"))
            captured_payloads.append(body)
            if "stream_options" in body:
                raise urllib.error.HTTPError(
                    req.full_url,
                    400,
                    "Bad Request",
                    {},  # type: ignore[arg-type]
                    io.BytesIO(b'{"error": "Unknown field: stream_options"}'),
                )
            return _FakeHttpResponse(
                [
                    _sse_chunk({"choices": [{"delta": {"content": "ok"}, "finish_reason": "stop"}]}),
                    b"data: [DONE]\n\n",
                ]
            )

        client = OpenAICompatibleClient(
            "http://127.0.0.1:9999/v1",
            "test-model",
            stream=True,
            include_stream_usage=True,
            max_retries=0,
            retry_backoff_seconds=0.0,
        )
        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen):
            res1 = client.complete([{"role": "user", "content": "first"}])
            res2 = client.complete([{"role": "user", "content": "second"}])

        self.assertEqual(res1["content"], "ok")
        self.assertEqual(res2["content"], "ok")
        self.assertFalse(client.include_stream_usage)
        # First call tried with stream_options, got 400, retried without; second call omitted it directly.
        self.assertEqual(len(captured_payloads), 3)
        self.assertIn("stream_options", captured_payloads[0])
        self.assertNotIn("stream_options", captured_payloads[1])
        self.assertNotIn("stream_options", captured_payloads[2])

    def test_unrelated_400_does_not_retry(self) -> None:
        def fake_urlopen(req: Any, timeout: float = 0.0) -> _FakeHttpResponse:
            raise urllib.error.HTTPError(
                req.full_url,
                400,
                "Bad Request",
                {},  # type: ignore[arg-type]
                io.BytesIO(b'{"error": "Invalid model name"}'),
            )

        client = OpenAICompatibleClient(
            "http://127.0.0.1:9999/v1",
            "bad-model",
            stream=True,
            include_stream_usage=True,
            max_retries=2,
            retry_backoff_seconds=0.0,
        )
        with mock.patch("urllib.request.urlopen", side_effect=fake_urlopen) as mocked:
            with self.assertRaises(LLMProviderError) as ctx:
                client.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(mocked.call_count, 1)
        self.assertEqual(ctx.exception.status_code, 400)
        self.assertFalse(ctx.exception.retryable)


class HarnessCompactionTests(unittest.TestCase):
    def test_estimate_messages_tokens_counts_content_and_tool_calls(self) -> None:
        """The context estimate driving compaction must count tool output and tool calls."""

        def run_history(tool_payload: str, arg_padding: int) -> list[dict[str, Any]]:
            responses: list[dict[str, Any]] = []
            for idx in range(2):
                responses.append(
                    {
                        "content": "",
                        "tool_calls": [
                            {
                                "id": f"c{idx}",
                                "type": "function",
                                "function": {
                                    "name": "read_file",
                                    "arguments": '{"path": "' + ("p" * arg_padding) + '"}',
                                },
                            }
                        ],
                        "usage": {"prompt_tokens": 0, "completion_tokens": 1},
                    }
                )
            responses.append(
                {
                    "content": "done",
                    "tool_calls": [],
                    "usage": {"prompt_tokens": 0, "completion_tokens": 1},
                }
            )
            client = ScriptedLLMClient(responses)
            harness = AgentHarness(
                client,
                [_SequencedReadTool([tool_payload, "ok"])],
                budget=AgentBudget(
                    max_steps=6,
                    max_tool_calls=6,
                    max_tokens=None,
                    max_context_tokens=2_000,
                ),
                compact_keep_recent_tools=1,
            )
            result = harness.run("sys", "usr")
            self.assertEqual(result.final_answer, "done")
            return client.recorded_messages[-1]

        def tool_results(request: list[dict[str, Any]]) -> list[str]:
            return [str(m.get("content")) for m in request if m.get("role") == "tool"]

        # Below the compaction trigger the history reaches the model untouched.
        below = tool_results(run_history("x" * 4_000, 0))
        self.assertEqual(len(below), 2)
        self.assertIn("x" * 4_000, below[0])
        self.assertNotIn("[compacted earlier tool result", below[0])

        # Same tool output but a fat tool call: the estimate now crosses the trigger
        # and the older tool result is folded away.
        fat_calls = tool_results(run_history("x" * 4_000, 3_800))
        self.assertEqual(len(fat_calls), 2)
        self.assertIn("[compacted earlier tool result: read_file", fat_calls[0])
        self.assertNotIn("x" * 4_000, fat_calls[0])

        # Same thin tool call but a fat tool output: the content alone also pushes
        # the estimate over the trigger.
        fat_output = tool_results(run_history("y" * 8_000, 0))
        self.assertEqual(len(fat_output), 2)
        self.assertIn("[compacted earlier tool result: read_file", fat_output[0])
        self.assertNotIn("y" * 8_000, fat_output[0])

    def test_compact_tool_messages_skips_below_trigger_and_compacts_above(self) -> None:
        """Compaction must stay off below the trigger and fold the oldest output above it."""

        def run_history(prompt_tokens: int) -> list[list[dict[str, Any]]]:
            responses: list[dict[str, Any]] = []
            for idx in range(4):
                responses.append(
                    {
                        "content": "",
                        "tool_calls": [
                            {
                                "id": f"c{idx}",
                                "type": "function",
                                "function": {"name": "read_file", "arguments": "{}"},
                            }
                        ],
                        "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": 1},
                    }
                )
            responses.append(
                {
                    "content": "done",
                    "tool_calls": [],
                    "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": 1},
                }
            )
            client = ScriptedLLMClient(responses)
            harness = AgentHarness(
                client,
                [_SequencedReadTool(["x" * 1_000, "short", "y" * 1_000, "z" * 1_000])],
                budget=AgentBudget(
                    max_steps=8,
                    max_tool_calls=8,
                    max_tokens=500_000,
                    max_context_tokens=100_000,
                ),
                compact_keep_recent_tools=2,
            )
            result = harness.run("sys", "usr")
            self.assertEqual(result.final_answer, "done")
            return client.recorded_messages

        # Below the trigger every tool result reaches the model verbatim.
        below = run_history(1_000)
        below_tools = [str(m.get("content")) for m in below[-1] if m.get("role") == "tool"]
        self.assertEqual(len(below_tools), 4)
        self.assertIn("x" * 1_000, below_tools[0])
        for content in below_tools:
            self.assertNotIn("[compacted earlier tool result", content)

        # Above the trigger (the model reports a prompt close to the context budget)
        # the oldest long output is folded, while the short and the recent ones stay.
        above = run_history(90_000)
        above_tools = [str(m.get("content")) for m in above[-1] if m.get("role") == "tool"]
        self.assertEqual(len(above_tools), 4)
        self.assertIn("[compacted earlier tool result: read_file", above_tools[0])
        self.assertNotIn("x" * 1_000, above_tools[0])
        self.assertIn("short", above_tools[1])
        self.assertNotIn("[compacted earlier tool result", above_tools[1])
        self.assertIn("y" * 1_000, above_tools[2])
        self.assertIn("z" * 1_000, above_tools[3])
        # Earlier turns are never rewritten in place: the second request still carried
        # the untouched tool output.
        earlier_tool = next(m for m in above[1] if m.get("role") == "tool")
        self.assertIn("x" * 1_000, str(earlier_tool.get("content")))

    def test_agent_harness_runs_compaction_and_on_step_callback(self) -> None:
        tool_result = "Z" * 1200
        client = ScriptedLLMClient(
            [
                {
                    "content": "",
                    "tool_calls": [
                        {"id": "c1", "function": {"name": "echo", "arguments": "{}"}},
                        {"id": "c2", "function": {"name": "echo", "arguments": "{}"}},
                    ],
                    "usage": {"prompt_tokens": 350_000, "completion_tokens": 10, "total_tokens": 350_010},
                },
                {
                    "content": "done",
                    "tool_calls": [],
                    "usage": {"prompt_tokens": 1000, "completion_tokens": 5, "total_tokens": 1005},
                },
            ]
        )
        class _EchoTool:
            name = "echo"
            description = "Return a large string"
            input_schema = {"type": "object", "properties": {}}

            def execute(self, _args: dict[str, Any]) -> dict[str, Any]:
                return {"data": tool_result}

        tool = _EchoTool()
        steps_seen: list[dict[str, Any]] = []
        harness = AgentHarness(
            client,
            [tool],
            budget=AgentBudget(max_steps=5, max_tool_calls=5, max_tokens=500_000),
            compact_keep_recent_tools=1,
        )
        res = harness.run("sys", "usr", on_step=steps_seen.append)
        self.assertEqual(res.final_answer, "done")
        self.assertGreaterEqual(len(steps_seen), 1)
        # On turn 2, last_prompt_tokens was 350_000 >= 0.8 * 400_000 (320_000), so c1 tool msg was compacted.
        turn2_tool_msgs = [m for m in client.recorded_messages[1] if m.get("role") == "tool"]
        self.assertEqual(len(turn2_tool_msgs), 2)
        self.assertIn("[compacted earlier tool result: echo", turn2_tool_msgs[0]["content"])
        self.assertNotIn("[compacted earlier tool result:", turn2_tool_msgs[1]["content"])

    def test_llm_client_retries_transient_dns_urlerror_with_30s_backoff_cap(self) -> None:
        import urllib.error
        from unittest.mock import patch

        client = OpenAICompatibleClient(
            base_url="http://127.0.0.1:9999/v1",
            model="test-model",
            api_key="test-key",
            stream=False,
        )
        self.assertEqual(client.max_retries, 6)
        sleeps: list[float] = []
        calls = {"count": 0}
        payload = {
            "choices": [{"message": {"content": "ok", "tool_calls": []}}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        }

        class _FakeResp:
            headers: dict[str, str] = {}

            def read(self, _n: int = -1) -> bytes:
                return json.dumps(payload).encode("utf-8")

            def __enter__(self) -> _FakeResp:
                return self

            def __exit__(self, *_args: object) -> bool:
                return False

        def _fake_urlopen(_req: object, timeout: float = 0) -> _FakeResp:
            del timeout
            calls["count"] += 1
            if calls["count"] <= 6:
                raise urllib.error.URLError(OSError(-3, "Temporary failure in name resolution"))
            return _FakeResp()

        with (
            patch("wallfacer.agentcore.llm.urllib.request.urlopen", side_effect=_fake_urlopen),
            patch("wallfacer.agentcore.llm.time.sleep", side_effect=sleeps.append),
        ):
            res = client.complete([{"role": "user", "content": "ping"}])
        self.assertEqual(res["content"], "ok")
        self.assertEqual(calls["count"], 7)
        self.assertEqual(sleeps, [1.0, 2.0, 4.0, 8.0, 16.0, 30.0])

    def test_429_hard_quota_exhausted_fails_fast_and_triggers_pool_failover(self) -> None:
        from unittest.mock import patch

        from wallfacer.agentcore.llm import ModelPool, ModelProvider

        quota_bodies = [
            b'{"type":"error","error":{"type":"rate_limit_error","message":"\xe5\xb7\xb2\xe8\xbe\xbe\xe5\x88\xb0 Token Plan \xe7\x94\xa8\xe9\x87\x8f\xe4\xb8\x8a\xe9\x99\x90 (2056)"}}',
            b'{"error":{"type":"insufficient_quota","message":"You exceeded your current quota"}}',
        ]
        for body in quota_bodies:
            client = OpenAICompatibleClient(
                base_url="http://127.0.0.1:9999/v1",
                model="test-model",
                api_key="test-key",
                stream=False,
                max_retries=6,
                retry_backoff_seconds=1.0,
            )
            sleeps: list[float] = []
            calls = {"count": 0}

            def _raise_quota(
                _req: object,
                timeout: float = 0,
                _body: bytes = body,
                _calls: dict[str, int] = calls,
            ) -> object:
                del timeout
                _calls["count"] += 1
                raise urllib.error.HTTPError(
                    url="http://127.0.0.1:9999/v1/chat/completions",
                    code=429,
                    msg="Too Many Requests",
                    hdrs=None,  # type: ignore[arg-type]
                    fp=io.BytesIO(_body),
                )

            with (
                patch("wallfacer.agentcore.llm.urllib.request.urlopen", side_effect=_raise_quota),
                patch("wallfacer.agentcore.llm.time.sleep", side_effect=sleeps.append),
            ):
                with self.assertRaises(LLMProviderError) as ctx:
                    client.complete([{"role": "user", "content": "ping"}])
            self.assertEqual(calls["count"], 1)
            self.assertEqual(sleeps, [])
            self.assertEqual(ctx.exception.status_code, 429)
            self.assertEqual(ctx.exception.failure_kind, "provider_fault")
            self.assertTrue(ctx.exception.retryable)

        # ModelPool immediately fails over and applies 10x fault cooldown.
        primary = OpenAICompatibleClient(
            base_url="http://127.0.0.1:9999/v1",
            model="primary-model",
            stream=False,
            max_retries=6,
            retry_backoff_seconds=1.0,
        )
        fallback = ScriptedLLMClient(
            [
                {
                    "content": "served-by-fallback",
                    "tool_calls": [],
                    "usage": {"prompt_tokens": 5, "completion_tokens": 5, "total_tokens": 10},
                }
            ]
        )
        now = [100.0]
        pool = ModelPool(
            [
                ModelProvider("primary", primary, priority=1, cooldown_seconds=60.0),
                ModelProvider("fallback", fallback, priority=2, cooldown_seconds=60.0),
            ],
            clock=lambda: now[0],
        )

        def _raise_minimax_429(_req: object, timeout: float = 0) -> object:
            del timeout
            raise urllib.error.HTTPError(
                url="http://127.0.0.1:9999/v1/chat/completions",
                code=429,
                msg="Too Many Requests",
                hdrs=None,  # type: ignore[arg-type]
                fp=io.BytesIO(quota_bodies[0]),
            )

        with patch("wallfacer.agentcore.llm.urllib.request.urlopen", side_effect=_raise_minimax_429):
            res = pool.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(res["content"], "served-by-fallback")
        cooldowns = pool.cooldown_state()
        self.assertIn("primary", cooldowns)
        self.assertGreaterEqual(cooldowns["primary"], 599.0)

    def test_429_transient_rpm_still_retries_and_200_quota_error_fails_fast(self) -> None:
        from unittest.mock import patch

        client = OpenAICompatibleClient(
            base_url="http://127.0.0.1:9999/v1",
            model="test-model",
            stream=False,
            max_retries=2,
            retry_backoff_seconds=1.0,
        )
        sleeps: list[float] = []
        calls = {"count": 0}
        ok_body = json.dumps(
            {
                "choices": [{"message": {"content": "recovered", "tool_calls": []}}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
            }
        ).encode("utf-8")

        def _transient_then_ok(_req: object, timeout: float = 0) -> _FakeHttpResponse:
            del timeout
            calls["count"] += 1
            if calls["count"] == 1:
                raise urllib.error.HTTPError(
                    url="http://127.0.0.1:9999/v1/chat/completions",
                    code=429,
                    msg="Too Many Requests",
                    hdrs=None,  # type: ignore[arg-type]
                    fp=io.BytesIO(b'{"error":{"message":"Rate limit reached for requests per min"}}'),
                )
            return _FakeHttpResponse(ok_body, content_type="application/json")

        with (
            patch("wallfacer.agentcore.llm.urllib.request.urlopen", side_effect=_transient_then_ok),
            patch("wallfacer.agentcore.llm.time.sleep", side_effect=sleeps.append),
        ):
            res = client.complete([{"role": "user", "content": "ping"}])
        self.assertEqual(res["content"], "recovered")
        self.assertEqual(calls["count"], 2)
        self.assertEqual(sleeps, [1.0])

        # HTTP 200 error payload carrying quota exhaustion must fail fast without retrying.
        calls_200 = {"count": 0}
        sleeps_200: list[float] = []
        quota_200 = json.dumps(
            {"error": {"message": "insufficient_balance: please recharge"}}
        ).encode("utf-8")

        def _return_200_quota(_req: object, timeout: float = 0) -> _FakeHttpResponse:
            del timeout
            calls_200["count"] += 1
            return _FakeHttpResponse(quota_200, content_type="application/json")

        with (
            patch("wallfacer.agentcore.llm.urllib.request.urlopen", side_effect=_return_200_quota),
            patch("wallfacer.agentcore.llm.time.sleep", side_effect=sleeps_200.append),
        ):
            with self.assertRaises(LLMProviderError) as ctx:
                client.complete([{"role": "user", "content": "ping"}])
        self.assertEqual(calls_200["count"], 1)
        self.assertEqual(sleeps_200, [])
        self.assertEqual(ctx.exception.failure_kind, "provider_fault")
        self.assertTrue(ctx.exception.retryable)

    def test_convergence_final_tier_and_no_tools_synthesis_turn(self) -> None:
        from wallfacer.agentcore import AgentBudget, AgentHarness

        class _NoopTool:
            name = "noop"
            description = "no-op read tool"
            input_schema: dict[str, object] = {"type": "object", "properties": {}}
            parameters: dict[str, object] = {"type": "object", "properties": {}}

            def execute(self, arguments: dict[str, object]) -> dict[str, object]:
                del arguments
                return {"ok": True}

        seen_tools: list[object] = []
        seen_msgs: list[list[dict[str, object]]] = []

        class _CapturingLLM:
            def complete(
                self,
                messages: list[dict[str, object]],
                tools: list[dict[str, object]] | None = None,
            ) -> dict[str, object]:
                seen_msgs.append(list(messages))
                seen_tools.append(tools)
                if len(seen_msgs) == 1:
                    return {
                        "content": "",
                        "tool_calls": [
                            {"id": "c1", "name": "noop", "arguments": {}},
                            {"id": "c2", "name": "noop", "arguments": {}},
                        ],
                        "usage": {"prompt_tokens": 5, "completion_tokens": 5, "total_tokens": 10},
                    }
                return {
                    "content": "final synthesis",
                    "tool_calls": [],
                    "usage": {"prompt_tokens": 5, "completion_tokens": 5, "total_tokens": 10},
                }

        harness = AgentHarness(
            llm_client=_CapturingLLM(),  # type: ignore[arg-type]
            tools=[_NoopTool()],
            budget=AgentBudget(max_steps=5, max_tool_calls=2, max_tokens=None),
            raise_on_budget=False,
            convergence_warning_steps=1,
        )
        res = harness.run("sys", "user")
        self.assertEqual(res.final_answer, "final synthesis")
        self.assertIsNone(seen_tools[1])
        self.assertTrue(
            any(
                "[Budget convergence FINAL]" in str(m.get("content", ""))
                for m in seen_msgs[1]
            )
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


class HarnessToolCallRedactionTests(unittest.TestCase):
    """Regression tests for this domain."""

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


class HarnessGuardrailTelemetryTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_harness_preserves_telemetry_when_non_recoverable_guardrail_fires(self) -> None:
        class _GuardrailTool:
            name = "trip_guardrail"
            description = "always raises AgentGuardrailError"
            input_schema: dict[str, object] = {"type": "object", "properties": {}}

            def execute(self, args: dict[str, object]) -> dict[str, object]:
                raise AgentGuardrailError("hard block")

        llm = ScriptedLLMClient(
            [
                {
                    "content": "",
                    "tool_calls": [{"id": "1", "name": "trip_guardrail", "arguments": {}}],
                    "usage": {"prompt_tokens": 12, "completion_tokens": 3, "total_tokens": 15},
                }
            ]
        )
        res = AgentHarness(llm, [_GuardrailTool()], budget=AgentBudget(max_steps=5)).run(
            "sys", "usr", raise_on_budget=False
        )
        self.assertEqual(res.termination_reason.value, "error")
        self.assertEqual(res.steps_used, 1)
        self.assertEqual(res.tokens_used, 15)
        self.assertIn("hard block", res.termination_detail)


if __name__ == "__main__":
    unittest.main()
