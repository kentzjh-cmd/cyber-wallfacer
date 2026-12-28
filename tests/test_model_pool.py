"""M12-6 regression tests for the multi-provider ``ModelPool``."""

from __future__ import annotations

import io
import json
import shutil
import tempfile
import threading
import unittest
import urllib.error
from email.message import Message
from io import BytesIO
from pathlib import Path
from typing import Any
from unittest.mock import patch

from wallfacer.agentcore import (
    AgentGuardrailError,
    LiteralSecretRedactor,
    LLMClientError,
    LLMProviderError,
    ModelPool,
    ModelProvider,
    OpenAICompatibleClient,
    RegexRedactor,
    ScriptedLLMClient,
    build_model_pool,
    resolve_role_client,
)
from wallfacer.deduction.code_audit import CodeAuditAgent
from wallfacer.graph.config_recon import ConfigReconAgent
from wallfacer.graph.exploration import ExplorationGraph
from wallfacer.models import (
    LLM_ROLE_PLANNER,
    LLM_ROLE_WORKER,
    ExplorationEdgeType,
    LLMPoolConfig,
    LLMProviderConfig,
)
from wallfacer.workspace import (
    LocalWorkspaceManager,
    append_exploration_records,
    load_exploration_records,
    validate_workspace_manifest,
)


class _FakeResponse:
    """Minimal ``urlopen`` response double returning a fixed JSON body."""

    def __init__(self, body: bytes) -> None:
        self._buf = BytesIO(body)

    def read(self, size: int = -1) -> bytes:
        """Return the buffered body bytes."""
        return self._buf.read(size)

    def __enter__(self) -> _FakeResponse:
        """Enter the response context."""
        return self

    def __exit__(self, *args: object) -> None:
        """Leave the response context."""
        return None


def _ok_body(content: str = "ok") -> bytes:
    """Return an OpenAI-compatible success payload."""
    return json.dumps(
        {
            "choices": [{"message": {"content": content, "tool_calls": []}}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 2},
        }
    ).encode("utf-8")


def _http_error(code: int, body: bytes = b"busy") -> urllib.error.HTTPError:
    """Return an ``HTTPError`` double carrying *code*."""
    return urllib.error.HTTPError(
        "http://127.0.0.1:8000/v1/chat/completions",
        code,
        "Injected",
        Message(),
        BytesIO(body),
    )


class _RecordingClient:
    """LLM double that records the prompts it received and can fail on demand."""

    def __init__(self, *, fail_with: LLMProviderError | None = None) -> None:
        self.calls: list[list[dict[str, Any]]] = []
        self.fail_with = fail_with

    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Record the request and either fail or return a canned answer."""
        self.calls.append([dict(m) for m in messages])
        if self.fail_with is not None:
            raise self.fail_with
        return {"content": "ok", "tool_calls": [], "usage": {}}


class _FakeClock:
    """Deterministic monotonic clock used to expire a provider cooldown."""

    def __init__(self) -> None:
        self.value = 1000.0

    def now(self) -> float:
        """Return the current fake monotonic time."""
        return self.value

    def advance(self, seconds: float) -> None:
        """Move the fake clock forward by *seconds*."""
        self.value += seconds


class _SlowFailingClient:
    """LLM double that burns clock time before failing, like a slow timeout."""

    def __init__(self, clock: _FakeClock, *, advance_seconds: float = 30.0) -> None:
        self._clock = clock
        self._advance_seconds = advance_seconds
        self.calls: list[list[dict[str, Any]]] = []

    def complete(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Record the request, burn the clock, and fail like a timed-out provider."""
        self.calls.append([dict(m) for m in messages])
        self._clock.advance(self._advance_seconds)
        raise LLMProviderError("injected timeout", retryable=True)


class ModelPoolPriorityTests(unittest.TestCase):
    """The pool must try providers in priority order."""

    def test_providers_are_ordered_by_priority_then_id(self) -> None:
        pool = ModelPool(
            [
                ModelProvider(provider_id="c", client=_RecordingClient(), priority=10),
                ModelProvider(provider_id="a", client=_RecordingClient(), priority=1),
                ModelProvider(provider_id="b", client=_RecordingClient(), priority=10),
            ]
        )
        self.assertEqual(
            [provider.provider_id for provider in pool.providers],
            ["a", "b", "c"],
        )

    def test_duplicate_provider_id_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            ModelPool(
                [
                    ModelProvider(provider_id="dup", client=_RecordingClient()),
                    ModelProvider(provider_id="dup", client=_RecordingClient()),
                ]
            )

    def test_first_healthy_provider_answers(self) -> None:
        first = _RecordingClient()
        second = _RecordingClient()
        pool = ModelPool(
            [
                ModelProvider(provider_id="primary", client=first, priority=1),
                ModelProvider(provider_id="backup", client=second, priority=2),
            ]
        )
        response = pool.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(response["content"], "ok")
        self.assertEqual(len(first.calls), 1)
        self.assertEqual(second.calls, [])


class ModelPoolRoleRoutingTests(unittest.TestCase):
    """Role routing must keep the Planner and the workers on different tiers."""

    def _pool(self) -> tuple[ModelPool, _RecordingClient, _RecordingClient]:
        planner = _RecordingClient()
        worker = _RecordingClient()
        pool = ModelPool(
            [
                ModelProvider(
                    provider_id="strong",
                    client=planner,
                    priority=1,
                    roles=frozenset({LLM_ROLE_PLANNER}),
                ),
                ModelProvider(
                    provider_id="local",
                    client=worker,
                    priority=2,
                    roles=frozenset({LLM_ROLE_WORKER}),
                ),
            ]
        )
        return pool, planner, worker

    def test_planner_and_worker_reach_different_providers(self) -> None:
        pool, planner, worker = self._pool()
        pool.for_role(LLM_ROLE_PLANNER).complete([{"role": "user", "content": "plan"}])
        pool.for_role(LLM_ROLE_WORKER).complete([{"role": "user", "content": "extract"}])
        self.assertEqual(len(planner.calls), 1)
        self.assertEqual(len(worker.calls), 1)
        self.assertEqual(planner.calls[0][0]["content"], "plan")
        self.assertEqual(worker.calls[0][0]["content"], "extract")

    def test_a_role_never_leaks_into_another_role_provider(self) -> None:
        pool, planner, worker = self._pool()
        # The worker provider is healthy, so the planner must not fall back to it.
        pool.for_role(LLM_ROLE_PLANNER).complete([{"role": "user", "content": "plan"}])
        self.assertEqual(len(planner.calls), 1)
        self.assertEqual(worker.calls, [])

    def test_the_global_priority_order_decides_between_the_tiers(self) -> None:
        generic = _RecordingClient()
        pool = ModelPool(
            [
                ModelProvider(
                    provider_id="planner-only",
                    client=_RecordingClient(),
                    priority=100,
                    roles=frozenset({LLM_ROLE_PLANNER}),
                ),
                ModelProvider(provider_id="generic", client=generic, priority=10),
            ]
        )
        pool.for_role(LLM_ROLE_PLANNER).complete([{"role": "user", "content": "plan"}])
        self.assertEqual(len(generic.calls), 1)

    def test_worker_falls_back_to_an_unscoped_provider(self) -> None:
        generic = _RecordingClient()
        pool = ModelPool(
            [
                ModelProvider(
                    provider_id="strong",
                    client=_RecordingClient(),
                    priority=1,
                    roles=frozenset({LLM_ROLE_PLANNER}),
                ),
                ModelProvider(provider_id="generic", client=generic, priority=5),
            ]
        )
        pool.for_role(LLM_ROLE_WORKER).complete([{"role": "user", "content": "extract"}])
        self.assertEqual(len(generic.calls), 1)

    def test_resolve_role_client_returns_the_client_unchanged_without_routing(self) -> None:
        scripted = ScriptedLLMClient([{"content": "ok", "tool_calls": [], "usage": {}}])
        self.assertIs(resolve_role_client(scripted, LLM_ROLE_WORKER), scripted)
        self.assertIsNone(resolve_role_client(None, LLM_ROLE_WORKER))

    def test_resolve_role_client_pins_a_pool_to_the_requested_role(self) -> None:
        pool, planner, worker = self._pool()
        scoped = resolve_role_client(pool, LLM_ROLE_WORKER)
        self.assertIsNotNone(scoped)
        scoped.complete([{"role": "user", "content": "extract"}])
        self.assertEqual(len(worker.calls), 1)
        self.assertEqual(planner.calls, [])

    def test_agents_bind_their_own_role(self) -> None:
        pool, _planner, _worker = self._pool()
        audit_agent = CodeAuditAgent(llm_client=pool)
        self.assertEqual(getattr(audit_agent.llm_client, "role", ""), LLM_ROLE_WORKER)
        recon_agent = ConfigReconAgent(llm_client=pool)
        self.assertEqual(getattr(recon_agent.llm_client, "role", ""), LLM_ROLE_WORKER)


class ModelPoolFailoverTests(unittest.TestCase):
    """429 / 500 / timeout must fail over; a fatal 4xx must not."""

    def _failing(self, status: int | None, *, retryable: bool) -> LLMProviderError:
        """Return a provider error carrying the injected failure signal."""
        return LLMProviderError(
            f"injected failure {status}",
            status_code=status,
            retryable=retryable,
        )

    def test_429_fails_over_to_the_next_provider(self) -> None:
        healthy = _RecordingClient()
        pool = ModelPool(
            [
                ModelProvider(
                    provider_id="rate-limited",
                    client=_RecordingClient(fail_with=self._failing(429, retryable=True)),
                    priority=1,
                ),
                ModelProvider(provider_id="backup", client=healthy, priority=2),
            ]
        )
        response = pool.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(response["content"], "ok")
        self.assertEqual(len(healthy.calls), 1)

    def test_500_fails_over_to_the_next_provider(self) -> None:
        healthy = _RecordingClient()
        pool = ModelPool(
            [
                ModelProvider(
                    provider_id="broken",
                    client=_RecordingClient(fail_with=self._failing(500, retryable=True)),
                    priority=1,
                ),
                ModelProvider(provider_id="backup", client=healthy, priority=2),
            ]
        )
        pool.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(len(healthy.calls), 1)

    def test_timeout_fails_over_to_the_next_provider(self) -> None:
        healthy = _RecordingClient()
        pool = ModelPool(
            [
                ModelProvider(
                    provider_id="timeout",
                    client=_RecordingClient(fail_with=self._failing(None, retryable=True)),
                    priority=1,
                ),
                ModelProvider(provider_id="backup", client=healthy, priority=2),
            ]
        )
        pool.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(len(healthy.calls), 1)

    def test_fatal_4xx_is_raised_without_failover(self) -> None:
        backup = _RecordingClient()
        pool = ModelPool(
            [
                ModelProvider(
                    provider_id="bad-request",
                    client=_RecordingClient(fail_with=self._failing(400, retryable=False)),
                    priority=1,
                ),
                ModelProvider(provider_id="backup", client=backup, priority=2),
            ]
        )
        with self.assertRaises(LLMProviderError):
            pool.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(backup.calls, [])

    def test_all_providers_failing_raises_a_client_error(self) -> None:
        pool = ModelPool(
            [
                ModelProvider(
                    provider_id="a",
                    client=_RecordingClient(fail_with=self._failing(429, retryable=True)),
                    priority=1,
                ),
                ModelProvider(
                    provider_id="b",
                    client=_RecordingClient(fail_with=self._failing(500, retryable=True)),
                    priority=2,
                ),
            ]
        )
        with self.assertRaises(LLMClientError):
            pool.complete([{"role": "user", "content": "hi"}])

    def test_a_provider_in_cooldown_is_skipped(self) -> None:
        clock = _FakeClock()
        failing = _RecordingClient(fail_with=self._failing(429, retryable=True))
        healthy = _RecordingClient()
        pool = ModelPool(
            [
                ModelProvider(
                    provider_id="rate-limited",
                    client=failing,
                    priority=1,
                    cooldown_seconds=60.0,
                ),
                ModelProvider(provider_id="backup", client=healthy, priority=2),
            ],
            clock=clock.now,
        )
        pool.complete([{"role": "user", "content": "hi"}])
        self.assertIn("rate-limited", pool.cooldown_state())
        # The cooling provider is not called again while the backup is healthy.
        pool.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(len(failing.calls), 1)
        self.assertEqual(len(healthy.calls), 2)

    def test_cooldown_expires_and_the_provider_is_retried(self) -> None:
        clock = _FakeClock()
        failing = _RecordingClient(fail_with=self._failing(429, retryable=True))
        pool = ModelPool(
            [
                ModelProvider(
                    provider_id="rate-limited",
                    client=failing,
                    priority=1,
                    cooldown_seconds=30.0,
                ),
                ModelProvider(provider_id="backup", client=_RecordingClient(), priority=2),
            ],
            clock=clock.now,
        )
        pool.complete([{"role": "user", "content": "hi"}])
        self.assertIn("rate-limited", pool.cooldown_state())
        clock.advance(31.0)
        self.assertEqual(pool.cooldown_state(), {})
        pool.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(len(failing.calls), 2)


class ModelPoolHttpFaultInjectionTests(unittest.TestCase):
    """The real HTTP client must surface the structured failure the pool needs."""

    def test_http_429_switches_provider(self) -> None:
        client_a = OpenAICompatibleClient(
            base_url="http://127.0.0.1:8000",
            model="strong",
            max_retries=0,
            retry_backoff_seconds=0.0,
        )
        client_b = OpenAICompatibleClient(
            base_url="http://127.0.0.1:8001",
            model="local",
            max_retries=0,
            retry_backoff_seconds=0.0,
        )
        pool = ModelPool(
            [
                ModelProvider(provider_id="strong", client=client_a, priority=1),
                ModelProvider(provider_id="local", client=client_b, priority=2),
            ]
        )
        with patch("urllib.request.urlopen", side_effect=[_http_error(429), _FakeResponse(_ok_body())]):
            response = pool.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(response["content"], "ok")
        self.assertIn("strong", pool.cooldown_state())

    def test_http_500_is_retryable_and_400_is_not(self) -> None:
        client = OpenAICompatibleClient(
            base_url="http://127.0.0.1:8000",
            model="m",
            max_retries=0,
            retry_backoff_seconds=0.0,
        )
        with patch("urllib.request.urlopen", side_effect=_http_error(500)):
            with self.assertRaises(LLMProviderError) as ctx_500:
                client.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(ctx_500.exception.status_code, 500)
        self.assertTrue(ctx_500.exception.retryable)

        with patch("urllib.request.urlopen", side_effect=_http_error(400)):
            with self.assertRaises(LLMProviderError) as ctx_400:
                client.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(ctx_400.exception.status_code, 400)
        self.assertFalse(ctx_400.exception.retryable)


class ModelPoolDualGraphStateTests(unittest.TestCase):
    """A failover must not drop the exploration lineage of the run."""

    def test_failing_over_preserves_the_exploration_graph(self) -> None:
        root = Path(tempfile.mkdtemp(prefix="wallfacer-pool-"))
        self.addCleanup(shutil.rmtree, root, True)
        run_id = "run-pool-0001"

        exploration = ExplorationGraph(project_id="demo", total_assets=2)
        goal = exploration.record_goal("close the P1 chain")
        intent = exploration.record_intent("verify the WAF gate")
        fact = exploration.record_fact("the WAF rule matched")
        exploration.record_edge(goal.node_id, intent.node_id, ExplorationEdgeType.SPAWNS)
        exploration.record_edge(intent.node_id, fact.node_id, ExplorationEdgeType.YIELDS)
        exploration.record_anchor(fact.node_id, "asset-sink-1")

        append_exploration_records(root, run_id, exploration.to_records())

        # The strong provider fails with an injected 429 in the middle of the run.
        failing = _RecordingClient(
            fail_with=LLMProviderError("injected 429", status_code=429, retryable=True)
        )
        healthy = _RecordingClient()
        pool = ModelPool(
            [
                ModelProvider(
                    provider_id="strong",
                    client=failing,
                    priority=1,
                    roles=frozenset({LLM_ROLE_PLANNER}),
                ),
                # An unscoped provider serves every role, so it is the generic
                # tier the Planner falls back to when its strong model fails.
                ModelProvider(provider_id="local", client=healthy, priority=2),
            ]
        )
        pool.for_role(LLM_ROLE_PLANNER).complete([{"role": "user", "content": "plan"}])
        pool.for_role(LLM_ROLE_WORKER).complete([{"role": "user", "content": "extract"}])

        # New lineage recorded after the failover is appended to the same log.
        post = exploration.record_finding("the chain is exploitable")
        append_exploration_records(root, run_id, exploration.to_records())

        records = load_exploration_records(root, run_id)
        restored = ExplorationGraph.from_records(records, project_id="demo")
        self.assertEqual(len(restored.nodes()), len(exploration.nodes()))
        self.assertEqual(len(restored.edges()), len(exploration.edges()))
        self.assertEqual(len(restored.anchors()), len(exploration.anchors()))
        # The Planner switched to the generic tier after the injected 429 and
        # the worker request was served by the same tier afterwards.
        self.assertEqual(len(failing.calls), 1)
        self.assertEqual(len(healthy.calls), 2)
        self.assertIsNotNone(restored.get_node(post.node_id))
        self.assertEqual(restored.coverage()["covered_assets"], 1)


class ModelPoolManifestTests(unittest.TestCase):
    """The pool must be buildable from a declarative manifest configuration."""

    def test_build_model_pool_resolves_credentials_from_env_names(self) -> None:
        config = LLMPoolConfig(
            providers=[
                LLMProviderConfig(
                    provider_id="strong",
                    base_url="http://127.0.0.1:8000",
                    model="strong-model",
                    api_key_env="STRONG_LLM_API_KEY",
                    priority=1,
                    roles=(LLM_ROLE_PLANNER,),
                ),
                LLMProviderConfig(
                    provider_id="local",
                    base_url="http://127.0.0.1:8001",
                    model="local-model",
                    priority=2,
                    roles=(LLM_ROLE_WORKER,),
                ),
            ],
            default_role=LLM_ROLE_PLANNER,
        )
        pool = build_model_pool(config, env={"STRONG_LLM_API_KEY": "secret-token"})
        self.assertEqual(
            [provider.provider_id for provider in pool.providers],
            ["strong", "local"],
        )
        self.assertEqual(pool.default_role, LLM_ROLE_PLANNER)

    def test_a_blank_credential_name_needs_no_environment_variable(self) -> None:
        config = LLMPoolConfig(
            providers=[
                LLMProviderConfig(
                    provider_id="local",
                    base_url="http://127.0.0.1:11434",
                    model="m",
                    api_key_env="  ",
                )
            ]
        )
        pool = build_model_pool(config, env={})
        self.assertEqual(len(pool.providers), 1)

    def test_an_unconfigured_provider_is_skipped_instead_of_aborting_the_pool(self) -> None:
        config = LLMPoolConfig(
            providers=[
                LLMProviderConfig(
                    provider_id="relay",
                    base_url="http://127.0.0.1:8000",
                    model="relay-model",
                    api_key_env="RELAY_LLM_API_KEY",
                    priority=1,
                ),
                LLMProviderConfig(
                    provider_id="local",
                    base_url="http://127.0.0.1:8001",
                    model="local-model",
                    priority=2,
                ),
            ]
        )
        pool = build_model_pool(config, env={})
        self.assertEqual(
            [provider.provider_id for provider in pool.providers],
            ["local"],
        )
        self.assertEqual(pool.skipped_providers, ("relay",))

    def test_a_pool_without_any_usable_provider_is_rejected(self) -> None:
        config = LLMPoolConfig(
            providers=[
                LLMProviderConfig(
                    provider_id="strong",
                    base_url="http://127.0.0.1:8000",
                    model="strong-model",
                    api_key_env="STRONG_LLM_API_KEY",
                ),
            ]
        )
        with self.assertRaises(ValueError) as ctx:
            build_model_pool(config, env={})
        self.assertIn("STRONG_LLM_API_KEY", str(ctx.exception))

    def test_the_manifest_default_max_retries_matches_the_client(self) -> None:
        config = LLMPoolConfig(
            providers=[
                LLMProviderConfig(
                    provider_id="local",
                    base_url="http://127.0.0.1:8001",
                    model="local-model",
                )
            ]
        )
        self.assertEqual(config.providers[0].max_retries, 2)
        pool = build_model_pool(config, env={})
        client = pool.providers[0].client
        self.assertEqual(client.max_retries, 2)


class ModelPoolManifestSchemaTests(unittest.TestCase):
    """The declarative ``llm`` manifest section must stay schema-checked."""

    def test_a_valid_pool_section_passes_validation(self) -> None:
        result = validate_workspace_manifest(
            {
                "project_id": "demo",
                "name": "Demo",
                "sources": [],
                "llm": {
                    "default_role": LLM_ROLE_PLANNER,
                    "providers": [
                        {
                            "provider_id": "strong",
                            "base_url": "http://127.0.0.1:8000",
                            "model": "strong-model",
                            "api_key_env": "STRONG_LLM_API_KEY",
                            "priority": 0,
                            "roles": [LLM_ROLE_PLANNER],
                            "cooldown_seconds": 30,
                            "timeout_seconds": 15,
                            "max_retries": 0,
                        }
                    ],
                },
            }
        )
        self.assertTrue(result.valid, msg=f"Unexpected issues: {result.issues}")

    def test_an_unknown_role_is_rejected(self) -> None:
        result = validate_workspace_manifest(
            {
                "project_id": "demo",
                "name": "Demo",
                "sources": [],
                "llm": {
                    "providers": [
                        {
                            "provider_id": "p",
                            "base_url": "http://127.0.0.1:8000",
                            "model": "m",
                            "roles": ["auditor"],
                        }
                    ]
                },
            }
        )
        self.assertFalse(result.valid)
        self.assertIn(
            "llm.providers[0].roles",
            {issue.field_path for issue in result.issues},
        )

    def test_a_literal_credential_in_api_key_env_is_rejected(self) -> None:
        result = validate_workspace_manifest(
            {
                "project_id": "demo",
                "name": "Demo",
                "sources": [],
                "llm": {
                    "providers": [
                        {
                            "provider_id": "p",
                            "base_url": "http://127.0.0.1:8000",
                            "model": "m",
                            "api_key_env": "sk-live-not-an-env-name",
                        }
                    ]
                },
            }
        )
        self.assertFalse(result.valid)
        self.assertIn(
            "llm.providers[0].api_key_env",
            {issue.field_path for issue in result.issues},
        )


class ModelPoolManifestUrlTests(unittest.TestCase):
    """A provider endpoint must be a plain URL without embedded credentials."""

    def _manifest(self, base_url: str) -> dict[str, Any]:
        return {
            "project_id": "demo",
            "name": "Demo",
            "sources": [],
            "llm": {
                "providers": [
                    {
                        "provider_id": "relay",
                        "base_url": base_url,
                        "model": "m",
                        "api_key_env": "RELAY_LLM_API_KEY",
                    }
                ]
            },
        }

    def test_a_base_url_without_a_scheme_is_rejected(self) -> None:
        result = validate_workspace_manifest(self._manifest("relay.internal/v1"))
        self.assertFalse(result.valid)
        self.assertIn(
            "llm.providers[0].base_url",
            {issue.field_path for issue in result.issues},
        )

    def test_a_base_url_with_embedded_credentials_is_rejected(self) -> None:
        result = validate_workspace_manifest(
            self._manifest("https://alice:s3cret@relay.internal/v1")
        )
        self.assertFalse(result.valid)
        self.assertIn(
            "llm.providers[0].base_url",
            {issue.field_path for issue in result.issues},
        )

    def test_an_empty_role_name_is_rejected(self) -> None:
        manifest = self._manifest("http://127.0.0.1:8000")
        manifest["llm"]["providers"][0]["roles"] = ["   "]
        result = validate_workspace_manifest(manifest)
        self.assertFalse(result.valid)
        self.assertIn(
            "llm.providers[0].roles",
            {issue.field_path for issue in result.issues},
        )


class ModelPoolWorkspaceRoundTripTests(unittest.TestCase):
    """The ``llm`` section must survive a manifest load/save round trip."""

    def test_pool_section_round_trips_through_the_workspace_manager(self) -> None:
        root = Path(tempfile.mkdtemp(prefix="wallfacer-pool-manifest-"))
        self.addCleanup(shutil.rmtree, root, True)
        manager = LocalWorkspaceManager()
        workspace = manager.init_workspace(str(root), "Demo", "demo")
        workspace.llm_pool = LLMPoolConfig(
            providers=[
                LLMProviderConfig(
                    provider_id="strong",
                    base_url="http://127.0.0.1:8000",
                    model="strong-model",
                    api_key_env="STRONG_LLM_API_KEY",
                    priority=0,
                    roles=(LLM_ROLE_PLANNER,),
                    cooldown_seconds=30.0,
                    timeout_seconds=15.0,
                    max_retries=1,
                ),
            ],
            default_role=LLM_ROLE_PLANNER,
        )
        manager.save_workspace(workspace)

        reloaded = manager.load_workspace(str(root))
        self.assertEqual(reloaded.llm_pool.default_role, LLM_ROLE_PLANNER)
        self.assertEqual(len(reloaded.llm_pool.providers), 1)
        provider = reloaded.llm_pool.providers[0]
        self.assertEqual(provider.provider_id, "strong")
        self.assertEqual(provider.api_key_env, "STRONG_LLM_API_KEY")
        # A declared priority of zero means "preferred first" and must survive.
        self.assertEqual(provider.priority, 0)
        self.assertEqual(provider.roles, (LLM_ROLE_PLANNER,))
        self.assertEqual(provider.cooldown_seconds, 30.0)
        self.assertEqual(provider.timeout_seconds, 15.0)
        self.assertEqual(provider.max_retries, 1)
        self.assertIn(
            "STRONG_LLM_API_KEY",
            manager.collect_required_env_keys(reloaded),
        )




class ModelPoolProviderFaultTests(unittest.TestCase):
    """A revoked key or a withdrawn model must fail over instead of stopping."""

    def _faulting(self, status: int) -> LLMProviderError:
        """Return the provider error of an injected provider fault."""
        return LLMProviderError(f"injected {status}", status_code=status)

    def test_401_fails_over_to_the_next_provider(self) -> None:
        healthy = _RecordingClient()
        pool = ModelPool(
            [
                ModelProvider(
                    provider_id="revoked-key",
                    client=_RecordingClient(fail_with=self._faulting(401)),
                    priority=1,
                ),
                ModelProvider(provider_id="backup", client=healthy, priority=2),
            ]
        )
        response = pool.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(response["content"], "ok")
        self.assertEqual(len(healthy.calls), 1)

    def test_402_403_and_404_also_fail_over(self) -> None:
        for status in (402, 403, 404):
            with self.subTest(status=status):
                healthy = _RecordingClient()
                pool = ModelPool(
                    [
                        ModelProvider(
                            provider_id="broken",
                            client=_RecordingClient(fail_with=self._faulting(status)),
                            priority=1,
                        ),
                        ModelProvider(provider_id="backup", client=healthy, priority=2),
                    ]
                )
                response = pool.complete([{"role": "user", "content": "hi"}])
                self.assertEqual(response["content"], "ok")

    def test_a_provider_fault_is_parked_for_a_longer_cooldown(self) -> None:
        clock = _FakeClock()
        pool = ModelPool(
            [
                ModelProvider(
                    provider_id="revoked-key",
                    client=_RecordingClient(fail_with=self._faulting(401)),
                    priority=1,
                    cooldown_seconds=30.0,
                ),
                ModelProvider(provider_id="backup", client=_RecordingClient(), priority=2),
            ],
            clock=clock.now,
        )
        pool.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(pool.cooldown_state().get("revoked-key"), 300.0)

    def test_a_request_error_still_fails_fast(self) -> None:
        backup = _RecordingClient()
        pool = ModelPool(
            [
                ModelProvider(
                    provider_id="bad-request",
                    client=_RecordingClient(
                        fail_with=LLMProviderError("injected 400", status_code=400)
                    ),
                    priority=1,
                ),
                ModelProvider(provider_id="backup", client=backup, priority=2),
            ]
        )
        with self.assertRaises(LLMProviderError):
            pool.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(backup.calls, [])

    def test_the_failure_summary_keeps_the_status_code(self) -> None:
        pool = ModelPool(
            [
                ModelProvider(
                    provider_id="revoked-key",
                    client=_RecordingClient(fail_with=self._faulting(401)),
                    priority=1,
                ),
            ]
        )
        with self.assertRaises(LLMClientError) as ctx:
            pool.complete([{"role": "user", "content": "hi"}])
        self.assertIn("401", str(ctx.exception))
        self.assertIn("provider_fault", str(ctx.exception))


class ModelPoolHttpProviderFaultTests(unittest.TestCase):
    """The real HTTP client must classify a provider fault as a failover."""

    def test_http_401_switches_provider(self) -> None:
        client_a = OpenAICompatibleClient(
            base_url="http://127.0.0.1:8000",
            model="strong",
            max_retries=0,
            retry_backoff_seconds=0.0,
        )
        client_b = OpenAICompatibleClient(
            base_url="http://127.0.0.1:8001",
            model="local",
            max_retries=0,
            retry_backoff_seconds=0.0,
        )
        pool = ModelPool(
            [
                ModelProvider(provider_id="strong", client=client_a, priority=1),
                ModelProvider(provider_id="local", client=client_b, priority=2),
            ]
        )
        with patch("urllib.request.urlopen", side_effect=[_http_error(401), _FakeResponse(_ok_body())]):
            response = pool.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(response["content"], "ok")
        self.assertIn("strong", pool.cooldown_state())

    def test_http_400_is_not_a_failover(self) -> None:
        client = OpenAICompatibleClient(
            base_url="http://127.0.0.1:8000",
            model="m",
            max_retries=0,
            retry_backoff_seconds=0.0,
        )
        with patch("urllib.request.urlopen", side_effect=_http_error(400)):
            with self.assertRaises(LLMProviderError) as ctx:
                client.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(ctx.exception.status_code, 400)
        self.assertFalse(ctx.exception.retryable)
        self.assertEqual(ctx.exception.failure_kind, "request")


class ModelPoolCooldownTimingTests(unittest.TestCase):
    """The cooldown must start when the failure happened, not when the request started."""

    def test_a_slow_failure_cannot_expire_its_own_cooldown(self) -> None:
        clock = _FakeClock()
        pool = ModelPool(
            [
                ModelProvider(
                    provider_id="slow",
                    client=_SlowFailingClient(clock),
                    priority=1,
                    cooldown_seconds=30.0,
                ),
                ModelProvider(provider_id="backup", client=_RecordingClient(), priority=2),
            ],
            clock=clock.now,
        )
        pool.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(pool.cooldown_state().get("slow"), 30.0)


class ModelPoolConcurrencyTests(unittest.TestCase):
    """The pool is shared by the concurrent workers of a run."""

    def test_concurrent_failover_keeps_the_cooldown_state_consistent(self) -> None:
        clock = _FakeClock()
        failing = _RecordingClient(
            fail_with=LLMProviderError("injected 429", status_code=429)
        )
        healthy = _RecordingClient()
        pool = ModelPool(
            [
                ModelProvider(
                    provider_id="rate-limited",
                    client=failing,
                    priority=1,
                    cooldown_seconds=30.0,
                ),
                ModelProvider(provider_id="backup", client=healthy, priority=2),
            ],
            clock=clock.now,
        )
        errors: list[BaseException] = []

        def worker() -> None:
            try:
                for _ in range(20):
                    pool.complete([{"role": "user", "content": "hi"}])
                    pool.cooldown_state()
            except BaseException as exc:  # noqa: BLE001 - reported by the assertion below
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(errors, [])
        self.assertEqual(len(healthy.calls), 8 * 20)
        self.assertIn("rate-limited", pool.cooldown_state())


class ModelPoolLocalModelRoundTripTests(unittest.TestCase):
    """A local model without a credential must survive a manifest round trip."""

    def test_a_local_provider_without_a_credential_round_trips(self) -> None:
        root = Path(tempfile.mkdtemp(prefix="wallfacer-pool-local-"))
        self.addCleanup(shutil.rmtree, root, True)
        manager = LocalWorkspaceManager()
        workspace = manager.init_workspace(str(root), "Demo", "demo")
        workspace.llm_pool = LLMPoolConfig(
            providers=[
                LLMProviderConfig(
                    provider_id="local-ollama",
                    base_url="http://127.0.0.1:11434",
                    model="qwen2.5-coder",
                    api_key_env="",
                    priority=0,
                    roles=(LLM_ROLE_WORKER,),
                ),
            ],
            default_role=LLM_ROLE_WORKER,
        )
        manager.save_workspace(workspace)

        manifest_path = root / "wallfacer.yaml"
        manifest_text = manifest_path.read_text(encoding="utf-8")
        # The empty credential name is not persisted at all, so the manifest
        # never carries an invalid environment variable name.
        self.assertNotIn("api_key_env", manifest_text)
        result = validate_workspace_manifest(manifest_path)
        self.assertTrue(result.valid, msg=f"Unexpected issues: {result.issues}")

        reloaded = manager.load_workspace(str(root))
        provider = reloaded.llm_pool.providers[0]
        self.assertEqual(provider.provider_id, "local-ollama")
        self.assertEqual(provider.api_key_env, "")
        self.assertEqual(provider.priority, 0)
        self.assertEqual(provider.roles, (LLM_ROLE_WORKER,))

    def test_a_whitespace_credential_name_is_treated_as_unconfigured(self) -> None:
        root = Path(tempfile.mkdtemp(prefix="wallfacer-pool-blank-"))
        self.addCleanup(shutil.rmtree, root, True)
        manager = LocalWorkspaceManager()
        workspace = manager.init_workspace(str(root), "Demo", "demo")
        workspace.llm_pool = LLMPoolConfig(
            providers=[
                LLMProviderConfig(
                    provider_id="local",
                    base_url="http://127.0.0.1:11434",
                    model="m",
                    api_key_env="   ",
                ),
            ],
        )
        manager.save_workspace(workspace)

        reloaded = manager.load_workspace(str(root))
        self.assertEqual(reloaded.llm_pool.providers[0].api_key_env, "")

    def test_an_empty_api_key_env_is_accepted_by_the_schema(self) -> None:
        result = validate_workspace_manifest(
            {
                "project_id": "demo",
                "name": "Demo",
                "sources": [],
                "llm": {
                    "providers": [
                        {
                            "provider_id": "local",
                            "base_url": "http://127.0.0.1:11434",
                            "model": "m",
                            "api_key_env": "",
                        }
                    ]
                },
            }
        )
        self.assertTrue(result.valid, msg=f"Unexpected issues: {result.issues}")


class ModelPoolRedactionTests(unittest.TestCase):
    """Every provider credential must be masked, even an opaque one."""

    def _config(self) -> LLMPoolConfig:
        return LLMPoolConfig(
            providers=[
                LLMProviderConfig(
                    provider_id="relay",
                    base_url="http://127.0.0.1:8000",
                    model="m",
                    api_key_env="RELAY_LLM_API_KEY",
                )
            ]
        )

    def test_an_opaque_credential_is_masked_in_a_provider_error(self) -> None:
        secret = "opaque-relay-credential-zzq-9127"
        pool = build_model_pool(self._config(), env={"RELAY_LLM_API_KEY": secret})
        client = pool.providers[0].client
        errors = [_http_error(500, body=secret.encode()) for _ in range(4)]
        with patch("urllib.request.urlopen", side_effect=errors):
            with self.assertRaises(LLMProviderError) as ctx:
                client.complete([{"role": "user", "content": "hi"}])
        self.assertNotIn(secret, str(ctx.exception))
        self.assertIn("[REDACTED", str(ctx.exception))

    def test_a_supplied_literal_redactor_gains_the_pool_credentials(self) -> None:
        secret = "opaque-relay-credential-zzq-9127"
        redactor = LiteralSecretRedactor(["another-workspace-secret-value"])
        build_model_pool(self._config(), env={"RELAY_LLM_API_KEY": secret}, redactor=redactor)
        self.assertNotIn(secret, redactor.redact_text(f"leaked {secret}"))

class LLMProviderErrorDefaultTests(unittest.TestCase):
    """The derived retryability must follow the failure kind, not the status code."""

    def test_a_stated_transient_kind_without_a_status_code_stays_retryable(self) -> None:
        error = LLMProviderError("injected timeout", failure_kind="transient")
        self.assertEqual(error.failure_kind, "transient")
        self.assertTrue(error.retryable)

    def test_a_stated_request_kind_without_a_status_code_fails_fast(self) -> None:
        error = LLMProviderError("injected request error", failure_kind="request")
        self.assertEqual(error.failure_kind, "request")
        self.assertFalse(error.retryable)

    def test_a_status_code_still_decides_the_kind_and_the_retryability(self) -> None:
        cases: dict[int, tuple[str, bool]] = {
            400: ("request", False),
            422: ("request", False),
            401: ("provider_fault", True),
            402: ("provider_fault", True),
            403: ("provider_fault", True),
            404: ("provider_fault", True),
            429: ("transient", True),
            500: ("transient", True),
        }
        for status, (expected_kind, expected_retryable) in cases.items():
            with self.subTest(status=status):
                error = LLMProviderError(f"injected {status}", status_code=status)
                self.assertEqual(error.failure_kind, expected_kind)
                self.assertEqual(error.retryable, expected_retryable)

    def test_an_explicit_retryable_value_wins_over_the_derived_one(self) -> None:
        error = LLMProviderError("injected 400", status_code=400, retryable=True)
        self.assertTrue(error.retryable)

    def test_a_transient_kind_without_a_status_code_fails_over(self) -> None:
        healthy = _RecordingClient()
        pool = ModelPool(
            [
                ModelProvider(
                    provider_id="timeout",
                    client=_RecordingClient(
                        fail_with=LLMProviderError("injected timeout", failure_kind="transient")
                    ),
                    priority=1,
                ),
                ModelProvider(provider_id="backup", client=healthy, priority=2),
            ]
        )
        response = pool.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(response["content"], "ok")
        self.assertEqual(len(healthy.calls), 1)

    def test_a_request_kind_without_a_status_code_stops_the_pool(self) -> None:
        backup = _RecordingClient()
        pool = ModelPool(
            [
                ModelProvider(
                    provider_id="bad-request",
                    client=_RecordingClient(
                        fail_with=LLMProviderError("injected request", failure_kind="request")
                    ),
                    priority=1,
                ),
                ModelProvider(provider_id="backup", client=backup, priority=2),
            ]
        )
        with self.assertRaises(LLMProviderError):
            pool.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(backup.calls, [])


class ModelPoolFailureKindTests(unittest.TestCase):
    """A provider error without metadata must still fail over."""

    def test_a_bare_provider_error_fails_over(self) -> None:
        healthy = _RecordingClient()
        pool = ModelPool(
            [
                ModelProvider(
                    provider_id="unknown",
                    client=_RecordingClient(fail_with=LLMProviderError("upstream died")),
                    priority=1,
                ),
                ModelProvider(provider_id="backup", client=healthy, priority=2),
            ]
        )
        response = pool.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(response["content"], "ok")
        self.assertEqual(len(healthy.calls), 1)

    def test_a_bare_provider_error_is_parked_in_cooldown(self) -> None:
        clock = _FakeClock()
        pool = ModelPool(
            [
                ModelProvider(
                    provider_id="unknown",
                    client=_RecordingClient(fail_with=LLMProviderError("upstream died")),
                    priority=1,
                    cooldown_seconds=30.0,
                ),
            ],
            clock=clock.now,
        )
        with self.assertRaises(LLMClientError):
            pool.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(pool.cooldown_state().get("unknown"), 30.0)

    def test_a_provider_fault_without_a_status_code_is_parked_longer(self) -> None:
        clock = _FakeClock()
        pool = ModelPool(
            [
                ModelProvider(
                    provider_id="revoked-key",
                    client=_RecordingClient(
                        fail_with=LLMProviderError("revoked", failure_kind="provider_fault")
                    ),
                    priority=1,
                    cooldown_seconds=30.0,
                ),
                ModelProvider(provider_id="backup", client=_RecordingClient(), priority=2),
            ],
            clock=clock.now,
        )
        pool.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(pool.cooldown_state().get("revoked-key"), 300.0)


class ModelPoolFailureSummaryTests(unittest.TestCase):
    """The aggregated summary must keep the status code of the last failure."""

    def test_the_exhausted_retries_summary_keeps_the_status_code(self) -> None:
        client = OpenAICompatibleClient(
            base_url="http://127.0.0.1:8000",
            model="strong",
            max_retries=1,
            retry_backoff_seconds=0.0,
        )
        pool = ModelPool([ModelProvider(provider_id="strong", client=client, priority=1)])
        with patch(
            "urllib.request.urlopen",
            side_effect=[_http_error(429), _http_error(429)],
        ):
            with self.assertRaises(LLMClientError) as ctx:
                pool.complete([{"role": "user", "content": "hi"}])
        self.assertIn("[transient/429]", str(ctx.exception))


class ModelPoolCredentialMaskingTests(unittest.TestCase):
    """The pool credentials are masked whatever redactor the caller brings."""

    def _config(self) -> LLMPoolConfig:
        return LLMPoolConfig(
            providers=[
                LLMProviderConfig(
                    provider_id="relay",
                    base_url="http://127.0.0.1:8000",
                    model="m",
                    api_key_env="RELAY_LLM_API_KEY",
                )
            ]
        )

    def test_a_caller_redactor_that_is_not_literal_still_masks_the_credentials(self) -> None:
        secret = "opaque-relay-credential-zzq-9127"
        pool = build_model_pool(
            self._config(),
            env={"RELAY_LLM_API_KEY": secret},
            redactor=RegexRedactor(),
        )
        errors = [_http_error(500, body=secret.encode()) for _ in range(4)]
        with patch("urllib.request.urlopen", side_effect=errors):
            with self.assertRaises(LLMClientError) as ctx:
                pool.complete([{"role": "user", "content": "hi"}])
        self.assertNotIn(secret, str(ctx.exception))

    def test_the_caller_redactor_patterns_are_still_applied(self) -> None:
        pool = build_model_pool(
            self._config(),
            env={"RELAY_LLM_API_KEY": "opaque-relay-credential-zzq-9127"},
            redactor=RegexRedactor(),
        )
        redactor = pool.providers[0].client._redactor
        self.assertIn("[REDACTED_AWS_ACCESS_KEY]", redactor.redact_text("AKIA" + "A" * 16))


class ModelPoolWorkspaceLoadTests(unittest.TestCase):
    """The pool section is validated when the workspace is loaded."""

    def _workspace(self, root: Path) -> LocalWorkspaceManager:
        manager = LocalWorkspaceManager()
        workspace = manager.init_workspace(str(root), "Demo", "demo")
        return manager, workspace

    def test_an_invalid_pool_section_is_rejected_on_load(self) -> None:
        root = Path(tempfile.mkdtemp(prefix="wallfacer-pool-load-"))
        self.addCleanup(shutil.rmtree, root, True)
        manager, workspace = self._workspace(root)
        workspace.llm_pool = LLMPoolConfig(
            providers=[
                LLMProviderConfig(
                    provider_id="strong",
                    base_url="http://127.0.0.1:8000",
                    model="strong-model",
                    priority="high",  # type: ignore[arg-type]
                )
            ],
        )
        with self.assertRaises(ValueError) as save_ctx:
            manager.save_workspace(workspace)
        self.assertIn("llm.providers[0].priority", str(save_ctx.exception))

        manifest = root / "wallfacer.yaml"
        manifest.write_text(
            "project_id: demo\n"
            "name: Demo\n"
            "llm:\n"
            "  providers:\n"
            "    - provider_id: strong\n"
            "      base_url: http://127.0.0.1:8000\n"
            "      model: strong-model\n"
            "      priority: high\n",
            encoding="utf-8",
        )
        with self.assertRaises(ValueError) as ctx:
            manager.load_workspace(str(root))
        self.assertIn("llm.providers[0].priority", str(ctx.exception))

    def test_a_blank_default_role_falls_back_to_the_planner(self) -> None:
        root = Path(tempfile.mkdtemp(prefix="wallfacer-pool-load-"))
        self.addCleanup(shutil.rmtree, root, True)
        manager, workspace = self._workspace(root)
        workspace.llm_pool = LLMPoolConfig(
            providers=[
                LLMProviderConfig(
                    provider_id="strong",
                    base_url="http://127.0.0.1:8000",
                    model="strong-model",
                )
            ],
            default_role="   ",
        )
        manager.save_workspace(workspace)
        reloaded = manager.load_workspace(str(root))
        self.assertEqual(reloaded.llm_pool.default_role, LLM_ROLE_PLANNER)

    def test_a_declared_role_is_normalised(self) -> None:
        root = Path(tempfile.mkdtemp(prefix="wallfacer-pool-load-"))
        self.addCleanup(shutil.rmtree, root, True)
        manager, workspace = self._workspace(root)
        workspace.llm_pool = LLMPoolConfig(
            providers=[
                LLMProviderConfig(
                    provider_id="strong",
                    base_url="http://127.0.0.1:8000",
                    model="strong-model",
                    roles=(f"  {LLM_ROLE_PLANNER}  ",),
                )
            ],
        )
        manager.save_workspace(workspace)
        reloaded = manager.load_workspace(str(root))
        self.assertEqual(reloaded.llm_pool.providers[0].roles, (LLM_ROLE_PLANNER,))


class OpenAiClientErrorHandlingTests(unittest.TestCase):
    """Regression tests for this domain."""

    def test_openai_client_retries_caps_body_and_wraps_redacted_errors(self) -> None:
        class _FakeResp:
            def __init__(self, body: bytes) -> None:
                self._buf = io.BytesIO(body)

            def read(self, size: int = -1) -> bytes:
                return self._buf.read(size)

            def __enter__(self) -> _FakeResp:
                return self

            def __exit__(self, *args: object) -> None:
                return None

        # 1. Transient 503 then 200 success
        client = OpenAICompatibleClient(
            base_url="http://127.0.0.1:8000",
            model="m",
            max_retries=2,
            retry_backoff_seconds=0.0,
        )
        good_payload = json.dumps(
            {
                "choices": [{"message": {"content": "ok", "tool_calls": []}}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 2},
            }
        ).encode("utf-8")
        err_503 = urllib.error.HTTPError(
            "http://127.0.0.1:8000/v1/chat/completions",
            503,
            "Service Unavailable",
            Message(),
            io.BytesIO(b"busy"),
        )
        with patch(
            "urllib.request.urlopen",
            side_effect=[err_503, _FakeResp(good_payload)],
        ) as mock_open:
            out = client.complete([{"role": "user", "content": "hi"}])
        self.assertEqual(out["content"], "ok")
        self.assertEqual(mock_open.call_count, 2)

        # 2. Oversized body -> LLMClientError (subclass of AgentGuardrailError)
        small_cap_client = OpenAICompatibleClient(
            base_url="http://127.0.0.1:8000",
            model="m",
            max_response_bytes=16,
            max_retries=1,
            retry_backoff_seconds=0.0,
        )
        with patch("urllib.request.urlopen", return_value=_FakeResp(b"x" * 100)):
            with self.assertRaises(LLMClientError) as exc_ctx:
                small_cap_client.complete([{"role": "user", "content": "hi"}])
        self.assertIsInstance(exc_ctx.exception, AgentGuardrailError)

        # 3. Non-retryable 400 HTTP error wraps & redacts secret tokens
        err_400 = urllib.error.HTTPError(
            "http://127.0.0.1:8000/v1/chat/completions",
            400,
            "Bad Request",
            Message(),
            io.BytesIO(b'{"error": "invalid api_key=stub-secret-aaa"}'),
        )
        with patch("urllib.request.urlopen", side_effect=err_400):
            with self.assertRaises(LLMClientError) as exc_ctx_400:
                client.complete([{"role": "user", "content": "hi"}])
        self.assertNotIn("stub-secret-aaa", str(exc_ctx_400.exception))
        self.assertIn("[REDACTED_SECRET]", str(exc_ctx_400.exception))

        # 4. Invalid JSON -> LLMClientError
        with patch("urllib.request.urlopen", return_value=_FakeResp(b"{not-json")):
            with self.assertRaises(LLMClientError):
                client.complete([{"role": "user", "content": "hi"}])


class LlmHttp200ErrorPayloadTests(unittest.TestCase):
    """HTTP 200 responses that carry an error payload must still raise."""

    def test_openai_client_raises_on_http_200_error_payload(self) -> None:
        class _FakeResp:
            def __init__(self, body: bytes) -> None:
                self._buf = io.BytesIO(body)

            def read(self, size: int = -1) -> bytes:
                return self._buf.read(size)

            def __enter__(self) -> _FakeResp:
                return self

            def __exit__(self, *args: object) -> None:
                return None

        client = OpenAICompatibleClient(
            base_url="https://api.example.com/v1",
            api_key="sk-secret-1234567890",
            model="gpt-4o-mini",
            max_retries=0,
        )
        payload = json.dumps({"error": {"message": "rate limit exceeded"}}).encode("utf-8")
        with patch("urllib.request.urlopen", return_value=_FakeResp(payload)):
            with self.assertRaises(LLMProviderError) as ctx:
                client.complete([{"role": "user", "content": "hi"}])
        self.assertIn("rate limit exceeded", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
