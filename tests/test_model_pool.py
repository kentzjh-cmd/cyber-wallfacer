"""M12-6 regression tests for the multi-provider ``ModelPool``."""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
import urllib.error
from email.message import Message
from io import BytesIO
from pathlib import Path
from typing import Any
from unittest.mock import patch

from wallfacer.agentcore import (
    LLMClientError,
    LLMProviderError,
    ModelPool,
    ModelProvider,
    OpenAICompatibleClient,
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

    def test_build_model_pool_fails_fast_on_a_missing_credential(self) -> None:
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
        with self.assertRaises(ValueError):
            build_model_pool(config, env={})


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


if __name__ == "__main__":
    unittest.main()
