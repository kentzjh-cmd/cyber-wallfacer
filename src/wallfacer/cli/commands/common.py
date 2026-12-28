"""Shared CLI runtime helpers (store, LLM client, sandbox, verify/close)."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

from wallfacer.agentcore import (
    LLMClient,
    OpenAICompatibleClient,
    build_model_pool,
)
from wallfacer.graph import GraphStore, Neo4jGraphStore, SecurityGraph
from wallfacer.guardrails import LiteralSecretRedactor
from wallfacer.models import AttackChain, LLMPoolConfig, WorkspaceConfig
from wallfacer.sandbox import LocalRuleSandbox, VerificationSandbox, build_workspace_sandbox
from wallfacer.service import WorkspacePipelineService
from wallfacer.workspace import load_env_local


def _merged_neo4j_env(workspace_dir: str | None = None) -> dict[str, str]:
    merged = dict(os.environ)
    if workspace_dir:
        for key, value in load_env_local(workspace_dir).items():
            merged.setdefault(key, value)
    return merged


def _build_store(store_mode: str, workspace_dir: str | None = None) -> tuple[GraphStore, bool]:
    """Build a graph store instance and indicate whether it requires closing."""
    if store_mode == "neo4j":
        merged_env = _merged_neo4j_env(workspace_dir)
        store = Neo4jGraphStore.from_env(merged_env, verify_connectivity=True)
        try:
            store.ensure_constraints()
        except Exception:
            store.close()
            raise
        return store, True
    return SecurityGraph(), False


def build_llm_client(
    workspace_dir: str,
    llm_pool: LLMPoolConfig | None = None,
) -> LLMClient:
    """Resolve the LLM client of a workspace.

    A workspace manifest that declares an ``llm.providers`` section builds a
    :class:`ModelPool`: the Planner and the retrieval/extraction workers are
    routed to different providers, and a 429/500/timeout on one provider fails
    over to the next one. Without such a section the single-provider
    ``WALLFACER_LLM_*`` environment variables keep working unchanged.
    """
    env_local = load_env_local(workspace_dir)
    merged_env: dict[str, str] = {**os.environ, **env_local}
    if llm_pool is not None and llm_pool.providers:
        pool = build_model_pool(llm_pool, env=merged_env)
        if pool.skipped_providers:
            print(
                "Warning: skipped LLM provider(s) without a configured credential: "
                + ", ".join(pool.skipped_providers),
                file=sys.stderr,
            )
        return pool
    base_url = env_local.get("WALLFACER_LLM_BASE_URL") or os.environ.get("WALLFACER_LLM_BASE_URL", "")
    model = env_local.get("WALLFACER_LLM_MODEL") or os.environ.get("WALLFACER_LLM_MODEL", "")
    api_key = env_local.get("WALLFACER_LLM_API_KEY") or os.environ.get("WALLFACER_LLM_API_KEY")
    if not base_url or not model:
        raise ValueError(
            "WALLFACER_LLM_BASE_URL and WALLFACER_LLM_MODEL must be set in .env.local or environment "
            "when --use-llm is enabled."
        )
    # The single-provider fallback masks its credential literally as well, so
    # an opaque relay or self-hosted key cannot leak through an error string.
    redactor = LiteralSecretRedactor([api_key], min_length=8) if api_key else None
    return OpenAICompatibleClient(
        base_url=base_url,
        model=model,
        api_key=api_key,
        redactor=redactor,
    )


def build_sandbox(
    store: GraphStore,
    workspace: Any,
    sandbox_kind: str | None = None,
    *,
    allow_synthesis: bool | None = None,
    receipt_dir: str | Path | None = None,
) -> VerificationSandbox:
    """Instantiate the verification sandbox declared by the workspace manifest."""
    try:
        return build_workspace_sandbox(
            store,
            workspace,
            sandbox_kind=sandbox_kind,
            allow_synthesis=allow_synthesis,
            receipt_dir=receipt_dir,
        )
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc


def _verify_chains(
    store: GraphStore,
    project_id: str,
    chains: list[AttackChain],
    chain_id: str | None = None,
    sandbox: VerificationSandbox | None = None,
) -> list[AttackChain]:
    """Replay the WAF / initial-access gate of every chain that still needs it."""
    ws = WorkspaceConfig(project_id=project_id, name=project_id, root_dir=".")
    verifier = sandbox or LocalRuleSandbox(store, project_id=project_id)
    selected, _ = WorkspacePipelineService().verify_chains(
        ws,
        store,
        chains,
        chain_id=chain_id,
        sandbox=verifier,
        skip_mitigated=False,
        skip_sandbox_confirmed=True,
    )
    return selected


def close_chains(
    store: GraphStore,
    project_id: str,
    chains: list[AttackChain],
    chain_id: str | None = None,
    apply_sandbox: bool = False,
    sandbox: VerificationSandbox | None = None,
) -> list[AttackChain]:
    """Plan minimal-cost remediations and optionally verify closure for exploitable chains."""
    ws = WorkspaceConfig(project_id=project_id, name=project_id, root_dir=".")
    closer = sandbox or LocalRuleSandbox(store, project_id=project_id)
    selected, _ = WorkspacePipelineService().close_chains(
        ws,
        store,
        chains,
        chain_id=chain_id,
        apply_sandbox=apply_sandbox,
        sandbox=closer,
        only_exploitable=True,
    )
    return selected


__all__ = [
    "build_llm_client",
    "build_sandbox",
    "_build_store",
    "close_chains",
    "_merged_neo4j_env",
    "_verify_chains",
]
