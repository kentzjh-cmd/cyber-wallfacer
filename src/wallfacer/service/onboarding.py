"""Guided onboarding, optional-layer configuration, and readiness checks for Coding Agents.

This module backs the onboarding MCP tools (``wallfacer_init_workspace``,
``wallfacer_configure_source``, ``wallfacer_check_readiness``) so external
Coding Agents can guide users through:

1. Zero-config in-memory knowledge graph startup (with optional Neo4j).
2. Required code repository binding + optional WAF / EDR / Host / Cloud layers.
3. Secret-hygiene-compliant credential collection via ``.env.local`` without
   ever accepting or echoing plaintext secrets in agent conversations.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from wallfacer.agentcore import RegexRedactor
from wallfacer.closure import MinimalCostClosurePlanner
from wallfacer.deduction.frontier import build_frontier_choke_inputs
from wallfacer.graph import Neo4jGraphStore, SecurityGraph
from wallfacer.models import (
    ConnectorMode,
    ConnectorStatus,
    ControlLayer,
    DataSourceConfig,
    WorkspaceConfig,
)
from wallfacer.sandbox.auth_session import build_auth_session_provider
from wallfacer.sandbox.probe_profile import load_probe_profile, validate_target_url
from wallfacer.workspace import (
    LocalWorkspaceManager,
    discover_workspace,
    load_env_local,
    validate_workspace_manifest,
)

READINESS_SCHEMA_VERSION = "wallfacer.readiness.v1"
_ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
_CORE_LAYERS: tuple[ControlLayer, ...] = (
    ControlLayer.CODE,
    ControlLayer.WAF,
    ControlLayer.HOST,
    ControlLayer.EDR,
    ControlLayer.CLOUD,
)

PullSourceFn = Callable[[WorkspaceConfig, DataSourceConfig, dict[str, str]], tuple[list[str], str]]


def _parse_optional_layers(raw_layers: list[str] | None) -> list[ControlLayer]:
    layers: list[ControlLayer] = []
    for raw in raw_layers or []:
        name = str(raw or "").strip().lower()
        if not name:
            continue
        try:
            layer = ControlLayer(name)
        except ValueError as exc:
            valid = ", ".join(item.value for item in ControlLayer)
            raise ValueError(f"Invalid layer {name!r}; expected one of: {valid}.") from exc
        if layer == ControlLayer.CODE:
            raise ValueError("Layer 'code' is required for white-box analysis and cannot be disabled.")
        if layer not in layers:
            layers.append(layer)
    return layers


def _validate_env_key_names(keys: list[str], field_name: str) -> tuple[str, ...]:
    cleaned: list[str] = []
    for raw in keys:
        name = str(raw or "").strip()
        if not name:
            continue
        if not _ENV_KEY_RE.match(name):
            raise ValueError(
                f"{field_name} entry {name!r} must be an UPPER_SNAKE_CASE environment variable name, "
                "never a plaintext secret."
            )
        if name not in cleaned:
            cleaned.append(name)
    return tuple(cleaned)


def validate_repo_path_entry(entry: str, workspace_root: Path) -> str:
    """Validate one workspace ``repo_paths`` entry and return its normalized relative form.

    Rejects empty entries, absolute paths, home (``~``) expansion, and any entry that
    resolves outside the workspace root (``..`` traversal or symlink escape), so the
    code collector and audit agent can never read files outside the workspace.
    """
    raw = str(entry or "").strip()
    if not raw:
        raise ValueError("repo_paths entry must be a non-empty workspace-relative path.")
    if raw.startswith("~"):
        raise ValueError(
            f"repo_paths entry {raw!r} must be workspace-relative; ``~`` home expansion is not allowed."
        )
    candidate = Path(raw)
    if candidate.is_absolute():
        raise ValueError(
            f"repo_paths entry {raw!r} must be workspace-relative; absolute paths are not allowed."
        )
    root = Path(workspace_root).resolve()
    resolved = (root / candidate).resolve()
    if not resolved.is_relative_to(root):
        raise ValueError(f"repo_paths entry {raw!r} escapes the workspace root {root}.")
    return resolved.relative_to(root).as_posix()


_REMOTE_LOCATION_PREFIXES: tuple[str, ...] = (
    "http://",
    "https://",
    "arn:",
)


def _is_remote_source_location(location: str) -> bool:
    """Return True when ``location`` is a remote URI/ARN rather than a local filesystem path."""
    lowered = str(location or "").strip().lower()
    return lowered.startswith(_REMOTE_LOCATION_PREFIXES)


def validate_snapshot_location(location: str, workspace_root: Path) -> str:
    """Validate a file-backed source location stays inside the workspace root.

    Rejects empty values, ``~`` home expansion, and any path (relative or absolute,
    including via symlinks) that resolves outside ``workspace_root``.
    """
    raw = str(location or "").strip()
    if not raw:
        raise ValueError("location must be a non-empty string.")
    if raw.startswith("~"):
        raise ValueError(
            f"location {raw!r} must stay inside the workspace root; ``~`` home expansion is not allowed."
        )
    root = Path(workspace_root).resolve()
    candidate = Path(raw)
    resolved = candidate.resolve() if candidate.is_absolute() else (root / candidate).resolve()
    if not resolved.is_relative_to(root):
        raise ValueError(
            f"offline_snapshot location {raw!r} resolves outside the workspace root {root}; "
            "file-backed snapshot locations must stay inside the workspace."
        )
    return raw


def _validate_manifest_dict(workspace: WorkspaceConfig) -> None:
    """Validate an in-memory WorkspaceConfig against manifest schema & secret hygiene rules."""
    payload: dict[str, Any] = {
        "project_id": workspace.project_id,
        "name": workspace.name,
        "repo_paths": list(workspace.repo_paths),
        "disabled_layers": [layer.value for layer in workspace.disabled_layers],
        "sources": [
            {
                "source_id": s.source_id,
                "layer": s.layer.value,
                "provider": s.provider,
                "mode": s.mode.value,
                "location": s.location,
                "secret_env_keys": list(s.secret_env_keys),
                "options": dict(s.options),
            }
            for s in workspace.sources
        ],
        "verification": {
            "sandbox": workspace.verification.sandbox,
            "probe_profile": workspace.verification.probe_profile,
            "options": dict(workspace.verification.options),
        },
    }
    result = validate_workspace_manifest(payload)
    if not result.valid:
        errors = "; ".join(f"{i.field_path}: {i.message}" for i in result.issues if i.severity == "error")
        raise ValueError(f"Workspace manifest validation failed: {errors}")


def init_guided_workspace(
    manager: LocalWorkspaceManager,
    directory: Path,
    *,
    project_id: str = "",
    name: str = "",
    repo_paths: list[str] | None = None,
    disabled_layers: list[str] | None = None,
    sandbox: str = "",
    waf_url: str = "",
    target_url: str = "",
    waf_host_header: str = "",
    edr_url: str = "",
    edr_indexer_url: str = "",
    auth_headers_env: dict[str, str] | None = None,
    auth_profiles: dict[str, Any] | None = None,
    overwrite: bool = False,
) -> dict[str, Any]:
    """Discover and persist a workspace with explicit optional layers and safe credential templates."""
    root = directory.resolve()
    manifest_path = root / "wallfacer.yaml"
    if manifest_path.is_file() and not overwrite:
        raise ValueError(
            f"Workspace manifest already exists at '{manifest_path}'. "
            "Set overwrite=true to regenerate it, or use wallfacer_configure_source to update it."
        )

    # Validate caller-supplied repository paths BEFORE anything is persisted:
    # every entry must stay inside the workspace root.
    validated_repo_paths: list[str] = []
    for repo in repo_paths or []:
        normalized_repo = validate_repo_path_entry(repo, root)
        if normalized_repo not in validated_repo_paths:
            validated_repo_paths.append(normalized_repo)

    ws = discover_workspace(
        root,
        project_id=project_id,
        name=name,
        waf_url=waf_url,
        target_url=target_url,
        waf_host_header=waf_host_header,
        edr_url=edr_url,
        edr_indexer_url=edr_indexer_url,
    )
    if validated_repo_paths:
        for cleaned_repo in validated_repo_paths:
            if cleaned_repo not in ws.repo_paths:
                ws.repo_paths.append(cleaned_repo)
        if not any(src.layer == ControlLayer.CODE for src in ws.sources):
            existing_ids = {src.source_id for src in ws.sources}
            code_source_id = "src-code" if "src-code" not in existing_ids else "src-code-repo"
            ws.sources.append(
                DataSourceConfig(
                    source_id=code_source_id,
                    layer=ControlLayer.CODE,
                    provider="code",
                    mode=ConnectorMode.OFFLINE_SNAPSHOT,
                    location=validated_repo_paths[0],
                )
            )

    parsed_disabled = _parse_optional_layers(disabled_layers)
    ws.disabled_layers = parsed_disabled
    if parsed_disabled:
        disabled_set = set(parsed_disabled)
        ws.sources = [src for src in ws.sources if src.layer not in disabled_set]

    if sandbox:
        ws.verification.sandbox = sandbox.strip().lower()
    if target_url.strip() and "target_base_url" not in ws.verification.options:
        ws.verification.options["target_base_url"] = target_url.strip()
    if waf_url.strip() and "waf_base_url" not in ws.verification.options:
        ws.verification.options["waf_base_url"] = waf_url.strip()
    if waf_host_header.strip() and "waf_host_header" not in ws.verification.options:
        ws.verification.options["waf_host_header"] = waf_host_header.strip()
    if auth_headers_env:
        ws.verification.options["auth_headers_env"] = {
            str(k).strip(): str(v).strip() for k, v in auth_headers_env.items()
        }
    if auth_profiles:
        ws.verification.options["auth_profiles"] = dict(auth_profiles)

    _validate_manifest_dict(ws)
    manager.save_workspace(ws)

    required_env_keys = manager.collect_required_env_keys(ws)
    env_local_path = root / ".env.local"
    env_example_path = root / ".env.local.example"
    next_steps: list[str] = []
    if required_env_keys:
        next_steps.append(
            f"Ask the user to copy '{env_example_path.name}' to '{env_local_path.name}' (chmod 600) "
            f"and fill in: {', '.join(required_env_keys)}. Never paste plaintext secrets into chat."
        )
    next_steps.append(
        "Call wallfacer_check_readiness to verify graph backend, credentials, and optional sources."
    )
    return {
        "written": True,
        "workspace_root": str(root),
        "manifest_path": str(manifest_path),
        "env_example_path": str(env_example_path),
        "project_id": ws.project_id,
        "name": ws.name,
        "sandbox": ws.verification.sandbox,
        "disabled_layers": [layer.value for layer in ws.disabled_layers],
        "required_env_keys": required_env_keys,
        "sources": [
            {
                "source_id": s.source_id,
                "layer": s.layer.value,
                "provider": s.provider,
                "mode": s.mode.value,
                "location": s.location,
                "secret_env_keys": list(s.secret_env_keys),
            }
            for s in ws.sources
        ],
        "next_steps": next_steps,
    }


def configure_workspace_source(
    manager: LocalWorkspaceManager,
    workspace_dir: Path,
    *,
    action: str = "upsert",
    source_id: str = "",
    layer: str = "",
    provider: str = "",
    location: str = "",
    mode: str = ConnectorMode.OFFLINE_SNAPSHOT.value,
    secret_env_keys: list[str] | None = None,
    options: dict[str, Any] | None = None,
    pull: bool = False,
    pull_fn: PullSourceFn | None = None,
) -> dict[str, Any]:
    """Add, update, remove a source, or mark an optional control layer as disabled/enabled."""
    ws = manager.load_workspace(str(workspace_dir))
    normalized_action = str(action or "upsert").strip().lower()

    if normalized_action in ("disable_layer", "enable_layer"):
        layer_name = str(layer or "").strip().lower()
        try:
            target_layer = ControlLayer(layer_name)
        except ValueError as exc:
            valid = ", ".join(item.value for item in ControlLayer)
            raise ValueError(f"Invalid layer {layer_name!r}; expected one of: {valid}.") from exc
        disabled = normalized_action == "disable_layer"
        manager.set_layer_disabled(ws, target_layer, disabled=disabled)
        return {
            "action": normalized_action,
            "layer": target_layer.value,
            "disabled_layers": [item.value for item in ws.disabled_layers],
            "required_env_keys": manager.collect_required_env_keys(ws),
        }

    if normalized_action == "remove":
        sid = str(source_id or "").strip()
        if not sid:
            raise ValueError("source_id is required when action='remove'.")
        removed = manager.remove_source(ws, sid)
        return {
            "action": "remove",
            "source_id": sid,
            "removed": removed,
            "remaining_sources": len(ws.sources),
            "required_env_keys": manager.collect_required_env_keys(ws),
        }

    if normalized_action != "upsert":
        raise ValueError(
            f"Unsupported action {normalized_action!r}; expected 'upsert', 'remove', "
            "'disable_layer', or 'enable_layer'."
        )

    sid = str(source_id or "").strip()
    if not sid:
        raise ValueError("source_id is required when action='upsert'.")
    layer_name = str(layer or "").strip().lower()
    try:
        target_layer = ControlLayer(layer_name)
    except ValueError as exc:
        valid = ", ".join(item.value for item in ControlLayer)
        raise ValueError(f"Invalid layer {layer_name!r}; expected one of: {valid}.") from exc
    provider_name = str(provider or "").strip()
    if not provider_name:
        raise ValueError("provider is required when action='upsert'.")
    loc = str(location or "").strip()
    if not loc:
        raise ValueError("location is required when action='upsert'.")
    try:
        conn_mode = ConnectorMode(str(mode or ConnectorMode.OFFLINE_SNAPSHOT.value).strip().lower())
    except ValueError as exc:
        valid_modes = ", ".join(item.value for item in ConnectorMode)
        raise ValueError(f"Invalid mode {mode!r}; expected one of: {valid_modes}.") from exc

    ws_root = Path(ws.root_dir)
    if conn_mode == ConnectorMode.OFFLINE_SNAPSHOT or not _is_remote_source_location(loc):
        # File-backed locations (including non-URL locations supplied under online_readonly)
        # are read from disk by collectors and must stay strictly inside the workspace root.
        validate_snapshot_location(loc, ws_root)

    if options is not None and not isinstance(options, dict):
        raise ValueError("options must be a JSON object.")
    normalized_options: dict[str, Any] = dict(options or {})
    raw_repo_paths = normalized_options.get("repo_paths")
    if raw_repo_paths is not None:
        if isinstance(raw_repo_paths, str):
            repo_items = [raw_repo_paths]
        elif isinstance(raw_repo_paths, list):
            repo_items = [str(item) for item in raw_repo_paths]
        else:
            raise ValueError("options.repo_paths must be a list of workspace-relative paths.")
        normalized_options["repo_paths"] = [
            validate_repo_path_entry(rp, ws_root) for rp in repo_items
        ]
    raw_ca_bundle = str(normalized_options.get("ca_bundle") or "").strip()
    if raw_ca_bundle:
        validate_snapshot_location(raw_ca_bundle, ws_root)

    env_keys = _validate_env_key_names(secret_env_keys or [], "secret_env_keys")
    source = DataSourceConfig(
        source_id=sid,
        layer=target_layer,
        provider=provider_name,
        mode=conn_mode,
        location=loc,
        secret_env_keys=env_keys,
        status=ConnectorStatus.UNCONFIGURED,
        options=normalized_options,
    )
    # Re-enable the layer automatically if the user explicitly configures a source for it.
    ws.disabled_layers = [item for item in ws.disabled_layers if item != target_layer]
    preview_ws = WorkspaceConfig(
        project_id=ws.project_id,
        name=ws.name,
        root_dir=ws.root_dir,
        repo_paths=list(ws.repo_paths),
        sources=[s for s in ws.sources if s.source_id != sid] + [source],
        crown_jewel_ids=list(ws.crown_jewel_ids),
        deployment_bindings=list(ws.deployment_bindings),
        verification=ws.verification,
        disabled_layers=list(ws.disabled_layers),
    )
    _validate_manifest_dict(preview_ws)
    manager.register_source(ws, source)

    pull_result: dict[str, Any] | None = None
    if pull and conn_mode == ConnectorMode.ONLINE_READONLY:
        if pull_fn is None:
            pull_result = {"ok": False, "message": "Live pull adapter is unavailable in this context."}
        else:
            env = dict(os.environ)
            env.update(load_env_local(ws.root_dir))
            written, message = pull_fn(ws, source, env)
            pull_result = {
                "ok": bool(written),
                "written_files": written,
                "message": message,
            }

    return {
        "action": "upsert",
        "source": {
            "source_id": source.source_id,
            "layer": source.layer.value,
            "provider": source.provider,
            "mode": source.mode.value,
            "location": source.location,
            "secret_env_keys": list(source.secret_env_keys),
        },
        "disabled_layers": [item.value for item in ws.disabled_layers],
        "required_env_keys": manager.collect_required_env_keys(ws),
        "pull": pull_result,
    }


def _resolve_workspace_probe_profile(
    ws: WorkspaceConfig,
    workspace_dir: Path,
) -> tuple[Path | None, str]:
    """Resolve ``verification.probe_profile`` strictly inside the workspace root.

    Returns the resolved profile path plus a rejection note. The note is
    non-empty only when the manifest declares a profile whose resolved path
    escapes the workspace root, so a hostile manifest can never make the
    readiness check read an arbitrary file outside the project.
    """
    raw = str(ws.verification.probe_profile or "").strip()
    if not raw:
        return None, ""
    workspace_root = Path(ws.root_dir or workspace_dir).resolve()
    candidate = Path(raw)
    resolved = (
        candidate.resolve() if candidate.is_absolute() else (workspace_root / candidate).resolve()
    )
    if resolved != workspace_root and workspace_root not in resolved.parents:
        return None, (
            "verification.probe_profile points outside the workspace root and was ignored: "
            f"{raw}"
        )
    if not resolved.is_file():
        return None, f"verification.probe_profile not found: {raw}"
    return resolved, ""


def check_workspace_readiness(
    manager: LocalWorkspaceManager,
    workspace_dir: Path,
    *,
    store_mode: str = "memory",
    check_sources: bool = True,
    test_auth_profiles: bool = False,
    redactor: RegexRedactor | None = None,
) -> dict[str, Any]:
    """Inspect graph backend, optional layers, credential presence (no values), and auth readiness."""
    active_redactor = redactor or RegexRedactor()
    validation = validate_workspace_manifest(workspace_dir)
    try:
        ws = manager.load_workspace(str(workspace_dir))
    except (ValueError, OSError) as exc:
        empty_layers = {
            layer.value: {
                "status": "unconfigured",
                "required": layer == ControlLayer.CODE,
            }
            for layer in _CORE_LAYERS
        }
        err_msg = active_redactor.redact_text(f"Failed to load wallfacer.yaml: {exc}")
        load_next_steps = [err_msg]
        if not validation.valid:
            load_next_steps.insert(
                0,
                "Fix wallfacer.yaml validation errors before running the pipeline.",
            )
        return {
            "schema_version": READINESS_SCHEMA_VERSION,
            "project_id": "",
            "workspace_root": str(Path(workspace_dir).resolve()),
            "ready": False,
            "graph_store": {
                "mode": str(store_mode or "memory").strip().lower(),
                "ready": False,
                "detail": "Skipped because wallfacer.yaml failed to load.",
            },
            "manifest_validation": validation.to_dict(),
            "layers": empty_layers,
            "env_keys": [],
            "sources": [],
            "auth_profiles": [],
            "next_steps": load_next_steps,
        }
    env_local = load_env_local(ws.root_dir)

    # 1. Knowledge graph backend readiness
    normalized_store = str(store_mode or "memory").strip().lower()
    if normalized_store == "memory":
        graph_status: dict[str, Any] = {
            "mode": "memory",
            "ready": True,
            "detail": "In-memory SecurityGraph ready (zero external services required).",
        }
    elif normalized_store == "neo4j":
        merged_env = dict(os.environ)
        for k, v in env_local.items():
            merged_env.setdefault(k, v)
        if not merged_env.get("NEO4J_URI") and not merged_env.get("NEO4J_PASSWORD"):
            graph_status = {
                "mode": "neo4j",
                "ready": False,
                "detail": (
                    "NEO4J_URI / NEO4J_PASSWORD not set. Start local Neo4j with "
                    "'docker compose up -d neo4j' or use store='memory' for zero-config analysis."
                ),
            }
        else:
            try:
                neo_store = Neo4jGraphStore.from_env(merged_env, verify_connectivity=True)
                neo_store.close()
                graph_status = {
                    "mode": "neo4j",
                    "ready": True,
                    "detail": "Connected to Neo4j graph store.",
                }
            except Exception as exc:
                graph_status = {
                    "mode": "neo4j",
                    "ready": False,
                    "detail": active_redactor.redact_text(f"Neo4j connection failed: {exc}"),
                }
    else:
        raise ValueError(f"Unsupported store mode {store_mode!r}; expected 'memory' or 'neo4j'.")

    # 2. Layer coverage (required code vs optional WAF/EDR/Host/Cloud)
    present_layers = {src.layer for src in ws.sources}
    disabled_layers = set(ws.disabled_layers)
    layers_summary: dict[str, dict[str, Any]] = {}
    for layer in _CORE_LAYERS:
        if layer in present_layers:
            state = "configured"
        elif layer in disabled_layers:
            state = "disabled"
        else:
            state = "unconfigured"
        layers_summary[layer.value] = {
            "status": state,
            "required": layer == ControlLayer.CODE,
        }

    # 3. Credential key presence (NEVER echo secret values)
    required_keys = manager.collect_required_env_keys(ws)
    env_key_checks: list[dict[str, Any]] = []
    missing_env_keys: list[str] = []
    for key in required_keys:
        if env_local.get(key):
            env_key_checks.append({"key": key, "present": True, "source": ".env.local"})
        elif os.environ.get(key):
            env_key_checks.append({"key": key, "present": True, "source": "env"})
        else:
            env_key_checks.append({"key": key, "present": False, "source": "missing"})
            missing_env_keys.append(key)

    # 4. Source health
    source_checks: list[dict[str, Any]] = []
    unhealthy_sources: list[str] = []
    if check_sources:
        statuses = manager.check_sources(ws, persist=False)
        for src in ws.sources:
            st = statuses.get(src.source_id, src.status)
            if st == ConnectorStatus.ERROR:
                unhealthy_sources.append(src.source_id)
            source_checks.append(
                {
                    "source_id": src.source_id,
                    "layer": src.layer.value,
                    "provider": src.provider,
                    "mode": src.mode.value,
                    "status": st.value,
                }
            )

    # 5. Probe-profile validation & optional live auth-profile login verification (strictly redacted)
    auth_checks: list[dict[str, Any]] = []
    auth_failed = False
    probe_profile_path: Path | None = None
    probe_profile_note = ""
    probe_profile_warnings: list[str] = []
    merged_env = dict(os.environ)
    merged_env.update(env_local)
    ver_opts = ws.verification.options if isinstance(ws.verification.options, dict) else {}
    allow_remote = bool(ver_opts.get("allow_remote", False))
    loaded_profile: Any = None
    if ws.verification.probe_profile:
        probe_profile_path, probe_profile_note = _resolve_workspace_probe_profile(ws, workspace_dir)
        if probe_profile_path is not None and not probe_profile_note:
            try:
                loaded_profile = load_probe_profile(
                    probe_profile_path,
                    allow_remote=allow_remote,
                    secrets=merged_env,
                )
            except (OSError, ValueError) as exc:
                probe_profile_note = f"verification.probe_profile is invalid: {exc}"
            else:
                opt_waf_url = str(ver_opts.get("waf_base_url") or "").strip()
                opt_direct_url = str(
                    ver_opts.get("direct_base_url") or ver_opts.get("target_base_url") or ""
                ).strip()
                for field_name, url_val in (
                    ("waf_base_url", opt_waf_url),
                    ("direct_base_url", opt_direct_url),
                ):
                    if url_val:
                        try:
                            validate_target_url(
                                url_val, label=field_name, allow_remote=allow_remote
                            )
                        except ValueError as exc:
                            probe_profile_note = (
                                f"Invalid verification.options.{field_name}: {exc}"
                            )
                            break
                if opt_waf_url and opt_waf_url.rstrip("/") != loaded_profile.waf_base_url.rstrip("/"):
                    probe_profile_warnings.append(
                        "verification.options.waf_base_url overrides "
                        "verification.probe_profile waf.base_url across sandbox and HTTP session "
                        "builders (update probe_profile to keep them in sync when swapping WAFs)."
                    )
                if (
                    opt_direct_url
                    and opt_direct_url.rstrip("/") != loaded_profile.direct_base_url.rstrip("/")
                ):
                    probe_profile_warnings.append(
                        "verification.options.direct_base_url/target_base_url overrides "
                        "verification.probe_profile direct.base_url across sandbox and HTTP "
                        "session builders."
                    )
    elif ws.verification.sandbox == "live":
        declared_urls = {
            k: str(ver_opts.get(k) or "").strip()
            for k in ("waf_base_url", "direct_base_url", "target_base_url")
            if str(ver_opts.get(k) or "").strip()
        }
        if not declared_urls:
            probe_profile_note = (
                "verification.sandbox='live' requires verification.probe_profile or "
                "verification.options.target_base_url/waf_base_url."
            )
        else:
            for field_name, url_val in declared_urls.items():
                try:
                    validate_target_url(url_val, label=field_name, allow_remote=allow_remote)
                except ValueError as exc:
                    probe_profile_note = f"Invalid verification.options.{field_name}: {exc}"
                    break
    raw_profiles = ver_opts.get("auth_profiles")
    raw_auth = ver_opts.get("auth")
    if test_auth_profiles and (
        (isinstance(raw_profiles, dict) and raw_profiles) or isinstance(raw_auth, dict)
    ):
        base_url = str(
            ver_opts.get("waf_base_url")
            or ver_opts.get("target_base_url")
            or ver_opts.get("direct_base_url")
            or ""
        ).strip()
        if not base_url and loaded_profile is not None:
            base_url = str(
                loaded_profile.waf_base_url or loaded_profile.direct_base_url or ""
            ).strip()
        elif not base_url and probe_profile_path is not None and not probe_profile_note:
            try:
                raw_profile = json.loads(probe_profile_path.read_text(encoding="utf-8"))
                if isinstance(raw_profile, dict):
                    waf_cfg = raw_profile.get("waf")
                    direct_cfg = raw_profile.get("direct")
                    base_url = str(
                        (waf_cfg.get("base_url") if isinstance(waf_cfg, dict) else "")
                        or (direct_cfg.get("base_url") if isinstance(direct_cfg, dict) else "")
                        or ""
                    ).strip()
            except (OSError, ValueError):
                pass
        try:
            provider = build_auth_session_provider(
                ver_opts,
                merged_env,
                base_url=base_url,
                allow_remote=bool(ver_opts.get("allow_remote", False)),
                verify_tls=bool(ver_opts.get("verify_tls", True)),
            )
            if provider is not None:
                profile_names: list[str] = []
                if isinstance(raw_auth, dict):
                    profile_names.append("default")
                if isinstance(raw_profiles, dict):
                    for name in sorted(str(k).strip() for k in raw_profiles if str(k).strip()):
                        if name not in profile_names:
                            profile_names.append(name)
                for profile_name in profile_names:
                    if profile_name.lower() in ("anonymous", "anon", "none"):
                        auth_checks.append({"profile": profile_name, "ok": True, "mode": "anonymous"})
                        continue
                    headers = provider.get_headers(profile_name)
                    err = provider.last_error(profile_name)
                    if err:
                        auth_failed = True
                        auth_checks.append(
                            {
                                "profile": profile_name,
                                "ok": False,
                                "error": active_redactor.redact_text(err),
                            }
                        )
                    else:
                        has_cookie = any(k.lower() == "cookie" for k in headers)
                        has_auth_hdr = any(k.lower() != "cookie" for k in headers)
                        auth_checks.append(
                            {
                                "profile": profile_name,
                                "ok": bool(headers),
                                "has_cookies": has_cookie,
                                "has_headers": has_auth_hdr,
                            }
                        )
                        if not headers:
                            auth_failed = True
        except Exception as exc:
            auth_failed = True
            auth_checks.append(
                {
                    "profile": "*",
                    "ok": False,
                    "error": active_redactor.redact_text(str(exc)),
                }
            )

    # 6. Actionable next steps
    next_steps: list[str] = []
    if not validation.valid:
        next_steps.append("Fix wallfacer.yaml validation errors before running the pipeline.")
    if not graph_status["ready"]:
        next_steps.append(str(graph_status["detail"]))
    if layers_summary[ControlLayer.CODE.value]["status"] != "configured":
        next_steps.append(
            "Configure at least one 'code' source via wallfacer_configure_source or wallfacer_init_workspace."
        )
    if missing_env_keys:
        next_steps.append(
            "Ask the user to populate missing keys in '.env.local' (never paste secrets in chat): "
            + ", ".join(missing_env_keys)
        )
    if unhealthy_sources:
        next_steps.append(
            "Fix or pull unhealthy sources (" + ", ".join(unhealthy_sources) + ") before syncing."
        )
    if auth_failed:
        next_steps.append(
            "Verify target reachability and credentials for failing auth_profiles in '.env.local'."
        )
    if probe_profile_note:
        next_steps.append(active_redactor.redact_text(probe_profile_note))
    for warning in probe_profile_warnings:
        next_steps.append(active_redactor.redact_text(warning))
    unconfigured_optional = [
        layer.value
        for layer in _CORE_LAYERS
        if layer != ControlLayer.CODE and layers_summary[layer.value]["status"] == "unconfigured"
    ]
    if unconfigured_optional:
        next_steps.append(
            "Optional layers not yet configured ("
            + ", ".join(unconfigured_optional)
            + "): either attach a source or mark them disabled via wallfacer_configure_source(action='disable_layer')."
        )

    code_ready = layers_summary[ControlLayer.CODE.value]["status"] == "configured"
    ready = (
        validation.valid
        and bool(graph_status["ready"])
        and code_ready
        and not missing_env_keys
        and not unhealthy_sources
        and not auth_failed
        and not probe_profile_note
    )
    return {
        "schema_version": READINESS_SCHEMA_VERSION,
        "project_id": ws.project_id,
        "workspace_root": ws.root_dir,
        "ready": ready,
        "graph_store": graph_status,
        "manifest_validation": validation.to_dict(),
        "layers": layers_summary,
        "env_keys": env_key_checks,
        "sources": source_checks,
        "auth_profiles": auth_checks,
        "next_steps": next_steps,
    }


ONBOARDING_SCHEMA_VERSION = "wallfacer.onboarding.v1"


def _remediation_payload(option: Any) -> dict[str, Any]:
    """Serialize one remediation option with its N2-1 closability label."""
    return {
        "action_type": option.action_type,
        "layer": option.layer.value,
        "title": option.title,
        "estimated_cost": option.estimated_cost,
        "time_to_apply": option.time_to_apply,
        "advisory": option.advisory,
        "closable": option.closable,
        "closure_note": option.closure_note,
    }


def run_guided_onboarding(
    manager: LocalWorkspaceManager,
    directory: str | Path,
    *,
    project_id: str = "",
    name: str = "",
    write_manifest: bool = False,
    sandbox: str = "local_rule",
    include_crown_jewels: bool = True,
    choke_point_top_n: int = 5,
) -> dict[str, Any]:
    """One guided no-Docker path from an unmodified repo / non-code dir to a ranked report.

    N2-1: works on a fresh machine with zero Docker and zero LLM calls. The
    deterministic stdlib ``SecurityGraph`` is used throughout. Supported
    inputs are an unmodified code repository and a non-code IaC / K8s / IAM /
    Trivy snapshot directory.

    The returned payload is ranked and carries explicit coverage gaps. Every
    remediation option is labelled ``advisory`` / ``closable`` so a
    non-HTTP fix (``sg_tighten`` / ``iam_least_privilege`` /
    ``baseline_harden`` / ``edr_policy_harden``) is never presented as a
    guaranteed or closable option under the HTTP-only verification contract.
    """
    from wallfacer.service.gaps import analyze_workspace_gaps
    from wallfacer.service.pipeline import WorkspacePipelineService

    normalized_sandbox = str(sandbox or "local_rule").strip().lower()
    if normalized_sandbox not in {"local_rule", "twin", "live"}:
        raise ValueError(
            f"Unsupported sandbox {sandbox!r}; expected one of: live, local_rule, twin."
        )
    sandbox = normalized_sandbox

    root = Path(directory).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Onboarding target directory does not exist: {root}")

    manifest_path = root / "wallfacer.yaml"
    if write_manifest:
        ws = manager.init_auto_workspace(root, project_id=project_id, name=name)
    elif manifest_path.is_file():
        ws = manager.load_workspace(str(root))
    else:
        # Dry-run discovery: never persist a manifest without explicit opt-in.
        ws = discover_workspace(root, project_id=project_id, name=name)

    store = SecurityGraph()
    service = WorkspacePipelineService(manager)
    status, aligned_edges = service.sync_and_align(ws, store, persist=False)
    chains = service.deduce(
        ws,
        store,
        include_crown_jewels=include_crown_jewels,
        detect_mode="signals",
    )

    gaps_report = analyze_workspace_gaps(manager, store, ws, chains=chains)
    planner = MinimalCostClosurePlanner()
    frontier_scores, frontier_tags = build_frontier_choke_inputs(
        chains, store, project_id=ws.project_id
    )
    choke_points = planner.plan_choke_points(
        chains,
        store=store,
        top_n=choke_point_top_n,
        frontier_scores=frontier_scores,
        frontier_tags=frontier_tags,
    )

    ranked: list[dict[str, Any]] = []
    for chain in chains:
        options = planner.plan_remediations(chain, store=store)
        ranked.append(
            {
                "chain_id": chain.chain_id,
                "status": chain.status.value,
                "impact_level": chain.impact_level.value,
                "reachability": chain.reachability.value,
                "exploitability": (
                    chain.exploitability.value if chain.exploitability is not None else None
                ),
                "anchor_node_id": chain.anchor_node_id,
                "path_node_ids": list(chain.path_node_ids),
                "remediations": [_remediation_payload(opt) for opt in options],
                "advisory_only": bool(options) and all(opt.advisory for opt in options),
            }
        )
    ranked.sort(
        key=lambda item: (
            0 if item["status"] == "exploitable" else 1,
            item["chain_id"],
        )
    )

    has_code_layer = any(src.layer == ControlLayer.CODE for src in ws.sources)
    coverage_gaps = [
        {
            "gap_id": gap["gap_id"],
            "category": gap["category"],
            "severity": gap["severity"],
            "summary": gap["summary"],
        }
        for gap in gaps_report.get("gaps", [])
    ]
    advisory_actions = sorted(
        {
            opt["action_type"]
            for item in ranked
            for opt in item["remediations"]
            if opt["advisory"]
        }
    )
    return {
        "schema_version": ONBOARDING_SCHEMA_VERSION,
        "generated_by": "guided_onboarding",
        "workspace_root": ws.root_dir,
        "project_id": ws.project_id,
        "name": ws.name,
        "manifest_written": bool(write_manifest),
        "sandbox": sandbox,
        "llm_calls": 0,
        "code_layer_present": has_code_layer,
        "non_code_workspace": not has_code_layer,
        "sources": [
            {
                "source_id": src.source_id,
                "layer": src.layer.value,
                "provider": src.provider,
                "location": src.location,
                "mode": src.mode.value,
            }
            for src in ws.sources
        ],
        "graph": {
            "node_count": status.node_count,
            "edge_count": status.edge_count,
            "aligned_edges": len(aligned_edges),
        },
        "ranked_findings": ranked,
        "chain_count": len(ranked),
        "exploitable_count": sum(1 for c in chains if c.status.value == "exploitable"),
        "top_choke_points": [
            {
                "node_id": cp.node_id,
                "node_type": cp.node_type.value,
                "layer": cp.layer.value,
                "cut_ratio": cp.cut_ratio,
                "cumulative_cut_ratio": cp.cumulative_cut_ratio,
                "leverage_score": cp.leverage_score,
                "recommended_action": cp.recommended_action,
            }
            for cp in choke_points
        ],
        "advisory_action_types": advisory_actions,
        "verification_contract": "http_only_benign_control",
        "verification_note": (
            "Non-HTTP remediations (sg_tighten / iam_least_privilege / baseline_harden / "
            "edr_policy_harden) are advisory and not closable under the current HTTP-only "
            "benign-control verification contract."
        ),
        "coverage_gaps": coverage_gaps,
        "coverage_gap_summary": gaps_report.get("summary", {}),
        "unconsumed_signals": gaps_report.get("unconsumed_signals", {}),
        "next_steps": (
            [
                "Review the ranked findings and Top Choke Points above.",
                "Attach missing layers (see coverage_gaps) to sharpen the conclusions.",
                "Pass --write to persist wallfacer.yaml, then re-run or use 'wallfacer run'.",
            ]
            if coverage_gaps
            else [
                "Review the ranked findings and Top Choke Points above.",
                "Pass --write to persist wallfacer.yaml, then re-run or use 'wallfacer run'.",
            ]
        ),
    }


__all__ = [
    "ONBOARDING_SCHEMA_VERSION",
    "READINESS_SCHEMA_VERSION",
    "check_workspace_readiness",
    "configure_workspace_source",
    "init_guided_workspace",
    "run_guided_onboarding",
    "validate_repo_path_entry",
    "validate_snapshot_location",
]
