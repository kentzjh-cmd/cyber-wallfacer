"""Factory for instantiating the verification sandbox declared by a workspace."""

from __future__ import annotations

import dataclasses
import os
from pathlib import Path

from wallfacer.collectors.live.wazuh import WazuhIndexerClient
from wallfacer.graph import GraphStore
from wallfacer.models import ControlLayer, WorkspaceConfig
from wallfacer.sandbox.auth_session import build_auth_session_provider
from wallfacer.sandbox.edr_plane import EdrObserver
from wallfacer.sandbox.http_session import (
    DEFAULT_SESSION_MAX_STEPS,
    SandboxHttpSession,
    SessionRequester,
)
from wallfacer.sandbox.live import (
    DEFAULT_BLOCKED_STATUS,
    DEFAULT_EVENT_PATTERN,
    LiveHttpSandbox,
    LiveProbeProfile,
    load_probe_profile,
    validate_target_url,
)
from wallfacer.sandbox.local import LocalRuleSandbox
from wallfacer.sandbox.receipt import HttpReceiptStore
from wallfacer.sandbox.runtime_cve import CveRuntimeVerifier, DockerExecRunner, RuntimeCommandRunner
from wallfacer.sandbox.twin import TwinSandbox, load_twin_contract
from wallfacer.workspace import load_env_local


def _resolve_workspace_confined_path(
    workspace: WorkspaceConfig,
    raw_path: str,
    *,
    label: str,
) -> Path:
    """Resolve a workspace-relative file path and reject escapes outside the workspace root."""
    workspace_root = Path(str(workspace.root_dir or ".")).resolve()
    candidate = Path(raw_path)
    resolved = (
        candidate.resolve()
        if candidate.is_absolute()
        else (workspace_root / candidate).resolve()
    )
    if resolved != workspace_root and workspace_root not in resolved.parents:
        raise ValueError(
            f"{label} must stay inside the workspace root: {raw_path!r}"
        )
    return resolved


def _resolve_auth_headers(
    workspace: WorkspaceConfig,
    options: dict[str, object],
) -> dict[str, str]:
    """Resolve secret-safe sandbox auth headers from env var names only.

    ``verification.options.auth_headers_env`` maps HTTP header names to
    environment variable names (e.g. ``{"Authorization": "WALLFACER_TARGET_AUTH"}``).
    Plaintext credentials are never stored in ``wallfacer.yaml``; values are
    resolved at runtime from ``os.environ`` or workspace ``.env.local``.
    """
    raw_map = options.get("auth_headers_env")
    if not isinstance(raw_map, dict):
        return {}
    env_local = load_env_local(workspace.root_dir) if workspace.root_dir else {}
    resolved: dict[str, str] = {}
    for header_name, env_key in raw_map.items():
        h = str(header_name or "").strip()
        key = str(env_key or "").strip()
        if not h or not key:
            continue
        val = str(os.environ.get(key) or env_local.get(key) or "").strip()
        if val:
            resolved[h] = val
    return resolved


def _resolve_secret_environment(workspace: WorkspaceConfig) -> dict[str, str]:
    """Return the secret environment of the workspace.

    The workspace .env.local wins over the process environment so an
    explicit project configuration always takes precedence. Only the values
    a probe actually references are used, and they are masked from every
    evidence artefact by the sandbox.
    """
    env_local = load_env_local(workspace.root_dir) if workspace.root_dir else {}
    merged: dict[str, str] = {str(k): str(v) for k, v in os.environ.items()}
    merged.update({str(k): str(v) for k, v in env_local.items()})
    return merged


def _coerce_bool(value: object, *, default: bool = False) -> bool:
    """Parse boolean configuration values without treating ``"false"`` as True."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"1", "true", "yes", "on"}:
            return True
        if normalized in {"0", "false", "no", "off", ""}:
            return False
        return default
    if isinstance(value, (int, float)):
        return bool(value)
    return default


def _edr_source_options(workspace: WorkspaceConfig) -> dict[str, object]:
    """Return the options of the workspace's EDR layer source.

    The EDR layer owns its runtime alert store, so the endpoint that serves
    runtime alerts is declared next to the other EDR source options instead
    of being hidden in the verification section. When multiple EDR sources are
    configured (for example an offline snapshot plus an online alert store),
    prefer the first source that declares ``indexer_url`` / ``edr_indexer_url``.
    """
    fallback: dict[str, object] = {}
    for source in getattr(workspace, "sources", None) or []:
        layer = getattr(source, "layer", None)
        layer_value = str(getattr(layer, "value", layer) or "").strip().lower()
        if layer_value != ControlLayer.EDR.value:
            continue
        options = getattr(source, "options", None) or {}
        if not isinstance(options, dict):
            continue
        normalized = {str(key): value for key, value in options.items()}
        if str(normalized.get("indexer_url") or normalized.get("edr_indexer_url") or "").strip():
            return normalized
        if not fallback and normalized:
            fallback = normalized
    return fallback


def _build_edr_observer(
    workspace: WorkspaceConfig,
    options: dict[str, object],
    *,
    allow_remote: bool,
) -> EdrObserver | None:
    """Build the read-only runtime EDR observer, or None when it is not declared.

    The alert-store endpoint is resolved from (in order) the explicit
    ``verification.options.edr_indexer_url`` override, the EDR layer source
    options (``indexer_url``), and the ``WAZUH_INDEXER_URL`` environment
    variable. Credentials are never read from the manifest: only the
    environment variable names are honoured, so the repository stays free of
    plaintext credentials.
    """
    env_local = load_env_local(workspace.root_dir) if workspace.root_dir else {}
    source_options = _edr_source_options(workspace)
    indexer_url = str(
        options.get("edr_indexer_url")
        or source_options.get("indexer_url")
        or source_options.get("edr_indexer_url")
        or os.environ.get("WAZUH_INDEXER_URL")
        or env_local.get("WAZUH_INDEXER_URL")
        or ""
    ).strip()
    if not indexer_url:
        return None
    validate_target_url(indexer_url, allow_remote=allow_remote, label="edr_indexer_url")
    username = str(
        options.get("edr_indexer_user")
        or source_options.get("indexer_username")
        or os.environ.get("WAZUH_INDEXER_USER")
        or env_local.get("WAZUH_INDEXER_USER")
        or "admin"
    ).strip()
    password_env_key = str(
        options.get("edr_indexer_password_env") or "WAZUH_INDEXER_PASSWORD"
    ).strip()
    password = str(
        os.environ.get(password_env_key)
        or env_local.get(password_env_key)
        or ""
    )
    raw_verify_tls = options.get(
        "edr_verify_tls", source_options.get("indexer_verify_tls", False)
    )
    verify_tls = _coerce_bool(raw_verify_tls, default=False)
    return WazuhIndexerClient(
        base_url=indexer_url,
        username=username,
        password=password,
        verify_tls=verify_tls,
    )


def resolve_sandbox_backend(sandbox: object | None) -> str:
    """Return the normalized telemetry backend label for ``sandbox``."""
    if sandbox is None:
        return ""
    explicit = getattr(sandbox, "sandbox_backend", None)
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()
    class_attr = getattr(sandbox, "SANDBOX_BACKEND", None)
    if isinstance(class_attr, str) and class_attr.strip():
        return class_attr.strip()
    if isinstance(sandbox, LiveHttpSandbox):
        return "live"
    if isinstance(sandbox, TwinSandbox):
        return "twin"
    if isinstance(sandbox, LocalRuleSandbox):
        return "rule"
    return ""


def _resolve_live_endpoints(
    workspace: WorkspaceConfig,
    options: dict[str, object],
    *,
    allow_remote: bool,
    require_both: bool,
) -> tuple[LiveProbeProfile | None, str, str, str, int, tuple[str, ...]]:
    """Resolve live WAF/direct URLs, host header, timeout, and secrets consistently.

    Explicit ``verification.options`` values override ``verification.probe_profile``
    across both ``build_workspace_sandbox`` and ``build_workspace_http_session``.
    When ``verification.probe_profile`` is declared, it is always loaded (failing
    fast if missing) so ``profile.secret_values`` are never silently dropped.
    """
    verification = getattr(workspace, "verification", None)
    opt_waf_url = str(options.get("waf_base_url") or "").strip()
    opt_direct_url = str(
        options.get("direct_base_url") or options.get("target_base_url") or ""
    ).strip()
    opt_waf_host = str(options.get("waf_host_header") or "").strip()
    raw_timeout = options.get("timeout")
    opt_timeout = (
        max(1, int(str(raw_timeout)))
        if raw_timeout is not None and str(raw_timeout).strip() != ""
        else None
    )

    profile_rel = str(getattr(verification, "probe_profile", "") or "").strip()
    if profile_rel:
        profile_path = _resolve_workspace_confined_path(
            workspace,
            profile_rel,
            label="verification.probe_profile",
        )
        if not profile_path.is_file():
            raise FileNotFoundError(f"Probe profile not found: {profile_path}")
        profile = load_probe_profile(
            profile_path,
            allow_remote=allow_remote,
            secrets=_resolve_secret_environment(workspace),
        )
        waf_url = (
            validate_target_url(opt_waf_url, allow_remote=allow_remote, label="waf_base_url")
            if opt_waf_url
            else profile.waf_base_url
        )
        direct_url = (
            validate_target_url(opt_direct_url, allow_remote=allow_remote, label="direct_base_url")
            if opt_direct_url
            else profile.direct_base_url
        )
        waf_host = opt_waf_host or profile.waf_host_header
        timeout = opt_timeout if opt_timeout is not None else profile.timeout
        profile = dataclasses.replace(
            profile,
            waf_base_url=waf_url,
            direct_base_url=direct_url,
            waf_host_header=waf_host,
            timeout=timeout,
        )
        return (profile, waf_url, direct_url, waf_host, timeout, profile.secret_values)

    if require_both and not (opt_waf_url and opt_direct_url):
        raise ValueError(
            "verification.sandbox is 'live' but verification.probe_profile is empty."
        )
    if not require_both and not (opt_waf_url or opt_direct_url):
        raise ValueError(
            "Workspace has no live HTTP target configured for SandboxHttpSession. "
            "Set verification.options.waf_base_url / target_base_url (or verification.probe_profile)."
        )
    waf_url = (
        validate_target_url(opt_waf_url, allow_remote=allow_remote, label="waf_base_url")
        if opt_waf_url
        else ""
    )
    direct_url = (
        validate_target_url(opt_direct_url, allow_remote=allow_remote, label="direct_base_url")
        if opt_direct_url
        else ""
    )
    timeout = opt_timeout if opt_timeout is not None else 15
    return (None, waf_url, direct_url, opt_waf_host, timeout, ())


def build_workspace_sandbox(
    store: GraphStore,
    workspace: WorkspaceConfig,
    sandbox_kind: str | None = None,
    *,
    allow_synthesis: bool | None = None,
    receipt_dir: str | Path | None = None,
) -> LocalRuleSandbox | LiveHttpSandbox | TwinSandbox:
    """Instantiate the verification sandbox declared by ``workspace``.

    ``verification.sandbox == 'live'`` selects ``LiveHttpSandbox`` using the
    workspace's ``probe_profile`` (or dynamic URL options when ``waf_base_url``
    and ``target_base_url``/``direct_base_url`` are supplied); ``local_rule``
    (the default) selects ``LocalRuleSandbox``.

    ``receipt_dir`` enables the content-addressed HTTP receipt store, so
    every live probe exchange leaves a verifiable, redacted receipt on disk.
    """
    verification = getattr(workspace, "verification", None)
    raw_kind = sandbox_kind if sandbox_kind is not None else getattr(verification, "sandbox", "")
    kind = str(raw_kind or "local_rule").strip()

    if kind == "live":
        options = getattr(verification, "options", None) or {}
        allow_remote = _coerce_bool(options.get("allow_remote"), default=False)
        eff_allow_synthesis = (
            bool(allow_synthesis)
            if allow_synthesis is not None
            else (
                _coerce_bool(options["allow_synthesis"], default=True)
                if "allow_synthesis" in options
                else None
            )
        )
        max_synthesized_probes = (
            int(options["max_synthesized_probes"])
            if "max_synthesized_probes" in options and options["max_synthesized_probes"] is not None
            else None
        )
        profile, waf_url, direct_url, waf_host, timeout, _secret_values = _resolve_live_endpoints(
            workspace,
            options,
            allow_remote=allow_remote,
            require_both=True,
        )
        if profile is None:
            raw_markers = options.get("default_block_markers") or ()
            block_markers = (
                tuple(str(m).strip() for m in raw_markers if str(m).strip())
                if isinstance(raw_markers, (list, tuple))
                else ()
            )
            profile = LiveProbeProfile(
                profile_id=f"{workspace.project_id}-dynamic",
                waf_base_url=waf_url,
                direct_base_url=direct_url,
                waf_host_header=waf_host,
                timeout=timeout,
                probes=(),
                default_blocked_status=DEFAULT_BLOCKED_STATUS,
                default_block_markers=block_markers,
                default_event_id_pattern=str(
                    options.get("default_event_id_pattern") or DEFAULT_EVENT_PATTERN
                ),
                allow_synthesis=(
                    bool(eff_allow_synthesis) if eff_allow_synthesis is not None else True
                ),
            )
        edr_observer = _build_edr_observer(workspace, options, allow_remote=allow_remote)
        auth_headers = _resolve_auth_headers(workspace, options)
        verify_tls = _coerce_bool(options.get("verify_tls"), default=True)
        auth_provider = build_auth_session_provider(
            options,
            _resolve_secret_environment(workspace),
            base_url=profile.direct_base_url or profile.waf_base_url,
            allow_remote=allow_remote,
            verify_tls=verify_tls,
            timeout=profile.timeout,
            fallback_static_headers=auth_headers,
        )
        return LiveHttpSandbox(
            store,
            project_id=workspace.project_id,
            profile=profile,
            allow_remote=allow_remote,
            allow_synthesis=eff_allow_synthesis,
            max_synthesized_probes=max_synthesized_probes,
            edr_observer=edr_observer,
            auth_headers=auth_headers,
            auth_provider=auth_provider,
            verify_tls=verify_tls,
            secret_values=profile.secret_values,
            receipt_store=(
                HttpReceiptStore(receipt_dir) if receipt_dir is not None else None
            ),
        )

    if kind == "twin":
        options = getattr(verification, "options", None) or {}
        eff_allow_synthesis = (
            bool(allow_synthesis)
            if allow_synthesis is not None
            else _coerce_bool(options.get("allow_synthesis"), default=True)
        )
        max_synthesized_probes = (
            int(options["max_synthesized_probes"])
            if "max_synthesized_probes" in options and options["max_synthesized_probes"] is not None
            else None
        )
        contract_rel = str(options.get("twin_contract") or "").strip()
        contract = None
        if contract_rel:
            contract_path = _resolve_workspace_confined_path(
                workspace,
                contract_rel,
                label="verification.options.twin_contract",
            )
            contract = load_twin_contract(contract_path)
        profile_rel = str(getattr(verification, "probe_profile", "") or "").strip()
        twin_profile: LiveProbeProfile | None = None
        if profile_rel:
            profile_path = _resolve_workspace_confined_path(
                workspace,
                profile_rel,
                label="verification.probe_profile",
            )
            if not profile_path.is_file():
                raise FileNotFoundError(f"Probe profile not found: {profile_path}")
            twin_profile = load_probe_profile(
                profile_path,
                allow_remote=True,
                secrets=_resolve_secret_environment(workspace),
            )
        auth_headers = _resolve_auth_headers(workspace, options)
        return TwinSandbox(
            store,
            project_id=workspace.project_id,
            contract=contract,
            profile=twin_profile,
            allow_synthesis=eff_allow_synthesis,
            max_synthesized_probes=max_synthesized_probes,
            auth_headers=auth_headers,
            secret_values=twin_profile.secret_values if twin_profile is not None else (),
        )

    if kind in ("", "local_rule"):
        return LocalRuleSandbox(store, project_id=workspace.project_id)

    raise ValueError(f"Unsupported verification sandbox kind: {kind!r}")


def build_cve_runtime_verifier(
    workspace: WorkspaceConfig,
    *,
    container_name: str | None = None,
    runner: RuntimeCommandRunner | None = None,
    allow_remote_edr: bool = False,
    command_timeout: float = 10.0,
) -> CveRuntimeVerifier:
    """Instantiate a ``CveRuntimeVerifier`` targeting the workspace's isolated sandbox container.

    Resolves the container name from (in order): explicit ``container_name``,
    ``verification.options.sandbox_container``, or ``verification.options.target_container``.
    Automatically attaches the workspace's read-only ``EdrObserver`` (e.g. Wazuh Indexer)
    when configured so P1 shell-canary runs observe live EDR alerts.
    """
    verification = getattr(workspace, "verification", None)
    options = getattr(verification, "options", None) or {}
    declared_containers = {
        str(options.get("sandbox_container") or "").strip(),
        str(options.get("target_container") or "").strip(),
    } - {""}
    requested_container = str(container_name or "").strip()
    if requested_container and requested_container not in declared_containers:
        raise ValueError(
            f"Container '{requested_container}' is not declared by workspace "
            f"'{workspace.project_id}'. Only the containers declared in "
            "verification.options.sandbox_container / target_container may be used for "
            "dynamic CVE runtime verification."
        )
    if runner is None:
        resolved_container = str(
            requested_container
            or options.get("sandbox_container")
            or options.get("target_container")
            or ""
        ).strip()
        if not resolved_container:
            raise ValueError(
                "No sandbox container configured for dynamic CVE runtime verification. "
                "Set verification.options.sandbox_container in wallfacer.yaml or pass container explicitly."
            )
        runner = DockerExecRunner(resolved_container)

    edr_observer = _build_edr_observer(
        workspace,
        options,
        allow_remote=bool(
            allow_remote_edr or _coerce_bool(options.get("allow_remote"), default=False)
        ),
    )
    return CveRuntimeVerifier(
        runner,
        edr_observer=edr_observer,
        command_timeout=command_timeout,
    )


def build_workspace_http_session(
    workspace: WorkspaceConfig,
    *,
    receipt_dir: str | Path | None = None,
    max_steps: int | None = None,
    allow_delete: bool | None = None,
    requester: SessionRequester | None = None,
) -> SandboxHttpSession:
    """Instantiate an interactive :class:`SandboxHttpSession` for ``workspace``.

    Resolves target URLs from (in order): ``verification.options``
    (``waf_base_url``, ``direct_base_url`` / ``target_base_url``) and an optional
    ``verification.probe_profile``. Does **not** require ``probe_profile`` to
    exist when URLs are declared directly in ``verification.options``.
    """
    verification = getattr(workspace, "verification", None)
    options = getattr(verification, "options", None) or {}
    allow_remote = _coerce_bool(options.get("allow_remote"), default=False)
    verify_tls = _coerce_bool(options.get("verify_tls"), default=True)

    _profile, waf_url, direct_url, waf_host_header, timeout, secret_values = (
        _resolve_live_endpoints(
            workspace,
            options,
            allow_remote=allow_remote,
            require_both=False,
        )
    )

    auth_headers = _resolve_auth_headers(workspace, options)
    auth_provider = build_auth_session_provider(
        options,
        _resolve_secret_environment(workspace),
        base_url=direct_url or waf_url,
        allow_remote=allow_remote,
        verify_tls=verify_tls,
        timeout=timeout,
        fallback_static_headers=auth_headers,
    )
    eff_max_steps = (
        int(max_steps)
        if max_steps is not None
        else int(options.get("session_max_steps") or DEFAULT_SESSION_MAX_STEPS)
    )
    eff_allow_delete = (
        bool(allow_delete)
        if allow_delete is not None
        else _coerce_bool(options.get("session_allow_delete"), default=False)
    )
    return SandboxHttpSession(
        waf_base_url=waf_url,
        direct_base_url=direct_url,
        waf_host_header=waf_host_header,
        allow_remote=allow_remote,
        verify_tls=verify_tls,
        timeout=timeout,
        max_steps=eff_max_steps,
        allow_delete=eff_allow_delete,
        auth_headers=auth_headers,
        auth_provider=auth_provider,
        secret_values=secret_values,
        receipt_store=(HttpReceiptStore(receipt_dir) if receipt_dir is not None else None),
        requester=requester,
    )


__all__ = [
    "build_cve_runtime_verifier",
    "build_workspace_http_session",
    "build_workspace_sandbox",
    "resolve_sandbox_backend",
]
