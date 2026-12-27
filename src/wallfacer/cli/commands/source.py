"""CLI handler and live pull helpers for ``wallfacer source`` commands."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from wallfacer.agentcore import RegexRedactor
from wallfacer.cli.commands.common import _build_store
from wallfacer.cli.render import _serialize_status
from wallfacer.collectors import default_connector_registry
from wallfacer.graph import SecurityGraph, default_graph_snapshot_path, save_graph_snapshot
from wallfacer.models import ConnectorMode, ControlLayer, DataSourceConfig
from wallfacer.workspace import LocalWorkspaceManager, load_env_local


def _resolve_secret(env: dict[str, str], source: DataSourceConfig) -> str:
    """Return the first non-empty secret value bound to a data source."""
    for key in source.secret_env_keys:
        value = env.get(key) or os.environ.get(key)
        if value:
            return value
    return ""


def _resolve_tls_options(ws: Any, options: dict[str, Any]) -> tuple[bool, str]:
    """Resolve ``(verify_tls, ca_bundle)`` from data-source ``options``."""
    ca_bundle = str(options.get("ca_bundle") or "").strip()
    if ca_bundle:
        ca_path = Path(ca_bundle)
        if not ca_path.is_absolute():
            ca_path = Path(ws.root_dir) / ca_path
        ca_bundle = str(ca_path)

    raw_verify = options.get("verify_tls")
    if raw_verify is None:
        verify_tls = True
    elif isinstance(raw_verify, str):
        lowered = raw_verify.strip().lower()
        if lowered in ("true", "1", "yes"):
            verify_tls = True
        elif lowered in ("false", "0", "no", ""):
            verify_tls = False
        else:
            verify_tls = bool(raw_verify)
    else:
        verify_tls = bool(raw_verify)
    return verify_tls, ca_bundle


def _pull_live_source(
    ws: Any,
    source: DataSourceConfig,
    env: dict[str, str],
) -> tuple[list[str], str]:
    """Materialise a fresh snapshot for one online data source.

    Returns the written file paths and a short status message.
    """
    provider = source.provider.strip().lower()
    location = source.location or ""
    if not location:
        return [], "no location configured"
    ws_root = Path(ws.root_dir).resolve()
    target = Path(location)
    if not target.is_absolute():
        target = ws_root / location
    resolved_target = target.resolve()
    if not resolved_target.is_relative_to(ws_root):
        raise ValueError(
            f"Refusing to write live snapshot outside workspace root ({ws_root}): {location!r}"
        )
    target = resolved_target
    options = dict(source.options)
    password = _resolve_secret(env, source)
    verify_tls, ca_bundle = _resolve_tls_options(ws, options)

    if provider in ("safeline", "safeline-ce", "chaitin"):
        from wallfacer.collectors.live import SafeLineClient, SafeLineSnapshotExporter

        base_url = str(options.get("api_base_url") or os.environ.get("SAFELINE_CONSOLE") or "")
        if not base_url:
            return [], "options.api_base_url is required for the safeline provider"
        client = SafeLineClient(
            base_url=base_url,
            username=str(options.get("username") or "admin"),
            password=password,
            timeout=int(options.get("timeout") or 30),
            verify_tls=verify_tls,
            ca_bundle=ca_bundle,
        )
        client.login()
        written = SafeLineSnapshotExporter(client=client, out_dir=target).export()
        return [str(path) for path in written], f"safeline snapshot refreshed ({len(written)} files)"

    if provider in ("k8s", "kubernetes"):
        from wallfacer.collectors.live import K8sApiClient, K8sSnapshotExporter

        base_url = str(options.get("api_base_url") or os.environ.get("K8S_API_URL") or "")
        if not base_url:
            return [], "options.api_base_url is required for the k8s provider"
        token_env = str(options.get("token_env") or "K8S_TOKEN")
        k8s_client = K8sApiClient(
            base_url=base_url,
            token_env=token_env,
            timeout=int(options.get("timeout") or 30),
            verify_tls=verify_tls,
            ca_bundle=ca_bundle,
        )
        written = K8sSnapshotExporter(client=k8s_client, out_dir=target).export()
        return [str(path) for path in written], f"k8s snapshot refreshed ({len(written)} files)"

    if provider in ("aws-iam", "aws_iam", "aws"):
        from wallfacer.collectors.live import AwsIamApiClient, AwsIamSnapshotExporter

        base_url = str(options.get("api_base_url") or os.environ.get("AWS_IAM_ENDPOINT") or "https://iam.amazonaws.com")
        credential_keys = tuple(source.secret_env_keys) or ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY")
        iam_client = AwsIamApiClient(
            base_url=base_url,
            credential_env_keys=credential_keys,
            timeout=int(options.get("timeout") or 30),
            verify_tls=verify_tls,
            ca_bundle=ca_bundle,
        )
        written = AwsIamSnapshotExporter(client=iam_client, out_dir=target).export()
        return [str(path) for path in written], f"aws-iam snapshot refreshed ({len(written)} files)"

    if provider in ("wazuh", "wazuh-manager", "oss-edr"):
        from wallfacer.collectors.live import WazuhClient, WazuhSnapshotExporter

        base_url = str(options.get("api_base_url") or "")
        if not base_url:
            return [], "options.api_base_url is required for the wazuh provider"
        wazuh_client = WazuhClient(
            base_url=base_url,
            username=str(options.get("username") or "wazuh-wui"),
            password=password,
            timeout=int(options.get("timeout") or 30),
            verify_tls=verify_tls,
            ca_bundle=ca_bundle,
        )
        wazuh_client.login()
        written = WazuhSnapshotExporter(client=wazuh_client, out_dir=target).export()
        return [str(path) for path in written], f"wazuh snapshot refreshed ({len(written)} files)"

    return [], f"provider '{provider}' has no live pull adapter"


def handle_source(manager: LocalWorkspaceManager, args: Any) -> int:
    """Execute ``wallfacer source`` subcommands."""
    if args.subcommand == "catalog":
        layer_filter = ControlLayer(args.layer) if args.layer else None
        specs = default_connector_registry().list_specs(layer=layer_filter)
        print(
            json.dumps(
                {
                    "connectors": [
                        {
                            "layer": s.layer.value,
                            "provider": s.provider,
                            "aliases": list(s.aliases),
                            "description": s.description,
                            "supported_modes": [m.value for m in s.supported_modes],
                            "expected_inputs": list(s.expected_inputs),
                            "required_permissions": list(s.required_permissions),
                            "recommended_options": list(s.recommended_options),
                            "produces_node_types": list(s.produces_node_types),
                        }
                        for s in specs
                    ]
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0
    ws = manager.load_workspace(args.workspace)
    if args.subcommand == "add":
        src = DataSourceConfig(
            source_id=args.source_id,
            layer=ControlLayer(args.layer),
            provider=args.provider,
            mode=ConnectorMode(args.mode),
            location=args.location,
        )
        manager.register_source(ws, src)
        print(f"Registered source '{src.source_id}' ({src.layer.value}/{src.provider})")
        return 0
    if args.subcommand == "check":
        statuses = manager.check_sources(ws, persist=False)
        print(json.dumps({k: v.value for k, v in statuses.items()}, indent=2))
        return 0 if all(v.value != "error" for v in statuses.values()) else 1
    if args.subcommand == "pull":
        env = load_env_local(ws.root_dir)
        selected = [
            src
            for src in ws.sources
            if args.source is None or src.source_id == args.source
        ]
        if not selected:
            print(f"No data source matched: {args.source!r}", file=sys.stderr)
            return 2
        report: dict[str, Any] = {}
        failures = 0
        for src in selected:
            if src.mode == ConnectorMode.OFFLINE_SNAPSHOT:
                report[src.source_id] = {
                    "ok": True,
                    "message": "offline snapshot source; no live pull adapter required",
                    "files": [],
                }
                continue
            try:
                files, message = _pull_live_source(ws, src, env)
            except Exception as exc:  # noqa: BLE001 - surfaced to the operator
                report[src.source_id] = {
                    "ok": False,
                    "error": RegexRedactor().redact_text(str(exc)),
                }
                failures += 1
                continue
            report[src.source_id] = {"ok": bool(files), "message": message, "files": files}
            if not files:
                failures += 1
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if failures == 0 else 1
    if args.subcommand == "sync":
        try:
            store, should_close = _build_store(args.store, ws.root_dir)
        except RuntimeError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        try:
            status = manager.sync_sources(ws, store=store, persist=False)
            if isinstance(store, SecurityGraph):
                try:
                    save_graph_snapshot(
                        store,
                        default_graph_snapshot_path(ws.root_dir),
                        project_id=ws.project_id,
                    )
                except OSError:
                    pass
            print(json.dumps(_serialize_status(status), indent=2, ensure_ascii=False))
            return 0
        finally:
            close_fn = getattr(store, "close", None)
            if should_close and callable(close_fn):
                close_fn()
    return 2


__all__ = ["_pull_live_source", "_resolve_secret", "_resolve_tls_options", "handle_source"]
