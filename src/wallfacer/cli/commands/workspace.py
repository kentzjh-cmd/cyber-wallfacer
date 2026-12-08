"""CLI handlers for ``serve``, ``graph``, ``workspace``, and ``binding`` commands."""

from __future__ import annotations

import json
import sys
from typing import Any

from wallfacer.cli.commands.common import _build_store, _merged_neo4j_env
from wallfacer.cli.render import _serialize_status
from wallfacer.graph import resolve_neo4j_config
from wallfacer.models import DeploymentBinding
from wallfacer.web import WebServerConfig, create_workbench_server
from wallfacer.workspace import LocalWorkspaceManager


def handle_serve(args: Any) -> int:
    """Launch the localhost Project Workspace Web workbench."""
    ws_dir = args.workspace[0] if args.workspace else None
    try:
        store, should_close = _build_store(args.store, ws_dir)
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    try:
        read_only = not bool(getattr(args, "allow_mutations", False))
        server = create_workbench_server(
            workspace_dirs=args.workspace,
            config=WebServerConfig(
                host=args.host,
                port=args.port,
                open_browser=False,
                read_only=read_only,
            ),
            store=store,
        )
        host_raw, port = server.server_address[:2]
        host = host_raw.decode("utf-8") if isinstance(host_raw, bytes) else host_raw
        mode_label = "read-only" if read_only else "read-write"
        print(
            f"Cyber Wallfacer dashboard listening on http://{host}:{port} "
            f"(store={args.store}, mode={mode_label})"
        )
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return 0
    finally:
        close_fn = getattr(store, "close", None)
        if should_close and callable(close_fn):
            close_fn()


def handle_graph(manager: LocalWorkspaceManager, args: Any) -> int:
    """Execute ``wallfacer graph`` subcommands."""
    if args.subcommand == "check":
        ws_root: str | None = None
        ws_cfg = None
        if args.workspace:
            ws_cfg = manager.load_workspace(args.workspace)
            ws_root = ws_cfg.root_dir
        merged_env = _merged_neo4j_env(ws_root)
        try:
            cfg = resolve_neo4j_config(merged_env)
            store, should_close = _build_store("neo4j", ws_root)
        except RuntimeError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
        try:
            payload: dict[str, Any] = {
                "ok": True,
                "uri": cfg.uri,
                "database": cfg.database,
            }
            if ws_cfg is not None:
                stats_fn = getattr(store, "get_project_stats", None)
                if callable(stats_fn):
                    payload["project_id"] = ws_cfg.project_id
                    payload["stats"] = stats_fn(ws_cfg.project_id)
            print(json.dumps(payload, indent=2, ensure_ascii=False))
            return 0
        finally:
            close_fn = getattr(store, "close", None)
            if should_close and callable(close_fn):
                close_fn()
    return 2


def handle_workspace(manager: LocalWorkspaceManager, args: Any) -> int:
    """Execute ``wallfacer workspace`` subcommands."""
    if args.subcommand == "init":
        if getattr(args, "auto", False):
            ws = manager.init_auto_workspace(
                args.dir,
                project_id=args.project_id or "",
                name=args.name or "",
                waf_url=getattr(args, "waf_url", ""),
                target_url=getattr(args, "target_url", ""),
                waf_host_header=getattr(args, "waf_host_header", ""),
                edr_url=getattr(args, "edr_url", ""),
                edr_indexer_url=getattr(args, "edr_indexer_url", ""),
            )
            print(
                f"Auto-initialized workspace '{ws.name}' ({ws.project_id}) at {ws.root_dir} "
                f"with {len(ws.sources)} source(s) (sandbox={ws.verification.sandbox})"
            )
            return 0
        if not args.name or not args.project_id:
            print(
                "Error: --name and --project-id are required unless --auto is specified.",
                file=sys.stderr,
            )
            return 2
        ws = manager.init_workspace(args.dir, name=args.name, project_id=args.project_id)
        print(f"Initialized workspace '{ws.name}' ({ws.project_id}) at {ws.root_dir}")
        return 0
    ws = manager.load_workspace(args.workspace)
    try:
        store, should_close = _build_store(args.store, ws.root_dir)
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    try:
        if args.subcommand == "reset":
            clear_fn = getattr(store, "clear_project", None)
            deleted = int(clear_fn(ws.project_id)) if callable(clear_fn) else 0
            print(
                json.dumps(
                    {
                        "project_id": ws.project_id,
                        "store": args.store,
                        "deleted_nodes": deleted,
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
            return 0
        status = (
            manager.sync_sources(ws, store=store, persist=False)
            if args.store == "memory"
            else manager.get_status(ws, store=store)
        )
        print(json.dumps(_serialize_status(status), indent=2, ensure_ascii=False))
        return 0
    finally:
        close_fn = getattr(store, "close", None)
        if should_close and callable(close_fn):
            close_fn()


def handle_binding(manager: LocalWorkspaceManager, args: Any) -> int:
    """Execute ``wallfacer binding`` subcommands."""
    ws = manager.load_workspace(args.workspace)
    if args.subcommand == "add":
        binding = DeploymentBinding(
            binding_id=args.binding_id,
            service=args.service,
            repo_path=args.repo_path,
            network_scope=args.network_scope,
            deployment_kind=args.deployment_kind,
            ingress_ids=tuple(args.ingress_ids),
            proxy_host=args.proxy_host,
            container_ids=tuple(args.container_ids),
            host_ids=tuple(args.host_ids),
            image=args.image,
            cluster=args.cluster,
            namespace=args.namespace,
            iam_role_id=args.iam_role_id,
            notes=args.notes,
        )
        manager.register_binding(ws, binding)
        print(f"Registered deployment binding '{binding.binding_id}' (service={binding.service!r})")
        return 0
    if args.subcommand == "list":
        print(
            json.dumps(
                {
                    "project_id": ws.project_id,
                    "deployment_bindings": [
                        {
                            "binding_id": b.binding_id,
                            "service": b.service,
                            "repo_path": b.repo_path,
                            "network_scope": b.network_scope,
                            "deployment_kind": b.deployment_kind,
                            "ingress_ids": list(b.ingress_ids),
                            "proxy_host": b.proxy_host,
                            "container_ids": list(b.container_ids),
                            "host_ids": list(b.host_ids),
                            "image": b.image,
                            "cluster": b.cluster,
                            "namespace": b.namespace,
                            "iam_role_id": b.iam_role_id,
                            "notes": b.notes,
                        }
                        for b in ws.deployment_bindings
                    ],
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0
    return 2


__all__ = ["handle_binding", "handle_graph", "handle_serve", "handle_workspace"]
