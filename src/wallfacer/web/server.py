"""Localhost (127.0.0.1) Project Workspace workbench built on Python stdlib http.server."""

from __future__ import annotations

import concurrent.futures
import json
import os
import re
import select
import socket
import threading
import time
import urllib.parse
from collections.abc import Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from wallfacer.agentcore import LiteralSecretRedactor, LLMClient, RegexRedactor
from wallfacer.cli.sarif import chains_to_sarif
from wallfacer.closure import MinimalCostClosurePlanner
from wallfacer.collectors import default_connector_registry
from wallfacer.deduction import (
    CollaborationReport,
    WallbreakerDeductionEngine,
)
from wallfacer.graph import (
    DeterministicEntityAligner,
    GraphStore,
    Neo4jGraphStore,
    SecurityGraph,
    apply_manual_override,
)
from wallfacer.models import (
    AttackChain,
    CollaborationBudget,
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    DeploymentBinding,
    WorkspaceConfig,
)
from wallfacer.observability import configure_logging_from_env, get_logger, log_context
from wallfacer.sandbox import VerificationSandbox, build_workspace_sandbox
from wallfacer.service import (
    WorkspacePipelineService,
    analyze_workspace_gaps,
    build_decision_report,
    build_layer_context_matrix,
)
from wallfacer.web import WebServerConfig
from wallfacer.web.dashboard import DASHBOARD_HTML
from wallfacer.web.insights import (
    build_choke_points_payload,
    build_coverage_payload,
    build_exploration_lineage_payload,
    chain_from_persisted_dict,
    parse_query_bool,
    parse_query_top_n,
)
from wallfacer.workspace import (
    LocalWorkspaceManager,
    WorkspaceStatus,
    list_persisted_runs,
    load_env_local,
    load_persisted_run,
    load_persisted_run_sarif,
    runs_directory_signature,
)

_logger = get_logger(__name__)
_REDACTOR = RegexRedactor()

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_SAFE_PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")

# Hard cap on the number of concurrently open Server-Sent Events streams.
# Every open stream pins one OS thread of the ThreadingHTTPServer, so an
# unbounded number of streams can exhaust the process thread limit.
MAX_SSE_STREAMS = 8


class _SseStreamLimiter:
    """Thread-safe counter bounding the number of concurrently open SSE streams."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._active = 0

    def acquire(self, limit: int) -> bool:
        """Reserve a stream slot; return False when the cap is already reached."""
        with self._lock:
            if self._active >= limit:
                return False
            self._active += 1
            return True

    def release(self) -> None:
        """Release a stream slot; the active counter never drops below zero."""
        with self._lock:
            if self._active > 0:
                self._active -= 1

    @property
    def active(self) -> int:
        """Number of SSE streams currently open."""
        with self._lock:
            return self._active


SSE_STREAM_LIMITER = _SseStreamLimiter()


def _sse_client_disconnected(conn: socket.socket) -> bool:
    """Return True when the SSE peer closed the connection (EOF pending)."""
    try:
        readable, _, _ = select.select([conn], [], [], 0)
        if not readable:
            return False
        try:
            chunk = conn.recv(1, socket.MSG_PEEK | getattr(socket, "MSG_DONTWAIT", 0))
        except BlockingIOError:
            return False
        return chunk == b""
    except (OSError, ValueError):
        return True


class _PayloadTooLargeError(ValueError):
    """Raised when an HTTP request Content-Length exceeds the configured limit."""


class _UnsupportedMediaTypeError(ValueError):
    """Raised when a mutating HTTP request lacks ``application/json`` Content-Type."""


class _IPv6ThreadingHTTPServer(ThreadingHTTPServer):
    """IPv6-enabled ThreadingHTTPServer for ``::1`` loopback binding."""

    address_family = socket.AF_INET6


def _validate_project_id(project_id: str) -> str:
    if not _SAFE_PROJECT_ID_RE.match(project_id) or project_id in (".", ".."):
        raise ValueError(
            f"Invalid project_id {project_id!r}: must match ^[A-Za-z0-9._-]+$"
        )
    return project_id


def _confine_under_root(raw_path: str, base_root: Path) -> Path:
    """Confine ``raw_path`` lexically and after symlink resolution under ``base_root``."""
    if "\x00" in raw_path:
        raise ValueError("Path must not contain NUL bytes.")
    base_str = os.path.normpath(os.path.realpath(str(base_root)))
    joined = raw_path if os.path.isabs(raw_path) else os.path.join(base_str, raw_path)
    norm = os.path.normpath(joined)
    if norm != base_str and not norm.startswith(base_str + os.sep):
        raise ValueError(f"Path {raw_path!r} escapes permitted root {base_str!r}.")
    real = os.path.realpath(norm)
    if real != base_str and not real.startswith(base_str + os.sep):
        raise ValueError(f"Path {raw_path!r} escapes permitted root {base_str!r}.")
    return Path(real)


def _parse_int_field(body: dict[str, Any], key: str, default: int) -> int:
    if key not in body:
        return default
    raw = body[key]
    if raw is None or isinstance(raw, bool):
        raise ValueError(f"{key!r} must be an integer")
    try:
        return int(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{key!r} must be an integer") from exc


def _parse_host_header(raw_host: str) -> tuple[str | None, int | None]:
    """Parse an HTTP Host header into ``(lowercase_hostname, port)`` or ``(None, None)``."""
    stripped = raw_host.strip()
    if not stripped:
        return None, None
    try:
        parsed = urllib.parse.urlsplit(f"//{stripped}")
        port = parsed.port
    except ValueError:
        return None, None
    if (
        parsed.username is not None
        or parsed.password is not None
        or parsed.path
        or parsed.query
        or parsed.fragment
        or not parsed.hostname
    ):
        return None, None
    return parsed.hostname.lower(), port


def _is_allowed_origin(raw_url: str, allowed_hosts: frozenset[str], server_port: int) -> bool:
    """Return True if ``raw_url`` (Origin or Referer) matches an allowed host and server port."""
    stripped = raw_url.strip()
    if not stripped or stripped.lower() == "null":
        return False
    try:
        parsed = urllib.parse.urlsplit(stripped)
        port = parsed.port
    except ValueError:
        return False
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        return False
    if parsed.hostname.lower() not in allowed_hosts:
        return False
    effective_port = port if port is not None else (80 if scheme == "http" else 443)
    return effective_port == server_port

def _serialize_status(status: WorkspaceStatus) -> dict[str, Any]:
    return {
        "project_id": status.project_id,
        "workspace_name": status.workspace_name,
        "source_statuses": {k: v.value for k, v in status.source_statuses.items()},
        "node_count": status.node_count,
        "edge_count": status.edge_count,
        "unaligned_node_ids": list(status.unaligned_node_ids),
        "chain_counts_by_status": {k.value: v for k, v in status.chain_counts_by_status.items()},
    }


def _serialize_chain(chain: AttackChain) -> dict[str, Any]:
    return {
        "chain_id": chain.chain_id,
        "project_id": chain.project_id,
        "target_node_id": chain.target_node_id,
        "anchor_node_id": chain.anchor_node_id,
        "anchor_mode": chain.anchor_mode.value,
        "status": chain.status.value,
        "broken_stage": chain.broken_stage.value if chain.broken_stage else None,
        "reachability": chain.reachability.value,
        "exploitability": (
            chain.exploitability.value if chain.exploitability is not None else None
        ),
        "verification_level": chain.verification_level.value,
        "path_node_ids": list(chain.path_node_ids),
        "blast_radius_node_ids": list(chain.blast_radius_node_ids),
        "impact_level": chain.impact_level.value,
        "crown_jewel_ids": list(chain.crown_jewel_ids),
        "gates": [
            {
                "gate_id": g.gate_id,
                "priority": g.priority,
                "stage": g.stage.value,
                "layer": g.layer.value,
                "verdict": g.verdict.value,
                "applicability": g.applicability.value,
                "verification_level": g.verification_level.value,
                "epistemic_state": g.resolved_epistemic_state.value,
                "scope": g.scope,
                "freshness_degraded": g.freshness_degraded,
                "description": g.description,
                **({"node_id": g.node_id} if g.node_id else {}),
                **({"requires_all": list(g.requires_all)} if g.requires_all else {}),
                "evidences": [
                    {"source": e.source, "location": e.location, "summary": e.summary}
                    for e in g.evidences
                ],
            }
            for g in chain.ordered_gates()
        ],
        "remediations": [
            {
                "layer": r.layer.value,
                "title": r.title,
                "action_type": r.action_type,
                "estimated_cost": r.estimated_cost,
                "time_to_apply": r.time_to_apply,
                "target_stage": r.target_stage.value if r.target_stage else None,
                "patch_preview": r.patch_preview,
                "advisory": r.advisory,
                "closable": r.closable,
                "closure_note": r.closure_note,
            }
            for r in chain.remediations
        ],
        "closure_evidences": [
            {"source": e.source, "location": e.location, "summary": e.summary}
            for e in chain.closure_evidences
        ],
    }


def _require_str_tuple(payload: dict[str, Any], field_name: str) -> tuple[str, ...]:
    raw = payload.get(field_name)
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ValueError(f"'{field_name}' must be a JSON array of strings.")
    return tuple(str(v) for v in raw)


def _serialize_collab_payload(
    status: WorkspaceStatus,
    report: CollaborationReport,
) -> dict[str, Any]:
    return {
        "workspace": _serialize_status(status),
        "chains": [_serialize_chain(c) for c in report.chains],
        "tasks": [
            {
                "task_id": t.task_id,
                "chain_id": t.chain_id,
                "gate_id": t.gate_id,
                "stage": t.stage.value,
                "kind": t.kind.value,
                "round_index": t.round_index,
                "priority": t.priority,
                "status": t.status.value,
            }
            for t in report.tasks
        ],
        "observations": [
            {
                "task_id": o.task_id,
                "chain_id": o.chain_id,
                "gate_id": o.gate_id,
                "outcome": o.outcome.value,
                "round_index": o.round_index,
                "runtime_artifacts": dict(o.runtime_artifacts),
                "error_message": o.error_message,
                "evidences": [
                    {"source": e.source, "location": e.location, "summary": e.summary}
                    for e in o.evidences
                ],
            }
            for o in report.observations
        ],
        "closure_proofs": [
            {
                "chain_id": p.chain_id,
                "closed": p.closed,
                "remediation": p.remediation.action_type,
                "evidences": [
                    {"source": e.source, "location": e.location, "summary": e.summary}
                    for e in p.evidences
                ],
            }
            for p in report.closure_proofs
        ],
        "cancelled_task_ids": list(report.cancelled_task_ids),
        "rounds_by_gate": dict(report.rounds_by_gate),
        "budget_exhausted_reason": report.budget_exhausted_reason,
        "errors": list(report.errors),
    }


def _workbench_receipt_dir(ws: WorkspaceConfig) -> Path:
    """Return the directory that holds the HTTP receipts of the workbench.

    The workbench sandbox is cached per project, so its receipts live in a
    stable scope directory next to the per-run bundles.
    """
    return Path(ws.root_dir) / "runs" / "webbench" / "receipts"


class WorkbenchState:
    """Thread-safe in-process service state backing the localhost Web workbench."""

    def __init__(
        self,
        workspace_dirs: Sequence[str] = (),
        store: GraphStore | None = None,
        *,
        allowed_workspace_roots: Sequence[str] = (),
        max_concurrent_jobs: int = 4,
        max_stored_runs: int = 100,
    ) -> None:
        self._lock = threading.RLock()
        self._runs_lock = threading.RLock()
        self._project_locks: dict[str, threading.Lock] = {}
        self._runs: dict[str, dict[str, Any]] = {}
        self._run_seq = 0
        self._max_stored_runs = max(1, int(max_stored_runs))
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=max(1, int(max_concurrent_jobs)),
            thread_name_prefix="wallfacer-collab",
        )
        self._allowed_workspace_roots: list[Path] = [
            Path(root).resolve() for root in allowed_workspace_roots
        ]
        self.manager = LocalWorkspaceManager()
        self.store: GraphStore = store if store is not None else SecurityGraph()
        self.store_backend = "neo4j" if isinstance(self.store, Neo4jGraphStore) else "memory"
        self.aligner = DeterministicEntityAligner()
        self.engine = WallbreakerDeductionEngine()
        self.planner = MinimalCostClosurePlanner()
        self.service = WorkspacePipelineService(
            manager=self.manager,
            aligner=self.aligner,
            engine=self.engine,
            planner=self.planner,
        )
        self.workspaces: dict[str, WorkspaceConfig] = {}
        self.sandboxes: dict[str, VerificationSandbox] = {}

        for ws_dir in workspace_dirs:
            ws = self.register_workspace_dir(ws_dir)
            if not allowed_workspace_roots:
                self._allowed_workspace_roots.append(Path(ws.root_dir).resolve())

    def _ensure_allowed_workspace_root(self, root_dir: str | Path) -> Path:
        raw = str(root_dir)
        if "\x00" in raw:
            raise ValueError("Workspace root must not contain NUL bytes.")
        norm = os.path.normpath(raw if os.path.isabs(raw) else os.path.join(os.getcwd(), raw))
        for base in self._allowed_workspace_roots:
            base_str = os.path.normpath(str(base))
            if norm == base_str or norm.startswith(base_str + os.sep):
                real = os.path.realpath(norm)
                if real == base_str or real.startswith(base_str + os.sep):
                    return Path(real)
        raise ValueError(
            f"Workspace root {str(root_dir)!r} is outside permitted workspace roots."
        )

    def _try_init_sandbox(self, ws: WorkspaceConfig) -> None:
        if ws.project_id in self.sandboxes:
            return
        try:
            self.sandboxes[ws.project_id] = build_workspace_sandbox(
                self.store, ws, receipt_dir=_workbench_receipt_dir(ws)
            )
        except (ValueError, FileNotFoundError):
            # Defer configuration errors until a verification/closure action runs so an
            # unready live workspace can still be registered and inspected in the UI.
            return

    def _get_sandbox(self, ws: WorkspaceConfig) -> VerificationSandbox:
        existing = self.sandboxes.get(ws.project_id)
        if existing is not None:
            return existing
        sandbox = build_workspace_sandbox(
            self.store, ws, receipt_dir=_workbench_receipt_dir(ws)
        )
        self.sandboxes[ws.project_id] = sandbox
        return sandbox

    def register_workspace_dir(self, workspace_dir: str) -> WorkspaceConfig:
        """Load an existing workspace directory into the workbench."""
        with self._lock:
            ws = self.manager.load_workspace(workspace_dir)
            _validate_project_id(ws.project_id)
            self.workspaces[ws.project_id] = ws
            self._try_init_sandbox(ws)
            return ws

    def create_or_load_workspace(self, payload: dict[str, Any]) -> WorkspaceConfig:
        """Load or initialize a workspace from API payload."""
        root_dir = str(payload.get("root_dir") or "").strip()
        if not root_dir:
            raise ValueError("'root_dir' is required.")
        resolved_root = self._ensure_allowed_workspace_root(root_dir)
        manifest = resolved_root / "wallfacer.yaml"
        with self._lock:
            if manifest.is_file():
                ws = self.manager.load_workspace(str(resolved_root))
                _validate_project_id(ws.project_id)
            else:
                name = str(payload.get("name") or "").strip()
                project_id = _validate_project_id(str(payload.get("project_id") or "").strip())
                if not name or not project_id:
                    raise ValueError("'name' and 'project_id' are required to initialize a workspace.")
                ws = self.manager.init_workspace(str(resolved_root), name=name, project_id=project_id)
            self.workspaces[ws.project_id] = ws
            self._try_init_sandbox(ws)
            return ws

    def shutdown(self) -> None:
        """Close all managed sandboxes (e.g. TwinSandbox servers) and background executor."""
        with self._lock:
            sandboxes = list(self.sandboxes.values())
            self.sandboxes.clear()
        for sb in sandboxes:
            close_fn = getattr(sb, "close", None)
            if callable(close_fn):
                close_fn()
        self._executor.shutdown(wait=False)

    def _get_project_lock(self, project_id: str) -> threading.Lock:
        with self._lock:
            lock = self._project_locks.get(project_id)
            if lock is None:
                lock = threading.Lock()
                self._project_locks[project_id] = lock
            return lock

    def _build_redactor(self, project_id: str | None = None) -> LiteralSecretRedactor:
        secrets: list[str] = []
        with self._lock:
            targets = (
                [self.workspaces[project_id]]
                if project_id and project_id in self.workspaces
                else list(self.workspaces.values())
            )
            sandboxes = (
                [self.sandboxes[project_id]]
                if project_id and project_id in self.sandboxes
                else list(self.sandboxes.values())
            )
        for ws in targets:
            try:
                env_vals = load_env_local(ws.root_dir)
                secrets.extend(v for v in env_vals.values() if isinstance(v, str) and len(v) >= 8)
            except OSError:
                continue
        for sb in sandboxes:
            auth_provider = getattr(sb, "auth_provider", None)
            secret_fn = getattr(auth_provider, "secret_values", None)
            if callable(secret_fn):
                try:
                    secrets.extend(
                        str(v) for v in secret_fn() if isinstance(v, str) and len(v) >= 8
                    )
                except Exception as exc:
                    _logger.debug("Skipping sandbox auth secret collection: %s", type(exc).__name__)
                    continue
        return LiteralSecretRedactor(secrets, min_length=8)

    def redact_payload(
        self,
        payload: dict[str, Any],
        *,
        project_id: str | None = None,
    ) -> dict[str, Any]:
        """Redact dynamic workspace/sandbox secrets and generic secret patterns."""
        return self._build_redactor(project_id).redact_mapping(payload)

    def _require_ws(self, project_id: str) -> WorkspaceConfig:
        ws = self.workspaces.get(project_id)
        if ws is None:
            raise KeyError(f"Unknown workspace project_id: {project_id!r}")
        return ws

    def list_workspaces(self) -> list[dict[str, Any]]:
        """List registered project workspaces without exposing credentials."""
        with self._lock:
            return [
                {
                    "project_id": ws.project_id,
                    "name": ws.name,
                    "root_dir": ws.root_dir,
                    "source_count": len(ws.sources),
                    "sandbox": ws.verification.sandbox or "local_rule",
                }
                for ws in self.workspaces.values()
            ]

    def get_status(self, project_id: str) -> dict[str, Any]:
        """Return workspace status, persisted attack chains, and the decision-first report."""
        with self._lock:
            ws = self._require_ws(project_id)
            status = self.manager.get_status(ws, store=self.store)
            chains = self.store.list_chains(project_id=project_id)
            nodes = self.store.list_nodes(project_id=project_id)
        choke_points = self.get_choke_points(project_id).get("choke_points", [])
        decision_report = build_decision_report(
            chains,
            choke_points=choke_points,
            nodes=nodes,
        )
        return _REDACTOR.redact_mapping(
            {
                "workspace": _serialize_status(status),
                "decision_report": decision_report,
                "chains": [_serialize_chain(c) for c in chains],
            }
        )

    def add_source(self, project_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Register or update a data source inside the workspace manifest."""
        with self._lock:
            ws = self._require_ws(project_id)
            source_id = str(payload.get("source_id") or "").strip()
            layer_raw = str(payload.get("layer") or "").strip()
            provider = str(payload.get("provider") or "").strip()
            if not source_id or not layer_raw or not provider:
                raise ValueError("'source_id', 'layer', and 'provider' are required.")
            mode = ConnectorMode(payload.get("mode") or ConnectorMode.OFFLINE_SNAPSHOT.value)
            location = str(payload.get("location") or "").strip()
            raw_options = payload.get("options")
            if raw_options is None:
                options: dict[str, Any] = {}
            elif isinstance(raw_options, dict):
                options = dict(raw_options)
            else:
                raise ValueError("'options' must be a JSON object.")

            ws_root = Path(ws.root_dir).resolve()
            is_http_loc = location.startswith(("http://", "https://"))
            if location and (mode == ConnectorMode.OFFLINE_SNAPSHOT or not is_http_loc):
                _confine_under_root(location, ws_root)
            raw_repo_paths = options.get("repo_paths")
            if raw_repo_paths is not None:
                if isinstance(raw_repo_paths, str):
                    repo_items = [raw_repo_paths]
                elif isinstance(raw_repo_paths, list):
                    repo_items = [str(item) for item in raw_repo_paths]
                else:
                    raise ValueError("'options.repo_paths' must be a list of paths.")
                for rp in repo_items:
                    _confine_under_root(rp, ws_root)
            raw_ca_bundle = str(options.get("ca_bundle") or "").strip()
            if raw_ca_bundle:
                _confine_under_root(raw_ca_bundle, ws_root)

            src = DataSourceConfig(
                source_id=source_id,
                layer=ControlLayer(layer_raw),
                provider=provider,
                mode=mode,
                location=location,
                secret_env_keys=_require_str_tuple(payload, "secret_env_keys"),
                options=options,
            )
            self.manager.register_source(ws, src)
            return self.get_status(project_id)

    def get_connector_catalog(self, layer: str | None = None) -> dict[str, Any]:
        """Return registered multi-provider connector catalog metadata."""
        layer_enum = ControlLayer(layer) if layer else None
        specs = default_connector_registry().list_specs(layer=layer_enum)
        return {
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
        }

    def add_binding(self, project_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Register or update a declarative DeploymentBinding inside the workspace manifest."""
        with self._lock:
            ws = self._require_ws(project_id)
            binding_id = str(payload.get("binding_id") or "").strip()
            if not binding_id:
                raise ValueError("'binding_id' is required.")
            binding = DeploymentBinding(
                binding_id=binding_id,
                service=str(payload.get("service", "")),
                repo_path=str(payload.get("repo_path", "")),
                network_scope=str(payload.get("network_scope", "")),
                deployment_kind=str(payload.get("deployment_kind", "")),
                ingress_ids=_require_str_tuple(payload, "ingress_ids"),
                proxy_host=str(payload.get("proxy_host", "")),
                container_ids=_require_str_tuple(payload, "container_ids"),
                host_ids=_require_str_tuple(payload, "host_ids"),
                image=str(payload.get("image", "")),
                cluster=str(payload.get("cluster", "")),
                namespace=str(payload.get("namespace", "")),
                iam_role_id=str(payload.get("iam_role_id", "")),
                notes=str(payload.get("notes", "")),
            )
            self.manager.register_binding(ws, binding)
            status = self.manager.get_status(ws, store=self.store)
            return {
                "binding": {
                    "binding_id": binding.binding_id,
                    "service": binding.service,
                    "repo_path": binding.repo_path,
                    "network_scope": binding.network_scope,
                    "deployment_kind": binding.deployment_kind,
                    "ingress_ids": list(binding.ingress_ids),
                    "proxy_host": binding.proxy_host,
                    "container_ids": list(binding.container_ids),
                    "host_ids": list(binding.host_ids),
                    "image": binding.image,
                    "cluster": binding.cluster,
                    "namespace": binding.namespace,
                    "iam_role_id": binding.iam_role_id,
                    "notes": binding.notes,
                },
                "workspace": _serialize_status(status),
            }

    def check_sources(self, project_id: str) -> dict[str, Any]:
        """Validate source connectivity/readability non-destructively."""
        with self._lock:
            ws = self._require_ws(project_id)
            statuses = self.manager.check_sources(ws, persist=False)
            return {
                "project_id": project_id,
                "source_statuses": {k: v.value for k, v in statuses.items()},
            }

    def sync(self, project_id: str) -> dict[str, Any]:
        """Synchronize sources into the graph store and run deterministic entity alignment."""
        with self._lock:
            ws = self._require_ws(project_id)
            _, aligned = self.service.sync_and_align(ws, self.store, persist=False)
            payload = self.get_status(project_id)
            payload["aligned_edges_count"] = len(aligned)
            return payload

    def audit_code(
        self,
        project_id: str,
        target_files: Sequence[str] | None = None,
        llm_client: LLMClient | None = None,
    ) -> dict[str, Any]:
        """Execute deterministic and optional local-agent code audit on the project workspace."""
        with self._lock:
            ws = self._require_ws(project_id)
            report, _ = self.service.audit_code(
                ws,
                self.store,
                llm_client=llm_client,
                target_files=target_files,
                pre_align=True,
            )
            status = self.manager.get_status(ws, store=self.store)
            return {
                "workspace": _serialize_status(status),
                "audit": {
                    "project_id": report.project_id,
                    "audited_endpoints": list(report.audited_endpoints),
                    "audited_targets": list(report.audited_targets),
                    "target_counts": dict(report.target_counts),
                    "llm_skipped": report.llm_skipped,
                    "skip_reason": report.skip_reason,
                    "discovered_sink_ids": list(report.discovered_sink_ids),
                    "total_sink_count": report.total_sink_count,
                    "active_sink_count": report.active_sink_count,
                    "suppressed_sink_count": report.suppressed_sink_count,
                    "stale_sink_count": report.stale_sink_count,
                    "linked_call_edges": report.linked_call_edges,
                    "agent_runs_count": len(report.agent_runs),
                    "batch_errors": dict(report.batch_errors),
                },
            }

    def align_config(
        self,
        project_id: str,
        target_files: Sequence[str] | None = None,
        llm_client: LLMClient | None = None,
    ) -> dict[str, Any]:
        """Run deterministic and optional multi-turn ConfigReconAgent alignment on the workspace."""
        with self._lock:
            ws = self._require_ws(project_id)
            report, _ = self.service.recon_config(
                ws,
                self.store,
                llm_client=llm_client,
                target_files=target_files,
                run_deterministic=True,
                fast_align=False,
            )
            status = self.manager.get_status(ws, store=self.store)
            return {
                "workspace": _serialize_status(status),
                "aligned_edges_count": len(report.created_edges),
                "recon": {
                    "project_id": report.project_id,
                    "inspected_targets": list(report.inspected_targets),
                    "unaligned_before": list(report.unaligned_before),
                    "unaligned_after": list(report.unaligned_after),
                    "created_edges_count": len(report.created_edges),
                    "discovered_node_ids": list(report.discovered_node_ids),
                    "enriched_node_ids": list(report.enriched_node_ids),
                    "agent_runs_count": len(report.agent_runs),
                    "batch_errors": dict(report.batch_errors),
                },
            }

    def deduce(self, project_id: str, target_node_id: str | None = None) -> dict[str, Any]:
        """Execute P1->P2->P3 reverse deduction on the project graph."""
        with self._lock:
            ws = self._require_ws(project_id)
            chains = self.service.deduce(ws, self.store, target_node_id=target_node_id)
            status = self.manager.get_status(ws, store=self.store)
            nodes = self.store.list_nodes(project_id=project_id)
        choke_points = self.get_choke_points(project_id).get("choke_points", [])
        return _REDACTOR.redact_mapping(
            {
                "workspace": _serialize_status(status),
                "decision_report": build_decision_report(
                    chains, choke_points=choke_points, nodes=nodes
                ),
                "chains": [_serialize_chain(c) for c in chains],
            }
        )

    def collaborate(
        self,
        project_id: str,
        target_node_id: str | None = None,
        llm_client: LLMClient | None = None,
        budget: CollaborationBudget | None = None,
        auto_close: bool = False,
    ) -> dict[str, Any]:
        """Execute async dual-agent blackboard collaboration without blocking other API reads."""
        with self._lock:
            ws = self._require_ws(project_id)
            sandbox = self._get_sandbox(ws)

        with self._get_project_lock(project_id):
            report = self.service.collaborate(
                ws,
                self.store,
                sandbox=sandbox,
                target_node_id=target_node_id,
                llm_client=llm_client,
                budget=budget,
                auto_close=auto_close,
            )
        with self._lock:
            ws_latest = self._require_ws(project_id)
            status = self.manager.get_status(ws_latest, store=self.store)
        return self.redact_payload(_serialize_collab_payload(status, report), project_id=project_id)

    def start_collaborate_job(
        self,
        project_id: str,
        target_node_id: str | None = None,
        llm_client: LLMClient | None = None,
        budget: CollaborationBudget | None = None,
        auto_close: bool = False,
    ) -> dict[str, Any]:
        """Submit an asynchronous background collaboration job and return a pollable run handle."""
        with self._lock:
            ws = self._require_ws(project_id)
            sandbox = self._get_sandbox(ws)

        with self._runs_lock:
            self._run_seq += 1
            run_id = f"run-{self._run_seq:04d}"
            job: dict[str, Any] = {
                "run_id": run_id,
                "project_id": project_id,
                "status": "running",
                "target_node_id": target_node_id,
                "auto_close": auto_close,
                "progress": {},
                "result": None,
                "error": None,
            }
            self._runs[run_id] = job
            self._evict_old_runs_locked()

        def _on_progress(progress: dict[str, Any]) -> None:
            safe_progress = self.redact_payload(dict(progress), project_id=project_id)
            with self._runs_lock:
                if run_id in self._runs:
                    self._runs[run_id]["progress"] = safe_progress

        def _worker() -> None:
            with log_context(run_id=run_id, project_id=project_id):
                try:
                    with self._get_project_lock(project_id):
                        report = self.service.collaborate(
                            ws,
                            self.store,
                            sandbox=sandbox,
                            target_node_id=target_node_id,
                            llm_client=llm_client,
                            budget=budget,
                            auto_close=auto_close,
                            on_progress=_on_progress,
                        )
                    with self._lock:
                        ws_latest = self._require_ws(project_id)
                        status = self.manager.get_status(ws_latest, store=self.store)
                    payload = self.redact_payload(
                        _serialize_collab_payload(status, report),
                        project_id=project_id,
                    )
                    with self._runs_lock:
                        if run_id in self._runs:
                            self._runs[run_id]["status"] = "completed"
                            self._runs[run_id]["result"] = payload
                except Exception as exc:  # pragma: no cover - defensive job failure path
                    safe_err = self._build_redactor(project_id).redact_text(str(exc))
                    with self._runs_lock:
                        if run_id in self._runs:
                            self._runs[run_id]["status"] = "failed"
                            self._runs[run_id]["error"] = safe_err

        self._executor.submit(_worker)
        return self.get_run(project_id, run_id)

    def _evict_old_runs_locked(self) -> None:
        while len(self._runs) > self._max_stored_runs:
            evict_id = next(
                (rid for rid, item in self._runs.items() if item.get("status") != "running"),
                None,
            )
            if evict_id is None:
                evict_id = next(iter(self._runs))
            self._runs.pop(evict_id, None)

    @staticmethod
    def _snapshot_run(job: dict[str, Any]) -> dict[str, Any]:
        return {
            "run_id": job["run_id"],
            "project_id": job["project_id"],
            "status": job["status"],
            "target_node_id": job["target_node_id"],
            "auto_close": job["auto_close"],
            "progress": dict(job["progress"]),
            "result": job["result"],
            "error": job["error"],
        }

    def get_run(self, project_id: str, run_id: str) -> dict[str, Any]:
        """Return live or historical persisted snapshot for run ``run_id``."""
        with self._lock:
            ws = self._require_ws(project_id)
        with self._runs_lock:
            job = self._runs.get(run_id)
            if job is not None and job.get("project_id") == project_id:
                return self._snapshot_run(job)
        record = load_persisted_run(ws.root_dir, run_id)
        result = record.get("result")
        if isinstance(result, dict) and result.get("decision_report") is None:
            raw_chains = result.get("chains") or ()
            parsed_chains = [
                chain_from_persisted_dict(c, project_id)
                for c in raw_chains
                if isinstance(c, dict)
            ]
            with self._lock:
                store_nodes = self.store.list_nodes(project_id=project_id)
                live_chains = self.store.list_chains(project_id=project_id)
            choke_payload = build_choke_points_payload(
                ws,
                self.store,
                store_nodes,
                live_chains,
                run_id=run_id,
                get_run_fn=lambda _pid, _rid: record,
            )
            result["decision_report"] = build_decision_report(
                parsed_chains,
                choke_points=choke_payload.get("choke_points", []),
            )
        return record

    def list_runs(self, project_id: str) -> list[dict[str, Any]]:
        """List merged live in-memory runs and persisted historical runs (newest first)."""
        with self._lock:
            ws = self._require_ws(project_id)
        with self._runs_lock:
            in_memory = [
                self._snapshot_run(job)
                for job in self._runs.values()
                if job.get("project_id") == project_id
            ]
        persisted = list_persisted_runs(ws.root_dir)
        by_id: dict[str, dict[str, Any]] = {}
        for item in persisted:
            by_id[str(item["run_id"])] = item
        for item in in_memory:
            rid = str(item["run_id"])
            if rid not in by_id or item.get("status") == "running":
                enriched = dict(item)
                enriched.setdefault("command", "collaborate")
                enriched.setdefault("source", "web")
                enriched.setdefault("progress_pct", 100 if item.get("status") == "completed" else 50)
                enriched.setdefault("stages", [])
                enriched.setdefault("has_sarif", False)
                by_id[rid] = enriched
        merged = list(by_id.values())
        merged.sort(
            key=lambda r: (str(r.get("started_at") or ""), str(r.get("run_id") or "")),
            reverse=True,
        )
        return merged

    def get_run_sarif(self, project_id: str, run_id: str) -> dict[str, Any]:
        """Return SARIF 2.1.0 report for historical run ``run_id``."""
        with self._lock:
            ws = self._require_ws(project_id)
        return load_persisted_run_sarif(ws.root_dir, run_id)

    def get_runs_signature(self, project_id: str) -> str:
        """Compute lightweight change signature across live memory and persisted runs."""
        with self._lock:
            ws = self._require_ws(project_id)
        with self._runs_lock:
            mem_parts = [
                f"{rid}:{job.get('status')}:{json.dumps(job.get('progress') or {}, sort_keys=True, default=str)}"
                for rid, job in sorted(self._runs.items())
                if job.get("project_id") == project_id
            ]
        disk_sig = runs_directory_signature(ws.root_dir)
        return f"{'|'.join(mem_parts)}##{disk_sig}"

    def verify(self, project_id: str, chain_id: str | None = None) -> dict[str, Any]:
        """Verify candidate attack chains inside the configured workspace sandbox."""
        with self._lock:
            ws = self._require_ws(project_id)
            sandbox = self._get_sandbox(ws)
            chains = self.store.list_chains(project_id=project_id)
            _, replay_results = self.service.verify_chains(
                ws,
                self.store,
                chains,
                chain_id=chain_id,
                sandbox=sandbox,
                skip_mitigated=True,
                skip_sandbox_confirmed=False,
                raise_if_missing=True,
            )

            status = self.manager.get_status(ws, store=self.store)
            return {
                "workspace": _serialize_status(status),
                "verified": replay_results,
                "chains": [_serialize_chain(c) for c in self.store.list_chains(project_id=project_id)],
            }

    def close(self, project_id: str, chain_id: str | None = None) -> dict[str, Any]:
        """Plan minimal-cost remediations and run sandbox proof-of-closure."""
        with self._lock:
            ws = self._require_ws(project_id)
            sandbox = self._get_sandbox(ws)
            chains = self.store.list_chains(project_id=project_id)
            _, proof_objs = self.service.close_chains(
                ws,
                self.store,
                chains,
                chain_id=chain_id,
                apply_sandbox=True,
                sandbox=sandbox,
                only_exploitable=False,
                raise_if_missing=True,
            )
            proofs = [
                {
                    "chain_id": proof.chain_id,
                    "closed": proof.closed,
                    "remediation": proof.remediation.action_type,
                    "evidences": [
                        {"source": e.source, "location": e.location, "summary": e.summary}
                        for e in proof.evidences
                    ],
                }
                for proof in proof_objs
            ]

            status = self.manager.get_status(ws, store=self.store)
            return {
                "workspace": _serialize_status(status),
                "proofs": proofs,
                "chains": [_serialize_chain(c) for c in self.store.list_chains(project_id=project_id)],
            }

    def override_edge(self, project_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Persist an authoritative manual edge override and return updated workspace status."""
        with self._lock:
            ws = self._require_ws(project_id)
            source_id = str(payload.get("source_id") or "").strip()
            target_id = str(payload.get("target_id") or "").strip()
            relation = str(payload.get("relation") or "").strip()
            if not source_id or not target_id or not relation:
                raise ValueError("'source_id', 'target_id', and 'relation' are required.")
            edge = apply_manual_override(
                self.store,
                source_id=source_id,
                target_id=target_id,
                relation=relation,
                reason=str(payload.get("reason") or "Manual override via Web workbench"),
                project_id=project_id,
            )
            status = self.manager.get_status(ws, store=self.store)
            rel_val = edge.relation.value if hasattr(edge.relation, "value") else str(edge.relation)
            return {
                "edge": {
                    "source_id": edge.source_id,
                    "target_id": edge.target_id,
                    "relation": rel_val,
                    "origin": edge.origin.value,
                    "confidence": edge.confidence,
                },
                "workspace": _serialize_status(status),
            }

    def get_sarif(self, project_id: str) -> dict[str, Any]:
        """Serialize current attack chains for ``project_id`` into SARIF 2.1.0."""
        with self._lock:
            ws = self._require_ws(project_id)
            status = self.manager.get_status(ws, store=self.store)
            chains = self.store.list_chains(project_id=project_id)
            return _REDACTOR.redact_mapping(chains_to_sarif(status, chains))

    def get_coverage(self, project_id: str, *, run_id: str | None = None) -> dict[str, Any]:
        """Return read-only asset coverage summary for ``project_id`` (optionally scoped to ``run_id``)."""
        with self._lock:
            ws = self._require_ws(project_id)
            status = self.manager.get_status(ws, store=self.store)
            store_nodes = self.store.list_nodes(project_id=project_id)

        payload = build_coverage_payload(
            ws,
            store_nodes,
            len(status.unaligned_node_ids),
            run_id=run_id,
            get_run_fn=self.get_run,
        )
        return _REDACTOR.redact_mapping(payload)

    def get_exploration_lineage(
        self,
        project_id: str,
        *,
        run_id: str | None = None,
    ) -> dict[str, Any]:
        """Return exploration lineage graph and sanitized Mermaid diagram for a run."""
        with self._lock:
            ws = self._require_ws(project_id)
            store_node_count = len(self.store.list_nodes(project_id=project_id))

        payload = build_exploration_lineage_payload(
            ws,
            store_node_count,
            run_id=run_id,
            get_run_fn=self.get_run,
        )
        return _REDACTOR.redact_mapping(payload)

    def get_context_matrix(self, project_id: str) -> dict[str, Any]:
        """Return the N2-4 layer-first context matrix (coverage, sources, posture, gaps)."""
        with self._lock:
            ws = self._require_ws(project_id)
            nodes = self.store.list_nodes(project_id=project_id)
            chains = self.store.list_chains(project_id=project_id)
        try:
            gaps_report = analyze_workspace_gaps(
                self.manager, self.store, ws, chains=chains
            )
            gaps = gaps_report.get("gaps", [])
        except Exception:  # pragma: no cover - defensive: gaps must not break the view
            gaps = []
        return _REDACTOR.redact_mapping(
            build_layer_context_matrix(ws, self.store, nodes=nodes, chains=chains, gaps=gaps)
        )

    def get_choke_points(
        self,
        project_id: str,
        *,
        run_id: str | None = None,
        top_n: int = 5,
        include_mitigated: bool = False,
    ) -> dict[str, Any]:
        """Return ranked cross-chain Choke-Point convergence recommendations."""
        with self._lock:
            ws = self._require_ws(project_id)
            store_nodes = self.store.list_nodes(project_id=project_id)
            live_chains = self.store.list_chains(project_id=project_id)

        payload = build_choke_points_payload(
            ws,
            self.store,
            store_nodes,
            live_chains,
            run_id=run_id,
            top_n=top_n,
            include_mitigated=include_mitigated,
            get_run_fn=self.get_run,
        )
        return _REDACTOR.redact_mapping(payload)


def create_workbench_server(
    workspace_dirs: Sequence[str] = (),
    config: WebServerConfig | None = None,
    allow_non_loopback: bool = False,
    store: GraphStore | None = None,
) -> ThreadingHTTPServer:
    """Create a localhost-bound ``ThreadingHTTPServer`` serving the workspace workbench."""
    configure_logging_from_env()
    cfg = config if config is not None else WebServerConfig()
    if not allow_non_loopback and cfg.host not in _LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing to bind Web workbench to non-loopback host {cfg.host!r}; "
            "use 127.0.0.1 or pass allow_non_loopback=True explicitly."
        )

    state = WorkbenchState(
        workspace_dirs=workspace_dirs,
        store=store,
        allowed_workspace_roots=cfg.allowed_workspace_roots,
        max_concurrent_jobs=cfg.max_concurrent_jobs,
        max_stored_runs=cfg.max_stored_runs,
    )
    allowed_hosts = (
        _LOOPBACK_HOSTS
        if not allow_non_loopback
        else (_LOOPBACK_HOSTS | {cfg.host.strip("[]").lower()})
    )
    max_body_bytes = max(1024, int(cfg.max_body_bytes))
    # The SSE cap may be overridden by the server config when it exposes the
    # optional attribute; otherwise the module-level default applies.
    max_sse_streams = MAX_SSE_STREAMS
    raw_sse_limit = getattr(cfg, "max_sse_streams", None)
    if (
        isinstance(raw_sse_limit, int)
        and not isinstance(raw_sse_limit, bool)
        and raw_sse_limit > 0
    ):
        max_sse_streams = raw_sse_limit

    class _Handler(BaseHTTPRequestHandler):
        def setup(self) -> None:
            super().setup()
            try:
                self.request.settimeout(30.0)
            except OSError:
                pass

        def log_message(self, format: str, *args: Any) -> None:
            return None

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            redacted = state.redact_payload(payload)
            body = json.dumps(redacted, indent=2, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self, code: int, html: str) -> None:
            body = html.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                "object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
            )
            self.end_headers()
            self.wfile.write(body)

        def _validate_request_headers(self, *, is_mutating: bool) -> bool:
            addr = self.server.server_address
            server_port = int(addr[1]) if isinstance(addr, tuple) and len(addr) >= 2 else cfg.port
            host_headers = self.headers.get_all("Host") or []
            if len(host_headers) != 1:
                _logger.warning(
                    "Rejected request with missing or duplicate Host header",
                    extra={"event": "web.reject_host", "fields": {"path": self.path}},
                )
                self._send_json(403, {"error": "Forbidden: invalid Host header."})
                return False
            raw_host = host_headers[0] or ""
            hostname, host_port = _parse_host_header(raw_host)
            host_valid = hostname is not None and hostname in allowed_hosts
            if host_valid and host_port is not None and host_port != server_port:
                host_valid = False
            if not host_valid:
                _logger.warning(
                    "Rejected request with disallowed Host header",
                    extra={"event": "web.reject_host", "fields": {"path": self.path}},
                )
                self._send_json(403, {"error": "Forbidden: invalid Host header."})
                return False

            origin = self.headers.get("Origin")
            if origin is not None:
                if origin.strip().lower() == "null" or not _is_allowed_origin(
                    origin, allowed_hosts, server_port
                ):
                    _logger.warning(
                        "Rejected cross-origin request",
                        extra={"event": "web.reject_origin", "fields": {"path": self.path}},
                    )
                    self._send_json(403, {"error": "Forbidden: cross-origin request rejected."})
                    return False

            if is_mutating and origin is None:
                sec_fetch_site = self.headers.get("Sec-Fetch-Site")
                if sec_fetch_site is not None and sec_fetch_site.strip().lower() not in (
                    "same-origin",
                    "none",
                ):
                    _logger.warning(
                        "Rejected cross-site mutating request",
                        extra={"event": "web.reject_sec_fetch_site", "fields": {"path": self.path}},
                    )
                    self._send_json(403, {"error": "Forbidden: cross-site request rejected."})
                    return False
                referer = self.headers.get("Referer")
                if referer is not None and not _is_allowed_origin(
                    referer, allowed_hosts, server_port
                ):
                    _logger.warning(
                        "Rejected cross-origin Referer on mutating request",
                        extra={"event": "web.reject_referer", "fields": {"path": self.path}},
                    )
                    self._send_json(403, {"error": "Forbidden: cross-origin Referer rejected."})
                    return False

            return True

        def _read_json_body(self) -> dict[str, Any]:
            raw_ctype = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            if raw_ctype != "application/json":
                raise _UnsupportedMediaTypeError(
                    "Unsupported Media Type: expected Content-Type: application/json."
                )
            raw_len = self.headers.get("Content-Length")
            try:
                length = int(raw_len) if raw_len is not None else 0
            except ValueError as exc:
                raise ValueError("Invalid Content-Length header.") from exc
            if length < 0:
                raise ValueError("Negative Content-Length header is invalid.")
            if length > max_body_bytes:
                raise _PayloadTooLargeError(
                    f"Request body too large ({length} bytes > max {max_body_bytes} bytes)."
                )
            if length == 0:
                return {}
            raw = self.rfile.read(length).decode("utf-8")
            if not raw.strip():
                return {}
            parsed = json.loads(raw)
            if not isinstance(parsed, dict):
                raise ValueError("Request JSON body must be an object.")
            return parsed

        def do_GET(self) -> None:
            if not self._validate_request_headers(is_mutating=False):
                return
            parsed_url = urllib.parse.urlparse(self.path)
            path = parsed_url.path
            if path == "/":
                self._send_html(200, DASHBOARD_HTML)
                return
            if path == "/api/connectors/catalog":
                query = urllib.parse.parse_qs(parsed_url.query)
                layer_vals = query.get("layer")
                try:
                    self._send_json(
                        200,
                        state.get_connector_catalog(layer=layer_vals[0] if layer_vals else None),
                    )
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                return
            if path == "/api/workspaces":
                self._send_json(
                    200,
                    {
                        "workspaces": state.list_workspaces(),
                        "store_backend": state.store_backend,
                        "read_only": cfg.read_only,
                    },
                )
                return
            parts = [urllib.parse.unquote(p) for p in path.split("/") if p]
            if len(parts) == 4 and parts[0] == "api" and parts[1] == "workspaces" and parts[3] == "status":
                try:
                    self._send_json(200, state.get_status(parts[2]))
                except KeyError as exc:
                    self._send_json(404, {"error": str(exc)})
                return
            if len(parts) == 4 and parts[0] == "api" and parts[1] == "workspaces" and parts[3] == "sarif":
                try:
                    self._send_json(200, state.get_sarif(parts[2]))
                except KeyError as exc:
                    self._send_json(404, {"error": str(exc)})
                return
            if len(parts) == 4 and parts[0] == "api" and parts[1] == "workspaces" and parts[3] == "runs":
                try:
                    self._send_json(200, {"runs": state.list_runs(parts[2])})
                except KeyError as exc:
                    self._send_json(404, {"error": str(exc)})
                return
            if len(parts) == 4 and parts[0] == "api" and parts[1] == "workspaces" and parts[3] == "events":
                self._stream_workspace_events(parts[2], parsed_url.query)
                return
            if len(parts) == 4 and parts[0] == "api" and parts[1] == "workspaces" and parts[3] == "coverage":
                query = urllib.parse.parse_qs(parsed_url.query)
                run_vals = query.get("run_id")
                try:
                    self._send_json(
                        200,
                        state.get_coverage(parts[2], run_id=run_vals[0] if run_vals else None),
                    )
                except KeyError as exc:
                    self._send_json(404, {"error": str(exc)})
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                return
            if len(parts) == 4 and parts[0] == "api" and parts[1] == "workspaces" and parts[3] == "lineage":
                query = urllib.parse.parse_qs(parsed_url.query)
                run_vals = query.get("run_id")
                try:
                    self._send_json(
                        200,
                        state.get_exploration_lineage(
                            parts[2], run_id=run_vals[0] if run_vals else None
                        ),
                    )
                except KeyError as exc:
                    self._send_json(404, {"error": str(exc)})
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                return
            if (
                len(parts) == 4
                and parts[0] == "api"
                and parts[1] == "workspaces"
                and parts[3] == "context-matrix"
            ):
                try:
                    self._send_json(200, state.get_context_matrix(parts[2]))
                except KeyError as exc:
                    self._send_json(404, {"error": str(exc)})
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                return
            if (
                len(parts) == 4
                and parts[0] == "api"
                and parts[1] == "workspaces"
                and parts[3] == "choke-points"
            ):
                query = urllib.parse.parse_qs(parsed_url.query)
                run_vals = query.get("run_id")
                try:
                    top_n = parse_query_top_n(query, default=5)
                    include_mitigated = parse_query_bool(query, "include_mitigated", default=False)
                    self._send_json(
                        200,
                        state.get_choke_points(
                            parts[2],
                            run_id=run_vals[0] if run_vals else None,
                            top_n=top_n,
                            include_mitigated=include_mitigated,
                        ),
                    )
                except KeyError as exc:
                    self._send_json(404, {"error": str(exc)})
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                return
            if (
                len(parts) == 5
                and parts[0] == "api"
                and parts[1] == "workspaces"
                and parts[3] == "runs"
            ):
                try:
                    self._send_json(200, state.get_run(parts[2], parts[4]))
                except KeyError as exc:
                    self._send_json(404, {"error": str(exc)})
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                return
            if (
                len(parts) == 6
                and parts[0] == "api"
                and parts[1] == "workspaces"
                and parts[3] == "runs"
                and parts[5] == "sarif"
            ):
                try:
                    self._send_json(200, state.get_run_sarif(parts[2], parts[4]))
                except KeyError as exc:
                    self._send_json(404, {"error": str(exc)})
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                return
            if (
                len(parts) == 6
                and parts[0] == "api"
                and parts[1] == "workspaces"
                and parts[3] == "runs"
                and parts[5] == "lineage"
            ):
                try:
                    self._send_json(
                        200,
                        state.get_exploration_lineage(parts[2], run_id=parts[4]),
                    )
                except KeyError as exc:
                    self._send_json(404, {"error": str(exc)})
                except ValueError as exc:
                    self._send_json(400, {"error": str(exc)})
                return
            self._send_json(404, {"error": f"Unknown route: {path}"})

        def _stream_workspace_events(self, project_id: str, raw_query: str) -> None:
            # Bound the number of concurrently open streams: each one pins a thread.
            if not SSE_STREAM_LIMITER.acquire(max_sse_streams):
                _logger.warning(
                    "Rejected SSE stream: concurrency cap reached",
                    extra={
                        "event": "web.sse_cap_reached",
                        "fields": {"path": self.path, "limit": max_sse_streams},
                    },
                )
                self._send_json(
                    503,
                    {
                        "error": (
                            "Too many concurrent event streams are open "
                            f"(limit {max_sse_streams}). "
                            "Close an existing workspace event stream and retry."
                        )
                    },
                )
                return
            try:
                self._stream_workspace_events_stream(project_id, raw_query)
            finally:
                SSE_STREAM_LIMITER.release()

        def _stream_workspace_events_stream(self, project_id: str, raw_query: str) -> None:
            try:
                sig = state.get_runs_signature(project_id)
                initial_runs = state.list_runs(project_id)
            except KeyError as exc:
                self._send_json(404, {"error": str(exc)})
                return

            query = urllib.parse.parse_qs(raw_query)
            once = query.get("once", [""])[0].lower() in ("1", "true", "yes")
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close" if once else "keep-alive")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            if once:
                self.close_connection = True

            def _emit_snapshot(runs_payload: list[dict[str, Any]]) -> None:
                safe_payload = state.redact_payload({"runs": runs_payload}, project_id=project_id)
                body = json.dumps(safe_payload, ensure_ascii=False)
                chunk = f"event: snapshot\ndata: {body}\n\n".encode()
                self.wfile.write(chunk)
                self.wfile.flush()

            try:
                _emit_snapshot(initial_runs)
                if once:
                    return
                last_sig = sig
                last_ping = time.monotonic()
                while True:
                    time.sleep(0.8)
                    if _sse_client_disconnected(self.connection):
                        return
                    new_sig = state.get_runs_signature(project_id)
                    if new_sig != last_sig:
                        last_sig = new_sig
                        _emit_snapshot(state.list_runs(project_id))
                        last_ping = time.monotonic()
                    elif time.monotonic() - last_ping >= 15.0:
                        self.wfile.write(b": keepalive\n\n")
                        self.wfile.flush()
                        last_ping = time.monotonic()
            except (BrokenPipeError, ConnectionResetError, OSError, KeyError):
                return

        def do_POST(self) -> None:
            if not self._validate_request_headers(is_mutating=True):
                return
            if cfg.read_only:
                self._send_json(
                    405,
                    {"error": "Web dashboard is running in read-only mode. Run commands via CLI."},
                )
                return
            parsed_url = urllib.parse.urlparse(self.path)
            path = parsed_url.path
            try:
                body = self._read_json_body()
                if path == "/api/workspaces":
                    ws = state.create_or_load_workspace(body)
                    self._send_json(
                        201,
                        {"project_id": ws.project_id, "name": ws.name, "root_dir": ws.root_dir},
                    )
                    return

                parts = [urllib.parse.unquote(p) for p in path.split("/") if p]
                if len(parts) >= 4 and parts[0] == "api" and parts[1] == "workspaces":
                    project_id = _validate_project_id(parts[2])
                    action = "/".join(parts[3:])
                    if action == "sources":
                        self._send_json(200, state.add_source(project_id, body))
                        return
                    if action == "bindings":
                        self._send_json(200, state.add_binding(project_id, body))
                        return
                    if action == "sources/check":
                        self._send_json(200, state.check_sources(project_id))
                        return
                    if action == "sync":
                        self._send_json(200, state.sync(project_id))
                        return
                    if action == "align":
                        raw_targets = body.get("target_files")
                        if raw_targets is not None and not isinstance(raw_targets, list):
                            raise ValueError("'target_files' must be an array of file paths.")
                        targets = [str(item) for item in raw_targets] if raw_targets else None
                        self._send_json(200, state.align_config(project_id, target_files=targets))
                        return
                    if action == "audit":
                        raw_targets = body.get("target_files")
                        if raw_targets is not None and not isinstance(raw_targets, list):
                            raise ValueError("'target_files' must be an array of file paths.")
                        targets = [str(item) for item in raw_targets] if raw_targets else None
                        self._send_json(200, state.audit_code(project_id, target_files=targets))
                        return
                    if action == "deduce":
                        self._send_json(200, state.deduce(project_id, body.get("target_node_id")))
                        return
                    if action == "collaborate":
                        budget_obj: CollaborationBudget | None = None
                        if any(
                            k in body
                            for k in (
                                "max_rounds_per_gate",
                                "max_total_tasks",
                                "max_concurrent_verifications",
                            )
                        ):
                            budget_obj = CollaborationBudget(
                                max_rounds_per_gate=_parse_int_field(body, "max_rounds_per_gate", 3),
                                max_total_tasks=_parse_int_field(body, "max_total_tasks", 24),
                                max_concurrent_verifications=_parse_int_field(
                                    body, "max_concurrent_verifications", 4
                                ),
                            )
                        query = urllib.parse.parse_qs(parsed_url.query)
                        async_query = query.get("async", [""])[0].lower() in ("1", "true", "yes")
                        run_async = bool(body.get("async", False)) or async_query
                        auto_close = bool(body.get("auto_close", False))
                        if run_async:
                            job = state.start_collaborate_job(
                                project_id,
                                target_node_id=body.get("target_node_id"),
                                budget=budget_obj,
                                auto_close=auto_close,
                            )
                            encoded_pid = urllib.parse.quote(project_id, safe="")
                            encoded_rid = urllib.parse.quote(str(job["run_id"]), safe="")
                            job["poll_url"] = f"/api/workspaces/{encoded_pid}/runs/{encoded_rid}"
                            self._send_json(202, job)
                            return
                        self._send_json(
                            200,
                            state.collaborate(
                                project_id,
                                target_node_id=body.get("target_node_id"),
                                budget=budget_obj,
                                auto_close=auto_close,
                            ),
                        )
                        return
                    if action == "verify":
                        self._send_json(200, state.verify(project_id, body.get("chain_id")))
                        return
                    if action == "close":
                        self._send_json(200, state.close(project_id, body.get("chain_id")))
                        return
                    if action == "edges/override":
                        self._send_json(200, state.override_edge(project_id, body))
                        return

                self._send_json(404, {"error": f"Unknown route: {path}"})
            except _PayloadTooLargeError as exc:
                self._send_json(413, {"error": str(exc)})
            except _UnsupportedMediaTypeError as exc:
                self._send_json(415, {"error": str(exc)})
            except KeyError as exc:
                _logger.warning(
                    "Workbench resource not found",
                    extra={"event": "web.api_not_found", "fields": {"path": path, "error": _REDACTOR.redact_text(str(exc))}},
                )
                self._send_json(404, {"error": str(exc)})
            except (ValueError, FileNotFoundError, json.JSONDecodeError) as exc:
                _logger.warning(
                    "Workbench API request error",
                    extra={"event": "web.api_error", "fields": {"path": path, "error": _REDACTOR.redact_text(str(exc))}},
                )
                self._send_json(400, {"error": str(exc)})

    bind_host = cfg.host.strip("[]")
    base_cls: type[ThreadingHTTPServer] = (
        _IPv6ThreadingHTTPServer if ":" in bind_host else ThreadingHTTPServer
    )

    class _ManagedWorkbenchServer(base_cls):  # type: ignore[valid-type,misc]
        def server_close(self) -> None:
            try:
                state.shutdown()
            finally:
                super().server_close()

    server = _ManagedWorkbenchServer((bind_host, cfg.port), _Handler)
    _logger.info(
        "Workbench server bound",
        extra={
            "event": "web.server_bound",
            "fields": {
                "host": cfg.host,
                "port": server.server_address[1],
                "workspaces": len(workspace_dirs),
                "store_backend": state.store_backend,
            },
        },
    )
    return server


__all__ = ["WorkbenchState", "create_workbench_server"]
