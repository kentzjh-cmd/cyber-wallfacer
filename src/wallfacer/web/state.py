"""Thread-safe in-process service state backing the localhost Web workbench."""

from __future__ import annotations

import concurrent.futures
import json
import os
import re
import threading
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from wallfacer.agentcore import LLMClient, RegexRedactor
from wallfacer.cli.sarif import chains_to_sarif
from wallfacer.closure import MinimalCostClosurePlanner
from wallfacer.collectors import default_connector_registry
from wallfacer.deduction import WallbreakerDeductionEngine
from wallfacer.graph import (
    DeterministicEntityAligner,
    GraphStore,
    Neo4jGraphStore,
    SecurityGraph,
    apply_manual_override,
)
from wallfacer.models import (
    CollaborationBudget,
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    DeploymentBinding,
    WorkspaceConfig,
)
from wallfacer.observability import get_logger
from wallfacer.sandbox import VerificationSandbox, build_workspace_sandbox
from wallfacer.service import (
    WorkspacePipelineService,
    analyze_workspace_gaps,
    build_decision_report,
    build_layer_context_matrix,
)
from wallfacer.web.insights import (
    build_choke_points_payload,
    build_coverage_payload,
    build_exploration_lineage_payload,
)
from wallfacer.workspace import (
    LocalWorkspaceManager,
    list_persisted_runs,
    load_persisted_run,
    load_persisted_run_sarif,
    runs_directory_signature,
)
from wallfacer.workspace import serialize_chain as _serialize_chain
from wallfacer.workspace import serialize_workspace_status as _serialize_status

_logger = get_logger(__name__)
_REDACTOR = RegexRedactor()
_SAFE_PROJECT_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")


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


def _require_str_tuple(payload: dict[str, Any], field_name: str) -> tuple[str, ...]:
    raw = payload.get(field_name)
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ValueError(f"'{field_name}' must be a JSON array of strings.")
    return tuple(str(v) for v in raw)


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
        """Removed legacy dual-agent blackboard collaboration endpoint."""
        raise ValueError(
            "Legacy dual-agent blackboard collaboration (collaborate / wallfacer.legacy) has been removed. "
            "Migrate to the mainstream single-agent deduction engine (WallbreakerAgentEngine via --use-llm) "
            "or direct MCP + persistent SecurityGraph tools."
        )

    def start_collaborate_job(
        self,
        project_id: str,
        target_node_id: str | None = None,
        llm_client: LLMClient | None = None,
        budget: CollaborationBudget | None = None,
        auto_close: bool = False,
    ) -> dict[str, Any]:
        """Removed legacy background collaboration job endpoint."""
        raise ValueError(
            "Legacy dual-agent blackboard collaboration (collaborate / wallfacer.legacy) has been removed. "
            "Migrate to the mainstream single-agent deduction engine (WallbreakerAgentEngine via --use-llm) "
            "or direct MCP + persistent SecurityGraph tools."
        )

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
        return load_persisted_run(ws.root_dir, run_id)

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



__all__ = [
    "WorkbenchState",
    "_confine_under_root",
    "_require_str_tuple",
    "_validate_project_id",
    "_workbench_receipt_dir",
]
