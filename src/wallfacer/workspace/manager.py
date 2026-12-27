"""Local project workspace lifecycle, secret isolation, and source synchronization."""

from __future__ import annotations

import json
import os
import re
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from wallfacer._yaml_fallback import load_yaml_or_json
from wallfacer.collectors import BaseCollector, CollectorRegistry, default_connector_registry
from wallfacer.graph import GraphStore, SecurityGraph
from wallfacer.graph.aligner import find_unaligned_nodes
from wallfacer.models import (
    LLM_ROLE_PLANNER,
    ChainStatus,
    ConnectorMode,
    ConnectorStatus,
    ControlLayer,
    DataSourceConfig,
    DeploymentBinding,
    LabEnvironmentRef,
    LLMPoolConfig,
    LLMProviderConfig,
    VerificationConfig,
    WorkspaceConfig,
)
from wallfacer.workspace import WorkspaceStatus

_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_FORBIDDEN_SECRET_OPTION_RE = re.compile(
    r"(?i)(?:api[_-]?key|secret|password|passwd|token|private[_-]?key|access[_-]?key)"
)
_WORKSPACE_SUBDIRS: tuple[str, ...] = (
    "repos",
    "sources/code",
    "sources/cloud",
    "sources/baseline",
    "sources/edr",
    "sources/waf",
    "sandbox",
    "runs",
)


def _dump_manifest(data: dict[str, Any]) -> str:
    try:
        import yaml

        return str(yaml.safe_dump(data, sort_keys=False, allow_unicode=True))
    except ImportError:
        return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def _int_or_default(value: Any, default: int) -> int:
    """Return *value* as an int, falling back to *default* only when it is absent.

    A declared zero is a meaningful value (priority 0 means preferred first),
    so it must not be coerced into the default by a truthiness test.
    """
    if value is None:
        return default
    return int(value)


def _float_or_default(value: Any, default: float) -> float:
    """Return *value* as a float, falling back to *default* only when it is absent."""
    if value is None:
        return default
    return float(value)


def _parse_llm_pool(raw_llm: dict[str, Any]) -> LLMPoolConfig:
    """Parse the declarative ``llm`` provider-pool section of a workspace manifest.

    Only the *location* of every model and the *name* of the environment
    variable holding its credential are declared, so a manifest can route
    the Planner and the extraction workers to different providers without
    ever storing a secret.
    """
    providers: list[LLMProviderConfig] = []
    for item in raw_llm.get("providers") or []:
        if not isinstance(item, dict):
            continue
        providers.append(
            LLMProviderConfig(
                provider_id=str(item.get("provider_id") or ""),
                base_url=str(item.get("base_url") or ""),
                model=str(item.get("model") or ""),
                api_key_env=str(item.get("api_key_env") or "").strip(),
                priority=_int_or_default(item.get("priority"), 100),
                roles=tuple(
                    role_name
                    for role_name in (str(role).strip() for role in item.get("roles") or ())
                    if role_name
                ),
                cooldown_seconds=_float_or_default(item.get("cooldown_seconds"), 60.0),
                timeout_seconds=_float_or_default(item.get("timeout_seconds"), 180.0),
                max_retries=_int_or_default(item.get("max_retries"), 2),
                context_window=(
                    int(item["context_window"])
                    if item.get("context_window") is not None
                    else None
                ),
            )
        )
    return LLMPoolConfig(
        providers=providers,
        default_role=str(raw_llm.get("default_role") or "").strip() or LLM_ROLE_PLANNER,
    )


def _validate_llm_pool_section(raw_llm: Any) -> None:
    """Reject an ``llm`` provider-pool section the schema does not accept.

    The section is validated when the workspace is loaded as well, so a
    malformed declaration fails with a readable message instead of a raw
    ``ValueError`` from deep inside the pool parser.
    """
    from wallfacer.workspace.schema import validate_llm_pool_section

    errors = [
        issue for issue in validate_llm_pool_section(raw_llm) if issue.severity == "error"
    ]
    if not errors:
        return
    details = "; ".join(f"{issue.field_path}: {issue.message}" for issue in errors)
    raise ValueError(f"Invalid 'llm' section in the workspace manifest: {details}")


def _load_manifest(raw_text: str) -> dict[str, Any]:
    try:
        import yaml

        try:
            loaded = yaml.safe_load(raw_text)
        except yaml.YAMLError as exc:
            raise ValueError(f"Invalid YAML in workspace manifest 'wallfacer.yaml': {exc}") from exc
    except ImportError:
        loaded = load_yaml_or_json(raw_text)
    if not isinstance(loaded, dict):
        raise ValueError("Workspace manifest 'wallfacer.yaml' must deserialize to a mapping.")
    return loaded


def _snapshot_fingerprint(
    collected: list[tuple[DataSourceConfig, list[Any], list[Any]]],
) -> str:
    """Compute a stable fingerprint for one synchronisation pass."""
    import hashlib

    parts = sorted(
        f"{source.source_id}:{getattr(node, 'node_id', '')}"
        for source, nodes, _edges in collected
        for node in nodes
    )
    digest = hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()
    return digest[:16]


_ENV_PLACEHOLDER_ONLY_RE = re.compile(r"^\$\{[A-Z][A-Z0-9_]*\}$")
_PLAINTEXT_SECRET_VALUE_RE = re.compile(
    r"(?i)^(bearer\s+\S+|basic\s+\S+|sk-[a-z0-9_-]{8,}|ghp_[a-z0-9]{10,}|akia[0-9a-z]{12,})"
)
_AUTH_HEADER_ENV_PLACEHOLDER_RE = re.compile(
    r"(?i)^(?:bearer|basic)\s+\$\{[A-Z][A-Z0-9_]*\}$"
)
_AUTH_META_FIELD_NAMES: frozenset[str] = frozenset(
    {"extract_json_token_path", "token_header", "token_prefix"}
)


def _check_secret_mapping(mapping: Any, context: str) -> None:
    if isinstance(mapping, dict):
        for k, v in mapping.items():
            key_str = str(k)
            if key_str.lower() == "secret_env_keys":
                raise ValueError(
                    f"'{context}.{key_str}' is misplaced in wallfacer.yaml; "
                    "declare env var names on each source's top-level 'secret_env_keys' "
                    "or use '${ENV_VAR}' placeholders inside auth_profiles."
                )
            if (
                key_str.lower() not in _AUTH_META_FIELD_NAMES
                and _FORBIDDEN_SECRET_OPTION_RE.search(key_str)
            ):
                if isinstance(v, str) and v.strip() and not _ENV_PLACEHOLDER_ONLY_RE.match(v.strip()):
                    raise ValueError(
                        f"Plaintext credential option '{context}.{key_str}' is forbidden in wallfacer.yaml; "
                        "reference it via secret_env_keys and store the value in .env.local."
                    )
                if isinstance(v, (int, float)) and not isinstance(v, bool):
                    raise ValueError(
                        f"Plaintext credential option '{context}.{key_str}' is forbidden in wallfacer.yaml; "
                        "reference it via secret_env_keys and store the value in .env.local."
                    )
                if isinstance(v, (list, tuple)) and any(
                    isinstance(item, str)
                    and item.strip()
                    and not _ENV_PLACEHOLDER_ONLY_RE.match(item.strip())
                    for item in v
                ):
                    raise ValueError(
                        f"Plaintext credential option '{context}.{key_str}' is forbidden in wallfacer.yaml; "
                        "reference it via secret_env_keys and store the value in .env.local."
                    )
            _check_secret_mapping(v, f"{context}.{key_str}")
    elif isinstance(mapping, (list, tuple)):
        for idx, item in enumerate(mapping):
            _check_secret_mapping(item, f"{context}[{idx}]")
    elif isinstance(mapping, str):
        text = mapping.strip()
        if _PLAINTEXT_SECRET_VALUE_RE.match(text) and not _AUTH_HEADER_ENV_PLACEHOLDER_RE.match(
            text
        ):
            raise ValueError(
                f"Plaintext bearer/API token value in '{context}' is forbidden in wallfacer.yaml; "
                "store secrets in .env.local and reference env var names only."
            )
        if "://" in text and "@" in text.split("://", 1)[1].split("/", 1)[0]:
            raise ValueError(
                f"Embedded URL credentials in '{context}' are forbidden in wallfacer.yaml; "
                "use secret_env_keys + .env.local instead."
            )


def _validate_source_security(source: DataSourceConfig) -> None:
    for env_key in source.secret_env_keys:
        if not _ENV_KEY_RE.match(env_key):
            raise ValueError(
                f"DataSourceConfig '{source.source_id}' secret_env_keys entry {env_key!r} "
                "must be an environment variable name, never a plaintext secret."
            )
    if source.location:
        _check_secret_mapping(source.location, f"{source.source_id}.location")
    _check_secret_mapping(source.options, f"{source.source_id}.options")


def load_env_local(root_dir: str | Path) -> dict[str, str]:
    """Parse ``.env.local`` inside ``root_dir`` without mutating ``os.environ``."""
    env_path = Path(root_dir) / ".env.local"
    if not env_path.is_file():
        return {}
    parsed: dict[str, str] = {}
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export ") and "=" in line[7:]:
            line = line[7:].lstrip()
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        if key:
            parsed[key] = val
    return parsed


class LocalWorkspaceManager:
    """Filesystem-backed ``WorkspaceManager`` managing manifests, snapshots, and graph sync."""

    def __init__(
        self,
        collectors: CollectorRegistry | dict[ControlLayer, BaseCollector] | None = None,
    ) -> None:
        self._collectors = collectors

    @property
    def collectors(self) -> CollectorRegistry | dict[ControlLayer, BaseCollector]:
        """Lazily resolve default multi-provider collector registry."""
        if self._collectors is None:
            self._collectors = default_connector_registry()
        return self._collectors

    def _resolve_collector(self, source: DataSourceConfig) -> BaseCollector | None:
        registry = self.collectors
        if isinstance(registry, CollectorRegistry):
            return registry.resolve(source.layer, source.provider)
        return registry.get(source.layer)

    def init_workspace(self, root_dir: str, name: str, project_id: str) -> WorkspaceConfig:
        """Create workspace directory layout and manifest without storing plaintext secrets."""
        root = Path(root_dir).resolve()
        root.mkdir(parents=True, exist_ok=True)
        for rel_dir in _WORKSPACE_SUBDIRS:
            (root / rel_dir).mkdir(parents=True, exist_ok=True)

        workspace = WorkspaceConfig(
            project_id=project_id,
            name=name,
            root_dir=str(root),
            repo_paths=[],
            sources=[],
            crown_jewel_ids=[],
        )
        self._save_manifest(workspace)

        gitignore_path = root / ".gitignore"
        if not gitignore_path.exists():
            gitignore_path.write_text(".env.local\nruns/\nstate/\n", encoding="utf-8")

        self._write_env_example(workspace)
        return workspace

    def init_auto_workspace(
        self,
        root_dir: str | Path,
        *,
        project_id: str = "",
        name: str = "",
        waf_url: str = "",
        target_url: str = "",
        waf_host_header: str = "",
        edr_url: str = "",
        edr_indexer_url: str = "",
    ) -> WorkspaceConfig:
        """Auto-discover local repos, snapshots, and optional live endpoints into a workspace."""
        from wallfacer.workspace.discovery import discover_workspace

        root = Path(root_dir).resolve()
        root.mkdir(parents=True, exist_ok=True)
        for rel_dir in _WORKSPACE_SUBDIRS:
            (root / rel_dir).mkdir(parents=True, exist_ok=True)

        workspace = discover_workspace(
            root,
            project_id=project_id,
            name=name,
            waf_url=waf_url,
            target_url=target_url,
            waf_host_header=waf_host_header,
            edr_url=edr_url,
            edr_indexer_url=edr_indexer_url,
        )
        self._save_manifest(workspace)

        gitignore_path = root / ".gitignore"
        if not gitignore_path.exists():
            gitignore_path.write_text(".env.local\nruns/\nstate/\n", encoding="utf-8")

        self._write_env_example(workspace)
        return workspace

    def load_workspace(self, root_dir: str) -> WorkspaceConfig:
        """Load an existing workspace configuration from ``wallfacer.yaml``."""
        root = Path(root_dir).resolve()
        manifest_path = root / "wallfacer.yaml"
        if not manifest_path.is_file():
            raise FileNotFoundError(f"Workspace manifest not found: {manifest_path}")
        raw = _load_manifest(manifest_path.read_text(encoding="utf-8"))

        sources: list[DataSourceConfig] = []
        for idx, item in enumerate(raw.get("sources", [])):
            if not isinstance(item, dict):
                raise ValueError(f"sources[{idx}] in wallfacer.yaml must be a mapping.")
            if "source_id" not in item or not str(item.get("source_id") or "").strip():
                hint = (
                    " (found 'id' — rename 'id' to 'source_id')"
                    if "id" in item
                    else ""
                )
                raise ValueError(
                    f"sources[{idx}] in wallfacer.yaml is missing required 'source_id'{hint}."
                )
            src = DataSourceConfig(
                source_id=str(item["source_id"]),
                layer=ControlLayer(item["layer"]),
                provider=str(item["provider"]),
                mode=ConnectorMode(item.get("mode", ConnectorMode.OFFLINE_SNAPSHOT.value)),
                location=str(item.get("location", "")),
                secret_env_keys=tuple(item.get("secret_env_keys", ())),
                status=ConnectorStatus(item.get("status", ConnectorStatus.UNCONFIGURED.value)),
                options=dict(item.get("options", {})),
            )
            _validate_source_security(src)
            sources.append(src)

        bindings: list[DeploymentBinding] = []
        for item in raw.get("deployment_bindings", []):
            bindings.append(
                DeploymentBinding(
                    binding_id=str(item["binding_id"]),
                    service=str(item.get("service", "")),
                    repo_path=str(item.get("repo_path", "")),
                    network_scope=str(item.get("network_scope", "")),
                    deployment_kind=str(item.get("deployment_kind", "")),
                    ingress_ids=tuple(str(v) for v in item.get("ingress_ids", ())),
                    proxy_host=str(item.get("proxy_host", "")),
                    container_ids=tuple(str(v) for v in item.get("container_ids", ())),
                    host_ids=tuple(str(v) for v in item.get("host_ids", ())),
                    image=str(item.get("image", "")),
                    cluster=str(item.get("cluster", "")),
                    namespace=str(item.get("namespace", "")),
                    iam_role_id=str(item.get("iam_role_id", "")),
                    notes=str(item.get("notes", "")),
                )
            )

        raw_verification = raw.get("verification") or {}
        raw_environment = raw_verification.get("environment") or {}
        verification = VerificationConfig(
            sandbox=str(raw_verification.get("sandbox") or "local_rule"),
            probe_profile=str(raw_verification.get("probe_profile") or ""),
            options=dict(raw_verification.get("options") or {}),
            environment=LabEnvironmentRef(
                template=str(raw_environment.get("template") or ""),
                file=str(raw_environment.get("file") or ""),
                overrides=dict(raw_environment.get("overrides") or {}),
                state_dir=str(raw_environment.get("state_dir") or ""),
            ),
        )
        _check_secret_mapping(verification.options, "verification.options")
        _check_secret_mapping(verification.environment.overrides, "verification.environment.overrides")

        raw_llm = raw.get("llm") or {}
        _validate_llm_pool_section(raw_llm)
        llm_pool = _parse_llm_pool(raw_llm)

        raw_disabled = raw.get("disabled_layers") or []
        disabled_layers: list[ControlLayer] = []
        for item in raw_disabled:
            layer = ControlLayer(str(item).strip().lower())
            if layer == ControlLayer.CODE:
                raise ValueError("Layer 'code' is required and cannot be in disabled_layers.")
            if layer not in disabled_layers:
                disabled_layers.append(layer)

        return WorkspaceConfig(
            project_id=str(raw["project_id"]),
            name=str(raw["name"]),
            root_dir=str(root),
            repo_paths=[str(p) for p in raw.get("repo_paths", [])],
            sources=sources,
            crown_jewel_ids=[str(cid) for cid in raw.get("crown_jewel_ids", [])],
            crown_jewel_candidates=[
                str(cid) for cid in raw.get("crown_jewel_candidates", [])
            ],
            deployment_bindings=bindings,
            verification=verification,
            disabled_layers=disabled_layers,
            llm_pool=llm_pool,
        )

    def register_binding(
        self,
        workspace: WorkspaceConfig,
        binding: DeploymentBinding,
    ) -> WorkspaceConfig:
        """Attach or update a declarative deployment binding inside the workspace manifest."""
        replaced = False
        for idx, existing in enumerate(workspace.deployment_bindings):
            if existing.binding_id == binding.binding_id:
                workspace.deployment_bindings[idx] = binding
                replaced = True
                break
        if not replaced:
            workspace.deployment_bindings.append(binding)
        self._save_manifest(workspace)
        return workspace

    def register_source(
        self,
        workspace: WorkspaceConfig,
        source: DataSourceConfig,
    ) -> WorkspaceConfig:
        """Attach or update a dual-mode data source inside the workspace manifest."""
        _validate_source_security(source)
        replaced = False
        for idx, existing in enumerate(workspace.sources):
            if existing.source_id == source.source_id:
                workspace.sources[idx] = source
                replaced = True
                break
        if not replaced:
            workspace.sources.append(source)
        self._save_manifest(workspace)
        self._write_env_example(workspace)
        return workspace

    def save_workspace(self, workspace: WorkspaceConfig) -> WorkspaceConfig:
        """Persist workspace manifest and regenerate ``.env.local.example``."""
        root = Path(workspace.root_dir).resolve()
        root.mkdir(parents=True, exist_ok=True)
        for rel_dir in _WORKSPACE_SUBDIRS:
            (root / rel_dir).mkdir(parents=True, exist_ok=True)
        self._save_manifest(workspace)
        gitignore_path = root / ".gitignore"
        if not gitignore_path.exists():
            gitignore_path.write_text(".env.local\nruns/\nstate/\n", encoding="utf-8")
        self._write_env_example(workspace)
        return workspace

    def remove_source(self, workspace: WorkspaceConfig, source_id: str) -> bool:
        """Remove a registered data source by ID and persist the manifest."""
        before = len(workspace.sources)
        workspace.sources = [s for s in workspace.sources if s.source_id != source_id]
        if len(workspace.sources) == before:
            return False
        self._save_manifest(workspace)
        self._write_env_example(workspace)
        return True

    def set_layer_disabled(
        self,
        workspace: WorkspaceConfig,
        layer: ControlLayer,
        *,
        disabled: bool,
    ) -> WorkspaceConfig:
        """Explicitly mark an optional control layer as disabled (not applicable) or enabled."""
        if layer == ControlLayer.CODE and disabled:
            raise ValueError("Layer 'code' is required for white-box analysis and cannot be disabled.")
        if disabled:
            if layer not in workspace.disabled_layers:
                workspace.disabled_layers.append(layer)
        else:
            workspace.disabled_layers = [item for item in workspace.disabled_layers if item != layer]
        self._save_manifest(workspace)
        return workspace

    def check_sources(
        self,
        workspace: WorkspaceConfig,
        persist: bool = True,
    ) -> dict[str, ConnectorStatus]:
        """Run read-only connectivity or snapshot validation across registered sources."""
        statuses: dict[str, ConnectorStatus] = {}
        env_local = load_env_local(workspace.root_dir)
        for source in workspace.sources:
            try:
                resolved = self._resolve_source_config(workspace, source)
            except ValueError:
                source.status = ConnectorStatus.ERROR
                statuses[source.source_id] = source.status
                continue
            collector = self._resolve_collector(source)
            if collector is None:
                source.status = ConnectorStatus.ERROR
                statuses[source.source_id] = source.status
                continue

            if source.mode == ConnectorMode.ONLINE_READONLY:
                missing_keys = [
                    key
                    for key in source.secret_env_keys
                    if key not in env_local and key not in os.environ
                ]
                if missing_keys:
                    source.status = ConnectorStatus.ERROR
                    statuses[source.source_id] = source.status
                    continue

            health = collector.health_check(resolved)
            source.status = ConnectorStatus.CONNECTED if health.ok else ConnectorStatus.ERROR
            statuses[source.source_id] = source.status

        if persist:
            self._save_manifest(workspace)
        return statuses

    def sync_sources(
        self,
        workspace: WorkspaceConfig,
        store: GraphStore | None = None,
        persist: bool = True,
    ) -> WorkspaceStatus:
        """Collect normalized snapshots from all sources and persist them into ``store``.

        Every synchronisation stamps a **snapshot fingerprint** on the nodes it
        wrote. Nodes of a synchronised layer that the new snapshot no longer
        reports are marked ``stale_snapshot`` instead of silently lingering, so
        a fixed finding cannot masquerade as a live one.
        """
        target_store: GraphStore = store if store is not None else SecurityGraph()
        collected: list[tuple[DataSourceConfig, list[Any], list[Any]]] = []
        synced_layers: set[ControlLayer] = set()
        synced_source_ids: set[str] = set()
        for source in workspace.sources:
            collector = self._resolve_collector(source)
            if collector is None:
                source.status = ConnectorStatus.ERROR
                continue
            resolved = self._resolve_source_config(workspace, source)
            health = collector.health_check(resolved)
            if not health.ok:
                source.status = ConnectorStatus.ERROR
                continue
            nodes, edges = collector.collect(resolved, project_id=workspace.project_id)
            collected.append((source, nodes, edges))
            synced_layers.add(source.layer)
            synced_source_ids.add(source.source_id)
            source.status = ConnectorStatus.SYNCED

        snapshot_id = _snapshot_fingerprint(collected)
        seen_node_ids: set[str] = set()
        for _source, nodes, _edges in collected:
            for node in nodes:
                seen_node_ids.add(node.node_id)

        # N4-0 / PRD §6.10: per-layer collection time + mode.  A graph
        # assembled from layers collected at different times is an explicitly
        # time-skewed graph.  Each source may declare its own snapshot timestamp
        # (options["collected_at"]); otherwise the synchronisation time is used.
        default_collected_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        collected_at_by_source: dict[str, str] = {}
        for source in workspace.sources:
            declared = str((source.options or {}).get("collected_at") or "").strip()
            collected_at_by_source[source.source_id] = declared or default_collected_at

        stamped_batches: list[list[Any]] = []
        edge_batches: list[list[Any]] = []
        for source, nodes, edges in collected:
            collected_at = collected_at_by_source.get(source.source_id, default_collected_at)
            mode_value = getattr(source.mode, "value", str(source.mode))
            stamped_batches.append(
                [
                    replace(
                        node,
                        attributes={
                            **node.attributes,
                            "source_id": source.source_id,
                            "snapshot_id": snapshot_id,
                            "stale_snapshot": False,
                            "stale_since_snapshot": None,
                            "collected_at": collected_at,
                            "collection_mode": mode_value,
                        },
                    )
                    for node in nodes
                ]
            )
            edge_batches.append(edges)

        batch_nodes = getattr(target_store, "upsert_nodes_batch", None)
        for stamped in stamped_batches:
            if callable(batch_nodes):
                batch_nodes(stamped)
            else:
                for node in stamped:
                    target_store.upsert_node(node)

        batch_edges = getattr(target_store, "upsert_edges_batch", None)
        for edges in edge_batches:
            if callable(batch_edges):
                batch_edges(edges)
            else:
                for edge in edges:
                    target_store.upsert_edge(edge)

        self._mark_stale_nodes(
            target_store,
            workspace,
            synced_layers,
            seen_node_ids,
            snapshot_id,
            synced_source_ids=synced_source_ids,
        )

        if persist:
            self._save_manifest(workspace)
        return self.get_status(workspace, store=target_store)

    def _mark_stale_nodes(
        self,
        store: GraphStore,
        workspace: WorkspaceConfig,
        synced_layers: set[ControlLayer],
        seen_node_ids: set[str],
        snapshot_id: str,
        *,
        synced_source_ids: set[str] | None = None,
    ) -> None:
        """Flag nodes of synchronised sources/layers that the current snapshot no longer reports."""
        if not synced_layers and not synced_source_ids:
            return
        for node in store.list_nodes(project_id=workspace.project_id):
            if node.node_id in seen_node_ids:
                continue
            node_src = node.attributes.get("source_id")
            if node_src:
                if synced_source_ids is not None and str(node_src) not in synced_source_ids:
                    continue
            elif node.layer not in synced_layers:
                continue
            if not node.attributes.get("snapshot_id"):
                # Independently discovered agent/manual nodes have no snapshot_id and must not be
                # marked stale when deterministic sources re-sync.
                continue
            if node.attributes.get("stale_snapshot"):
                continue
            attributes = dict(node.attributes)
            attributes["stale_snapshot"] = True
            attributes["stale_since_snapshot"] = snapshot_id
            store.upsert_node(
                replace(node, attributes=attributes, attr_owners=dict(node.attr_owners))
            )

    def get_status(
        self,
        workspace: WorkspaceConfig,
        store: GraphStore | None = None,
    ) -> WorkspaceStatus:
        """Return current synchronization, alignment, and attack-chain status for the workspace."""
        target_store: GraphStore = store if store is not None else SecurityGraph()
        nodes = target_store.list_nodes(project_id=workspace.project_id)
        list_edges_fn = getattr(target_store, "list_edges", None)
        if callable(list_edges_fn):
            edge_count = len(list_edges_fn(project_id=workspace.project_id))
        else:
            edge_count = sum(
                len(target_store.outgoing(node.node_id, project_id=workspace.project_id))
                for node in nodes
            )
        chain_counts: dict[ChainStatus, int] = {}
        for chain in target_store.list_chains(project_id=workspace.project_id):
            chain_counts[chain.status] = chain_counts.get(chain.status, 0) + 1

        return WorkspaceStatus(
            project_id=workspace.project_id,
            workspace_name=workspace.name,
            source_statuses={src.source_id: src.status for src in workspace.sources},
            node_count=len(nodes),
            edge_count=edge_count,
            unaligned_node_ids=find_unaligned_nodes(target_store, project_id=workspace.project_id),
            chain_counts_by_status=chain_counts,
        )

    def _resolve_source_config(
        self,
        workspace: WorkspaceConfig,
        source: DataSourceConfig,
    ) -> DataSourceConfig:
        root = Path(workspace.root_dir).resolve()
        location = source.location
        if location and "://" not in location and not Path(location).is_absolute():
            resolved_loc = (root / location).resolve()
            if resolved_loc != root and root not in resolved_loc.parents:
                raise ValueError(
                    f"Source '{source.source_id}' location {source.location!r} "
                    f"escapes workspace root '{root}'."
                )
            location = str(resolved_loc)

        resolved_repos: list[str] = []
        for repo in workspace.repo_paths:
            if not Path(repo).is_absolute():
                resolved_repo = (root / repo).resolve()
                if resolved_repo != root and root not in resolved_repo.parents:
                    raise ValueError(
                        f"Workspace repo_paths entry {repo!r} escapes workspace root '{root}'."
                    )
                resolved_repos.append(str(resolved_repo))
            else:
                resolved_repos.append(repo)
        options = dict(source.options)
        if resolved_repos and "repo_paths" not in options:
            options["repo_paths"] = resolved_repos
        if workspace.crown_jewel_ids and "crown_jewel_ids" not in options:
            options["crown_jewel_ids"] = list(workspace.crown_jewel_ids)

        return DataSourceConfig(
            source_id=source.source_id,
            layer=source.layer,
            provider=source.provider,
            mode=source.mode,
            location=location,
            secret_env_keys=source.secret_env_keys,
            status=source.status,
            options=options,
        )

    def _save_manifest(self, workspace: WorkspaceConfig) -> None:
        manifest_path = Path(workspace.root_dir) / "wallfacer.yaml"
        payload: dict[str, Any] = {
            "project_id": workspace.project_id,
            "name": workspace.name,
            "repo_paths": list(workspace.repo_paths),
            "crown_jewel_ids": list(workspace.crown_jewel_ids),
            "sources": [],
        }
        if workspace.crown_jewel_candidates:
            payload["crown_jewel_candidates"] = list(workspace.crown_jewel_candidates)
        if workspace.disabled_layers:
            payload["disabled_layers"] = [layer.value for layer in workspace.disabled_layers]
        _check_secret_mapping(workspace.verification.options, "verification.options")
        if (
            workspace.verification.sandbox != "local_rule"
            or workspace.verification.probe_profile
            or workspace.verification.options
        ):
            payload["verification"] = {
                "sandbox": workspace.verification.sandbox,
                "probe_profile": workspace.verification.probe_profile,
                "options": dict(workspace.verification.options),
            }
        environment = workspace.verification.environment
        _check_secret_mapping(environment.overrides, "verification.environment.overrides")
        if environment.template or environment.file or environment.overrides or environment.state_dir:
            payload.setdefault("verification", {})
            payload["verification"]["environment"] = {
                "template": environment.template,
                "file": environment.file,
                "overrides": dict(environment.overrides),
                "state_dir": environment.state_dir,
            }
        for src in workspace.sources:
            _validate_source_security(src)
            payload["sources"].append(
                {
                    "source_id": src.source_id,
                    "layer": src.layer.value,
                    "provider": src.provider,
                    "mode": src.mode.value,
                    "location": src.location,
                    "secret_env_keys": list(src.secret_env_keys),
                    "status": src.status.value,
                    "options": dict(src.options),
                }
            )
        if workspace.deployment_bindings:
            payload["deployment_bindings"] = [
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
                for b in workspace.deployment_bindings
            ]
        if workspace.llm_pool.providers:
            provider_payloads: list[dict[str, Any]] = []
            for provider in workspace.llm_pool.providers:
                entry: dict[str, Any] = {
                    "provider_id": provider.provider_id,
                    "base_url": provider.base_url,
                    "model": provider.model,
                }
                # A local model needs no credential, so the key is omitted
                # instead of being persisted as an empty, invalid env name.
                if provider.api_key_env.strip():
                    entry["api_key_env"] = provider.api_key_env
                entry["priority"] = provider.priority
                entry["roles"] = list(provider.roles)
                entry["cooldown_seconds"] = provider.cooldown_seconds
                entry["timeout_seconds"] = provider.timeout_seconds
                entry["max_retries"] = provider.max_retries
                if provider.context_window is not None:
                    entry["context_window"] = provider.context_window
                provider_payloads.append(entry)
            payload["llm"] = {
                "default_role": workspace.llm_pool.default_role,
                "providers": provider_payloads,
            }
            _validate_llm_pool_section(payload["llm"])
        tmp_path = manifest_path.with_name(f".{manifest_path.name}.{os.getpid()}.tmp")
        tmp_path.write_text(_dump_manifest(payload), encoding="utf-8")
        os.replace(str(tmp_path), str(manifest_path))

    def collect_required_env_keys(self, workspace: WorkspaceConfig) -> list[str]:
        """Collect all declared secret environment variable names from sources and auth config."""
        keys: list[str] = []

        def _add(name: str) -> None:
            cleaned = name.strip()
            if cleaned and cleaned not in keys:
                keys.append(cleaned)

        for src in workspace.sources:
            for key in src.secret_env_keys:
                _add(str(key))

        for provider in workspace.llm_pool.providers:
            if provider.api_key_env:
                _add(provider.api_key_env)

        ver_opts = workspace.verification.options
        if isinstance(ver_opts, dict):
            auth_headers_env = ver_opts.get("auth_headers_env")
            if isinstance(auth_headers_env, dict):
                for env_name in auth_headers_env.values():
                    if isinstance(env_name, str):
                        _add(env_name)
            for auth_key in ("auth", "auth_profiles"):
                auth_cfg = ver_opts.get(auth_key)
                if isinstance(auth_cfg, dict):
                    self._collect_placeholder_env_keys(auth_cfg, _add)
        return keys

    def _collect_placeholder_env_keys(self, value: Any, add: Any) -> None:
        if isinstance(value, dict):
            for k, v in value.items():
                if str(k) in ("headers_env", "auth_headers_env") and isinstance(v, dict):
                    for env_name in v.values():
                        if isinstance(env_name, str):
                            add(env_name)
                else:
                    self._collect_placeholder_env_keys(v, add)
        elif isinstance(value, list):
            for item in value:
                self._collect_placeholder_env_keys(item, add)
        elif isinstance(value, str):
            for match in re.finditer(r"\$\{([A-Z][A-Z0-9_]*)\}", value):
                add(match.group(1))

    def _write_env_example(self, workspace: WorkspaceConfig) -> None:
        env_example_path = Path(workspace.root_dir) / ".env.local.example"
        keys = self.collect_required_env_keys(workspace)
        lines = [
            "# Copy to .env.local (gitignored) and populate read-only credentials locally.",
            "# Plaintext secrets MUST NEVER be placed into wallfacer.yaml.",
        ]
        for key in keys:
            lines.append(f"{key}=")
        env_example_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


__all__ = ["LocalWorkspaceManager", "load_env_local"]
