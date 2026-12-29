"""Project workspace management for unified sources, repos, sandboxes, and runs."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from wallfacer.models import ChainStatus, ConnectorStatus, DataSourceConfig, WorkspaceConfig


@dataclass(slots=True)
class WorkspaceStatus:
    """Aggregated health, graph coverage, and risk summary for a project workspace."""

    project_id: str
    workspace_name: str
    source_statuses: dict[str, ConnectorStatus] = field(default_factory=dict)
    node_count: int = 0
    edge_count: int = 0
    unaligned_node_ids: list[str] = field(default_factory=list)
    chain_counts_by_status: dict[ChainStatus, int] = field(default_factory=dict)


class WorkspaceManager(Protocol):
    """Contract for initializing, connecting, synchronizing, and inspecting workspaces."""

    def init_workspace(self, root_dir: str, name: str, project_id: str) -> WorkspaceConfig:
        """Create workspace directory layout and manifest without storing plaintext secrets."""
        ...

    def load_workspace(self, root_dir: str) -> WorkspaceConfig:
        """Load an existing workspace configuration from disk."""
        ...

    def register_source(self, workspace: WorkspaceConfig, source: DataSourceConfig) -> WorkspaceConfig:
        """Attach or update a dual-mode data source inside the workspace manifest."""
        ...

    def check_sources(self, workspace: WorkspaceConfig) -> dict[str, ConnectorStatus]:
        """Run read-only connectivity or snapshot validation across registered sources."""
        ...

    def sync_sources(self, workspace: WorkspaceConfig) -> WorkspaceStatus:
        """Collect normalized snapshots from all sources and persist them into the graph store."""
        ...

    def get_status(self, workspace: WorkspaceConfig) -> WorkspaceStatus:
        """Return current synchronization, alignment, and attack-chain status for the workspace."""
        ...


from wallfacer.workspace.chain_codec import (  # noqa: E402
    deserialize_chain,
    load_run_chains,
    serialize_chain,
)
from wallfacer.workspace.discovery import discover_workspace  # noqa: E402
from wallfacer.workspace.manager import LocalWorkspaceManager, load_env_local  # noqa: E402
from wallfacer.workspace.manifest import (  # noqa: E402
    ASSET_MANIFEST_FILENAME,
    MANIFEST_SCHEMA_VERSION,
    AssetManifest,
    AxisDiff,
    ChangeSet,
    FileAssetEntry,
    RuleAssetEntry,
    VulnAssetEntry,
    build_asset_manifest,
    diff_manifests,
    find_latest_baseline_run,
    load_asset_manifest,
    save_asset_manifest,
)
from wallfacer.workspace.runs import (  # noqa: E402
    CHECKPOINT_FILENAME,
    CHECKPOINT_SCHEMA_VERSION,
    EXPLORATION_FILENAME,
    PIPELINE_STAGES,
    RUN_GRAPH_SNAPSHOT_FILENAME,
    RunCheckpointStore,
    RunProgressTracker,
    append_exploration_records,
    exploration_run_path,
    find_run_graph_snapshot,
    generate_run_id,
    invalidate_stale_pruning_decisions,
    list_persisted_runs,
    load_exploration_records,
    load_persisted_run,
    load_persisted_run_sarif,
    load_run_checkpoint,
    run_checkpoint_path,
    run_graph_snapshot_path,
    runs_directory_signature,
    save_run_audit,
    serialize_workspace_status,
)
from wallfacer.workspace.schema import (  # noqa: E402
    ManifestValidationIssue,
    ManifestValidationResult,
    validate_workspace_manifest,
)

__all__ = [
    "ASSET_MANIFEST_FILENAME",
    "AssetManifest",
    "AxisDiff",
    "CHECKPOINT_FILENAME",
    "CHECKPOINT_SCHEMA_VERSION",
    "ChangeSet",
    "EXPLORATION_FILENAME",
    "FileAssetEntry",
    "LocalWorkspaceManager",
    "MANIFEST_SCHEMA_VERSION",
    "ManifestValidationIssue",
    "ManifestValidationResult",
    "PIPELINE_STAGES",
    "RUN_GRAPH_SNAPSHOT_FILENAME",
    "RuleAssetEntry",
    "RunCheckpointStore",
    "RunProgressTracker",
    "VulnAssetEntry",
    "WorkspaceManager",
    "WorkspaceStatus",
    "append_exploration_records",
    "build_asset_manifest",
    "deserialize_chain",
    "diff_manifests",
    "discover_workspace",
    "exploration_run_path",
    "find_latest_baseline_run",
    "find_run_graph_snapshot",
    "generate_run_id",
    "invalidate_stale_pruning_decisions",
    "list_persisted_runs",
    "load_asset_manifest",
    "load_env_local",
    "load_exploration_records",
    "load_persisted_run",
    "load_persisted_run_sarif",
    "load_run_chains",
    "load_run_checkpoint",
    "run_checkpoint_path",
    "run_graph_snapshot_path",
    "runs_directory_signature",
    "save_asset_manifest",
    "save_run_audit",
    "serialize_chain",
    "serialize_workspace_status",
    "validate_workspace_manifest",
]
