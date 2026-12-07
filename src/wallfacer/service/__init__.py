"""Shared application services coordinating workspace sync, audit, deduction, and closure."""

from __future__ import annotations

from wallfacer.service.gaps import GAPS_SCHEMA_VERSION, GapItem, analyze_workspace_gaps
from wallfacer.service.pipeline import (
    WorkspacePipelineService,
    merge_unique_edges,
    resolve_workspace_collaboration_roots,
)

__all__ = [
    "GAPS_SCHEMA_VERSION",
    "GapItem",
    "WorkspacePipelineService",
    "analyze_workspace_gaps",
    "merge_unique_edges",
    "resolve_workspace_collaboration_roots",
]
