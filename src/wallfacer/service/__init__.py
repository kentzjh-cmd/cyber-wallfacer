"""Shared application services coordinating workspace sync, audit, deduction, and closure."""

from __future__ import annotations

from wallfacer.service.gaps import GAPS_SCHEMA_VERSION, GapItem, analyze_workspace_gaps
from wallfacer.service.onboarding import (
    ONBOARDING_SCHEMA_VERSION,
    READINESS_SCHEMA_VERSION,
    check_workspace_readiness,
    configure_workspace_source,
    init_guided_workspace,
    run_guided_onboarding,
)
from wallfacer.service.pipeline import (
    WorkspacePipelineService,
    merge_unique_edges,
    resolve_workspace_collaboration_roots,
)

__all__ = [
    "GAPS_SCHEMA_VERSION",
    "GapItem",
    "ONBOARDING_SCHEMA_VERSION",
    "READINESS_SCHEMA_VERSION",
    "WorkspacePipelineService",
    "analyze_workspace_gaps",
    "check_workspace_readiness",
    "configure_workspace_source",
    "init_guided_workspace",
    "merge_unique_edges",
    "resolve_workspace_collaboration_roots",
    "run_guided_onboarding",
]
