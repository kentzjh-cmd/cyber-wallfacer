"""Shared application services coordinating workspace sync, audit, deduction, and closure."""

from __future__ import annotations

from wallfacer.service.pipeline import WorkspacePipelineService, merge_unique_edges

__all__ = ["WorkspacePipelineService", "merge_unique_edges"]
