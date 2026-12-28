"""Unified stateful HTTP session & finding actions facade."""

from __future__ import annotations

from wallfacer.service.actions.session_finding_actions import (
    _endpoint_path_matches,
    _match_endpoint_for_observation,
    _normalize_http_path,
    action_anchor_runtime_observation,
    action_record_stateful_finding,
    action_refute_runtime_observation,
)
from wallfacer.service.actions.session_http_actions import (
    _extract_body_text,
    _extract_response_fields,
    _find_first_diff_offset,
    action_replay_stateful_closure,
    action_sandbox_diff_request,
    action_sandbox_request,
    action_sandbox_session_reset,
)

__all__ = [
    "_extract_body_text",
    "_extract_response_fields",
    "_find_first_diff_offset",
    "_endpoint_path_matches",
    "_match_endpoint_for_observation",
    "_normalize_http_path",
    "action_anchor_runtime_observation",
    "action_record_stateful_finding",
    "action_refute_runtime_observation",
    "action_replay_stateful_closure",
    "action_sandbox_diff_request",
    "action_sandbox_request",
    "action_sandbox_session_reset",
]
