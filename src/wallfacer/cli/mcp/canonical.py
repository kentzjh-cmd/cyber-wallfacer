"""Canonical 10-tool orthogonal MCP surface and multiplexer (Phase 4).

Exposes 10 cohesive primitives across the four cognitive workflow families
(``orient``, ``inspect``, ``assert_refute``, ``converge``) while dispatching
cleanly to the existing handler implementations.
"""

from __future__ import annotations

from typing import Any

from wallfacer.cli.mcp.assert_refute import (
    handle_assert_finding,
    handle_assert_link,
    handle_refute_item,
)
from wallfacer.cli.mcp.converge import (
    handle_cancel_chain_probes,
    handle_poll_sandbox_probes,
    handle_submit_sandbox_probe,
)
from wallfacer.cli.mcp.graph_tools import (
    handle_context_query,
    handle_exposure_corridors,
    handle_layer_signals,
    handle_unconsumed_signals,
    handle_verify_layered_anchor,
)
from wallfacer.cli.mcp.orient import handle_get_review_queue
from wallfacer.cli.mcp.pipeline_tools import (
    handle_get_priority_frontier,
    handle_plan_choke_points,
    handle_run_pipeline,
)
from wallfacer.cli.mcp.state_envelope import attach_state_envelope
from wallfacer.cli.mcp.stateful_tools import (
    handle_anchor_runtime_observation,
    handle_record_stateful_finding,
    handle_refute_runtime_observation,
    handle_replay_stateful_closure,
    handle_sandbox_diff_request,
    handle_sandbox_request,
    handle_sandbox_session_reset,
)
from wallfacer.cli.mcp.verification_tools import (
    handle_close_chain,
    handle_get_remediation_brief,
    handle_verify_cve_runtime,
    handle_verify_gate,
)
from wallfacer.cli.mcp.workspace_tools import (
    handle_check_readiness,
    handle_configure_source,
    handle_discover_workspace,
    handle_get_coverage,
    handle_init_workspace,
    handle_list_gaps,
    handle_workspace_status,
)

CANONICAL_TOOL_FAMILIES: dict[str, tuple[str, ...]] = {
    "orient": (
        "wallfacer_workspace",
        "wallfacer_orient",
    ),
    "inspect": (
        "wallfacer_graph_query",
        "wallfacer_verify_anchor",
        "wallfacer_sandbox_http",
    ),
    "assert_refute": (
        "wallfacer_graph_write",
    ),
    "converge": (
        "wallfacer_run_pipeline",
        "wallfacer_plan_choke_points",
        "wallfacer_sandbox_probe",
        "wallfacer_closure",
    ),
}

CANONICAL_TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (
    {
        "name": "wallfacer_workspace",
        "description": (
            "Manage project workspaces: dry-run discovery, initialization, "
            "source configuration, readiness checks, and manifest status."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["discover", "init", "configure_source", "readiness", "status"],
                    "description": "Workspace operation to perform.",
                },
                "workspace": {"type": "string", "description": "Workspace directory path."},
                "directory": {"type": "string", "description": "Target directory for discover/init."},
                "source_action": {
                    "type": "string",
                    "enum": ["upsert", "remove", "disable_layer", "enable_layer", "pull_live"],
                    "description": "Operation passed to configure_source (avoids colliding with top-level action).",
                },
                "store": {"type": "string", "enum": ["memory", "neo4j"]},
            },
            "required": ["action"],
            "additionalProperties": True,
        },
    },
    {
        "name": "wallfacer_orient",
        "description": (
            "Orient on a workspace: fetch the persistent anti-laziness review queue, "
            "blue-team gap report, or asset coverage and incremental resume diff."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "view": {
                    "type": "string",
                    "enum": ["review_queue", "gaps", "coverage"],
                    "description": "Orientation view to return.",
                },
                "workspace": {"type": "string", "description": "Workspace directory path."},
                "sync": {"type": "boolean"},
                "run_id": {"type": "string"},
            },
            "required": ["view", "workspace"],
            "additionalProperties": True,
        },
    },
    {
        "name": "wallfacer_graph_query",
        "description": (
            "Query the fused SecurityGraph: structured context slice, ranked all-layer "
            "signals, exposure corridors, unconsumed signals, or the N6 priority frontier."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "view": {
                    "type": "string",
                    "enum": [
                        "context",
                        "layer_signals",
                        "exposure_corridors",
                        "unconsumed_signals",
                        "priority_frontier",
                    ],
                    "description": "Graph query view to return.",
                },
                "workspace": {"type": "string", "description": "Workspace directory path."},
                "limit": {"type": "integer", "minimum": 1},
            },
            "required": ["view", "workspace"],
            "additionalProperties": True,
        },
    },
    {
        "name": "wallfacer_verify_anchor",
        "description": (
            "Mechanically verify a LayeredAnchor (code_quote, config_quote, cloud_receipt, "
            "or runtime_window) against confined workspace files or receipts without mutating the graph."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Workspace directory path."},
                "anchor": {"type": "object", "description": "LayeredAnchor payload to verify."},
            },
            "required": ["workspace", "anchor"],
            "additionalProperties": True,
        },
    },
    {
        "name": "wallfacer_graph_write",
        "description": (
            "Perform evidence-gated writes into the persistent SecurityGraph: assert findings "
            "or cross-layer links, refute items, record stateful findings, or anchor/refute "
            "runtime observations. Unanchored writes are mechanically rejected. "
            "Required keys by action: "
            "assert_finding(node_id, name, node_type, layer, anchor|anchors); "
            "assert_link(source_id, target_id, relation, anchor|anchors); "
            "refute_item(target_kind, reason, anchor|anchors, node_id|source_id+target_id+relation); "
            "record_stateful_finding(title, vuln_type, summary, receipt_ids); "
            "anchor_observation(observation_id, evidence_refs); "
            "refute_observation(observation_id, rationale, evidence_refs|receipt_ids)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": [
                        "assert_finding",
                        "assert_link",
                        "refute_item",
                        "record_stateful_finding",
                        "anchor_observation",
                        "refute_observation",
                    ],
                    "description": "Anchored graph mutation to perform.",
                },
                "workspace": {"type": "string", "description": "Workspace directory path."},
                "anchor": {"type": "object", "description": "Single LayeredAnchor payload to verify."},
                "anchors": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "List of LayeredAnchor payloads to verify.",
                },
                "node_id": {"type": "string"},
                "name": {"type": "string"},
                "node_type": {"type": "string"},
                "layer": {"type": "string"},
                "source_id": {"type": "string"},
                "target_id": {"type": "string"},
                "relation": {"type": "string"},
                "target_kind": {"type": "string", "enum": ["node", "edge"]},
                "reason": {"type": "string"},
                "rationale": {"type": "string"},
                "title": {"type": "string"},
                "vuln_type": {"type": "string"},
                "summary": {"type": "string"},
                "receipt_ids": {"type": "array", "items": {"type": "string"}},
                "verbatim_quotes": {"type": "object", "additionalProperties": {"type": "string"}},
                "entry_point": {"type": "string"},
                "evidence_refs": {"type": "array", "items": {"type": "string"}},
                "code_quotes": {"type": "object", "additionalProperties": {"type": "string"}},
                "observation_id": {"type": "string"},
                "verdict": {"type": "string", "enum": ["confirmed", "refuted"]},
                "attributes": {"type": "object"},
            },
            "required": ["action", "workspace"],
            "additionalProperties": True,
        },
    },
    {
        "name": "wallfacer_run_pipeline",
        "description": (
            "Execute workspace sync, cross-layer alignment, P1->P3 reverse deduction "
            "(optional assume-breach, crown jewels, CVEs, LLM recon/code audit), Choke-Point "
            "ranking, incremental resume, and optional isolated sandbox verification."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Workspace directory path."},
                "verify": {"type": "boolean"},
                "include_cves": {"type": "boolean"},
                "min_cve_severity": {"type": "string", "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"]},
                "sandbox": {"type": "string", "enum": ["local_rule", "live"]},
                "target": {"type": "string"},
                "assume_breach_node_id": {"type": "string"},
                "include_crown_jewels": {"type": "boolean"},
                "use_llm": {"type": "boolean"},
                "audit_code": {"type": "boolean"},
                "save_run": {"type": "boolean"},
                "run_id": {"type": "string"},
                "resume_run_id": {"type": "string"},
                "incremental": {"type": "boolean"},
                "base_run_id": {"type": "string"},
                "include_choke_points": {"type": "boolean"},
                "choke_point_top_n": {"type": "integer", "minimum": 1},
            },
            "required": ["workspace"],
            "additionalProperties": True,
        },
    },
    {
        "name": "wallfacer_plan_choke_points",
        "description": (
            "Compute global cross-chain Top-N advisory Choke-Point mitigations ranked by "
            "least-resistance frontier risk reduction and asset coverage."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "workspace": {"type": "string", "description": "Workspace directory path."},
                "top_n": {"type": "integer", "minimum": 1},
                "include_mitigated": {"type": "boolean"},
                "include_cves": {"type": "boolean"},
                "assume_breach_node_id": {"type": "string"},
                "include_crown_jewels": {"type": "boolean"},
            },
            "required": ["workspace"],
            "additionalProperties": True,
        },
    },
    {
        "name": "wallfacer_sandbox_http",
        "description": (
            "Execute guarded stateful HTTP requests, multi-role differential checks, or "
            "session resets strictly inside the isolated sandbox with content-addressed receipts. "
            "Required keys by action: "
            "request(path; optional method/params/headers/body/json_body/auth_profile/channel/session_id); "
            "diff(path; optional profiles/method/params/headers/body/json_body/channel/session_id); "
            "reset(optional session_id/clear_history)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["request", "diff", "reset"],
                    "description": "Stateful HTTP sandbox operation.",
                },
                "workspace": {"type": "string", "description": "Workspace directory path."},
                "method": {
                    "type": "string",
                    "enum": ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"],
                },
                "path": {"type": "string", "description": "Relative request path starting with '/'."},
                "params": {"type": "object", "additionalProperties": {"type": "string"}},
                "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                "body": {"type": "string"},
                "json_body": {},
                "auth_profile": {"type": "string"},
                "profiles": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Auth profile names for diff action.",
                },
                "channel": {"type": "string", "enum": ["waf", "direct"]},
                "session_id": {"type": "string"},
                "clear_history": {"type": "boolean"},
                "chain_id": {"type": "string"},
                "gate_id": {"type": "string"},
            },
            "required": ["action", "workspace"],
            "additionalProperties": True,
        },
    },
    {
        "name": "wallfacer_sandbox_probe",
        "description": (
            "Execute or manage isolated sandbox verification probes: single-gate replay, "
            "non-destructive CVE runtime checks, or async probe submit/poll/cancel. "
            "Required keys by action: "
            "verify_gate(chain_id; optional gate_id/sandbox); "
            "verify_cve_runtime(optional chain_id/min_cve_severity/container); "
            "submit(chain_id, gate_id; optional stage/hypothesis/probe_overrides/rationale); "
            "poll(optional job_ids/chain_id/timeout/only_completed/persist_to_graph); "
            "cancel(chain_id; optional reason)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["verify_gate", "verify_cve_runtime", "submit", "poll", "cancel"],
                    "description": "Sandbox probe operation.",
                },
                "workspace": {"type": "string", "description": "Workspace directory path."},
                "include_cves": {"type": "boolean"},
                "min_cve_severity": {"type": "string", "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"]},
                "sandbox": {"type": "string", "enum": ["local_rule", "live"]},
                "chain_id": {"type": "string"},
                "gate_id": {"type": "string"},
                "stage": {"type": "string"},
                "hypothesis": {"type": "object"},
                "probe_overrides": {"type": "object"},
                "job_ids": {"type": "array", "items": {"type": "string"}},
                "timeout": {"type": "number"},
                "only_completed": {"type": "boolean"},
                "persist_to_graph": {"type": "boolean"},
                "reason": {"type": "string"},
                "container": {"type": "string"},
            },
            "required": ["action", "workspace"],
            "additionalProperties": True,
        },
    },
    {
        "name": "wallfacer_closure",
        "description": (
            "Generate a Coding-Agent remediation brief, verify proof-of-closure for an attack "
            "chain, or replay a multi-step stateful closure sequence with benign control checks. "
            "Required keys by action: "
            "brief(chain_id; optional preferred_action/verify/sandbox); "
            "close_chain(chain_id; optional apply_sandbox/action_type/require_control_check/include_pr_evidence/container/sandbox); "
            "replay_stateful(attack_receipt_ids|attack_steps; optional finding_id/attack_indicator_quote/benign_steps)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["brief", "close_chain", "replay_stateful"],
                    "description": "Closure operation to perform.",
                },
                "workspace": {"type": "string", "description": "Workspace directory path."},
                "include_cves": {"type": "boolean"},
                "min_cve_severity": {"type": "string", "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"]},
                "sandbox": {"type": "string", "enum": ["local_rule", "live"]},
                "chain_id": {"type": "string"},
                "preferred_action": {"type": "string"},
                "verify": {"type": "boolean"},
                "apply_sandbox": {"type": "boolean"},
                "action_type": {"type": "string"},
                "require_control_check": {"type": "boolean"},
                "include_pr_evidence": {"type": "boolean"},
                "container": {"type": "string"},
                "finding_id": {"type": "string"},
                "attack_receipt_ids": {"type": "array", "items": {"type": "string"}},
                "attack_steps": {"type": "array", "items": {"type": "object"}},
                "attack_indicator_quote": {"type": "string"},
                "benign_steps": {"type": "array", "items": {"type": "object"}},
            },
            "required": ["action", "workspace"],
            "additionalProperties": True,
        },
    },
)


def _pick_selector(
    tool_name: str,
    arguments: dict[str, Any],
    key: str,
    allowed: tuple[str, ...],
) -> str:
    raw = str(arguments.get(key) or "").strip()
    if raw not in allowed:
        raise ValueError(
            f"{tool_name} requires {key!r} in {list(allowed)}; got {raw!r}."
        )
    return raw


def _without(arguments: dict[str, Any], *keys: str) -> dict[str, Any]:
    return {k: v for k, v in arguments.items() if k not in keys}


def dispatch_canonical_tool(
    server: Any,
    name: str,
    arguments: dict[str, Any],
) -> dict[str, Any] | None:
    """Dispatch a canonical Phase 4 MCP tool call, or return ``None`` if not canonical."""
    def _wrap(res: dict[str, Any]) -> dict[str, Any]:
        return attach_state_envelope(server, name, arguments, res)

    if name == "wallfacer_workspace":
        action = _pick_selector(
            name, arguments, "action", ("discover", "init", "configure_source", "readiness", "status")
        )
        if action == "discover":
            return _wrap(handle_discover_workspace(server, _without(arguments, "action")))
        if action == "init":
            return _wrap(handle_init_workspace(server, _without(arguments, "action")))
        if action == "configure_source":
            forwarded = _without(arguments, "action", "source_action", "operation")
            src_action = arguments.get("source_action") or arguments.get("operation") or "upsert"
            forwarded["action"] = str(src_action)
            return _wrap(handle_configure_source(server, forwarded))
        if action == "readiness":
            return _wrap(handle_check_readiness(server, _without(arguments, "action")))
        return _wrap(handle_workspace_status(server, _without(arguments, "action")))

    if name == "wallfacer_orient":
        view = _pick_selector(name, arguments, "view", ("review_queue", "gaps", "coverage"))
        forwarded = _without(arguments, "view")
        if view == "review_queue":
            return _wrap(handle_get_review_queue(server, forwarded))
        if view == "gaps":
            return _wrap(handle_list_gaps(server, forwarded))
        return _wrap(handle_get_coverage(server, forwarded))

    if name == "wallfacer_graph_query":
        view = _pick_selector(
            name,
            arguments,
            "view",
            ("context", "layer_signals", "exposure_corridors", "unconsumed_signals", "priority_frontier"),
        )
        forwarded = _without(arguments, "view")
        if view == "context":
            return _wrap(handle_context_query(server, forwarded))
        if view == "layer_signals":
            return _wrap(handle_layer_signals(server, forwarded))
        if view == "exposure_corridors":
            return _wrap(handle_exposure_corridors(server, forwarded))
        if view == "unconsumed_signals":
            return _wrap(handle_unconsumed_signals(server, forwarded))
        return _wrap(handle_get_priority_frontier(server, forwarded))

    if name == "wallfacer_verify_anchor":
        return _wrap(handle_verify_layered_anchor(server, arguments))

    if name == "wallfacer_graph_write":
        action = _pick_selector(
            name,
            arguments,
            "action",
            (
                "assert_finding",
                "assert_link",
                "refute_item",
                "record_stateful_finding",
                "anchor_observation",
                "refute_observation",
            ),
        )
        forwarded = _without(arguments, "action")
        if action == "assert_finding":
            return _wrap(handle_assert_finding(server, forwarded))
        if action == "assert_link":
            return _wrap(handle_assert_link(server, forwarded))
        if action == "refute_item":
            return _wrap(handle_refute_item(server, forwarded))
        if action == "record_stateful_finding":
            return _wrap(handle_record_stateful_finding(server, forwarded))
        if action == "anchor_observation":
            return _wrap(handle_anchor_runtime_observation(server, forwarded))
        return _wrap(handle_refute_runtime_observation(server, forwarded))

    if name == "wallfacer_run_pipeline":
        return _wrap(handle_run_pipeline(server, arguments))

    if name == "wallfacer_plan_choke_points":
        return _wrap(handle_plan_choke_points(server, arguments))

    if name == "wallfacer_sandbox_http":
        action = _pick_selector(name, arguments, "action", ("request", "diff", "reset"))
        forwarded = _without(arguments, "action")
        if action == "request":
            return _wrap(handle_sandbox_request(server, forwarded))
        if action == "diff":
            return _wrap(handle_sandbox_diff_request(server, forwarded))
        return _wrap(handle_sandbox_session_reset(server, forwarded))

    if name == "wallfacer_sandbox_probe":
        action = _pick_selector(
            name, arguments, "action", ("verify_gate", "verify_cve_runtime", "submit", "poll", "cancel")
        )
        forwarded = _without(arguments, "action")
        if action == "verify_gate":
            return _wrap(handle_verify_gate(server, forwarded))
        if action == "verify_cve_runtime":
            return _wrap(handle_verify_cve_runtime(server, forwarded))
        if action == "submit":
            return _wrap(handle_submit_sandbox_probe(server, forwarded))
        if action == "poll":
            return _wrap(handle_poll_sandbox_probes(server, forwarded))
        return _wrap(handle_cancel_chain_probes(server, forwarded))

    if name == "wallfacer_closure":
        action = _pick_selector(name, arguments, "action", ("brief", "close_chain", "replay_stateful"))
        forwarded = _without(arguments, "action")
        if action == "brief":
            return _wrap(handle_get_remediation_brief(server, forwarded))
        if action == "close_chain":
            return _wrap(handle_close_chain(server, forwarded))
        return _wrap(handle_replay_stateful_closure(server, forwarded))

    return None


__all__ = [
    "CANONICAL_TOOL_DEFINITIONS",
    "CANONICAL_TOOL_FAMILIES",
    "dispatch_canonical_tool",
]
