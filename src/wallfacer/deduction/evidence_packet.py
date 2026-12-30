"""Deterministic round-0 evidence packet assembler for short N8 investigation episodes."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from wallfacer.deduction.frontier import UncertaintyItem
from wallfacer.graph import GraphStore
from wallfacer.guardrails import Redactor, RegexRedactor
from wallfacer.guardrails.confinement import _normalize_roots, resolve_confined_path
from wallfacer.models import AttackChain, NodeType, SecurityNode

_PERIMETER_TYPES = frozenset({NodeType.INGRESS_ROUTE, NodeType.WAF_POLICY, NodeType.WAF_RULE})


@dataclass(frozen=True, slots=True)
class RoundZeroEvidencePacket:
    """Self-contained turn-0 context replacing warm-up read/lookup tool calls."""

    item_id: str
    kind: str
    mode: str
    anchor_node_id: str
    one_hop_topology: dict[str, Any]
    sink_code_window: dict[str, Any] | None = None
    perimeter_configs: tuple[dict[str, Any], ...] = ()
    auth_profiles: tuple[str, ...] = ()
    auth_profile_tiers: dict[str, str] | None = None

    def to_prompt_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "item_id": self.item_id,
            "kind": self.kind,
            "mode": self.mode,
            "anchor_node_id": self.anchor_node_id,
            "one_hop_topology": self.one_hop_topology,
            "auth_profiles": list(self.auth_profiles),
        }
        if self.auth_profile_tiers:
            payload["auth_profile_tiers"] = dict(self.auth_profile_tiers)
        if self.sink_code_window is not None:
            payload["sink_code_window"] = self.sink_code_window
        if self.perimeter_configs:
            payload["perimeter_configs"] = list(self.perimeter_configs)
        return payload

    def render_user_message(self) -> str:
        """Render a compact, deterministic JSON block for the first user turn."""
        return (
            "## Preloaded Round-0 Evidence Packet\n"
            "```json\n"
            + json.dumps(self.to_prompt_dict(), ensure_ascii=False, sort_keys=True)
            + "\n```"
        )


def _node_summary(node: SecurityNode, redactor: Redactor) -> dict[str, Any]:
    attrs = node.attributes or {}
    slim = {
        k: redactor.redact_text(str(attrs[k]))[:160]
        for k in ("path", "path_prefix", "method", "file", "line", "vuln_type", "severity", "mode", "enabled", "auth_level", "reachability_status", "policy_id")
        if attrs.get(k) not in (None, "")
    }
    return {
        "node_id": node.node_id,
        "node_type": node.node_type.value,
        "layer": node.layer.value,
        "name": redactor.redact_text(node.name)[:120],
        **({"attrs": slim} if slim else {}),
    }


def _read_sink_code_window(
    node: SecurityNode | None,
    workspace_root: str | Path | None,
    allowed_roots: Sequence[str | Path],
    redactor: Redactor,
    window: int,
) -> dict[str, Any] | None:
    if node is None or workspace_root is None:
        return None
    raw_file = str((node.attributes or {}).get("file") or "").strip()
    if not raw_file and node.evidence and ":" in node.evidence[0].location:
        raw_file = node.evidence[0].location.rsplit(":", 1)[0].strip()
    if not raw_file:
        return None
    try:
        roots = _normalize_roots(workspace_root, allowed_roots or None)
        resolved, _matched = resolve_confined_path(roots, raw_file)
        if not resolved.is_file() and "/" in raw_file:
            resolved, _matched = resolve_confined_path(roots, raw_file.split("/", 1)[1])
        if not resolved.is_file():
            return None
        lines = resolved.read_text(encoding="utf-8", errors="replace").splitlines()
    except Exception:  # noqa: BLE001
        return None
    if not lines:
        return None
    raw_line = (node.attributes or {}).get("line")
    try:
        center = int(raw_line) if raw_line is not None else 1
    except (TypeError, ValueError):
        center = 1
    center = max(1, min(len(lines), center))
    start = max(1, center - max(1, window))
    end = min(len(lines), center + max(1, window))
    snippet = "\n".join(redactor.redact_text(f"{ln}: {lines[ln - 1][:240]}") for ln in range(start, end + 1))
    return {"path": raw_file, "start_line": start, "end_line": end, "total_lines": len(lines), "content": snippet}


def _collect_perimeter_configs(
    store: GraphStore,
    project_id: str,
    seed_ids: Sequence[str],
    redactor: Redactor,
    *,
    limit: int = 8,
) -> tuple[dict[str, Any], ...]:
    visited: set[str] = set()
    frontier: list[tuple[str, int]] = [(sid, 0) for sid in seed_ids if sid]
    found: list[dict[str, Any]] = []
    while frontier and len(found) < limit:
        nid, depth = frontier.pop(0)
        if nid in visited:
            continue
        visited.add(nid)
        node = store.get_node(nid, project_id=project_id)
        if node is None:
            continue
        if node.node_type in _PERIMETER_TYPES:
            attrs = node.attributes or {}
            entry: dict[str, Any] = _node_summary(node, redactor)
            for key in ("pattern", "regex", "action", "scope_path", "upstream_target", "host", "msg"):
                if attrs.get(key) not in (None, ""):
                    entry[key] = redactor.redact_text(str(attrs[key]))[:200]
            found.append(entry)
        if depth < 2:
            for e in store.incoming(nid, project_id=project_id):
                if e.source_id not in visited:
                    frontier.append((e.source_id, depth + 1))
            for e in store.outgoing(nid, project_id=project_id):
                if e.target_id not in visited:
                    frontier.append((e.target_id, depth + 1))
    return tuple(found)


def assemble_evidence_packet(
    store: GraphStore,
    item: UncertaintyItem,
    *,
    project_id: str = "default",
    chain: AttackChain | None = None,
    workspace_root: str | Path | None = None,
    allowed_roots: Sequence[str | Path] = (),
    redactor: Redactor | None = None,
    auth_profiles: Sequence[str] = (),
    auth_profile_tiers: Mapping[str, str] | None = None,
    code_window_lines: int = 30,
) -> RoundZeroEvidencePacket:
    """Deterministically assemble 1-hop topology, sink code window, perimeter rules, and auth profiles."""
    active_redactor = redactor if redactor is not None else RegexRedactor()
    anchor = store.get_node(item.anchor_node_id, project_id=project_id)
    incoming = [
        {"relation": getattr(e.relation, "value", str(e.relation)), "source_id": e.source_id}
        for e in store.incoming(item.anchor_node_id, project_id=project_id)[:12]
    ]
    outgoing = [
        {"relation": getattr(e.relation, "value", str(e.relation)), "target_id": e.target_id}
        for e in store.outgoing(item.anchor_node_id, project_id=project_id)[:12]
    ]
    neighbor_ids = list(dict.fromkeys([*(r["source_id"] for r in incoming), *(r["target_id"] for r in outgoing)]))[:12]
    neighbors = [
        _node_summary(n, active_redactor)
        for nid in neighbor_ids
        if (n := store.get_node(nid, project_id=project_id)) is not None
    ]
    topo: dict[str, Any] = {
        "anchor": _node_summary(anchor, active_redactor) if anchor is not None else {"node_id": item.anchor_node_id},
        "incoming": incoming,
        "outgoing": outgoing,
        "neighbors": neighbors,
    }
    seed_ids = [item.anchor_node_id, *(chain.path_node_ids if chain is not None else ())]
    return RoundZeroEvidencePacket(
        item_id=item.item_id,
        kind=item.kind,
        mode=item.mode,
        anchor_node_id=item.anchor_node_id,
        one_hop_topology=topo,
        sink_code_window=_read_sink_code_window(anchor, workspace_root, allowed_roots, active_redactor, code_window_lines),
        perimeter_configs=_collect_perimeter_configs(store, project_id, seed_ids, active_redactor),
        auth_profiles=tuple(str(p) for p in auth_profiles if str(p).strip()),
        auth_profile_tiers={str(k): str(v) for k, v in (auth_profile_tiers or {}).items()},
    )


__all__ = ["RoundZeroEvidencePacket", "assemble_evidence_packet"]
