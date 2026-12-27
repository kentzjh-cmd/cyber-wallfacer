"""Compact, bounded cross-layer audit brief builder for WallbreakerAgentEngine.

Pure-function aggregation layer that distills high-value signals from the
persistent ``SecurityGraph`` (host posture, unaligned nodes, agent-anchored
code audit findings), ``review_queue`` payloads, and ``AuthMatrixReport``
differentials into a compact prompt-ready :class:`CrossLayerAuditBrief`.

Strict architecture boundary: this module MUST NOT import ``wallfacer.service``;
``review_queue`` is consumed as a plain mapping.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from wallfacer.graph import GraphStore
from wallfacer.graph.aligner import find_unaligned_nodes
from wallfacer.models import (
    ControlLayer,
    GraphProvenance,
    NodeType,
    ReviewStatus,
    SecurityNode,
)
from wallfacer.sandbox.auth_matrix import AuthMatrixReport

DEFAULT_BRIEF_MAX_ITEMS = 12
_TEXT_LIMIT = 220

_SEVERITY_RANK: dict[str, int] = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}
_WEAK_EDR_MODES = frozenset({"none", "detect_only", "disabled", "off", "audit"})
_FAILED_CONTROL_STATUSES = frozenset({"failed", "weak", "missing", "disabled", "off"})
_ANON_ROLE_NAMES = frozenset({"anon", "anonymous", "unauthenticated", "none"})
_PRIVILEGED_ROLE_TOKENS = ("admin", "root", "super", "owner")
_SENSITIVE_PATH_HINTS = (
    "/admin",
    "/api",
    "/export",
    "/invoice",
    "/user",
    "/order",
    "/config",
    "/setting",
    "/backup",
    "/internal",
    "id=",
)
_PERIMETER_NODE_PRIORITY: dict[NodeType, int] = {
    NodeType.INGRESS_ROUTE: 0,
    NodeType.NETWORK_ENTRY: 1,
    NodeType.CODE_ENDPOINT: 2,
    NodeType.WAF_POLICY: 3,
    NodeType.WAF_RULE: 4,
    NodeType.HOST: 5,
}
_AUDIT_NODE_PRIORITY: dict[NodeType, int] = {
    NodeType.CODE_SINK: 0,
    NodeType.RUNTIME_OBSERVATION: 1,
    NodeType.VULNERABILITY: 2,
    NodeType.CODE_ENDPOINT: 3,
}


def _truncate(text: Any, limit: int = _TEXT_LIMIT) -> str:
    cleaned = " ".join(str(text or "").split())
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: max(1, limit - 3)] + "..."


_VALID_PROFILE_TIERS = frozenset({"anonymous", "low_priv", "privileged"})


def _is_privileged_role(role: str) -> bool:
    low = role.strip().lower()
    return any(tok in low for tok in _PRIVILEGED_ROLE_TOKENS)


def classify_auth_profile_tier(
    name: str,
    config: Mapping[str, Any] | None = None,
) -> tuple[str, bool]:
    """Classify a workspace auth profile into ``(tier, is_baseline_oracle)``.

    Tiers are domain-agnostic: ``anonymous`` (Tier 0), ``low_priv`` (Tier 1
    starting foothold / self-registered user), and ``privileged`` (Tier 2
    reference oracle for differential boundary verification).
    """
    low = name.strip().lower()
    raw_tier = (
        str(config.get("tier") or "").strip().lower()
        if isinstance(config, Mapping)
        else ""
    )
    if raw_tier in _VALID_PROFILE_TIERS:
        tier = raw_tier
    elif low in _ANON_ROLE_NAMES:
        tier = "anonymous"
    elif _is_privileged_role(low):
        tier = "privileged"
    else:
        tier = "low_priv"

    if isinstance(config, Mapping) and "is_baseline_oracle" in config:
        is_oracle = bool(config.get("is_baseline_oracle"))
    else:
        is_oracle = tier == "privileged"
    return tier, is_oracle


def _is_sensitive_path(path: str) -> bool:
    low = path.strip().lower()
    return any(hint in low for hint in _SENSITIVE_PATH_HINTS)


@dataclass(frozen=True, slots=True)
class CrossLayerAuditBrief:
    """Compact multi-layer context injected into Stage 3/4 WallbreakerAgentEngine."""

    project_id: str
    host_posture_weaknesses: tuple[dict[str, Any], ...] = ()
    perimeter_review_items: tuple[dict[str, Any], ...] = ()
    auth_matrix_anomalies: tuple[dict[str, Any], ...] = ()
    available_auth_profiles: tuple[str, ...] = ()
    auth_profile_tiers: tuple[tuple[str, str], ...] = ()
    baseline_oracle_profiles: tuple[str, ...] = ()
    code_audit_highlights: tuple[dict[str, Any], ...] = ()
    config_recon_handoffs: tuple[dict[str, Any], ...] = ()

    def has_actionable_context(self) -> bool:
        """Return whether any cross-layer signal warrants active verification."""
        return bool(
            self.host_posture_weaknesses
            or self.perimeter_review_items
            or self.auth_matrix_anomalies
            or self.code_audit_highlights
            or self.config_recon_handoffs
        )

    def to_prompt_dict(self) -> dict[str, Any]:
        """Serialize into a compact, JSON-safe dictionary for LLM prompt injection."""
        payload: dict[str, Any] = {
            "project_id": self.project_id,
            "available_auth_profiles": list(self.available_auth_profiles),
        }
        if self.auth_profile_tiers:
            payload["auth_profile_tiers"] = dict(self.auth_profile_tiers)
        if self.baseline_oracle_profiles:
            payload["baseline_oracle_profiles"] = list(self.baseline_oracle_profiles)
        if self.host_posture_weaknesses:
            payload["host_posture_weaknesses"] = list(self.host_posture_weaknesses)
        if self.perimeter_review_items:
            payload["perimeter_review_items"] = list(self.perimeter_review_items)
        if self.auth_matrix_anomalies:
            payload["auth_matrix_anomalies"] = list(self.auth_matrix_anomalies)
        if self.code_audit_highlights:
            payload["code_audit_highlights"] = list(self.code_audit_highlights)
        if self.config_recon_handoffs:
            payload["config_recon_handoffs"] = list(self.config_recon_handoffs)
        return payload


def _extract_host_posture_weaknesses(
    nodes: Sequence[SecurityNode],
    limit: int,
) -> tuple[dict[str, Any], ...]:
    items: list[tuple[int, str, dict[str, Any]]] = []
    seen: set[tuple[str, str]] = set()

    def _add(sev: str, node_id: str, category: str, entry: dict[str, Any]) -> None:
        key = (node_id, category)
        if key in seen:
            return
        seen.add(key)
        rank = _SEVERITY_RANK.get(sev.upper(), 9)
        items.append((rank, f"{node_id}:{category}", entry))

    for node in nodes:
        attrs = node.attributes or {}
        if node.node_type == NodeType.BASELINE_CONTROL:
            status = str(attrs.get("status") or "").strip().lower()
            sev = str(attrs.get("severity") or "MEDIUM").strip().upper()
            is_host_posture = attrs.get("scanner") == "host-posture-offline"
            if (
                status in _FAILED_CONTROL_STATUSES
                or is_host_posture
                or (node.layer == ControlLayer.HOST and sev in ("CRITICAL", "HIGH"))
            ):
                category = str(attrs.get("category") or "host_baseline")
                entry: dict[str, Any] = {
                    "node_id": node.node_id,
                    "category": category,
                    "severity": sev,
                    "summary": _truncate(node.name),
                }
                if node.evidence and node.evidence[0].location:
                    entry["location"] = _truncate(node.evidence[0].location, 120)
                _add(sev, node.node_id, category, entry)
            continue

        if node.node_type == NodeType.HOST and node.layer == ControlLayer.HOST:
            edr_mode = str(attrs.get("edr_mode") or "").strip().lower()
            if edr_mode in _WEAK_EDR_MODES:
                _add(
                    "HIGH",
                    node.node_id,
                    "edr_posture",
                    {
                        "node_id": node.node_id,
                        "category": "edr_posture",
                        "severity": "HIGH",
                        "summary": f"Host {node.name} EDR mode is '{edr_mode}'",
                    },
                )
            weak_flags: list[str] = []
            if attrs.get("writable_configs"):
                weak_flags.append(f"writable_configs={_truncate(attrs['writable_configs'], 80)}")
            if isinstance(attrs.get("systemd_sandbox"), Mapping):
                off_keys = [
                    str(k)
                    for k, v in attrs["systemd_sandbox"].items()
                    if v is False or str(v).strip().lower() in ("false", "no", "off", "disabled")
                ]
                if off_keys:
                    weak_flags.append(f"systemd_sandbox_off={','.join(sorted(off_keys)[:5])}")
            for rt_key in ("disable_functions", "open_basedir"):
                if rt_key in attrs and str(attrs.get(rt_key) or "").strip().lower() in ("", "none", "off"):
                    weak_flags.append(f"{rt_key}=missing")
            if weak_flags:
                _add(
                    "HIGH",
                    node.node_id,
                    "host_config_weakness",
                    {
                        "node_id": node.node_id,
                        "category": "host_config_weakness",
                        "severity": "HIGH",
                        "summary": _truncate(f"Host {node.name}: " + "; ".join(weak_flags)),
                    },
                )
            continue

        if node.node_type in (NodeType.EDR_AGENT, NodeType.EDR_POLICY):
            mode = str(
                attrs.get("policy_mode")
                or attrs.get("mode")
                or attrs.get("enforcement_mode")
                or attrs.get("edr_mode")
                or ""
            ).strip().lower()
            if mode in _WEAK_EDR_MODES:
                _add(
                    "HIGH",
                    node.node_id,
                    "edr_enforcement",
                    {
                        "node_id": node.node_id,
                        "category": "edr_enforcement",
                        "severity": "HIGH",
                        "summary": _truncate(f"EDR {node.name} enforcement mode is '{mode}'"),
                    },
                )

    items.sort(key=lambda row: (row[0], row[1]))
    return tuple(row[2] for row in items[:limit])


def _extract_perimeter_review_items(
    store: GraphStore,
    project_id: str,
    review_queue: Mapping[str, Any] | None,
    limit: int,
) -> tuple[dict[str, Any], ...]:
    collected: list[dict[str, Any]] = []
    seen_node_ids: set[str] = set()
    prio_rank = {"high": 0, "medium": 1, "low": 2}

    if isinstance(review_queue, Mapping):
        raw_items = review_queue.get("items") or ()
        filtered: list[tuple[int, str, dict[str, Any]]] = []
        for item in raw_items:
            if not isinstance(item, Mapping):
                continue
            status = str(item.get("review_status") or ReviewStatus.UNREVIEWED.value).strip().lower()
            kind = str(item.get("kind") or "").strip()
            if status != ReviewStatus.UNREVIEWED.value:
                continue
            if kind not in ("web_proxy_config", "public_entrypoint"):
                continue
            compact: dict[str, Any] = {
                "item_id": str(item.get("item_id") or ""),
                "kind": kind,
                "priority": str(item.get("priority") or "high"),
            }
            for field_name in ("node_id", "name", "location", "layer"):
                val = str(item.get(field_name) or "").strip()
                if val:
                    compact[field_name] = _truncate(val, 140)
            if compact.get("node_id"):
                seen_node_ids.add(str(compact["node_id"]))
            filtered.append((prio_rank.get(compact["priority"], 9), compact["item_id"], compact))
        filtered.sort(key=lambda row: (row[0], row[1]))
        for _, _, entry in filtered:
            if len(collected) >= limit:
                return tuple(collected)
            collected.append(entry)

    remaining = limit - len(collected)
    if remaining <= 0:
        return tuple(collected)

    unaligned_candidates: list[tuple[int, str, dict[str, Any]]] = []
    for nid in find_unaligned_nodes(store, project_id=project_id):
        if nid in seen_node_ids:
            continue
        node = store.get_node(nid, project_id=project_id)
        if node is None:
            continue
        unaligned_candidates.append(
            (
                _PERIMETER_NODE_PRIORITY.get(node.node_type, 9),
                nid,
                {
                    "kind": "unaligned_node",
                    "node_id": nid,
                    "name": _truncate(node.name, 140),
                    "layer": node.layer.value,
                    "node_type": node.node_type.value,
                },
            )
        )
    unaligned_candidates.sort(key=lambda row: (row[0], row[1]))
    collected.extend(row[2] for row in unaligned_candidates[:remaining])
    return tuple(collected)


def _extract_auth_matrix_context(
    auth_matrix: AuthMatrixReport | Mapping[str, Any] | None,
    auth_profiles: Sequence[str] | Mapping[str, Any] | None,
    limit: int,
) -> tuple[tuple[dict[str, Any], ...], tuple[str, ...]]:
    profiles: list[str] = []

    def _add_profile(name: Any) -> None:
        cleaned = str(name or "").strip()
        if cleaned and cleaned.lower() not in _ANON_ROLE_NAMES and cleaned not in profiles:
            profiles.append(cleaned)

    if isinstance(auth_profiles, Mapping):
        for k in auth_profiles:
            _add_profile(k)
    elif auth_profiles is not None:
        for k in auth_profiles:
            _add_profile(k)

    if auth_matrix is None:
        return (), tuple(profiles)

    if isinstance(auth_matrix, AuthMatrixReport):
        raw_rows = [r.to_dict() for r in auth_matrix.results]
        anon_exposures = set(auth_matrix.anon_exposures)
        role_login_status = dict(auth_matrix.role_login_status)
    else:
        raw_rows = [dict(r) for r in (auth_matrix.get("results") or ()) if isinstance(r, Mapping)]
        anon_exposures = {str(p) for p in (auth_matrix.get("anon_exposures") or ()) if str(p)}
        raw_login = auth_matrix.get("role_login_status")
        role_login_status = dict(raw_login) if isinstance(raw_login, Mapping) else {}

    for role_name in role_login_status:
        _add_profile(role_name)

    by_path: dict[str, list[dict[str, Any]]] = {}
    for row in raw_rows:
        path = str(row.get("path") or "").strip()
        if path:
            by_path.setdefault(path, []).append(row)

    profile_cfg_map = auth_profiles if isinstance(auth_profiles, Mapping) else {}

    def _role_is_privileged(role: str) -> bool:
        raw_cfg = profile_cfg_map.get(role)
        tier, _ = classify_auth_profile_tier(
            role,
            raw_cfg if isinstance(raw_cfg, Mapping) else None,
        )
        return tier == "privileged"

    anomalies: list[tuple[int, str, dict[str, Any]]] = []
    for path, rows in by_path.items():
        statuses = {
            str(r.get("role") or ""): int(r.get("status") or 0)
            for r in rows
            if str(r.get("role") or "")
        }
        anon_allowed = path in anon_exposures or any(
            str(r.get("role") or "").strip().lower() in _ANON_ROLE_NAMES
            and str(r.get("verdict") or "").upper() == "ALLOWED"
            for r in rows
        )
        allowed_auth_roles = [
            str(r.get("role") or "").strip()
            for r in rows
            if str(r.get("role") or "").strip().lower() not in _ANON_ROLE_NAMES
            and str(r.get("verdict") or "").upper() == "ALLOWED"
        ]
        admin_roles = sorted({r for r in allowed_auth_roles if _role_is_privileged(r)})
        non_admin_roles = sorted({r for r in allowed_auth_roles if not _role_is_privileged(r)})
        sens_rank = 0 if _is_sensitive_path(path) else 1

        if anon_allowed:
            anomalies.append(
                (
                    sens_rank,
                    f"0:{path}",
                    {
                        "kind": "anonymous_exposure",
                        "path": path,
                        "statuses": statuses,
                        "roles_allowed": sorted({"anon", *allowed_auth_roles}),
                    },
                )
            )
        elif admin_roles and non_admin_roles:
            anomalies.append(
                (
                    sens_rank,
                    f"1:{path}",
                    {
                        "kind": "cross_role_parity",
                        "path": path,
                        "admin_roles": admin_roles,
                        "non_admin_roles": non_admin_roles,
                        "statuses": statuses,
                    },
                )
            )

    anomalies.sort(key=lambda row: (row[0], row[1]))
    return tuple(row[2] for row in anomalies[:limit]), tuple(profiles)


def _extract_code_audit_highlights(
    nodes: Sequence[SecurityNode],
    limit: int,
) -> tuple[dict[str, Any], ...]:
    highlights: list[tuple[int, int, str, dict[str, Any]]] = []
    for node in nodes:
        attrs = node.attributes or {}
        if node.provenance is not GraphProvenance.AGENT_ANCHORED:
            continue
        if node.review_status is ReviewStatus.REFUTED:
            continue
        sev = str(attrs.get("severity") or "MEDIUM").strip().upper()
        entry: dict[str, Any] = {
            "node_id": node.node_id,
            "node_type": node.node_type.value,
            "name": _truncate(node.name, 160),
            "review_status": node.review_status.value,
        }
        for field_name in ("vuln_type", "severity", "file", "entry_point"):
            val = str(attrs.get(field_name) or "").strip()
            if val:
                entry[field_name] = _truncate(val, 140)
        if attrs.get("line"):
            entry["line"] = attrs["line"]
        highlights.append(
            (
                _AUDIT_NODE_PRIORITY.get(node.node_type, 9),
                _SEVERITY_RANK.get(sev, 9),
                node.node_id,
                entry,
            )
        )
    highlights.sort(key=lambda row: (row[0], row[1], row[2]))
    return tuple(row[3] for row in highlights[:limit])


def _extract_config_recon_handoffs(
    exploration_hints: Sequence[Mapping[str, Any]] | None,
    limit: int,
) -> tuple[dict[str, Any], ...]:
    if not exploration_hints:
        return ()
    prio_rank = {"high": 0, "medium": 1, "low": 2}
    items: list[tuple[int, str, dict[str, Any]]] = []
    for hint in exploration_hints:
        if not isinstance(hint, Mapping):
            continue
        raw_attrs = hint.get("attributes")
        attrs: Mapping[str, Any] = raw_attrs if isinstance(raw_attrs, Mapping) else {}
        if str(attrs.get("handoff_target") or "").strip().lower() != "code_audit":
            continue
        prio = str(attrs.get("priority") or "high").strip().lower()
        entry: dict[str, Any] = {
            "hint_id": str(hint.get("node_id") or ""),
            "priority": prio,
            "target_area": _truncate(attrs.get("target_area") or hint.get("title") or "", 140),
            "reason": _truncate(hint.get("summary") or "", 200),
        }
        for key in ("route_or_path", "config_evidence_ref", "asset_node_id"):
            val = str(attrs.get(key) or "").strip()
            if val:
                entry[key] = _truncate(val, 140)
        if isinstance(attrs.get("suspected_vuln_types"), (list, tuple)):
            entry["suspected_vuln_types"] = [
                str(v) for v in attrs["suspected_vuln_types"] if str(v).strip()
            ][:6]
        items.append((prio_rank.get(prio, 9), entry["hint_id"] or entry["target_area"], entry))
    items.sort(key=lambda row: (row[0], row[1]))
    return tuple(row[2] for row in items[:limit])


def build_cross_layer_brief(
    store: GraphStore,
    project_id: str = "default",
    *,
    review_queue: Mapping[str, Any] | None = None,
    auth_matrix: AuthMatrixReport | Mapping[str, Any] | None = None,
    auth_profiles: Sequence[str] | Mapping[str, Any] | None = None,
    exploration_hints: Sequence[Mapping[str, Any]] | None = None,
    max_items: int = DEFAULT_BRIEF_MAX_ITEMS,
) -> CrossLayerAuditBrief:
    """Aggregate bounded cross-layer signals from graph, review queue, and auth matrix."""
    limit = max(1, int(max_items))
    nodes = store.list_nodes(project_id=project_id)
    host_weaknesses = _extract_host_posture_weaknesses(nodes, limit)
    perimeter_items = _extract_perimeter_review_items(store, project_id, review_queue, limit)
    auth_anomalies, profiles = _extract_auth_matrix_context(auth_matrix, auth_profiles, limit)
    tier_pairs: list[tuple[str, str]] = []
    oracle_profiles: list[str] = []
    profile_cfg_map = auth_profiles if isinstance(auth_profiles, Mapping) else {}
    for prof_name in profiles:
        raw_cfg = profile_cfg_map.get(prof_name)
        tier, is_oracle = classify_auth_profile_tier(
            prof_name, raw_cfg if isinstance(raw_cfg, Mapping) else None
        )
        tier_pairs.append((prof_name, tier))
        if is_oracle:
            oracle_profiles.append(prof_name)
    code_highlights = _extract_code_audit_highlights(nodes, limit)
    config_handoffs = _extract_config_recon_handoffs(exploration_hints, limit)
    return CrossLayerAuditBrief(
        project_id=project_id,
        host_posture_weaknesses=host_weaknesses,
        perimeter_review_items=perimeter_items,
        auth_matrix_anomalies=auth_anomalies,
        available_auth_profiles=profiles,
        auth_profile_tiers=tuple(tier_pairs),
        baseline_oracle_profiles=tuple(oracle_profiles),
        code_audit_highlights=code_highlights,
        config_recon_handoffs=config_handoffs,
    )


__all__ = [
    "DEFAULT_BRIEF_MAX_ITEMS",
    "CrossLayerAuditBrief",
    "build_cross_layer_brief",
    "classify_auth_profile_tier",
]
