"""Compact, bounded cross-layer audit brief builder for WallbreakerAgentEngine."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from wallfacer.graph import GraphStore
from wallfacer.graph.aligner import find_unaligned_nodes
from wallfacer.models import ControlLayer, GraphProvenance, NodeType, ReviewStatus, SecurityNode
from wallfacer.sandbox.auth_matrix import AuthMatrixReport

DEFAULT_BRIEF_MAX_ITEMS = 12
_TEXT_LIMIT = 220
_SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
_WEAK_EDR_MODES = frozenset({"none", "detect_only", "disabled", "off", "audit"})
_FAILED_CONTROL_STATUSES = frozenset({"failed", "weak", "missing", "disabled", "off"})
_ANON_ROLE_NAMES = frozenset({"anon", "anonymous", "unauthenticated", "none"})
_PRIVILEGED_ROLE_TOKENS = ("admin", "root", "super", "owner")
_VALID_PROFILE_TIERS = frozenset({"anonymous", "low_priv", "privileged"})
_SENSITIVE_PATH_HINTS = ("/admin", "/api", "/export", "/invoice", "/user", "/order", "/config", "/setting", "/backup", "/internal", "id=")
_PERIMETER_NODE_PRIORITY = {
    NodeType.INGRESS_ROUTE: 0, NodeType.NETWORK_ENTRY: 1, NodeType.CODE_ENDPOINT: 2,
    NodeType.WAF_POLICY: 3, NodeType.WAF_RULE: 4, NodeType.HOST: 5,
}
_AUDIT_NODE_PRIORITY = {NodeType.CODE_SINK: 0, NodeType.RUNTIME_OBSERVATION: 1, NodeType.VULNERABILITY: 2, NodeType.CODE_ENDPOINT: 3}
_PRIO_RANK = {"high": 0, "medium": 1, "low": 2}


def _truncate(text: Any, limit: int = _TEXT_LIMIT) -> str:
    cleaned = " ".join(str(text or "").split())
    return cleaned if len(cleaned) <= limit else cleaned[: max(1, limit - 3)] + "..."


def _is_privileged_role(role: str) -> bool:
    low = role.strip().lower()
    return any(tok in low for tok in _PRIVILEGED_ROLE_TOKENS)


def classify_auth_profile_tier(name: str, config: Mapping[str, Any] | None = None) -> tuple[str, bool]:
    """Classify a workspace auth profile into ``(tier, is_baseline_oracle)``."""
    low = name.strip().lower()
    raw_tier = str(config.get("tier") or "").strip().lower() if isinstance(config, Mapping) else ""
    tier = (
        raw_tier
        if raw_tier in _VALID_PROFILE_TIERS
        else (
            "anonymous"
            if low in _ANON_ROLE_NAMES
            else ("privileged" if _is_privileged_role(low) else "low_priv")
        )
    )
    is_oracle = bool(config["is_baseline_oracle"]) if isinstance(config, Mapping) and "is_baseline_oracle" in config else (tier == "privileged")
    return tier, is_oracle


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
        return bool(
            self.host_posture_weaknesses
            or self.perimeter_review_items
            or self.auth_matrix_anomalies
            or self.code_audit_highlights
            or self.config_recon_handoffs
        )

    def to_prompt_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"project_id": self.project_id, "available_auth_profiles": list(self.available_auth_profiles)}
        if self.auth_profile_tiers:
            payload["auth_profile_tiers"] = dict(self.auth_profile_tiers)
        for key in (
            "baseline_oracle_profiles",
            "host_posture_weaknesses",
            "perimeter_review_items",
            "auth_matrix_anomalies",
            "code_audit_highlights",
            "config_recon_handoffs",
        ):
            val = getattr(self, key)
            if val:
                payload[key] = list(val)
        return payload


def _extract_host_posture_weaknesses(nodes: Sequence[SecurityNode], limit: int) -> tuple[dict[str, Any], ...]:
    items: list[tuple[int, str, dict[str, Any]]] = []
    seen: set[tuple[str, str]] = set()

    def _add(sev: str, nid: str, cat: str, summary: str, location: str = "") -> None:
        if (nid, cat) in seen:
            return
        seen.add((nid, cat))
        entry: dict[str, Any] = {"node_id": nid, "category": cat, "severity": sev, "summary": _truncate(summary)}
        if location:
            entry["location"] = _truncate(location, 120)
        items.append((_SEVERITY_RANK.get(sev.upper(), 9), f"{nid}:{cat}", entry))

    for node in nodes:
        attrs = node.attributes or {}
        if node.node_type == NodeType.BASELINE_CONTROL:
            status, sev = str(attrs.get("status") or "").strip().lower(), str(attrs.get("severity") or "MEDIUM").strip().upper()
            if (
                status in _FAILED_CONTROL_STATUSES
                or attrs.get("scanner") == "host-posture-offline"
                or (node.layer == ControlLayer.HOST and sev in ("CRITICAL", "HIGH"))
            ):
                loc = node.evidence[0].location if node.evidence and node.evidence[0].location else ""
                _add(sev, node.node_id, str(attrs.get("category") or "host_baseline"), node.name, loc)
        elif node.node_type == NodeType.HOST and node.layer == ControlLayer.HOST:
            edr_mode = str(attrs.get("edr_mode") or "").strip().lower()
            if edr_mode in _WEAK_EDR_MODES:
                _add("HIGH", node.node_id, "edr_posture", f"Host {node.name} EDR mode is '{edr_mode}'")
            weak = ([f"writable_configs={_truncate(attrs['writable_configs'], 80)}"] if attrs.get("writable_configs") else [])
            if isinstance(attrs.get("systemd_sandbox"), Mapping):
                off = sorted(str(k) for k, v in attrs["systemd_sandbox"].items() if v is False or str(v).strip().lower() in ("false", "no", "off", "disabled"))
                if off:
                    weak.append(f"systemd_sandbox_off={','.join(off[:5])}")
            weak.extend(
                f"{k}=missing"
                for k in ("disable_functions", "open_basedir")
                if k in attrs and str(attrs.get(k) or "").strip().lower() in ("", "none", "off")
            )
            if weak:
                _add("HIGH", node.node_id, "host_config_weakness", f"Host {node.name}: " + "; ".join(weak))
        elif node.node_type in (NodeType.EDR_AGENT, NodeType.EDR_POLICY):
            mode = str(attrs.get("policy_mode") or attrs.get("mode") or attrs.get("enforcement_mode") or attrs.get("edr_mode") or "").strip().lower()
            if mode in _WEAK_EDR_MODES:
                _add("HIGH", node.node_id, "edr_enforcement", f"EDR {node.name} enforcement mode is '{mode}'")

    items.sort(key=lambda row: (row[0], row[1]))
    return tuple(row[2] for row in items[:limit])


def _extract_perimeter_review_items(store: GraphStore, project_id: str, review_queue: Mapping[str, Any] | None, limit: int) -> tuple[dict[str, Any], ...]:
    collected: list[dict[str, Any]] = []
    seen: set[str] = set()
    if isinstance(review_queue, Mapping):
        filtered: list[tuple[int, str, dict[str, Any]]] = []
        for item in review_queue.get("items") or ():
            if not isinstance(item, Mapping):
                continue
            status = str(item.get("review_status") or ReviewStatus.UNREVIEWED.value).strip().lower()
            kind = str(item.get("kind") or "").strip()
            if status != ReviewStatus.UNREVIEWED.value or kind not in ("web_proxy_config", "public_entrypoint"):
                continue
            compact: dict[str, Any] = {"item_id": str(item.get("item_id") or ""), "kind": kind, "priority": str(item.get("priority") or "high")}
            for fn in ("node_id", "name", "location", "layer"):
                if (val := str(item.get(fn) or "").strip()):
                    compact[fn] = _truncate(val, 140)
            if compact.get("node_id"):
                seen.add(str(compact["node_id"]))
            filtered.append((_PRIO_RANK.get(compact["priority"], 9), compact["item_id"], compact))
        filtered.sort(key=lambda row: (row[0], row[1]))
        collected.extend(row[2] for row in filtered[:limit])
    if len(collected) >= limit:
        return tuple(collected)
    unaligned = [
        (
            _PERIMETER_NODE_PRIORITY.get(n.node_type, 9),
            nid,
            {
                "kind": "unaligned_node",
                "node_id": nid,
                "name": _truncate(n.name, 140),
                "layer": n.layer.value,
                "node_type": n.node_type.value,
            },
        )
        for nid in find_unaligned_nodes(store, project_id=project_id)
        if nid not in seen and (n := store.get_node(nid, project_id=project_id)) is not None
    ]
    unaligned.sort(key=lambda row: (row[0], row[1]))
    return tuple([*collected, *(row[2] for row in unaligned[: limit - len(collected)])])


def _extract_auth_matrix_context(
    auth_matrix: AuthMatrixReport | Mapping[str, Any] | None,
    auth_profiles: Sequence[str] | Mapping[str, Any] | None,
    limit: int,
) -> tuple[tuple[dict[str, Any], ...], tuple[str, ...]]:
    profiles: list[str] = []

    def _add_p(name: Any) -> None:
        c = str(name or "").strip()
        if c and c.lower() not in _ANON_ROLE_NAMES and c not in profiles:
            profiles.append(c)

    for k in (auth_profiles or ()):
        _add_p(k)
    if auth_matrix is None:
        return (), tuple(profiles)
    if isinstance(auth_matrix, AuthMatrixReport):
        rows_raw, anon_exp, login_map = [r.to_dict() for r in auth_matrix.results], set(auth_matrix.anon_exposures), dict(auth_matrix.role_login_status)
    else:
        rows_raw = [dict(r) for r in (auth_matrix.get("results") or ()) if isinstance(r, Mapping)]
        anon_exp = {str(p) for p in (auth_matrix.get("anon_exposures") or ()) if str(p)}
        login_map = dict(auth_matrix["role_login_status"]) if isinstance(auth_matrix.get("role_login_status"), Mapping) else {}
    for rn in login_map:
        _add_p(rn)

    by_path: dict[str, list[dict[str, Any]]] = {}
    for r in rows_raw:
        if (p := str(r.get("path") or "").strip()):
            by_path.setdefault(p, []).append(r)

    anomalies: list[tuple[int, str, dict[str, Any]]] = []
    for path, rows in by_path.items():
        statuses = {str(r.get("role") or ""): int(r.get("status") or 0) for r in rows if str(r.get("role") or "")}
        allowed = [
            str(r.get("role") or "").strip()
            for r in rows
            if str(r.get("role") or "").strip().lower() not in _ANON_ROLE_NAMES
            and str(r.get("verdict") or "").upper() == "ALLOWED"
        ]
        anon_ok = path in anon_exp or any(
            str(r.get("role") or "").strip().lower() in _ANON_ROLE_NAMES
            and str(r.get("verdict") or "").upper() == "ALLOWED"
            for r in rows
        )
        admins, non_admins = sorted({r for r in allowed if _is_privileged_role(r)}), sorted({r for r in allowed if not _is_privileged_role(r)})
        srank = 0 if any(h in path.strip().lower() for h in _SENSITIVE_PATH_HINTS) else 1
        if anon_ok:
            anomalies.append(
                (
                    srank,
                    f"0:{path}",
                    {
                        "kind": "anonymous_exposure",
                        "path": path,
                        "statuses": statuses,
                        "roles_allowed": sorted({"anon", *allowed}),
                    },
                )
            )
        elif admins and non_admins:
            anomalies.append(
                (
                    srank,
                    f"1:{path}",
                    {
                        "kind": "cross_role_parity",
                        "path": path,
                        "admin_roles": admins,
                        "non_admin_roles": non_admins,
                        "statuses": statuses,
                    },
                )
            )
    anomalies.sort(key=lambda row: (row[0], row[1]))
    return tuple(row[2] for row in anomalies[:limit]), tuple(profiles)


def _extract_code_audit_highlights(nodes: Sequence[SecurityNode], limit: int) -> tuple[dict[str, Any], ...]:
    highlights: list[tuple[int, int, str, dict[str, Any]]] = []
    for node in nodes:
        if node.provenance is not GraphProvenance.AGENT_ANCHORED or node.review_status is ReviewStatus.REFUTED:
            continue
        attrs = node.attributes or {}
        sev = str(attrs.get("severity") or "MEDIUM").strip().upper()
        entry: dict[str, Any] = {
            "node_id": node.node_id,
            "node_type": node.node_type.value,
            "name": _truncate(node.name, 160),
            "review_status": node.review_status.value,
        }
        for fn in ("vuln_type", "severity", "file", "entry_point"):
            if (val := str(attrs.get(fn) or "").strip()):
                entry[fn] = _truncate(val, 140)
        if attrs.get("line"):
            entry["line"] = attrs["line"]
        highlights.append((_AUDIT_NODE_PRIORITY.get(node.node_type, 9), _SEVERITY_RANK.get(sev, 9), node.node_id, entry))
    highlights.sort(key=lambda row: (row[0], row[1], row[2]))
    return tuple(row[3] for row in highlights[:limit])


def _extract_config_recon_handoffs(hints: Sequence[Mapping[str, Any]] | None, limit: int) -> tuple[dict[str, Any], ...]:
    if not hints:
        return ()
    items: list[tuple[int, str, dict[str, Any]]] = []
    for hint in hints:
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
            if (val := str(attrs.get(key) or "").strip()):
                entry[key] = _truncate(val, 140)
        if isinstance(attrs.get("suspected_vuln_types"), (list, tuple)):
            entry["suspected_vuln_types"] = [str(v) for v in attrs["suspected_vuln_types"] if str(v).strip()][:6]
        items.append((_PRIO_RANK.get(prio, 9), entry["hint_id"] or entry["target_area"], entry))
    items.sort(key=lambda row: (row[0], row[1]))
    return tuple(row[2] for row in items[:limit])


def build_cross_layer_brief(
    store: GraphStore, project_id: str = "default", *, review_queue: Mapping[str, Any] | None = None,
    auth_matrix: AuthMatrixReport | Mapping[str, Any] | None = None, auth_profiles: Sequence[str] | Mapping[str, Any] | None = None,
    exploration_hints: Sequence[Mapping[str, Any]] | None = None, max_items: int = DEFAULT_BRIEF_MAX_ITEMS,
) -> CrossLayerAuditBrief:
    """Aggregate bounded cross-layer signals from graph, review queue, and auth matrix."""
    limit, nodes = max(1, int(max_items)), store.list_nodes(project_id=project_id)
    auth_anomalies, profiles = _extract_auth_matrix_context(auth_matrix, auth_profiles, limit)
    cfg_map = auth_profiles if isinstance(auth_profiles, Mapping) else {}
    tiers = [(p, *classify_auth_profile_tier(p, cfg_map.get(p) if isinstance(cfg_map.get(p), Mapping) else None)) for p in profiles]
    return CrossLayerAuditBrief(
        project_id=project_id,
        host_posture_weaknesses=_extract_host_posture_weaknesses(nodes, limit),
        perimeter_review_items=_extract_perimeter_review_items(store, project_id, review_queue, limit),
        auth_matrix_anomalies=auth_anomalies,
        available_auth_profiles=profiles,
        auth_profile_tiers=tuple((p, t) for p, t, _ in tiers),
        baseline_oracle_profiles=tuple(p for p, _, o in tiers if o),
        code_audit_highlights=_extract_code_audit_highlights(nodes, limit),
        config_recon_handoffs=_extract_config_recon_handoffs(exploration_hints, limit),
    )


__all__ = ["DEFAULT_BRIEF_MAX_ITEMS", "CrossLayerAuditBrief", "build_cross_layer_brief", "classify_auth_profile_tier"]
