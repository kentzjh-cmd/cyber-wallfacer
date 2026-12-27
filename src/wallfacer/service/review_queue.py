"""Anti-laziness persistent review queue (N5-3).

Enumerates unreviewed external attack-surface items across a workspace and its
persistent ``SecurityGraph`` snapshot without adding per-server directive regex
parsers:

* **web_proxy_config** — discovered strictly by filename/path patterns
  (``httpd.conf``, ``apache2.conf``, ``Caddyfile``, ``envoy.yaml``,
  ``traefik.yml``, ``haproxy.cfg``, ``nginx.conf``, etc.), never by parsing
  server-specific directives.
* **public_entrypoint** — ``code_endpoint`` / ``ingress_route`` /
  ``network_entry`` nodes in the graph whose ``review_status`` is ``unreviewed``.
* **unconsumed_signal** — signals left behind by per-layer caps (N1-1b).
* **stale_layer** — layers flagged by ``layer_freshness`` skew checks (N4-0).

Whenever any high-priority item remains ``unreviewed``, ``review_complete`` is
``False`` so reports and coverage gates truthfully expose incomplete review.
"""

from __future__ import annotations

import os
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from wallfacer.agentcore.confinement import (
    DEFAULT_MAX_FILE_BYTES,
    _read_confined_text,
    _resolve_confined_path,
    parse_evidence_ref,
)
from wallfacer.agentcore.layered_anchors import verify_layered_anchor
from wallfacer.graph import (
    GraphStore,
    SecurityGraph,
    default_graph_snapshot_path,
    load_graph_snapshot,
)
from wallfacer.models import NodeType, ReviewStatus
from wallfacer.paths import content_fingerprint

REVIEW_QUEUE_SCHEMA_VERSION = "wallfacer.review_queue.v1"


def resolve_workspace_review_roots(ws_dir: Path | str, ws: Any | None = None) -> list[Path]:
    """Return the workspace root plus all existing local repo and source directories."""
    root = Path(ws_dir).resolve()
    roots: list[Path] = [root]
    if ws is None:
        return roots
    for repo in getattr(ws, "repo_paths", ()):
        repo_s = str(repo or "").strip()
        if not repo_s:
            continue
        candidate = (root / repo_s).resolve()
        if candidate.is_relative_to(root) and candidate.is_dir() and candidate not in roots:
            roots.append(candidate)
    for src in getattr(ws, "sources", ()):
        loc = getattr(src, "location", "") or ""
        if not loc or "://" in loc:
            continue
        candidate = (root / loc).resolve()
        if candidate.is_relative_to(root) and candidate.is_dir() and candidate not in roots:
            roots.append(candidate)
    return roots


def _normalize_roots(roots: Path | str | Sequence[Path]) -> tuple[Path, ...]:
    if isinstance(roots, (str, Path)):
        return (Path(roots).resolve(),)
    out: list[Path] = []
    for r in roots:
        resolved = Path(r).resolve()
        if resolved not in out:
            out.append(resolved)
    return tuple(out)


def _verify_anchor_still_valid(
    anchor_dict: dict[str, Any],
    roots: Sequence[Path],
) -> tuple[bool, str]:
    """Return ``(valid, reason)`` for a stored file-backed ``LayeredAnchor`` dict.

    Validates against **all** confined ``roots`` simultaneously so an anchor
    living in a secondary source root is never falsely invalidated when checked
    against the primary workspace root.
    """
    kind = str(anchor_dict.get("kind", "")).strip().lower()
    if kind not in ("code_quote", "config_quote"):
        return True, ""
    ref = str(anchor_dict.get("ref", "")).strip()
    if not ref:
        return False, "missing_ref"
    expected_fp = str(anchor_dict.get("fingerprint", "") or anchor_dict.get("digest", "")).strip()
    quote = (anchor_dict.get("detail") or {}).get("quote") or anchor_dict.get("quote", "")

    if quote:
        try:
            verified = verify_layered_anchor(
                {
                    "layer": anchor_dict.get(
                        "layer", "config" if kind == "config_quote" else "code"
                    ),
                    "ref": ref,
                    "quote": quote,
                },
                roots=roots,
            )
        except Exception as exc:
            return False, f"anchor_reverify_failed:{exc}"
        if expected_fp and verified.fingerprint != expected_fp:
            return False, "fingerprint_mismatch"
        return True, ""

    try:
        ref_path, _start, _end = parse_evidence_ref(ref)
        candidate, matched_root = _resolve_confined_path(roots, ref_path)
        content = _read_confined_text(candidate, ref_path, DEFAULT_MAX_FILE_BYTES)
    except Exception as exc:
        return False, f"file_reverify_failed:{exc}"
    rel = str(candidate.relative_to(matched_root)).replace("\\", "/")
    actual_fp = content_fingerprint(rel, content)
    if expected_fp and actual_fp != expected_fp:
        return False, "fingerprint_mismatch"
    return True, ""


def invalidate_stale_reviews(
    store: GraphStore,
    workspace_roots: Path | str | Sequence[Path],
    *,
    project_id: str = "default",
) -> dict[str, Any]:
    """Revert ``confirmed`` / ``refuted`` items whose file-backed anchors went stale.

    Accepts a single root or a sequence of confined roots and validates every
    anchor against the full root set at once.
    """
    set_node_fn = getattr(store, "set_node_review_status", None)
    set_edge_fn = getattr(store, "set_edge_review_status", None)
    if not callable(set_node_fn) and not callable(set_edge_fn):
        return {
            "project_id": project_id,
            "reverted_node_count": 0,
            "reverted_edge_count": 0,
            "reverted_nodes": [],
            "reverted_edges": [],
            "revalidation_skipped": True,
        }
    roots = _normalize_roots(workspace_roots)
    reverted_nodes: list[dict[str, str]] = []
    reverted_edges: list[dict[str, str]] = []

    if callable(set_node_fn):
        for node in store.list_nodes(project_id=project_id):
            if node.review_status is ReviewStatus.UNREVIEWED or not node.layered_anchors:
                continue
            for anchor in node.layered_anchors:
                ok, reason = _verify_anchor_still_valid(anchor, roots)
                if not ok:
                    set_node_fn(
                        node.node_id,
                        ReviewStatus.UNREVIEWED,
                        project_id=project_id,
                        extra_attributes={"stale_review_reason": reason},
                    )
                    reverted_nodes.append({"node_id": node.node_id, "reason": reason})
                    break

    list_edges_fn = getattr(store, "list_edges", None)
    if callable(set_edge_fn) and callable(list_edges_fn):
        for edge in list_edges_fn(project_id=project_id):
            if edge.review_status is ReviewStatus.UNREVIEWED or not edge.layered_anchors:
                continue
            for anchor in edge.layered_anchors:
                ok, reason = _verify_anchor_still_valid(anchor, roots)
                if not ok:
                    rel_value = (
                        edge.relation.value if hasattr(edge.relation, "value") else str(edge.relation)
                    )
                    set_edge_fn(
                        edge.source_id,
                        edge.target_id,
                        edge.relation,
                        ReviewStatus.UNREVIEWED,
                        project_id=project_id,
                    )
                    reverted_edges.append(
                        {
                            "source_id": edge.source_id,
                            "target_id": edge.target_id,
                            "relation": rel_value,
                            "reason": reason,
                        }
                    )
                    break

    return {
        "project_id": project_id,
        "reverted_node_count": len(reverted_nodes),
        "reverted_edge_count": len(reverted_edges),
        "reverted_nodes": reverted_nodes,
        "reverted_edges": reverted_edges,
    }

_PROXY_BASENAMES = frozenset(
    {
        "httpd.conf",
        "apache2.conf",
        "nginx.conf",
        "caddyfile",
        "envoy.yaml",
        "envoy.yml",
        "traefik.yml",
        "traefik.yaml",
        "haproxy.cfg",
    }
)
_PROXY_DIR_HINTS = frozenset(
    {"nginx", "apache", "apache2", "httpd", "caddy", "envoy", "proxy", "haproxy", "traefik"}
)
_SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        "runs",
        "proxy-profiles",
        "templates",
    }
)
_ENTRYPOINT_TYPES = frozenset(
    {NodeType.INGRESS_ROUTE, NodeType.NETWORK_ENTRY, NodeType.CODE_ENDPOINT}
)


def discover_proxy_config_files(roots: Sequence[Path]) -> list[tuple[Path, str]]:
    """Return ``(abs_path, rel_posix_path)`` pairs matching path-only proxy patterns.

    Intentionally performs **zero** directive or semantic regex parsing. Deduplicates
    by resolved absolute path so nested source roots never emit duplicate entries.
    """
    seen_abs: set[Path] = set()
    found: list[tuple[Path, str]] = []
    for raw_root in roots:
        root = Path(raw_root).resolve()
        if not root.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
            cur = Path(dirpath)
            in_proxy_dir = any(part.lower() in _PROXY_DIR_HINTS for part in cur.relative_to(root).parts)
            for fname in sorted(filenames):
                low = fname.lower()
                is_match = (
                    low in _PROXY_BASENAMES
                    or low.startswith("caddyfile.")
                    or low.endswith(".nginx")
                    or (in_proxy_dir and low.endswith(".conf"))
                )
                if not is_match:
                    continue
                full = cur / fname
                resolved = full.resolve()
                if not resolved.is_relative_to(root):
                    continue
                if resolved in seen_abs:
                    continue
                seen_abs.add(resolved)
                rel = full.relative_to(root).as_posix()
                found.append((full, rel))
    return found


def _anchored_locations(
    store: GraphStore,
    project_id: str,
    *,
    roots: Sequence[Path] = (),
) -> tuple[set[str], set[str], set[Path], set[str]]:
    """Return ``(confirmed_or_refuted_locs, any_reviewed_locs, resolved_paths, unresolved_locs)``."""
    reviewed_locs: set[str] = set()
    all_locs: set[str] = set()
    resolved_paths: set[Path] = set()
    unresolved_locs: set[str] = set()

    def _record_anchor(anchor: dict[str, Any], is_reviewed: bool) -> None:
        loc = str(anchor.get("location") or anchor.get("ref", "").split(":")[0]).strip()
        if not loc:
            return
        all_locs.add(loc)
        if not is_reviewed:
            return
        reviewed_locs.add(loc)
        if roots:
            try:
                resolved, _ = _resolve_confined_path(roots, loc)
                resolved_paths.add(resolved.resolve())
                return
            except (ValueError, OSError):
                pass
        unresolved_locs.add(loc)

    for node in store.list_nodes(project_id=project_id):
        is_rev = node.review_status in (ReviewStatus.CONFIRMED, ReviewStatus.REFUTED)
        for anchor in node.layered_anchors:
            _record_anchor(anchor, is_rev)
    list_edges = getattr(store, "list_edges", None)
    if callable(list_edges):
        for edge in list_edges(project_id=project_id):
            is_rev = edge.review_status in (ReviewStatus.CONFIRMED, ReviewStatus.REFUTED)
            for anchor in edge.layered_anchors:
                _record_anchor(anchor, is_rev)
    return reviewed_locs, all_locs, resolved_paths, unresolved_locs


def _is_public_entrypoint(node: Any) -> bool:
    if node.node_type not in _ENTRYPOINT_TYPES:
        return False
    attrs = node.attributes or {}
    if node.node_type in (NodeType.INGRESS_ROUTE, NodeType.NETWORK_ENTRY):
        return True
    if attrs.get("public") or attrs.get("internet_exposed") or attrs.get("exposed"):
        return True
    if attrs.get("auth_required") is False:
        return True
    # Treat CODE_ENDPOINTs with unknown auth posture (auth_required is None, e.g.
    # Node/Express/Go/Java routes without parsed auth middleware) as unreviewed
    # entrypoints so large stacks never falsely report review_complete=True.
    if node.node_type == NodeType.CODE_ENDPOINT and attrs.get("auth_required") is None:
        return True
    return False


def build_review_queue(
    workspace_dir: Path | str,
    *,
    store: GraphStore | None = None,
    roots: Sequence[Path] = (),
    project_id: str = "default",
    unconsumed_signals: Sequence[dict[str, Any]] = (),
    stale_layers: Sequence[str] = (),
    revalidate_anchors: bool = True,
) -> dict[str, Any]:
    """Build the prioritized anti-laziness ``review_queue`` payload."""
    ws_path = Path(workspace_dir).resolve()
    search_roots = tuple(Path(r).resolve() for r in roots) if roots else (ws_path,)

    graph: GraphStore
    if store is not None:
        graph = store
    else:
        mem = SecurityGraph()
        snap = default_graph_snapshot_path(ws_path)
        load_graph_snapshot(snap, store=mem, project_id=project_id)
        graph = mem

    stale_reversions: dict[str, Any] = {
        "reverted_node_count": 0,
        "reverted_edge_count": 0,
        "reverted_nodes": [],
        "reverted_edges": [],
    }
    if revalidate_anchors and search_roots:
        stale_reversions = invalidate_stale_reviews(
            graph, search_roots, project_id=project_id
        )

    _reviewed_locs, _, reviewed_paths, unresolved_reviewed_locs = _anchored_locations(
        graph, project_id, roots=search_roots
    )
    items: list[dict[str, Any]] = []

    # 1. Unreviewed web proxy configuration files (path-only enumeration).
    for abs_path, rel_path in discover_proxy_config_files(search_roots):
        if abs_path.resolve() in reviewed_paths or rel_path in unresolved_reviewed_locs:
            continue
        items.append(
            {
                "item_id": f"proxy_config:{rel_path}",
                "kind": "web_proxy_config",
                "priority": "high",
                "review_status": ReviewStatus.UNREVIEWED.value,
                "location": rel_path,
                "reason": (
                    "Web proxy configuration detected by filename/path pattern; "
                    "inspect with Agent and confirm findings or refute with LayeredAnchor."
                ),
            }
        )

    # 2. Unreviewed public entrypoints in the SecurityGraph.
    for node in sorted(graph.list_nodes(project_id=project_id), key=lambda n: n.node_id):
        if not _is_public_entrypoint(node):
            continue
        if node.review_status in (ReviewStatus.CONFIRMED, ReviewStatus.REFUTED):
            continue
        ep_attrs = node.attributes or {}
        ep_item: dict[str, Any] = {
            "item_id": f"entrypoint:{node.node_id}",
            "kind": "public_entrypoint",
            "priority": "high",
            "review_status": node.review_status.value,
            "node_id": node.node_id,
            "name": node.name,
            "layer": node.layer.value,
            "reason": "Public entrypoint remains unreviewed.",
        }
        loc = str(ep_attrs.get("file") or ep_attrs.get("source_file") or "").strip()
        if loc:
            ep_item["location"] = loc
        if ep_attrs.get("line"):
            ep_item["line"] = ep_attrs["line"]
        handler = str(ep_attrs.get("handler") or "").strip()
        if handler:
            ep_item["handler"] = handler
        items.append(ep_item)

    # 2b. Unreviewed CODE_SINK hotspots (high-risk non-template findings first).
    high_risk_types = frozenset(
        {"SQLI", "CMD_INJECTION", "CODE_EXEC", "PATH_TRAVERSAL", "SSRF", "AUTH_BYPASS", "IDOR"}
    )
    sink_items: list[dict[str, Any]] = []
    for node in sorted(graph.list_nodes(project_id=project_id), key=lambda n: n.node_id):
        if node.node_type != NodeType.CODE_SINK:
            continue
        if node.review_status in (ReviewStatus.CONFIRMED, ReviewStatus.REFUTED):
            continue
        attrs = node.attributes or {}
        is_noise = bool(attrs.get("is_template_noise"))
        vtype = str(attrs.get("vuln_type") or "").strip().upper()
        prio = "low" if is_noise else ("high" if vtype in high_risk_types else "medium")
        item: dict[str, Any] = {
            "item_id": f"code_sink:{node.node_id}",
            "kind": "code_sink_hotspot",
            "priority": prio,
            "review_status": node.review_status.value,
            "node_id": node.node_id,
            "name": node.name,
            "layer": node.layer.value,
            "node_type": node.node_type.value,
            "location": str(attrs.get("file") or ""),
            "vuln_type": str(attrs.get("vuln_type") or ""),
            "occurrence_count": int(attrs.get("occurrence_count") or 1),
            "reason": (
                "Template/boilerplate path; review only if deployed."
                if is_noise
                else "Unreviewed SAST/code sink hotspot; confirm reachability or refute with LayeredAnchor."
            ),
        }
        if attrs.get("route_hint"):
            item["route_hint"] = str(attrs["route_hint"])
        sink_items.append(item)
    prio_rank = {"high": 0, "medium": 1, "low": 2}
    sink_items.sort(
        key=lambda x: (prio_rank.get(x["priority"], 9), -x["occurrence_count"], x["node_id"])
    )
    items.extend(sink_items)

    # 3. Unconsumed risk signals from N1-1b.
    for idx, sig in enumerate(unconsumed_signals):
        sig_id = str(sig.get("signal_id") or sig.get("node_id") or f"idx-{idx}")
        items.append(
            {
                "item_id": f"unconsumed_signal:{sig_id}",
                "kind": "unconsumed_signal",
                "priority": "medium",
                "review_status": ReviewStatus.UNREVIEWED.value,
                "layer": str(sig.get("layer", "")),
                "reason": "Signal was capped or left unconsumed by default deduction.",
            }
        )

    # 4. Stale / time-skewed layers from N4-0.
    for layer_name in stale_layers:
        items.append(
            {
                "item_id": f"stale_layer:{layer_name}",
                "kind": "stale_layer",
                "priority": "medium",
                "review_status": ReviewStatus.UNREVIEWED.value,
                "layer": str(layer_name),
                "reason": "Layer snapshot is stale or skewed relative to sibling layers.",
            }
        )

    high_unreviewed = sum(1 for item in items if item["priority"] == "high")
    counts_by_kind: dict[str, int] = {}
    for item in items:
        k = item["kind"]
        counts_by_kind[k] = counts_by_kind.get(k, 0) + 1

    return {
        "schema_version": REVIEW_QUEUE_SCHEMA_VERSION,
        "project_id": project_id,
        "review_complete": high_unreviewed == 0,
        "total_unreviewed": len(items),
        "high_priority_unreviewed": high_unreviewed,
        "counts_by_kind": counts_by_kind,
        "stale_reversions": stale_reversions,
        "items": items,
    }


__all__ = [
    "REVIEW_QUEUE_SCHEMA_VERSION",
    "build_review_queue",
    "discover_proxy_config_files",
    "invalidate_stale_reviews",
    "resolve_workspace_review_roots",
]
