"""Stack-agnostic topology wiring for Agent-anchored and stateful findings.

Pure-stdlib helper living in ``wallfacer.agentcore`` (depending only on
``wallfacer.models``) so ``session_tools``, ``deduction.engine``, and
``deduction.agent_engine`` can all connect verified runtime/stateful findings
into the persistent ``SecurityGraph`` without introducing cross-package cycles
or framework-specific route parsers.
"""

from __future__ import annotations

import hashlib
import re
import urllib.parse
from pathlib import PurePosixPath
from typing import Any

from wallfacer.models import (
    ControlLayer,
    EdgeOrigin,
    Evidence,
    EvidenceGrade,
    GraphProvenance,
    NodeType,
    RelationType,
    ReviewStatus,
    SecurityEdge,
    SecurityNode,
)

_PROXY_CONFIG_BASENAMES: frozenset[str] = frozenset(
    {
        "nginx.conf",
        "httpd.conf",
        "apache2.conf",
        "caddyfile",
        "envoy.yaml",
        "envoy.yml",
        "haproxy.cfg",
        "traefik.yaml",
        "traefik.yml",
        "web.xml",
        ".htaccess",
    }
)
_PROXY_PATH_HINTS: tuple[str, ...] = (
    "/nginx/",
    "/proxy/",
    "/vhost",
    "/sites-available/",
    "/sites-enabled/",
    "/apache",
    "/httpd",
    "/caddy",
    "/envoy",
    "/haproxy",
    "/web-inf/",
)
_DB_CONTAINER_HINTS: tuple[str, ...] = (
    "mariadb",
    "mysql",
    "postgres",
    "postgresql",
    "mongodb",
    "mongo",
    "redis",
    "memcached",
    "elastic",
    "opensearch",
    "cassandra",
    "clickhouse",
    "sqlite",
    "h2-db",
)
_REFUTED_TITLE_PREFIXES: tuple[str, ...] = (
    "refuted:",
    "refuted -",
    "refuted —",
    "corrected:",
    "correction:",
    "not exploitable:",
)
_HTTP_METHOD_PREFIX_RE = re.compile(
    r"^(GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE)\s+(.+)$",
    re.IGNORECASE,
)
_TEMPLATE_SEG_RE = re.compile(r"(\{[^/}]+\}|:[A-Za-z_][A-Za-z0-9_]*|<[^/>]+>)")


def _endpoint_path_matches(template_path: str, observed_path: str) -> bool:
    if template_path == observed_path:
        return True
    if not _TEMPLATE_SEG_RE.search(template_path):
        return False
    parts: list[str] = []
    pos = 0
    for match in _TEMPLATE_SEG_RE.finditer(template_path):
        parts.append(re.escape(template_path[pos : match.start()]))
        parts.append(r"[^/]+")
        pos = match.end()
    parts.append(re.escape(template_path[pos:]))
    return re.match("^" + "".join(parts) + "$", observed_path) is not None


def is_proxy_or_web_config_path(rel_path: str) -> bool:
    """Return True when ``rel_path`` points to a web-server or reverse-proxy config."""
    text = str(rel_path or "").strip().replace("\\", "/")
    if not text:
        return False
    lower = text.lower()
    name = PurePosixPath(lower).name
    if name in _PROXY_CONFIG_BASENAMES:
        return True
    if name.endswith(".conf") and any(hint in f"/{lower}" for hint in _PROXY_PATH_HINTS):
        return True
    return False


def is_confirmed_stateful_finding(node: SecurityNode) -> bool:
    """Return True when ``node`` is a code/config-anchored, non-refuted finding backed by receipts.

    Unanchored ``RUNTIME_OBSERVATION`` nodes (``evidence_grade == observed``) remain
    observations until anchored via ``anchor_runtime_observation`` (M16-A contract).
    """
    if node.node_type != NodeType.CODE_SINK:
        return False
    if node.review_status is ReviewStatus.REFUTED:
        return False
    attrs = node.attributes or {}
    if bool(attrs.get("suppressed")) or bool(attrs.get("false_positive")):
        return False
    grade = str(attrs.get("evidence_grade") or "").strip().lower()
    if grade != EvidenceGrade.CODE_ANCHORED.value:
        return False
    if str(attrs.get("verdict") or "").strip().lower() == "refuted":
        return False
    title = str(node.name or "").strip().lower()
    if title.startswith(_REFUTED_TITLE_PREFIXES):
        return False
    if not bool(attrs.get("verified_by_stateful_session")):
        return False
    raw_receipts = attrs.get("receipt_ids")
    has_receipt_id = isinstance(raw_receipts, (list, tuple)) and any(str(r).strip() for r in raw_receipts)
    has_stateful_ev = any(e.source == "sandbox:stateful-session" for e in (node.evidence or ()))
    return has_receipt_id and has_stateful_ev


def _split_method_and_path(raw_entry: str, fallback_method: str = "") -> tuple[str, str]:
    text = str(raw_entry or "").strip()
    method = str(fallback_method or "").strip().upper()
    m = _HTTP_METHOD_PREFIX_RE.match(text)
    if m:
        if not method:
            method = m.group(1).upper()
        text = m.group(2).strip()
    if "://" in text:
        text = urllib.parse.urlsplit(text).path
    else:
        text = text.split("?", 1)[0].split("#", 1)[0]
    norm_path = "/" + text.strip("/") if text.strip("/") else "/"
    return (method or "GET"), norm_path


def _extract_anchor_file_and_line(node: SecurityNode) -> tuple[str, int]:
    attrs = node.attributes or {}
    file_path = str(
        attrs.get("file") or attrs.get("file_path") or attrs.get("hint_file") or ""
    ).strip()
    raw_line = attrs.get("line") or attrs.get("start_line") or attrs.get("hint_line") or 0
    try:
        line_no = int(raw_line)
    except (TypeError, ValueError):
        line_no = 0
    if not file_path:
        refs = attrs.get("evidence_refs")
        if isinstance(refs, (list, tuple)) and refs:
            first = str(refs[0]).strip()
            if ":" in first:
                fpath, span = first.rsplit(":", 1)
                file_path = fpath.strip()
                first_num = span.split("-", 1)[0].strip()
                if first_num.isdigit():
                    line_no = int(first_num)
            else:
                file_path = first
    return file_path, line_no


_GENERIC_PATH_TOKENS: frozenset[str] = frozenset(
    {
        "src",
        "app",
        "lib",
        "pkg",
        "api",
        "web",
        "repos",
        "repo",
        "internal",
        "cmd",
        "public",
        "static",
        "views",
        "routes",
        "controllers",
        "models",
        "services",
        "utils",
    }
)


def _find_matching_endpoint(
    nodes: list[SecurityNode],
    method: str,
    norm_path: str,
) -> SecurityNode | None:
    # Prefer deterministic/collector endpoints over previously synthesized agent endpoints,
    # exact static routes over :param templates, and higher literal-segment specificity.
    matches: list[tuple[tuple[int, int, int, str], SecurityNode]] = []
    for node in nodes:
        if node.node_type != NodeType.CODE_ENDPOINT:
            continue
        if node.review_status is ReviewStatus.REFUTED or bool(node.attributes.get("suppressed")):
            continue
        ep_path_raw = str(
            node.attributes.get("path")
            or node.attributes.get("route")
            or node.attributes.get("entry_point")
            or node.name
            or ""
        )
        if not ep_path_raw:
            continue
        prefix_match = _HTTP_METHOD_PREFIX_RE.match(ep_path_raw.strip())
        ep_m, ep_norm = _split_method_and_path(ep_path_raw)
        if not _endpoint_path_matches(ep_norm, norm_path):
            continue
        raw_methods = node.attributes.get("methods") or node.attributes.get("method")
        if raw_methods:
            if isinstance(raw_methods, (list, tuple, set)):
                ep_methods = {str(x).strip().upper() for x in raw_methods if str(x).strip()}
            else:
                ep_methods = {str(raw_methods).strip().upper()}
            if method and ep_methods and method not in ep_methods and "ANY" not in ep_methods and "*" not in ep_methods:
                continue
        elif prefix_match is not None and method and ep_m and method != ep_m:
            continue
        is_exact = 0 if ep_norm == norm_path else 1
        literal_segs = sum(
            1
            for seg in ep_norm.strip("/").split("/")
            if seg and not _TEMPLATE_SEG_RE.match(seg)
        )
        is_agent = 1 if node.node_id.startswith("ep:agent:") else 0
        matches.append(((is_agent, is_exact, -literal_segs, node.node_id), node))
    if not matches:
        return None
    matches.sort(key=lambda item: item[0])
    return matches[0][1]


def _select_app_container(nodes: list[SecurityNode], anchor_file: str) -> SecurityNode | None:
    containers = [
        n
        for n in sorted(nodes, key=lambda item: item.node_id)
        if n.node_type == NodeType.CONTAINER
        and n.review_status is not ReviewStatus.REFUTED
        and not bool(n.attributes.get("suppressed"))
    ]
    if not containers:
        return None
    if len(containers) == 1:
        return containers[0]

    def _is_db_like(c: SecurityNode) -> bool:
        blob = " ".join(
            [
                c.node_id.lower(),
                c.name.lower(),
                str(c.attributes.get("image") or "").lower(),
                str(c.attributes.get("service") or "").lower(),
            ]
        )
        return any(h in blob for h in _DB_CONTAINER_HINTS)

    non_db = [c for c in containers if not _is_db_like(c)]
    pool = non_db if non_db else containers
    norm_anchor = anchor_file.replace("\\", "/").lower()
    if norm_anchor:
        anchor_tokens = {
            tok
            for tok in re.split(r"[/:\-_.]", norm_anchor)
            if len(tok) >= 2 and tok not in _GENERIC_PATH_TOKENS
        }
        for c in pool:
            cid = c.node_id.lower()
            cid_tokens = {tok for tok in re.split(r"[/:\-_.]", cid) if len(tok) >= 2}
            svc = str(c.attributes.get("service") or "").strip().lower()
            if cid.startswith("ctr:") and (anchor_tokens & cid_tokens):
                return c
            if (
                svc
                and len(svc) >= 2
                and svc not in _GENERIC_PATH_TOKENS
                and svc in anchor_tokens
            ):
                return c
    # Prefer repo/code-mapped containers (ctr:...) only when unambiguous.
    repo_mapped = [c for c in pool if c.node_id.startswith("ctr:/") or "repos/" in c.node_id]
    if len(repo_mapped) == 1:
        return repo_mapped[0]
    # Do not fabricate a CONFIRMED DEPLOYED_ON edge onto an arbitrary container
    # when multiple non-DB containers exist without an explicit anchor/service match.
    return pool[0] if len(pool) == 1 else None


def _select_public_network_entry(nodes: list[SecurityNode]) -> SecurityNode | None:
    entries = [
        n
        for n in sorted(nodes, key=lambda item: item.node_id)
        if n.node_type == NodeType.NETWORK_ENTRY
        and n.review_status is not ReviewStatus.REFUTED
        and not bool(n.attributes.get("suppressed"))
    ]
    if not entries:
        return None
    for n in entries:
        if bool(n.attributes.get("public_exposed")) or str(n.attributes.get("cidr") or "").strip() in {"0.0.0.0/0", "::/0"}:
            return n
    for n in entries:
        if not bool(n.attributes.get("isolated")):
            return n
    return None


def _select_waf_policy(nodes: list[SecurityNode]) -> SecurityNode | None:
    policies = [
        n
        for n in sorted(nodes, key=lambda item: item.node_id)
        if n.node_type == NodeType.WAF_POLICY
        and n.review_status is not ReviewStatus.REFUTED
        and not bool(n.attributes.get("suppressed"))
    ]
    # Only auto-bind when a single unambiguous WAF policy exists in the graph.
    return policies[0] if len(policies) == 1 else None


def _find_matching_ingress(
    nodes: list[SecurityNode],
    norm_path: str,
    *,
    config_file: str = "",
) -> SecurityNode | None:
    ingresses = [
        n
        for n in sorted(nodes, key=lambda item: item.node_id)
        if n.node_type == NodeType.INGRESS_ROUTE
        and n.review_status is not ReviewStatus.REFUTED
        and not bool(n.attributes.get("suppressed"))
    ]
    if not ingresses:
        return None
    if config_file:
        norm_cfg = config_file.replace("\\", "/").lower()
        cfg_best: tuple[int, str, SecurityNode] | None = None
        for ing in ingresses:
            ing_cfg = str(ing.attributes.get("config_file") or ing.attributes.get("file") or "").replace("\\", "/").lower()
            if ing_cfg and (ing_cfg == norm_cfg or ing_cfg.endswith("/" + norm_cfg) or norm_cfg.endswith("/" + ing_cfg)):
                ing_path = str(ing.attributes.get("path") or ing.attributes.get("location") or "").strip()
                ing_norm = "/" + ing_path.strip("/") if ing_path.strip("/") else "/"
                if not ing_path or ing_norm == "/" or norm_path == ing_norm or norm_path.startswith(ing_norm + "/"):
                    score = len(ing_norm)
                    if cfg_best is None or score > cfg_best[0]:
                        cfg_best = (score, ing.node_id, ing)
        return cfg_best[2] if cfg_best is not None else None
    best: tuple[int, str, SecurityNode] | None = None
    for ing in ingresses:
        ing_path = str(
            ing.attributes.get("path")
            or ing.attributes.get("path_prefix")
            or ing.attributes.get("location")
            or ""
        ).strip()
        if not ing_path:
            continue
        ing_norm = "/" + ing_path.strip("/") if ing_path.strip("/") else "/"
        if ing_norm == "/" or norm_path == ing_norm or norm_path.startswith(ing_norm + "/"):
            score = len(ing_norm)
            if best is None or score > best[0]:
                best = (score, ing.node_id, ing)
    return best[2] if best is not None else None


def _edge_exists(
    store: Any,
    project_id: str,
    source_id: str,
    target_id: str,
    relation: RelationType,
) -> bool:
    if not hasattr(store, "outgoing"):
        return False
    for edge in store.outgoing(source_id, project_id=project_id):
        rel = edge.relation.value if isinstance(edge.relation, RelationType) else str(edge.relation)
        if edge.target_id == target_id and rel == relation.value:
            return True
    return False


def _upsert_agent_edge(
    store: Any,
    project_id: str,
    source_id: str,
    target_id: str,
    relation: RelationType,
    evidences: tuple[Evidence, ...],
    created: list[dict[str, str]],
    *,
    confidence: float = 0.9,
) -> None:
    if source_id == target_id or _edge_exists(store, project_id, source_id, target_id, relation):
        return
    store.upsert_edge(
        SecurityEdge(
            source_id=source_id,
            target_id=target_id,
            relation=relation,
            confidence=confidence,
            evidence=evidences,
            project_id=project_id,
            origin=EdgeOrigin.AGENT_ANCHORED,
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
        )
    )
    created.append(
        {"source_id": source_id, "target_id": target_id, "relation": relation.value}
    )


def wire_stateful_finding_topology(
    store: Any,
    project_id: str,
    node: SecurityNode,
) -> dict[str, Any]:
    """Connect a confirmed stateful/agent finding into the graph topology idempotently.

    Ensures the finding has:
    1. an inbound ``CODE_ENDPOINT --CALLS--> node`` edge (reusing an existing
       endpoint or synthesizing an ``AGENT_ANCHORED`` endpoint for stacks
       without a deterministic route parser);
    2. an inbound proxy/ingress or public ``NETWORK_ENTRY`` path (synthesizing
       an ``AGENT_ANCHORED`` ``INGRESS_ROUTE`` when anchored to a proxy config
       file such as ``nginx.conf`` / ``kanboard.conf`` / ``httpd.conf``);
    3. an outbound ``node --DEPLOYED_ON--> app_container`` edge when unlinked
       so blast-radius traversal reaches Crown Jewels and IAM roles.
    """
    if store is None or not hasattr(store, "list_nodes") or not hasattr(store, "upsert_node"):
        return {"wired": False, "reason": "no_store", "created_edges": []}
    if not is_confirmed_stateful_finding(node):
        return {"wired": False, "reason": "not_confirmed_stateful", "created_edges": []}

    attrs = node.attributes or {}
    raw_entry = str(attrs.get("entry_point") or "").strip()
    if not raw_entry:
        return {"wired": False, "reason": "missing_entry_point", "created_edges": []}

    method, norm_path = _split_method_and_path(raw_entry, str(attrs.get("method") or ""))
    anchor_file, anchor_line = _extract_anchor_file_and_line(node)
    nodes = list(store.list_nodes(project_id=project_id))
    evidences = tuple(node.evidence) if node.evidence else (
        Evidence(
            source="sandbox:stateful-topology",
            location=f"{method} {norm_path}",
            summary=f"Wired confirmed stateful finding {node.node_id} into entry/runtime topology",
        ),
    )
    created_edges: list[dict[str, str]] = []

    # 1. Resolve or synthesize CODE_ENDPOINT -> node (CALLS).
    ep_node: SecurityNode | None = None
    if hasattr(store, "incoming"):
        for edge in store.incoming(node.node_id, project_id=project_id):
            rel = edge.relation.value if isinstance(edge.relation, RelationType) else str(edge.relation)
            if rel == RelationType.CALLS.value:
                cand = store.get_node(edge.source_id, project_id=project_id)
                if cand is not None and cand.node_type == NodeType.CODE_ENDPOINT:
                    ep_node = cand
                    break
    if ep_node is None:
        ep_node = _find_matching_endpoint(nodes, method, norm_path)
    if ep_node is None:
        path_digest = hashlib.sha256(f"{method}:{norm_path}".encode()).hexdigest()[:12]
        ep_id = f"ep:agent:{method.lower()}:{path_digest}"
        ep_attrs: dict[str, Any] = {
            "method": method,
            "methods": [method],
            "path": norm_path,
            "route": norm_path,
            "entry_point": norm_path,
            "synthesized_from_stateful_finding": node.node_id,
        }
        if anchor_file:
            ep_attrs["file"] = anchor_file
            ep_attrs["handler_file"] = anchor_file
        if anchor_line > 0:
            ep_attrs["line"] = anchor_line
            ep_attrs["handler_start_line"] = anchor_line
        # Avoid negation-blind substring inference (e.g. "not anonymous" or
        # "rejects calls without auth"); only copy explicit auth attrs from the finding.
        if isinstance(attrs.get("auth_required"), bool):
            ep_attrs["auth_required"] = attrs["auth_required"]
            if not attrs["auth_required"]:
                ep_attrs["auth_level"] = "anonymous"
        elif str(attrs.get("auth_profile") or "").strip().lower() in (
            "anonymous",
            "anon",
            "none",
            "unauthenticated",
        ):
            raw_status = attrs.get("last_status_code")
            if not (isinstance(raw_status, int) and (raw_status <= 0 or raw_status in (401, 403))):
                ep_attrs["auth_required"] = False
                ep_attrs["auth_level"] = "anonymous"
        ep_node = SecurityNode(
            node_id=ep_id,
            node_type=NodeType.CODE_ENDPOINT,
            layer=ControlLayer.CODE,
            name=f"{method} {norm_path}",
            attributes=ep_attrs,
            evidence=evidences,
            project_id=project_id,
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
        )
        store.upsert_node(ep_node)
        nodes.append(ep_node)

    _upsert_agent_edge(
        store, project_id, ep_node.node_id, node.node_id, RelationType.CALLS, evidences, created_edges
    )

    # 2. Wire perimeter / proxy ingress -> CODE_ENDPOINT.
    net_entry = _select_public_network_entry(nodes)
    waf_policy = _select_waf_policy(nodes)
    ingress_node: SecurityNode | None = None
    is_proxy_cfg = is_proxy_or_web_config_path(anchor_file)

    if is_proxy_cfg:
        ingress_node = _find_matching_ingress(nodes, norm_path, config_file=anchor_file)
        if ingress_node is None:
            # Key by config_file + norm_path (not line number) so multiple findings
            # in the same location block reuse one INGRESS_ROUTE node.
            cfg_digest = hashlib.sha256(
                f"{anchor_file}:{norm_path}".encode()
            ).hexdigest()[:12]
            ing_id = f"cfg:ingress_route:{cfg_digest}"
            ingress_node = SecurityNode(
                node_id=ing_id,
                node_type=NodeType.INGRESS_ROUTE,
                layer=ControlLayer.CLOUD,
                name=f"Proxy rule for {norm_path} ({PurePosixPath(anchor_file).name})",
                attributes={
                    "path": norm_path,
                    "location": norm_path,
                    "config_file": anchor_file,
                    "file": anchor_file,
                    "line": anchor_line,
                    "public_exposed": True,
                    "agent_defect": True,
                    "source_finding_id": node.node_id,
                },
                evidence=evidences,
                project_id=project_id,
                provenance=GraphProvenance.AGENT_ANCHORED,
                review_status=ReviewStatus.CONFIRMED,
            )
            store.upsert_node(ingress_node)
            nodes.append(ingress_node)
        elif not bool(ingress_node.attributes.get("agent_defect")):
            updated_ing_attrs = dict(ingress_node.attributes)
            updated_ing_attrs["agent_defect"] = True
            updated_ing_attrs.setdefault("config_file", anchor_file)
            if anchor_line > 0:
                updated_ing_attrs.setdefault("line", anchor_line)
            ingress_node = SecurityNode(
                node_id=ingress_node.node_id,
                node_type=ingress_node.node_type,
                layer=ingress_node.layer,
                name=ingress_node.name,
                attributes=updated_ing_attrs,
                evidence=tuple(ingress_node.evidence) + evidences,
                project_id=ingress_node.project_id,
                attr_owners={**ingress_node.attr_owners, "agent_defect": "agent"},
                provenance=ingress_node.provenance,
                review_status=ReviewStatus.CONFIRMED,
                layered_anchors=ingress_node.layered_anchors,
            )
            store.upsert_node(ingress_node)
    else:
        ingress_node = _find_matching_ingress(nodes, norm_path)

    if ingress_node is not None:
        _upsert_agent_edge(
            store, project_id, ingress_node.node_id, ep_node.node_id, RelationType.EXPOSES, evidences, created_edges
        )
        if net_entry is not None:
            _upsert_agent_edge(
                store, project_id, net_entry.node_id, ingress_node.node_id, RelationType.ALLOWS_TRAFFIC, evidences, created_edges
            )
        if waf_policy is not None:
            _upsert_agent_edge(
                store, project_id, ingress_node.node_id, waf_policy.node_id, RelationType.PROTECTED_BY, evidences, created_edges
            )
    else:
        if net_entry is not None:
            _upsert_agent_edge(
                store, project_id, net_entry.node_id, ep_node.node_id, RelationType.EXPOSES, evidences, created_edges
            )
        if waf_policy is not None:
            _upsert_agent_edge(
                store, project_id, ep_node.node_id, waf_policy.node_id, RelationType.PROTECTED_BY, evidences, created_edges
            )

    # 3. Wire sink/observation -> app container (DEPLOYED_ON) when unlinked.
    has_deploy = False
    if hasattr(store, "outgoing"):
        for edge in store.outgoing(node.node_id, project_id=project_id):
            rel = edge.relation.value if isinstance(edge.relation, RelationType) else str(edge.relation)
            if rel == RelationType.DEPLOYED_ON.value:
                has_deploy = True
                break
    app_container: SecurityNode | None = None
    if not has_deploy:
        app_container = _select_app_container(nodes, anchor_file)
        if app_container is not None:
            _upsert_agent_edge(
                store, project_id, node.node_id, app_container.node_id, RelationType.DEPLOYED_ON, evidences, created_edges
            )

    return {
        "wired": True,
        "endpoint_node_id": ep_node.node_id,
        "ingress_node_id": ingress_node.node_id if ingress_node is not None else None,
        "container_node_id": app_container.node_id if app_container is not None else None,
        "created_edges": created_edges,
    }


__all__ = [
    "is_confirmed_stateful_finding",
    "is_proxy_or_web_config_path",
    "wire_stateful_finding_topology",
]
