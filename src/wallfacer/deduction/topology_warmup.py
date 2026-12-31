"""Zero-token static topology warmup and Top-K mandatory review queue (PR-2).

Pure stdlib scanner run before ``CodeAuditAgent`` batching (0 LLM tokens) to
extract Top-K high fan-in base classes/filters/middleware, framework-generic
route/query/path parameter specs, and a strictly bounded ``mandatory_review_queue``
(``<= 5`` items) with zero app- or domain-specific hardcoded vocabulary.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from wallfacer.agentcore import code_tools as code_tool_helpers
from wallfacer.graph import GraphStore
from wallfacer.guardrails.confinement import DEFAULT_MAX_FILE_BYTES, iter_confined_files
from wallfacer.models import NodeType, RelationType

_SCANNABLE_SUFFIXES = frozenset({".java", ".kt", ".py", ".ts", ".tsx", ".js", ".jsx", ".go", ".php"})
_WEB_XML_PATTERN_RE = re.compile(r"<url-pattern>\s*(/[^<*\s]+)(?:/\*)?\s*</url-pattern>", re.IGNORECASE)
_APP_PATH_RE = re.compile(r'@ApplicationPath\s*\(\s*"([^"]+)"\s*\)')
_NON_SERVER_HINT_RE = re.compile(r"(?:^|/)(?:android|mobile|ios|flutter|docs-android)(?:/|$)", re.IGNORECASE)
_SERVER_HINT_RE = re.compile(r"(?:/(?:rest|api|controller|controllers|resource|resources|routes?|handlers?|web|server)/)", re.IGNORECASE)
_NON_AUDIT_RE = re.compile(
    r"(?:^|/)(?:test_[^/]+\.py|[^/]+_test\.go|[^/]+Test\.java|[^/]+\.(?:test|spec)\.[jt]sx?|"
    r"[^/]+\.pb(?:\.gw)?\.go|[^/]+_gen\.go|[^/]+\.generated\.[^/]+)$",
    re.IGNORECASE,
)
_GENERIC_AUTH_BASE_RE = re.compile(
    r"(?:^base[A-Z_]|filter$|auth|security|guard|middleware|interceptor|acl|permission)",
    re.IGNORECASE,
)
_SEARCH_OR_LIST_RE = re.compile(
    r"(?:/(?:list|search|query|find|suggest|autocomplete|lookup|catalog|feed|index)\b)",
    re.IGNORECASE,
)
_JAVA_CLASS_DEF_RE = re.compile(
    r"^\s*(?:public|protected|private)?\s*(?:abstract\s+|final\s+)?(?:class|interface)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
_JAVA_EXTENDS_RE = re.compile(r"\b(?:extends|implements)\s+([A-Za-z_][A-Za-z0-9_.,\s<>]*?)(?:\s*\{|\s+implements\b|$)")
_PY_CLASS_DEF_RE = re.compile(r"^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(([^)]*)\))?\s*:")
_JS_MW_USE_RE = re.compile(r"\b(?:app|router|server|api)\s*\.\s*use\s*\(\s*(?:['\"][^'\"]+['\"]\s*,\s*)?([A-Za-z_][A-Za-z0-9_]*)")
_JS_FUNC_DEF_RE = re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?(?:function|class)\s+([A-Za-z_][A-Za-z0-9_]*)\b")
_JS_CONST_DEF_RE = re.compile(r"^\s*(?:export\s+)?const\s+([A-Za-z_][A-Za-z0-9_]*)\s*=")
_GO_FUNC_DEF_RE = re.compile(r"^\s*func\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_GO_MW_USE_RE = re.compile(r"\.\s*Use\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*\)")
_PATH_ANN_RE = re.compile(r'@Path\s*\(\s*"([^"]+)"\s*\)')
_HTTP_ANN_RE = re.compile(r"@(GET|POST|PUT|DELETE|PATCH)\b")
_QUERY_PARAM_ANN_RE = re.compile(r'@(?:QueryParam|FormParam)\s*\(\s*"([^"]+)"\s*\)')
_PATH_PARAM_ANN_RE = re.compile(r'@PathParam\s*\(\s*"([^"]+)"\s*\)')
_PY_ROUTE_RE = re.compile(r'@\w+\.(route|get|post|put|delete|patch)\s*\(\s*[\'"]([^\'"]+)[\'"]')
_PY_QUERY_RE = re.compile(r'request\.args\.get\s*\(\s*[\'"]([^\'"]+)[\'"]')
_PY_FASTAPI_QUERY_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*:\s*[^=,\n)]+=\s*Query\s*\(")
_JS_ROUTE_RE = re.compile(r'\b(?:app|router)\.(get|post|put|delete|patch)\s*\(\s*[\'"]([^\'"]+)[\'"]')
_JS_QUERY_RE = re.compile(r"\breq\.query\.([A-Za-z_][A-Za-z0-9_]*)")
_JS_PARAM_RE = re.compile(r"\breq\.params\.([A-Za-z_][A-Za-z0-9_]*)")
_GO_QUERY_RE = re.compile(r'\.Query\(\)\.Get\(\s*"([^"]+)"\s*\)')
_BRACE_PARAM_RE = re.compile(r"(?:\{([A-Za-z_][A-Za-z0-9_]*)(?::[^}]+)?\}|:([A-Za-z_][A-Za-z0-9_]*))")
_TYPE_KEYWORDS = frozenset({
    "Object", "Exception", "RuntimeException", "Serializable", "Comparable", "Iterable",
    "Closeable", "AutoCloseable", "Runnable", "Callable", "object", "ABC", "BaseModel",
    "Enum", "IntEnum", "str", "int", "dict", "list", "tuple", "Protocol", "Generic",
    "Error", "Component",
})


@dataclass(frozen=True, slots=True)
class FanInHelper:
    """High fan-in base class, filter, middleware, or shared helper discovered statically."""

    file: str
    symbol: str
    line: int
    fan_in: int
    kind: str
    sample_callers: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "sample_callers": list(self.sample_callers)}


@dataclass(frozen=True, slots=True)
class RouteParamSpec:
    """Normalized route and query/path parameter inventory entry."""

    method: str
    path: str
    file: str
    line: int
    path_params: tuple[str, ...] = ()
    query_params: tuple[str, ...] = ()
    is_write: bool = False
    is_search_or_list: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), "path_params": list(self.path_params), "query_params": list(self.query_params)}


@dataclass(frozen=True, slots=True)
class MandatoryReviewItem:
    """One strictly bounded mandatory review queue entry (Top-K capped)."""

    item_id: str
    kind: str
    file: str
    symbol: str
    line: int
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class TopologyWarmup:
    """Zero-token static topology summary injected into CodeAuditAgent and Stage 3."""

    high_fan_in_helpers: tuple[FanInHelper, ...] = ()
    route_params: tuple[RouteParamSpec, ...] = ()
    mandatory_review_queue: tuple[MandatoryReviewItem, ...] = ()
    top_k_routes: int = 15

    def to_hint_dict(self, *, top_k_routes: int | None = None) -> dict[str, Any]:
        """Serialize a compact prompt hint capped at Top-K helpers and routes."""
        limit = self.top_k_routes if top_k_routes is None else max(0, top_k_routes)
        ranked = sorted(
            self.route_params,
            key=lambda r: (-(len(r.query_params) + len(r.path_params)), 0 if r.is_search_or_list else 1, 0 if r.method == "GET" else 1, r.path),
        )[:limit]
        hint: dict[str, Any] = {}
        if self.high_fan_in_helpers:
            hint["high_fan_in_helpers"] = [h.to_dict() for h in self.high_fan_in_helpers]
        if ranked:
            hint["route_param_inventory"] = [
                {"method": r.method, "path": r.path, "file": r.file, "query_params": list(r.query_params[:8]), "path_params": list(r.path_params[:4])}
                for r in ranked
            ]
        return hint

    def has_content(self) -> bool:
        return bool(self.high_fan_in_helpers or self.route_params or self.mandatory_review_queue)


def _norm_rel(path_str: str) -> str:
    return path_str.strip().removeprefix("./").replace("\\", "/")


def _join_paths(base: str, sub: str) -> str:
    joined = "/" + "/".join(p.strip("/") for p in ((base or "").strip(), (sub or "").strip()) if p.strip("/"))
    return re.sub(r"/+", "/", joined) if joined != "/" else "/"


def _extract_path_params(path: str) -> tuple[str, ...]:
    return tuple(dict.fromkeys(m.group(1) or m.group(2) for m in _BRACE_PARAM_RE.finditer(path) if (m.group(1) or m.group(2))))


def _top_module(rel: str) -> str:
    parts = [p for p in _norm_rel(rel).split("/") if p]
    for i, part in enumerate(parts):
        if part.lower() == "src" and i > 0:
            return "/".join(parts[:i])
    return parts[0] if len(parts) > 1 else ""


def _clean_ref_tokens(raw_clause: str) -> list[str]:
    out: list[str] = []
    for part in re.sub(r"<[^>]*>", "", raw_clause).split(","):
        tail = part.strip().split(".")[-1].split() if part.strip() else []
        tok = tail[0] if tail else ""
        if tok and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", tok) and tok not in _TYPE_KEYWORDS:
            out.append(tok)
    return out


def _apply_mount_prefix(path: str, prefix: str) -> str:
    if not prefix or prefix == "/":
        return path
    norm_p = "/" + prefix.strip("/")
    return path if path == norm_p or path.startswith(norm_p + "/") else _join_paths(norm_p, path)


def _safe_read_lines(path: Path, max_bytes: int) -> list[str]:
    try:
        if path.stat().st_size > max_bytes:
            return []
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    return [] if "\x00" in text else text.splitlines()


def _scan_jaxrs_routes(rel: str, lines: list[str]) -> list[RouteParamSpec]:
    class_path, pending_method, pending_subpath, pending_line, seen_class = "", "", "", 0, False
    routes: list[RouteParamSpec] = []
    for idx, line in enumerate(lines, start=1):
        if not seen_class:
            if pm := _PATH_ANN_RE.search(line):
                class_path = pm.group(1)
            seen_class = bool(_JAVA_CLASS_DEF_RE.match(line))
            continue
        if hm := _HTTP_ANN_RE.search(line):
            pending_method, pending_line = hm.group(1), idx
        if pm := _PATH_ANN_RE.search(line):
            pending_subpath, pending_line = pm.group(1), pending_line or idx
        if pending_method and "(" in line and not line.lstrip().startswith("@"):
            sig_parts: list[str] = []
            for seg in lines[idx - 1 : min(len(lines), idx + 8)]:
                cut = min((pos for d in ("{", ";") if (pos := seg.find(d)) >= 0), default=len(seg))
                sig_parts.append(seg[:cut])
                if cut < len(seg):
                    break
            sig_chunk = " ".join(sig_parts)
            full_path = _join_paths(class_path, pending_subpath)
            routes.append(RouteParamSpec(
                method=pending_method, path=full_path, file=rel, line=pending_line or idx,
                path_params=tuple(dict.fromkeys([*_extract_path_params(full_path), *_PATH_PARAM_ANN_RE.findall(sig_chunk)])),
                query_params=tuple(dict.fromkeys(_QUERY_PARAM_ANN_RE.findall(sig_chunk))),
                is_write=pending_method in {"POST", "PUT", "PATCH", "DELETE"},
                is_search_or_list=bool(_SEARCH_OR_LIST_RE.search(full_path)),
            ))
            pending_method = pending_subpath = ""
            pending_line = 0
    return routes


def _scan_script_routes(rel: str, suffix: str, lines: list[str]) -> list[RouteParamSpec]:
    text = "\n".join(lines)
    routes: list[RouteParamSpec] = []
    if suffix == ".py":
        qparams = tuple(dict.fromkeys([*_PY_QUERY_RE.findall(text), *_PY_FASTAPI_QUERY_RE.findall(text)]))[:8]
        for idx, line in enumerate(lines, start=1):
            if not (rm := _PY_ROUTE_RE.search(line)):
                continue
            verb, path = rm.group(1).upper(), rm.group(2)
            method = "GET" if verb == "ROUTE" else verb
            routes.append(RouteParamSpec(
                method=method, path=path, file=rel, line=idx, path_params=_extract_path_params(path),
                query_params=qparams, is_write=method in {"POST", "PUT", "PATCH", "DELETE"},
                is_search_or_list=bool(_SEARCH_OR_LIST_RE.search(path)),
            ))
    elif suffix in {".js", ".jsx", ".ts", ".tsx"}:
        qparams = tuple(dict.fromkeys(_JS_QUERY_RE.findall(text)))[:8]
        pparams_all = _JS_PARAM_RE.findall(text)
        for idx, line in enumerate(lines, start=1):
            if not (rm := _JS_ROUTE_RE.search(line)):
                continue
            method, path = rm.group(1).upper(), rm.group(2)
            routes.append(RouteParamSpec(
                method=method, path=path, file=rel, line=idx,
                path_params=tuple(dict.fromkeys([*_extract_path_params(path), *pparams_all]))[:6],
                query_params=qparams, is_write=method in {"POST", "PUT", "PATCH", "DELETE"},
                is_search_or_list=bool(_SEARCH_OR_LIST_RE.search(path)),
            ))
    return routes


def _collect_store_endpoints(store: GraphStore | None, project_id: str) -> tuple[list[RouteParamSpec], list[tuple[str, str, int, str]]]:
    if store is None:
        return [], []
    routes: list[RouteParamSpec] = []
    crown: list[tuple[str, str, int, str]] = []
    for node in sorted(store.list_nodes(project_id=project_id), key=lambda n: n.node_id):
        if node.node_type != NodeType.CODE_ENDPOINT:
            continue
        attrs = node.attributes or {}
        path = str(attrs.get("path") or attrs.get("route") or node.name or "").strip()
        file_attr, line = str(attrs.get("file") or "").strip(), int(attrs.get("line") or 1)
        raw_m = attrs.get("methods") or attrs.get("method") or "GET"
        method = str(next(iter(raw_m), "GET") if isinstance(raw_m, (list, tuple, set)) else raw_m).upper()
        q_raw, p_raw = attrs.get("query_params") or (), attrs.get("path_params") or ()
        qparams = tuple(str(q) for q in q_raw if str(q).strip()) if isinstance(q_raw, (list, tuple, set)) else ()
        raw_pp = tuple(str(p) for p in p_raw if str(p).strip()) if isinstance(p_raw, (list, tuple, set)) else ()
        pparams = tuple(dict.fromkeys([*raw_pp, *_extract_path_params(path)]))
        routes.append(RouteParamSpec(
            method=method, path=path, file=file_attr, line=line, path_params=pparams, query_params=qparams,
            is_write=method in {"POST", "PUT", "PATCH", "DELETE"}, is_search_or_list=bool(_SEARCH_OR_LIST_RE.search(path)),
        ))
        blast = store.find_blast_radius(node.node_id, project_id=project_id, max_depth=6, min_confidence=0.75)
        reaches_cj = any(n.node_type == NodeType.CROWN_JEWEL for n in blast)
        has_auth = any(
            (e.relation.value if isinstance(e.relation, RelationType) else str(e.relation)) == RelationType.GUARDED_BY_AUTH.value
            for e in store.outgoing(node.node_id, project_id=project_id)
        )
        if reaches_cj or (method == "GET" and (qparams or pparams) and file_attr):
            reason = "reaches_crown_jewel" if reaches_cj else ("unauthenticated_read_endpoint" if not has_auth else "parameterized_read_endpoint")
            crown.append((file_attr, path, line, reason))
    return routes, crown


def build_topology_warmup(
    roots: Sequence[Path],
    store: GraphStore | None = None,
    project_id: str = "default",
    *,
    min_fan_in: int = 3,
    top_k_helpers: int = 5,
    top_k_routes: int = 15,
    max_mandatory_items: int = 5,
    max_files: int = 800,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> TopologyWarmup:
    """Scan local roots and ``GraphStore`` to produce a compact 0-token topology hint."""
    # symbol -> list[(rel_file, line, kind)] to disambiguate duplicate names across modules.
    definitions: dict[str, list[tuple[str, int, str]]] = {}
    references: dict[str, set[str]] = {}
    module_prefixes: dict[str, str] = {}
    raw_java_routes: list[tuple[str, RouteParamSpec]] = []
    scanned_routes: list[RouteParamSpec] = []
    go_query_params: list[str] = []
    norm_roots = code_tool_helpers.normalize_roots(roots[0], roots[1:]) if roots else ()

    candidates: list[tuple[int, Path, str, str]] = []
    for fpath, rel in iter_confined_files(norm_roots):
        if PurePosixPath(rel).name.lower() == "web.xml":
            mod = _top_module(rel)
            if mod not in module_prefixes:
                xml_text = "\n".join(_safe_read_lines(fpath, max_file_bytes))
                for m in _WEB_XML_PATTERN_RE.finditer(xml_text):
                    pat = m.group(1).rstrip("/")
                    if pat and pat != "/":
                        module_prefixes[mod] = pat
                        break
            continue
        suffix = PurePosixPath(rel).suffix.lower()
        if suffix not in _SCANNABLE_SUFFIXES or _NON_AUDIT_RE.search(rel):
            continue
        prio = 2 if _NON_SERVER_HINT_RE.search(rel) else (0 if _SERVER_HINT_RE.search(rel) else 1)
        candidates.append((prio, fpath, rel, suffix))
    candidates.sort(key=lambda item: (item[0], item[2]))

    for _prio, fpath, rel, suffix in candidates[:max_files]:
        if not (lines := _safe_read_lines(fpath, max_file_bytes)):
            continue
        mod = _top_module(rel)
        if suffix in {".java", ".kt"}:
            for idx, line in enumerate(lines, start=1):
                if mod not in module_prefixes and (am := _APP_PATH_RE.search(line)):
                    module_prefixes[mod] = "/" + am.group(1).strip("/")
                if cm := _JAVA_CLASS_DEF_RE.match(line):
                    sym = cm.group(1)
                    defs = definitions.setdefault(sym, [])
                    if not any(d[0] == rel for d in defs):
                        defs.append((rel, idx, "filter" if "filter" in sym.lower() else "base_class"))
                if em := _JAVA_EXTENDS_RE.search(line):
                    for ref in _clean_ref_tokens(em.group(1)):
                        references.setdefault(ref, set()).add(rel)
            if any("@Path" in ln for ln in lines[:120]):
                for jr in _scan_jaxrs_routes(rel, lines):
                    raw_java_routes.append((mod, jr))
        elif suffix == ".py":
            for idx, line in enumerate(lines, start=1):
                if pm := _PY_CLASS_DEF_RE.match(line):
                    defs = definitions.setdefault(pm.group(1), [])
                    if not any(d[0] == rel for d in defs):
                        defs.append((rel, idx, "base_class"))
                    if pm.group(2):
                        for ref in _clean_ref_tokens(pm.group(2)):
                            references.setdefault(ref, set()).add(rel)
            scanned_routes.extend(_scan_script_routes(rel, suffix, lines))
        elif suffix in {".js", ".jsx", ".ts", ".tsx"}:
            for idx, line in enumerate(lines, start=1):
                if fm := _JS_FUNC_DEF_RE.match(line) or _JS_CONST_DEF_RE.match(line):
                    defs = definitions.setdefault(fm.group(1), [])
                    if not any(d[0] == rel for d in defs):
                        defs.append((rel, idx, "middleware"))
                if (um := _JS_MW_USE_RE.search(line)) and um.group(1) not in _TYPE_KEYWORDS:
                    references.setdefault(um.group(1), set()).add(rel)
            scanned_routes.extend(_scan_script_routes(rel, suffix, lines))
        elif suffix == ".go":
            for idx, line in enumerate(lines, start=1):
                if gm := _GO_FUNC_DEF_RE.match(line):
                    defs = definitions.setdefault(gm.group(1), [])
                    if not any(d[0] == rel for d in defs):
                        defs.append((rel, idx, "middleware"))
                if (um := _GO_MW_USE_RE.search(line)) and (ref := um.group(1).split(".")[-1]) not in _TYPE_KEYWORDS:
                    references.setdefault(ref, set()).add(rel)
            go_query_params.extend(_GO_QUERY_RE.findall("\n".join(lines)))

    # Apply discovered per-module servlet/JAX-RS mount prefixes (e.g., /api).
    for mod, jr in raw_java_routes:
        prefixed = _apply_mount_prefix(jr.path, module_prefixes.get(mod, ""))
        scanned_routes.append(
            jr if prefixed == jr.path else RouteParamSpec(
                jr.method, prefixed, jr.file, jr.line, jr.path_params, jr.query_params, jr.is_write, jr.is_search_or_list,
            )
        )

    # Disambiguate duplicate class names across modules (attribute callers to same-module def).
    helpers: list[FanInHelper] = []
    for sym, def_list in definitions.items():
        ref_files = references.get(sym, set())
        if not ref_files:
            continue
        by_def: dict[tuple[str, int, str], list[str]] = {d: [] for d in def_list}
        def_by_mod = {_top_module(d[0]): d for d in def_list}
        fallback_def = def_list[0]
        for rf in sorted(ref_files):
            target = def_by_mod.get(_top_module(rf), fallback_def)
            if rf != target[0]:
                by_def[target].append(rf)
        for (df, dl, kind), callers in by_def.items():
            if len(callers) >= min_fan_in:
                helpers.append(FanInHelper(df, sym, dl, len(callers), kind, tuple(callers[:4])))
    helpers.sort(
        key=lambda h: (
            -h.fan_in,
            1 if _NON_SERVER_HINT_RE.search(h.file) else 0,
            -(1 if _GENERIC_AUTH_BASE_RE.search(h.symbol) else 0),
            h.file,
            h.symbol,
        )
    )
    top_helpers = tuple(helpers[: max(0, top_k_helpers)])

    store_routes, crown_candidates = _collect_store_endpoints(store, project_id)
    merged: dict[tuple[str, str], RouteParamSpec] = {}
    for route in [*store_routes, *scanned_routes]:
        key = (route.method.upper(), route.path)
        prev = merged.get(key)
        merged[key] = route if prev is None else RouteParamSpec(
            method=prev.method, path=prev.path, file=prev.file or route.file, line=prev.line or route.line,
            path_params=tuple(dict.fromkeys([*prev.path_params, *route.path_params])),
            query_params=tuple(dict.fromkeys([*prev.query_params, *route.query_params])),
            is_write=prev.is_write or route.is_write, is_search_or_list=prev.is_search_or_list or route.is_search_or_list,
        )
    if go_query_params:
        extra_q = tuple(dict.fromkeys(go_query_params))[:8]
        for key, route in list(merged.items()):
            if route.file.endswith(".go") and not route.query_params:
                merged[key] = RouteParamSpec(
                    method=route.method, path=route.path, file=route.file, line=route.line, path_params=route.path_params,
                    query_params=extra_q, is_write=route.is_write, is_search_or_list=route.is_search_or_list,
                )
    all_routes = tuple(sorted(merged.values(), key=lambda r: (r.path, r.method)))

    cap = max(0, min(max_mandatory_items, 5))
    queue: list[MandatoryReviewItem] = [
        MandatoryReviewItem(f"mq:helper:{h.symbol}", "high_fan_in_helper", h.file, h.symbol, h.line, f"fan_in={h.fan_in} ({h.kind})")
        for h in top_helpers[: min(3, cap)]
    ]
    seen_files = {item.file for item in queue}
    cj = sorted(
        (r for r in crown_candidates if r[0] and r[0] not in seen_files),
        key=lambda row: (0 if row[3] == "reaches_crown_jewel" else 1, row[1], row[0]),
    )
    if not cj:
        cj = [
            (r.file, r.path, r.line, "top_read_entrypoint")
            for r in sorted(all_routes, key=lambda r: (0 if r.is_search_or_list else 1, -len(r.query_params), r.path))
            if r.method == "GET" and r.file and r.file not in seen_files
        ]
    for entry_file, entry_path, entry_line, entry_reason in cj[: max(0, min(2, cap - len(queue)))]:
        queue.append(MandatoryReviewItem(f"mq:entry:{entry_path}", "crown_jewel_entrypoint", entry_file, entry_path, entry_line, entry_reason))
        seen_files.add(entry_file)

    return TopologyWarmup(top_helpers, all_routes, tuple(queue[:cap]), max(0, top_k_routes))


def assign_mandatory_review_batches(
    queue: Sequence[MandatoryReviewItem],
    batches: Sequence[Sequence[dict[str, Any]]],
) -> dict[int, list[MandatoryReviewItem]]:
    """Assign each mandatory review item to its owning batch (defaulting to batch 1)."""
    assigned: dict[int, list[MandatoryReviewItem]] = {}
    for item in queue:
        norm = _norm_rel(item.file)
        owner = next(
            (i for i, bt in enumerate(batches, start=1) if any(t.get("file") and _norm_rel(str(t["file"])) == norm for t in bt)),
            1,
        )
        assigned.setdefault(owner, []).append(item)
    return assigned


def is_mandatory_item_satisfied(
    item: MandatoryReviewItem,
    *,
    roots: Sequence[Path],
    session: Any,
    scratchpad: Any,
    store: GraphStore,
    project_id: str,
) -> bool:
    """Return True when ``item.file`` was read and anchored/ruled out or recorded as a sink."""
    try:
        resolved, _root = code_tool_helpers.resolve_confined_path(roots, item.file)
        if not bool(session.has_read(resolved)):
            return False
    except Exception:
        return False
    mq_norm, mq_base = _norm_rel(item.file).lower(), Path(item.file).name.lower()
    if scratchpad is not None and any(
        it.status in {"confirmed", "dead_end"} and (ref := str(it.evidence_ref or "").lower()) and (mq_norm in ref or mq_base in ref)
        for it in scratchpad.snapshot()
    ):
        return True
    return any(
        n.node_type == NodeType.CODE_SINK
        and (nf := _norm_rel(str(n.attributes.get("file") or "")).lower())
        and (nf == mq_norm or nf.endswith("/" + mq_base))
        for n in store.list_nodes(project_id=project_id)
    )


__all__ = [
    "FanInHelper", "MandatoryReviewItem", "RouteParamSpec", "TopologyWarmup",
    "assign_mandatory_review_batches", "build_topology_warmup", "is_mandatory_item_satisfied",
]
