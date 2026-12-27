"""Zero-dependency Express/TypeScript route extraction for white-box targets.

The Python AST collector in :mod:`wallfacer.collectors.code` binds route
decorators to sinks. TypeScript targets (for example OWASP Juice Shop) declare
their HTTP surface differently: the server registers a handler per route and
the handler lives in a separate module.

This module bridges that gap deterministically:

1. ``extract_express_routes`` finds the ``app.get('/path', handler)`` style
   registrations,
2. ``extract_handler_functions`` locates the handler implementation and its line
   range,
3. ``collect_express_endpoints`` turns both into ``CODE_ENDPOINT`` nodes and
   binds every sink that lives inside the handler body.

No third-party parser is involved, so the project keeps its zero-dependency
guarantee and the extraction stays reproducible.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from wallfacer.models import (
    ControlLayer,
    EdgeOrigin,
    Evidence,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
)
from wallfacer.paths import files_match

_ROUTE_RE = re.compile(
    r"(?P<obj>\b(?:app|router|api)\b)\s*\.\s*"
    r"(?P<method>get|post|put|delete|patch|head|options|all|use)\s*\(\s*"
    r"(?P<quote>['\"`])(?P<path>[^'\"`]+)(?P=quote)",
    re.IGNORECASE,
)

_CALL_RE = re.compile(r"(?P<name>[A-Za-z_$][\w$]*)\s*\(")
_MEMBER_CALL_RE = re.compile(r"(?P<alias>[A-Za-z_$][\w$]*)\s*\.\s*(?P<member>[A-Za-z_$][\w$]*)")

_IDENT_RE = re.compile(r"[A-Za-z_$][\w$]*")

# Express error wrappers that only forward to the real route handler.
_HANDLER_WRAPPERS = frozenset({"asynchandler", "asyncwrap", "wrapasync", "asyncwrapper"})
_WRAPPER_MODULES = frozenset({"utils", "express"})

_ES_NAMESPACE_IMPORT_RE = re.compile(
    r"import\s+\*\s+as\s+(?P<alias>[A-Za-z_$][\w$]*)\s+from\s+['\"](?P<mod>[^'\"]+)['\"]"
)
_ES_DEFAULT_IMPORT_RE = re.compile(
    r"import\s+(?P<alias>[A-Za-z_$][\w$]*)\s+from\s+['\"](?P<mod>[^'\"]+)['\"]"
)
_ES_NAMED_IMPORT_RE = re.compile(
    r"import\s*\{(?P<names>[^}]+)\}\s*from\s+['\"](?P<mod>[^'\"]+)['\"]"
)
_CJS_IMPORT_RE = re.compile(
    r"(?:const|let|var)\s+(?P<alias>[A-Za-z_$][\w$]*)\s*=\s*require\(\s*['\"](?P<mod>[^'\"]+)['\"]\s*\)"
)
_PATH_PARAM_RE = re.compile(r"(?:^|/)\:([A-Za-z0-9_.-]+)(?=/|$)")
_LOOKAHEAD_GROUP_RE = re.compile(r"\(\?![^)]*\)")
_JS_NOISE_ATTRS = frozenset(
    {
        "length",
        "tostring",
        "valueof",
        "hasownproperty",
    }
)

_FUNCTION_RE = re.compile(
    r"(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+(?P<name>[A-Za-z_$][\w$]*)\s*\("
)

_ARROW_RE = re.compile(
    r"(?:export\s+(?:default\s+)?)?(?:const|let|var)\s+(?P<name>[A-Za-z_$][\w$]*)\s*=\s*"
    r"(?:async\s*)?(?:function\s*)?\("
)

_EXPRESS_ROUTES = frozenset(
    {"get", "post", "put", "delete", "patch", "head", "options", "all", "use"}
)


def _normalize_path(path: str) -> str:
    """Normalise a source path so repository-root prefixes do not matter."""
    cleaned = path.removeprefix("file://").lstrip("./")
    return cleaned.replace("\\", "/")


def _paths_match(candidate: str, target: str) -> bool:
    """Return whether two source paths point at the same canonical coordinate."""
    return files_match(candidate, target)


@dataclass(frozen=True)
class ExpressRoute:
    """One HTTP route registered by an Express application or router."""

    method: str
    path: str
    handler: str
    file: str
    line: int
    module_hint: str = ""


@dataclass(frozen=True)
class HandlerFunction:
    """A route handler implementation and the line range of its body."""

    name: str
    file: str
    start_line: int
    end_line: int


def _find_block_end(lines: list[str], start_index: int) -> int:
    """Return the 1-based line where the block opened at ``start_index`` closes."""
    paren_depth = 0
    seen_param_open = False
    params_closed = False
    angle_depth = 0
    depth = 0
    opened = False
    in_quote = ""
    in_block_comment = False

    for index in range(start_index, len(lines)):
        line = lines[index]
        i = 0
        length = len(line)
        while i < length:
            ch = line[i]
            nxt = line[i + 1] if i + 1 < length else ""
            if in_block_comment:
                if ch == "*" and nxt == "/":
                    in_block_comment = False
                    i += 2
                    continue
                i += 1
                continue
            if in_quote:
                if ch == "\\":
                    i += 2
                    continue
                if ch == in_quote:
                    in_quote = ""
                i += 1
                continue
            if ch == "/" and nxt == "/":
                break
            if ch == "/" and nxt == "*":
                in_block_comment = True
                i += 2
                continue
            if ch in ("'", '"', "`"):
                in_quote = ch
                i += 1
                continue

            if not params_closed:
                if ch == "(":
                    paren_depth += 1
                    seen_param_open = True
                elif ch == ")" and seen_param_open:
                    paren_depth -= 1
                    if paren_depth <= 0:
                        params_closed = True
                i += 1
                continue

            if not opened:
                if ch == "<":
                    angle_depth += 1
                    i += 1
                    continue
                if ch == ">" and angle_depth > 0:
                    angle_depth -= 1
                    i += 1
                    continue
                if angle_depth > 0:
                    i += 1
                    continue

            if ch == "{":
                depth += 1
                opened = True
            elif ch == "}":
                if opened:
                    depth -= 1
                    if depth <= 0:
                        return index + 1
            i += 1
        if opened and depth <= 0:
            return index + 1
    return len(lines)


def _argument_list(text: str, start: int) -> str:
    """Return the argument list of the route registration that starts at ``start``."""
    depth = 1
    in_quote = ""
    i = start
    length = len(text)
    while i < length:
        char = text[i]
        if in_quote:
            if char == "\\":
                i += 2
                continue
            if char == in_quote:
                in_quote = ""
            i += 1
            continue
        if char in ("'", '"', "`"):
            in_quote = char
            i += 1
            continue
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return text[start:i]
        i += 1
    return text[start : start + 240]


def _split_top_level_args(tail: str) -> list[str]:
    args: list[str] = []
    cur: list[str] = []
    paren = bracket = brace = 0
    in_quote = ""
    i = 0
    length = len(tail)
    while i < length:
        ch = tail[i]
        if in_quote:
            cur.append(ch)
            if ch == "\\" and i + 1 < length:
                cur.append(tail[i + 1])
                i += 2
                continue
            if ch == in_quote:
                in_quote = ""
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
            cur.append(ch)
        elif ch == "(":
            paren += 1
            cur.append(ch)
        elif ch == ")" and paren > 0:
            paren -= 1
            cur.append(ch)
        elif ch == "[":
            bracket += 1
            cur.append(ch)
        elif ch == "]" and bracket > 0:
            bracket -= 1
            cur.append(ch)
        elif ch == "{":
            brace += 1
            cur.append(ch)
        elif ch == "}" and brace > 0:
            brace -= 1
            cur.append(ch)
        elif ch == "," and paren == 0 and bracket == 0 and brace == 0:
            part = "".join(cur).strip()
            if part:
                args.append(part)
            cur = []
            i += 1
            continue
        else:
            cur.append(ch)
        i += 1
    last = "".join(cur).strip()
    if last:
        args.append(last)
    return args


def _module_basename(module_spec: str) -> str:
    """Return the normalized stem of a relative ES/CommonJS module specifier."""
    cleaned = module_spec.strip().replace("\\", "/").rstrip("/")
    if not cleaned:
        return ""
    stem = cleaned.rsplit("/", 1)[-1]
    for suffix in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"):
        if stem.endswith(suffix):
            stem = stem[: -len(suffix)]
            break
    if stem == "index" and "/" in cleaned:
        parent = cleaned.rsplit("/", 2)[-2]
        return parent.lower()
    return stem.lower()


def _extract_imports(text: str) -> dict[str, str]:
    """Map imported local symbols/aliases to their source module basename."""
    mapping: dict[str, str] = {}
    for match in _ES_NAMESPACE_IMPORT_RE.finditer(text):
        alias = match.group("alias").strip()
        mod = _module_basename(match.group("mod"))
        if alias and mod:
            mapping[alias] = mod
    for match in _ES_NAMED_IMPORT_RE.finditer(text):
        mod = _module_basename(match.group("mod"))
        if not mod:
            continue
        for raw_part in match.group("names").split(","):
            part = raw_part.strip()
            if not part:
                continue
            if " as " in part:
                alias = part.split(" as ", 1)[1].strip()
            else:
                alias = part.removeprefix("type ").strip()
            if alias:
                mapping[alias] = mod
    for match in _ES_DEFAULT_IMPORT_RE.finditer(text):
        alias = match.group("alias").strip()
        mod = _module_basename(match.group("mod"))
        if alias and mod and alias != "type":
            mapping.setdefault(alias, mod)
    for match in _CJS_IMPORT_RE.finditer(text):
        alias = match.group("alias").strip()
        mod = _module_basename(match.group("mod"))
        if alias and mod:
            mapping[alias] = mod
    return mapping


def _resolve_handler_and_module(
    text: str,
    match_end: int,
    imports: dict[str, str] | None = None,
) -> tuple[str, str]:
    """Return ``(handler_name, module_hint)`` registered after a route path."""
    import_map = imports or {}
    tail = _argument_list(text, match_end)
    top_args = _split_top_level_args(tail)
    candidate_chunk = top_args[-1] if top_args else tail
    for chunk in (candidate_chunk, tail):
        member_matches = list(_MEMBER_CALL_RE.finditer(chunk))
        for m in reversed(member_matches):
            alias = m.group("alias")
            member = m.group("member")
            if (
                alias.lower() not in _WRAPPER_MODULES
                and member.lower() not in _HANDLER_WRAPPERS
            ):
                return member, import_map.get(alias, "")
        calls = [call.group("name") for call in _CALL_RE.finditer(chunk)]
        for name in reversed(calls):
            if name.lower() not in _HANDLER_WRAPPERS:
                return name, import_map.get(name, "")
        idents = _IDENT_RE.findall(chunk)
        for ident in reversed(idents):
            if ident.lower() not in _HANDLER_WRAPPERS:
                ident_str = str(ident)
                return ident_str, import_map.get(ident_str, "")
    return "", ""


def _resolve_handler(text: str, match_end: int) -> str:
    """Return the handler name registered after a route path."""
    handler, _ = _resolve_handler_and_module(text, match_end)
    return handler


def extract_express_routes(text: str, rel_label: str) -> list[ExpressRoute]:
    """Extract the HTTP routes registered inside a TypeScript/JavaScript file."""
    imports = _extract_imports(text)
    routes: list[ExpressRoute] = []
    seen: set[tuple[str, str, str]] = set()
    for match in _ROUTE_RE.finditer(text):
        method = match.group("method").lower()
        if method not in _EXPRESS_ROUTES:
            continue
        raw_path = match.group("path")
        path = _LOOKAHEAD_GROUP_RE.sub("", raw_path)
        handler, module_hint = _resolve_handler_and_module(text, match.end(), imports)
        if not handler:
            continue
        key = (method, path, handler)
        if key in seen:
            continue
        seen.add(key)
        routes.append(
            ExpressRoute(
                method=method,
                path=path,
                handler=handler,
                file=rel_label,
                line=text.count("\n", 0, match.start()) + 1,
                module_hint=module_hint,
            )
        )
    return routes


def extract_handler_functions(text: str, rel_label: str) -> list[HandlerFunction]:
    """Extract the handler implementations defined inside a file."""
    lines = text.splitlines()
    functions: list[HandlerFunction] = []
    for index, line in enumerate(lines):
        match = _FUNCTION_RE.search(line) or _ARROW_RE.search(line)
        if not match:
            continue
        functions.append(
            HandlerFunction(
                name=match.group("name"),
                file=rel_label,
                start_line=index + 1,
                end_line=_find_block_end(lines, index),
            )
        )
    return functions


def _clean_param_names(names: list[str]) -> tuple[str, ...]:
    cleaned: list[str] = []
    for name in names:
        ident = name.strip().strip("'\"")
        if not ident or ident.lower() in _JS_NOISE_ATTRS:
            continue
        if ident not in cleaned:
            cleaned.append(ident)
    return tuple(cleaned)


def _extract_destructured_names(raw_list: str) -> list[str]:
    names: list[str] = []
    for part in raw_list.split(","):
        item = part.strip()
        if not item:
            continue
        if "=" in item:
            item = item.split("=", 1)[0].strip()
        if ":" in item:
            item = item.split(":", 1)[0].strip()
        match = re.match(r"^[A-Za-z_$][\w$]*", item)
        if match:
            names.append(match.group(0))
    return names


def extract_handler_params(
    text: str,
    start_line: int,
    end_line: int,
    *,
    route_path: str = "",
) -> dict[str, tuple[str, ...]]:
    """Extract HTTP parameter names referenced inside an Express handler body."""
    lines = text.splitlines()
    start_idx = max(0, start_line - 1)
    end_idx = min(len(lines), end_line)
    snippet = "\n".join(lines[start_idx:end_idx]) if lines and start_idx < end_idx else ""

    query_names: list[str] = []
    body_names: list[str] = []
    path_names: list[str] = list(_PATH_PARAM_RE.findall(route_path or ""))
    header_names: list[str] = []

    if snippet:
        buckets: list[tuple[str, list[str]]] = [
            ("query", query_names),
            ("body", body_names),
            ("params", path_names),
            ("headers", header_names),
        ]
        for bucket, target in buckets:
            for m in re.finditer(rf"\breq\s*\.\s*{bucket}\s*\.\s*([A-Za-z_$][\w$]*)", snippet):
                target.append(m.group(1))
            for m in re.finditer(rf"\breq\s*\.\s*{bucket}\s*\[\s*['\"]([^'\"]+)['\"]\s*\]", snippet):
                target.append(m.group(1))
            for m in re.finditer(
                rf"(?:const|let|var)\s*\{{([^}}]+)\}}\s*=\s*req\s*\.\s*{bucket}\b",
                snippet,
            ):
                target.extend(_extract_destructured_names(m.group(1)))

        for m in re.finditer(r"\breq\s*\.\s*(?:header|get)\s*\(\s*['\"]([^'\"]+)['\"]\s*\)", snippet):
            header_names.append(m.group(1))

        # Destructured request arguments, e.g. `({ query, body, params }: Request, res, next) =>`
        destructured_req_parts: set[str] = set()
        for m in re.finditer(r"\(\s*\{([^}]+)\}\s*(?::\s*Request\b)?", snippet):
            for name in _extract_destructured_names(m.group(1)):
                if name in {"query", "body", "params", "headers"}:
                    destructured_req_parts.add(name)
        destruct_map = {
            "query": query_names,
            "body": body_names,
            "params": path_names,
            "headers": header_names,
        }
        for part_name in destructured_req_parts:
            target = destruct_map[part_name]
            for m in re.finditer(rf"(?<!\.)\b{part_name}\s*\.\s*([A-Za-z_$][\w$]*)", snippet):
                target.append(m.group(1))
            for m in re.finditer(rf"(?<!\.)\b{part_name}\s*\[\s*['\"]([^'\"]+)['\"]\s*\]", snippet):
                target.append(m.group(1))
            for m in re.finditer(
                rf"(?:const|let|var)\s*\{{([^}}]+)\}}\s*=\s*{part_name}\b",
                snippet,
            ):
                target.extend(_extract_destructured_names(m.group(1)))

    return {
        "query_params": _clean_param_names(query_names),
        "body_params": _clean_param_names(body_names),
        "path_params": _clean_param_names(path_names),
        "header_params": _clean_param_names(header_names),
    }


def _sinks_inside(
    handler: HandlerFunction,
    sinks: list[tuple[SecurityNode, str, int]],
) -> list[tuple[SecurityNode, str, int]]:
    """Return the sinks that live inside the body of ``handler``."""
    matched: list[tuple[SecurityNode, str, int]] = []
    for sink_node, sink_file, sink_line in sinks:
        if not _paths_match(sink_file, handler.file):
            continue
        if not handler.start_line <= sink_line <= handler.end_line:
            continue
        matched.append((sink_node, sink_file, sink_line))
    return matched


def _select_handler(
    candidates: list[HandlerFunction],
    sinks: list[tuple[SecurityNode, str, int]],
    module_hint: str = "",
) -> tuple[HandlerFunction | None, list[tuple[SecurityNode, str, int]]]:
    """Pick the handler implementation that actually owns the sinks.

    When an import ``module_hint`` is known (for example ``twoFactorAuth.verify``
    imported from ``./routes/2fa``), prefer handlers in that module so same-named
    helpers in unrelated modules (``verify`` in ``routes/fileServer.ts``) do not
    hijack the route.
    """
    pool = candidates
    if module_hint:
        hinted = [c for c in candidates if _module_basename(c.file) == module_hint.lower()]
        if hinted:
            pool = hinted

    best: HandlerFunction | None = None
    best_sinks: list[tuple[SecurityNode, str, int]] = []
    for candidate in pool:
        matched = _sinks_inside(candidate, sinks)
        if best is None or len(matched) > len(best_sinks):
            best = candidate
            best_sinks = matched
    if best is None:
        return None, []
    return best, best_sinks


def _lookup_source_text(file_label: str, source_texts: dict[str, str]) -> str:
    if not source_texts:
        return ""
    if file_label in source_texts:
        return source_texts[file_label]
    norm_target = _normalize_path(file_label)
    for key, text in source_texts.items():
        if _normalize_path(key) == norm_target or _paths_match(key, file_label):
            return text
    return ""


def _one_hop_helpers(
    handler: HandlerFunction,
    same_file_handlers: list[HandlerFunction],
    source_text: str,
) -> list[HandlerFunction]:
    if not source_text or not same_file_handlers:
        return []
    lines = source_text.splitlines()
    start_idx = max(0, handler.start_line - 1)
    end_idx = min(len(lines), handler.end_line)
    snippet = "\n".join(lines[start_idx:end_idx]) if start_idx < end_idx else ""
    if not snippet:
        return []
    called = {m.group("name") for m in _CALL_RE.finditer(snippet)}
    return [
        fn
        for fn in same_file_handlers
        if fn.name != handler.name and fn.name in called
    ]


def collect_express_endpoints(
    routes: list[ExpressRoute],
    handlers: list[HandlerFunction],
    sinks: list[tuple[SecurityNode, str, int]],
    *,
    service: str,
    project_id: str,
    source_texts: dict[str, str] | None = None,
) -> tuple[list[SecurityNode], list[SecurityEdge]]:
    """Build ``CODE_ENDPOINT`` nodes and bind the sinks of their handler bodies."""
    by_name: dict[str, list[HandlerFunction]] = {}
    by_file: dict[str, list[HandlerFunction]] = {}
    for fn in handlers:
        by_name.setdefault(fn.name, []).append(fn)
        by_file.setdefault(_normalize_path(fn.file), []).append(fn)

    texts_map = source_texts or {}
    nodes_by_id: dict[str, SecurityNode] = {}
    edges: list[SecurityEdge] = []
    seen_edges: set[tuple[str, str]] = set()

    for route in routes:
        handler, handler_sinks = _select_handler(
            by_name.get(route.handler, []),
            sinks,
            module_hint=route.module_hint,
        )
        # Skip `app.use(...)` mounts that did not resolve to an application handler.
        if route.method == "use" and handler is None:
            continue

        http_method = "get" if route.method == "use" else route.method
        base_endpoint_id = f"ep:{http_method}:{route.path}"
        endpoint_id = (
            f"{base_endpoint_id}@{route.file}:{route.line}"
            if base_endpoint_id in nodes_by_id
            else base_endpoint_id
        )

        src_text = _lookup_source_text(handler.file, texts_map) if handler else ""
        helpers: list[HandlerFunction] = []
        if handler is not None:
            helpers = _one_hop_helpers(
                handler,
                by_file.get(_normalize_path(handler.file), []),
                src_text,
            )
            seen_sink_ids = {s[0].node_id for s in handler_sinks}
            for helper in helpers:
                for sink_tuple in _sinks_inside(helper, sinks):
                    if sink_tuple[0].node_id not in seen_sink_ids:
                        seen_sink_ids.add(sink_tuple[0].node_id)
                        handler_sinks.append(sink_tuple)

        param_attrs: dict[str, list[str]] = {}
        if handler is not None and src_text:
            merged_params: dict[str, list[str]] = {
                "query_params": [],
                "body_params": [],
                "path_params": [],
                "header_params": [],
            }
            for fn in (handler, *helpers):
                extracted = extract_handler_params(
                    src_text,
                    fn.start_line,
                    fn.end_line,
                    route_path=route.path if fn is handler else "",
                )
                for key, vals in extracted.items():
                    for val in vals:
                        if val not in merged_params[key]:
                            merged_params[key].append(val)
            for key, merged_vals in merged_params.items():
                if merged_vals:
                    param_attrs[key] = merged_vals
        elif path_params_only := _clean_param_names(list(_PATH_PARAM_RE.findall(route.path))):
            param_attrs["path_params"] = list(path_params_only)

        attrs: dict[str, object] = {
            "method": http_method.upper(),
            "path": route.path,
            "service": service,
            "framework": "express",
            "file": route.file,
            "line": route.line,
            "handler": route.handler,
            "handler_file": handler.file if handler else "",
            "handler_start_line": handler.start_line if handler else 0,
            "handler_end_line": handler.end_line if handler else 0,
            **param_attrs,
        }
        # Prefer explicit app.get/post registration over app.use on duplicate ids.
        if endpoint_id not in nodes_by_id or route.method != "use":
            nodes_by_id[endpoint_id] = SecurityNode(
                node_id=endpoint_id,
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name=f"{http_method.upper()} {route.path}",
                attributes=attrs,
                project_id=project_id,
            )

        if handler is None:
            continue
        for sink_node, _sink_file, sink_line in handler_sinks:
            edge_key = (endpoint_id, sink_node.node_id)
            if edge_key in seen_edges:
                continue
            seen_edges.add(edge_key)
            edges.append(
                SecurityEdge(
                    source_id=endpoint_id,
                    target_id=sink_node.node_id,
                    relation=RelationType.CALLS,
                    evidence=(
                        Evidence(
                            source="express-route-extractor",
                            location=f"{handler.file}:{sink_line}",
                            summary=(
                                f"{http_method.upper()} {route.path} handler "
                                f"{route.handler}() reaches sink {sink_node.node_id}"
                            ),
                        ),
                    ),
                    origin=EdgeOrigin.DETERMINISTIC,
                    confidence=1.0,
                    project_id=project_id,
                )
            )
    return list(nodes_by_id.values()), edges


__all__ = [
    "ExpressRoute",
    "HandlerFunction",
    "collect_express_endpoints",
    "extract_express_routes",
    "extract_handler_functions",
    "extract_handler_params",
]
