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
    r"(?P<method>get|post|put|delete|patch|head|options|all)\s*\(\s*"
    r"(?P<quote>['\"`])(?P<path>[^'\"`]+)(?P=quote)",
    re.IGNORECASE,
)

_CALL_RE = re.compile(r"(?P<name>[A-Za-z_$][\w$]*)\s*\(")

_IDENT_RE = re.compile(r"[A-Za-z_$][\w$]*")

# Express error wrappers that only forward to the real route handler.
_HANDLER_WRAPPERS = frozenset({"asynchandler", "asyncwrap", "wrapasync", "asyncwrapper"})

_FUNCTION_RE = re.compile(
    r"(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s+(?P<name>[A-Za-z_$][\w$]*)\s*\("
)

_ARROW_RE = re.compile(
    r"(?:export\s+(?:default\s+)?)?(?:const|let|var)\s+(?P<name>[A-Za-z_$][\w$]*)\s*=\s*"
    r"(?:async\s*)?(?:function\s*)?\("
)

_EXPRESS_ROUTES = frozenset(
    {"get", "post", "put", "delete", "patch", "head", "options", "all"}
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


def _resolve_handler(text: str, match_end: int) -> str:
    """Return the handler name registered after a route path.

    Express registrations often list middleware ahead of the final handler or
    wrap the handler in helpers (``utils.asyncHandler(searchProducts())``).
    Inspect the trailing route argument first and unwrap wrapper calls.
    """
    tail = _argument_list(text, match_end)
    top_args = _split_top_level_args(tail)
    candidate_chunk = top_args[-1] if top_args else tail
    for chunk in (candidate_chunk, tail):
        calls = [call.group("name") for call in _CALL_RE.finditer(chunk)]
        for name in reversed(calls):
            if name.lower() not in _HANDLER_WRAPPERS:
                return name
        idents = _IDENT_RE.findall(chunk)
        for ident in reversed(idents):
            if ident.lower() not in _HANDLER_WRAPPERS:
                return str(ident)
    return ""


def extract_express_routes(text: str, rel_label: str) -> list[ExpressRoute]:
    """Extract the HTTP routes registered inside a TypeScript/JavaScript file."""
    routes: list[ExpressRoute] = []
    seen: set[tuple[str, str, str]] = set()
    for match in _ROUTE_RE.finditer(text):
        method = match.group("method").lower()
        if method not in _EXPRESS_ROUTES:
            continue
        path = match.group("path")
        handler = _resolve_handler(text, match.end())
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
) -> tuple[HandlerFunction | None, list[tuple[SecurityNode, str, int]]]:
    """Pick the handler implementation that actually owns the sinks.

    A handler name is not unique across a repository: OWASP Juice Shop, for
    example, ships challenge "codefix" snippets under ``data/static`` that
    redefine ``searchProducts`` or ``login``. Taking the first candidate with
    the requested name silently binds the route to the wrong implementation and
    hides every real sink. The candidate that encloses the most sinks is the
    implementation the route actually dispatches to.
    """
    best: HandlerFunction | None = None
    best_sinks: list[tuple[SecurityNode, str, int]] = []
    for candidate in candidates:
        matched = _sinks_inside(candidate, sinks)
        if best is None or len(matched) > len(best_sinks):
            best = candidate
            best_sinks = matched
    if best is None:
        return None, []
    return best, best_sinks


def collect_express_endpoints(
    routes: list[ExpressRoute],
    handlers: list[HandlerFunction],
    sinks: list[tuple[SecurityNode, str, int]],
    *,
    service: str,
    project_id: str,
) -> tuple[list[SecurityNode], list[SecurityEdge]]:
    """Build ``CODE_ENDPOINT`` nodes and bind the sinks of their handler bodies.

    Args:
        routes: Routes discovered in the route registration file.
        handlers: Handler implementations discovered in the target sources.
        sinks: SARIF or AST sinks as ``(node, file, line)`` tuples.
        service: Service name attached to the endpoint nodes.
        project_id: Project namespace of the produced nodes and edges.

    Returns:
        The created endpoint nodes and the endpoint-to-sink edges.
    """
    by_name: dict[str, list[HandlerFunction]] = {}
    for fn in handlers:
        by_name.setdefault(fn.name, []).append(fn)

    nodes: list[SecurityNode] = []
    edges: list[SecurityEdge] = []
    for route in routes:
        endpoint_id = f"ep:{route.method}:{route.path}"
        handler, handler_sinks = _select_handler(by_name.get(route.handler, []), sinks)
        endpoint = SecurityNode(
            node_id=endpoint_id,
            node_type=NodeType.CODE_ENDPOINT,
            layer=ControlLayer.CODE,
            name=f"{route.method.upper()} {route.path}",
            attributes={
                "method": route.method.upper(),
                "path": route.path,
                "service": service,
                "framework": "express",
                "file": route.file,
                "line": route.line,
                "handler": route.handler,
                "handler_file": handler.file if handler else "",
                "handler_start_line": handler.start_line if handler else 0,
                "handler_end_line": handler.end_line if handler else 0,
            },
            project_id=project_id,
        )
        nodes.append(endpoint)
        if handler is None:
            continue
        for sink_node, _sink_file, sink_line in handler_sinks:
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
                                f"{route.method.upper()} {route.path} handler "
                                f"{route.handler}() reaches sink {sink_node.node_id}"
                            ),
                        ),
                    ),
                    origin=EdgeOrigin.DETERMINISTIC,
                    confidence=1.0,
                    project_id=project_id,
                )
            )
    return nodes, edges


__all__ = [
    "ExpressRoute",
    "HandlerFunction",
    "collect_express_endpoints",
    "extract_express_routes",
    "extract_handler_functions",
]
