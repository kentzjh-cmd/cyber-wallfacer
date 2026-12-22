"""Unified zero-dependency language endpoint extractor protocol and shared helpers.

Non-Python white-box targets (TypeScript/Express, Go Gin/Echo/Chi/net/http,
Java Spring Boot/MVC) implement :class:`LanguageEndpointExtractor` so
:class:`wallfacer.collectors.code.CodeCollector` can dispatch uniformly without
growing language-specific branching.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Protocol

from wallfacer.collectors.code_ts import (
    ExpressRoute,
    HandlerFunction,
    collect_express_endpoints,
    extract_express_routes,
    extract_handler_functions,
)
from wallfacer.models import (
    ControlLayer,
    EdgeOrigin,
    Evidence,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
)

# Deterministic auth-related tokens matched against middleware / annotation names.
_AUTH_TOKEN_RE = re.compile(
    r"(?:^|[^a-z])"
    r"(?:auth|authn|authz|jwt|oauth|oidc|bearer|token|session|rbac|acl|"
    r"role|roles|perm|permission|permissions|login|logged|admin|"
    r"signin|sign\s+in|repo\s+(?:writer|owner|admin)|"
    r"requireauth|requirelogin|requirerole|verifytoken|checkauth|"
    r"preauthorize|secured|rolesallowed|authenticated)"
    r"(?:$|[^a-z])",
    re.IGNORECASE,
)
# Non-enforcing middleware names that mention auth/session words without requiring sign-in.
_NON_AUTH_MIDDLEWARE_RE = re.compile(
    r"(?:^|[^a-z])(?:ign\s+sign\s+in|ignore\s+sign\s+in|sign\s+out|sessioner)(?:$|[^a-z])",
    re.IGNORECASE,
)
_CAMEL_SPLIT_RE = re.compile(r"([a-z0-9])([A-Z])")
_ACRONYM_SPLIT_RE = re.compile(r"([A-Z]+)([A-Z][a-z])")


@dataclass(frozen=True, slots=True)
class ExtractedRoute:
    """Canonical representation of an HTTP route extracted from source code."""

    method: str
    path: str
    handler: str
    file: str
    line: int
    framework: str
    auth_required: bool = False
    auth_middlewares: tuple[str, ...] = ()
    path_params: tuple[str, ...] = ()
    query_params: tuple[str, ...] = ()
    body_params: tuple[str, ...] = ()
    header_params: tuple[str, ...] = ()


class LanguageEndpointExtractor(Protocol):
    """Contract implemented by each non-Python static route/CALLS extractor."""

    language: str
    file_suffixes: tuple[str, ...]

    def extract(
        self,
        source_texts: dict[str, str],
        sinks: list[tuple[SecurityNode, str, int]],
        *,
        service: str,
        project_id: str,
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        """Extract ``CODE_ENDPOINT`` / ``AUTH_MIDDLEWARE`` nodes and ``CALLS`` / ``GUARDED_BY_AUTH`` edges."""
        ...


def join_route_paths(prefix: str, suffix: str) -> str:
    """Join a group/class route prefix with a handler path into a normalized route."""
    parts: list[str] = []
    for raw in (prefix, suffix):
        cleaned = raw.strip()
        if not cleaned or cleaned == "/":
            continue
        parts.append(cleaned.strip("/"))
    if not parts:
        return "/"
    return "/" + "/".join(parts)


def is_auth_middleware_name(name: str) -> bool:
    """Return True when a middleware/decorator/annotation name denotes an auth guard."""
    cleaned = name.strip()
    if not cleaned:
        return False
    # Split camelCase, acronyms (`JWTAuth` -> `JWT Auth`), and separators.
    spaced = _ACRONYM_SPLIT_RE.sub(r"\1 \2", cleaned)
    spaced = _CAMEL_SPLIT_RE.sub(r"\1 \2", spaced)
    spaced = re.sub(r"[._:/()\-]+", " ", spaced)
    if _NON_AUTH_MIDDLEWARE_RE.search(spaced):
        return False
    return bool(_AUTH_TOKEN_RE.search(spaced))


def _looks_like_generic_open(line: str, index: int) -> bool:
    """Return whether ``line[index] == '<'`` plausibly opens a generic/type argument list.

    Avoids Go channel arrows (``<-`` / ``chan<-``), comparisons and shift operators
    that would otherwise leave ``angle_depth`` open and scan to EOF.
    """
    if index <= 0 or index + 1 >= len(line):
        return False
    prev = index - 1
    while prev >= 0 and line[prev].isspace():
        prev -= 1
    if prev < 0 or not (line[prev].isalnum() or line[prev] in "_$"):
        return False
    nxt = line[index + 1]
    return nxt not in " \t=<-/>|&+*!?"


def find_brace_block_end(
    lines: list[str],
    start_index: int,
    *,
    wait_for_params: bool = True,
) -> int:
    """Return the 1-based line where the ``{ ... }`` block starting at ``start_index`` closes.

    Handles ``//`` line comments, ``/* ... */`` block comments, and quoted strings
    (``"..."``, ``'...'``, and Go raw string literals `` `...` ``).
    """
    paren_depth = 0
    seen_param_open = False
    params_closed = not wait_for_params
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
                if in_quote != "`" and ch == "\\":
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
                elif ch == "{" and not seen_param_open:
                    # Block without parameter list (e.g. class or anonymous block)
                    params_closed = True
                    depth += 1
                    opened = True
                i += 1
                continue

            if not opened:
                if ch == "<" and _looks_like_generic_open(line, i):
                    angle_depth += 1
                    i += 1
                    continue
                if ch == ">" and angle_depth > 0:
                    # Ignore the ">" in "=>" / "->" while still handling nested ">>".
                    if i > 0 and line[i - 1] in "=-":
                        i += 1
                        continue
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
                        # Handle inline return types like Go `struct{ ID string } {` on the header line
                        if index == start_index and "{" in line[i + 1 :]:
                            opened = False
                            depth = 0
                            i += 1
                            continue
                        return index + 1
            elif ch == ";" and not opened:
                # Abstract / interface method declaration without a body.
                return index + 1
            i += 1
        if opened and depth <= 0:
            return index + 1
    return len(lines)


def emit_auth_guard_nodes_and_edges(
    *,
    endpoint_id: str,
    route_path: str,
    auth_middlewares: tuple[str, ...],
    source_name: str,
    file_path: str,
    line: int,
    project_id: str,
    auth_nodes_by_id: dict[str, SecurityNode],
    edges: list[SecurityEdge],
    seen_edges: set[tuple[str, str, str]],
) -> None:
    """Attach ``AUTH_MIDDLEWARE`` nodes and ``GUARDED_BY_AUTH`` edges for an endpoint."""
    for mw in auth_middlewares:
        cleaned = mw.strip()
        if not cleaned:
            continue
        auth_id = f"auth:{cleaned}"
        if auth_id not in auth_nodes_by_id:
            auth_nodes_by_id[auth_id] = SecurityNode(
                node_id=auth_id,
                node_type=NodeType.AUTH_MIDDLEWARE,
                layer=ControlLayer.CODE,
                name=cleaned,
                attributes={"enforced": True, "file": file_path, "line": line},
                project_id=project_id,
                evidence=(
                    Evidence(
                        source=source_name,
                        location=f"{file_path}:{line}",
                        summary=f"Auth middleware {cleaned} declared",
                    ),
                ),
            )
        edge_key = (endpoint_id, auth_id, RelationType.GUARDED_BY_AUTH.value)
        if edge_key in seen_edges:
            continue
        seen_edges.add(edge_key)
        edges.append(
            SecurityEdge(
                source_id=endpoint_id,
                target_id=auth_id,
                relation=RelationType.GUARDED_BY_AUTH,
                evidence=(
                    Evidence(
                        source=source_name,
                        location=f"{file_path}:{line}",
                        summary=f"Endpoint {route_path} guarded by {cleaned}",
                    ),
                ),
                origin=EdgeOrigin.DETERMINISTIC,
                confidence=1.0,
                project_id=project_id,
            )
        )


class ExpressEndpointExtractor:
    """Thin adapter registering :mod:`wallfacer.collectors.code_ts` under the unified protocol."""

    language: str = "typescript"
    file_suffixes: tuple[str, ...] = (".ts", ".js")

    def extract(
        self,
        source_texts: dict[str, str],
        sinks: list[tuple[SecurityNode, str, int]],
        *,
        service: str,
        project_id: str,
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        routes: list[ExpressRoute] = []
        handlers: list[HandlerFunction] = []
        for rel_label, text in source_texts.items():
            routes.extend(extract_express_routes(text, rel_label))
            handlers.extend(extract_handler_functions(text, rel_label))
        if not routes:
            return [], []
        return collect_express_endpoints(
            routes,
            handlers,
            sinks,
            service=service,
            project_id=project_id,
            source_texts=source_texts,
        )


def default_language_extractors() -> tuple[LanguageEndpointExtractor, ...]:
    """Return the built-in non-Python language extractors in deterministic order."""
    from wallfacer.collectors.code_go import GoEndpointExtractor
    from wallfacer.collectors.code_java import JavaSpringEndpointExtractor

    return (
        ExpressEndpointExtractor(),
        GoEndpointExtractor(),
        JavaSpringEndpointExtractor(),
    )


__all__ = [
    "ExpressEndpointExtractor",
    "ExtractedRoute",
    "LanguageEndpointExtractor",
    "default_language_extractors",
    "emit_auth_guard_nodes_and_edges",
    "find_brace_block_end",
    "is_auth_middleware_name",
    "join_route_paths",
]
