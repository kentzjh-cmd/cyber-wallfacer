"""Zero-dependency Go HTTP route, auth middleware, and CALLS extractor.

Supports:
- **Gin**: ``r.GET("/path", mw..., handler)``, nested ``r.Group("/api", mw...)``,
  ``r.Use(mw...)``, ``r.Handle("GET", "/path", handler)``
- **Echo**: ``e.GET("/path", handler, mw...)``, ``e.Group("/api", mw...)``, ``e.Use(mw...)``
- **Chi**: ``r.Get("/path", handler)``, ``r.Route("/api", func(r chi.Router) { ... })``,
  ``r.With(mw...).Get("/path", handler)``, ``r.Use(mw...)``
- **net/http**: ``http.HandleFunc("/path", handler)``, ``mux.HandleFunc("GET /path", handler)``
  (including Go 1.22+ method-prefixed patterns), ``http.Handle("/path", mw(handler))``

All parsing uses pure Python stdlib (no tree-sitter or external Go toolchain).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass

from wallfacer.collectors.code_extractors import (
    ExtractedRoute,
    emit_auth_guard_nodes_and_edges,
    find_brace_block_end,
    is_auth_middleware_name,
    join_route_paths,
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
from wallfacer.paths import files_match

_PACKAGE_RE = re.compile(r"^\s*package\s+(?P<pkg>[A-Za-z_]\w*)\b", re.MULTILINE)

# Match top-level Go functions and receiver methods:
#   func GetOrder(c *gin.Context) {
#   func (h *OrderHandler) GetOrder(w http.ResponseWriter, r *http.Request) {
_GO_FUNC_RE = re.compile(
    r"^\s*func\s+"
    r"(?:\(\s*(?P<recv_var>[A-Za-z_]\w*)?\s*\*?(?P<recv_type>[A-Za-z_]\w*)\s*\)\s+)?"
    r"(?P<name>[A-Za-z_]\w*)\s*\(",
)

# Group assignment: g := r.Group("/api/v1", AuthRequired())  or  g = r.Group(...)
_GROUP_ASSIGN_RE = re.compile(
    r"^\s*(?P<var>[A-Za-z_]\w*)\s*:?=\s*"
    r"(?P<parent>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*Group\s*\(\s*"
    r"(?P<quote>[\"`])(?P<prefix>[^\"`]*)(?P=quote)(?P<rest>.*)\)",
)

# Router-level middleware: r.Use(AuthMiddleware(), Logger()) or multi-line r.Use(func(...) { ... })
_USE_RE = re.compile(
    r"^\s*(?P<var>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*Use\s*\((?P<args>.*)\)\s*$",
)
_USE_OPEN_RE = re.compile(
    r"^\s*(?P<var>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*Use\s*\((?P<rest>.*)$",
)
# Delegate route registration call: s.registerMemoRoutes(apiV1Group) / apiv1.RegisterRoutes(m)
_DELEGATE_CALL_RE = re.compile(
    r"^\s*(?:(?P<qual>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*)?"
    r"(?P<callee>[A-Za-z_]\w*)\s*\(\s*(?P<arg>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*(?:,.*)?\)\s*$",
)
# Function signature accepting a router/group parameter: func (...) registerX(g *echo.Group)
_FUNC_GROUP_PARAM_RE = re.compile(
    r"^\s*func\s+"
    r"(?:\([^)]*\)\s+)?"
    r"(?P<name>[A-Za-z_]\w*)\s*\((?P<params>[^)]*)\)",
)
_GROUP_PARAM_TYPE_RE = re.compile(
    r"(?P<param>[A-Za-z_]\w*)\s+\*?(?:echo\.Group|echo\.Echo|gin\.RouterGroup|gin\.Engine|gin\.IRoutes|chi\.Router|macaron\.Macaron|macaron\.Router)\b"
)

# Macaron block-scoped route group: m.Group("/api/v1", func() { ... }, reqSignIn)
_MACARON_GROUP_RE = re.compile(
    r"^\s*(?P<parent>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*Group\s*\(\s*"
    r"(?P<quote>[\"`])(?P<prefix>[^\"`]*)(?P=quote)\s*,\s*"
    r"func\s*\(\s*\)\s*\{",
)

# Chi scoped route group: r.Route("/api", func(sub chi.Router) {
_CHI_ROUTE_RE = re.compile(
    r"^\s*(?P<parent>[A-Za-z_]\w*)\s*\.\s*Route\s*\(\s*"
    r"(?P<quote>[\"`])(?P<prefix>[^\"`]*)(?P=quote)\s*,\s*"
    r"func\s*\(\s*(?P<subvar>[A-Za-z_]\w*)\b",
)

# Route registration on Gin / Echo / Chi:
#   r.GET("/orders/:id", Auth(), h.GetOrder)
#   r.With(AuthRequired).Get("/orders/{id}", h.GetOrder)
_HTTP_METHODS = (
    "GET",
    "POST",
    "PUT",
    "DELETE",
    "PATCH",
    "HEAD",
    "OPTIONS",
    "Any",
    "Get",
    "Post",
    "Put",
    "Delete",
    "Patch",
    "Head",
    "Options",
)
_HTTP_METHOD_PATTERN = "|".join(_HTTP_METHODS)

_ROUTER_CALL_RE = re.compile(
    r"(?P<var>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)"
    r"(?:\s*\.\s*With\s*\((?P<with_args>[^)]*)\))?"
    r"\s*\.\s*(?P<method>" + _HTTP_METHOD_PATTERN + r")\s*\(\s*"
    r"(?P<quote>[\"`])(?P<path>[^\"`]*)(?P=quote)\s*,(?P<rest>.*)",
)

# Gin r.Handle("GET", "/path", handler)
_GIN_HANDLE_RE = re.compile(
    r"(?P<var>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*Handle\s*\(\s*"
    r"(?P<mquote>[\"`])(?P<method>[A-Za-z]+)(?P=mquote)\s*,\s*"
    r"(?P<pquote>[\"`])(?P<path>[^\"`]*)(?P=pquote)\s*,(?P<rest>.*)",
)

# net/http HandleFunc / Handle:
#   http.HandleFunc("/orders", getOrders)
#   mux.HandleFunc("GET /orders/{id}", h.GetOrder)
#   http.Handle("/orders", AuthMiddleware(http.HandlerFunc(getOrders)))
_NET_HTTP_RE = re.compile(
    r"(?P<var>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\.\s*(?P<fn>HandleFunc|Handle)\s*\(\s*"
    r"(?P<quote>[\"`])(?P<pattern>[^\"`]+)(?P=quote)\s*,(?P<rest>.*)",
)

_GO122_PATTERN_RE = re.compile(
    r"^(?P<method>GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(?P<path>/.*)$",
    re.IGNORECASE,
)

# Parameter extraction patterns
_COLON_PATH_PARAM_RE = re.compile(r"(?:^|/):([A-Za-z_]\w*)")
_BRACE_PATH_PARAM_RE = re.compile(r"\{([A-Za-z_]\w*)(?::[^}]+)?\}")
_GO_PATH_PARAM_CALL_RE = re.compile(
    r"(?:\.Param|chi\.URLParam|\.PathValue)\s*\(\s*(?:[^,\"]+?,\s*)?\"([A-Za-z_][\w.-]*)\""
)
_GO_QUERY_PARAM_CALL_RE = re.compile(
    r"(?:\.Query|\.DefaultQuery|\.QueryParam|\.FormValue|URL\.Query\(\)\.Get)\s*\(\s*\"([A-Za-z_][\w.-]*)\""
)
_GO_HEADER_PARAM_CALL_RE = re.compile(
    r"(?:\.GetHeader|\.Header\.Get)\s*\(\s*\"([A-Za-z_][\w.-]*)\""
)
_GO_BODY_PARAM_CALL_RE = re.compile(
    r"(?:\.PostForm|\.DefaultPostForm)\s*\(\s*\"([A-Za-z_][\w.-]*)\""
)
_CALL_IDENT_RE = re.compile(r"(?:(?P<obj>[A-Za-z_]\w*)\s*\.\s*)?(?P<name>[A-Za-z_]\w*)\s*\(")
_IN_HANDLER_AUTH_GUARD_RE = re.compile(
    r"^\s*if\s+[^\{\n]*!\s*(?P<guard>(?:[A-Za-z_]\w*\.)+"
    r"(?:IsLogged|IsAuthenticated|IsTokenAuth|IsBasicAuth|IsAdmin|IsWriter|IsOwner)\s*(?:\(\s*\))?)",
)
_EARLY_AUTH_EXIT_RE = re.compile(
    r"\b(?:return\b|StatusUnauthorized|StatusForbidden|Redirect|NotFound|Error\s*\(\s*http\.Status(?:Unauthorized|Forbidden))",
)

_GO_KEYWORDS = frozenset(
    {
        "if",
        "for",
        "switch",
        "select",
        "return",
        "func",
        "defer",
        "go",
        "make",
        "new",
        "len",
        "cap",
        "append",
        "copy",
        "delete",
        "close",
        "panic",
        "recover",
        "print",
        "println",
        "string",
        "int",
        "int64",
        "float64",
        "bool",
        "byte",
        "error",
    }
)


@dataclass(frozen=True, slots=True)
class GoFunction:
    """A Go top-level function or receiver method with its source line range."""

    name: str
    receiver: str
    package: str
    file: str
    start_line: int
    end_line: int

    @property
    def qualified_name(self) -> str:
        return f"{self.receiver}.{self.name}" if self.receiver else self.name


@dataclass(frozen=True, slots=True)
class _GroupScope:
    prefix: str
    middlewares: tuple[str, ...]
    end_line: int = 10**9  # Effective until end of file unless block-scoped (Chi Route / delegate fn)
    start_line: int = 1


@dataclass(frozen=True, slots=True)
class _GoRouteRecord:
    route: ExtractedRoute
    inline_start_line: int = 0
    inline_end_line: int = 0


def _split_top_level_args(text: str) -> list[str]:
    """Split a Go call argument list at top-level commas, stopping at the closing ``)``."""
    args: list[str] = []
    cur: list[str] = []
    paren = bracket = brace = 0
    in_quote = ""
    i = 0
    length = len(text)
    while i < length:
        ch = text[i]
        if in_quote:
            cur.append(ch)
            if in_quote != "`" and ch == "\\" and i + 1 < length:
                cur.append(text[i + 1])
                i += 2
                continue
            if ch == in_quote:
                in_quote = ""
            i += 1
            continue
        if ch in ('"', "'", "`"):
            in_quote = ch
            cur.append(ch)
        elif ch == "(":
            paren += 1
            cur.append(ch)
        elif ch == ")":
            if paren == 0 and bracket == 0 and brace == 0:
                break
            if paren > 0:
                paren -= 1
            cur.append(ch)
        elif ch == "[":
            bracket += 1
            cur.append(ch)
        elif ch == "]":
            if bracket > 0:
                bracket -= 1
            cur.append(ch)
        elif ch == "{":
            brace += 1
            cur.append(ch)
        elif ch == "}":
            if brace > 0:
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


def _clean_callable_name(expr: str) -> str:
    """Normalize a Go middleware or handler expression to a readable identifier."""
    cleaned = expr.strip()
    if not cleaned:
        return ""
    if cleaned.startswith("func(") or cleaned.startswith("func ("):
        return "<inline>"
    # Strip trailing call parens: AuthRequired("admin") -> AuthRequired
    paren_idx = cleaned.find("(")
    if paren_idx > 0:
        cleaned = cleaned[:paren_idx].strip()
    return cleaned


def _unwrap_handler_chain(expr: str) -> tuple[str, list[str]]:
    """Unwrap nested ``net/http`` middleware wrappers like ``AuthMiddleware(http.HandlerFunc(getOrders))``."""
    wrappers: list[str] = []
    current = expr.strip()
    while True:
        if current.startswith("func(") or current.startswith("func ("):
            return "<inline>", wrappers
        match = re.match(r"^(?P<outer>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\((?P<inner>.*)\)$", current)
        if not match:
            return current, wrappers
        outer = match.group("outer").strip()
        inner = match.group("inner").strip()
        if outer not in ("http.HandlerFunc", "HandlerFunc"):
            wrappers.append(outer)
        if not inner:
            return outer, wrappers
        # If multiple arguments, unwrap the last non-literal argument
        # (handles both middleware(cfg, handler) and wrapper(handler, "/prefix") / wrapper(handler, "")).
        inner_args = _split_top_level_args(inner)
        if inner_args:
            non_literals = [
                a.strip()
                for a in inner_args
                if a.strip()
                and a.strip()[0] not in ('"', "'", "`")
                and a.strip() not in ("nil", "true", "false")
                and not a.strip().lstrip("-").isdigit()
            ]
            current = non_literals[-1] if non_literals else inner_args[-1].strip()
        else:
            current = inner


def _detect_go_framework(text: str) -> str:
    if "github.com/gin-gonic/gin" in text:
        return "gin"
    if "github.com/labstack/echo" in text:
        return "echo"
    if "github.com/go-chi/chi" in text:
        return "chi"
    if "gopkg.in/macaron" in text or "github.com/go-macaron/macaron" in text:
        return "macaron"
    return "net_http"


def _extract_package_name(text: str) -> str:
    match = _PACKAGE_RE.search(text)
    return match.group("pkg") if match else "main"


def _package_dirs(source_texts: Mapping[str, str]) -> dict[str, str]:
    """Map every source directory to the Go package name declared inside it.

    Non-test files take precedence over ``*_test.go`` files so a black-box
    ``package foo_test`` file never shadows the real package clause of its
    directory.
    """
    dirs: dict[str, str] = {}
    test_dirs: dict[str, str] = {}
    for rel_label, text in source_texts.items():
        directory = rel_label.rsplit("/", 1)[0] if "/" in rel_label else ""
        if not directory:
            continue
        package = _extract_package_name(text)
        if rel_label.endswith("_test.go"):
            test_dirs.setdefault(directory, package)
        else:
            dirs.setdefault(directory, package)
    for directory, package in test_dirs.items():
        dirs.setdefault(directory, package)
    return dirs


def _directory_import_candidates(directory: str) -> tuple[str, ...]:
    """Return the import-path suffixes that can legitimately identify ``directory``.

    ``directory`` is either a repo-relative path (``plugin/http-getter``) or a
    canonical ``{repo_id}/{rel_path}`` label (``memos/plugin/http-getter``).
    When it has at least three segments, stripping the leading ``repo_id``
    segment preserves a multi-segment relative path so a checkout directory
    whose name differs from the Go module path still resolves, without ever
    collapsing a nested directory down to a single bare segment such as
    ``http`` or ``util``.
    """
    parts = [part for part in directory.split("/") if part]
    if len(parts) >= 3:
        return (directory, "/".join(parts[1:]))
    return (directory,)


def _package_name_for_import(import_path: str, package_dirs: Mapping[str, str]) -> str:
    """Resolve the local package name of an import path.

    The import path of a project-local package rarely matches its package
    clause (github.com/org/project/plugin/http-getter declares "package
    getter"), so the import path is matched against the source directories of
    the workspace. When no local directory matches unambiguously, an empty
    string is returned so standard-library and third-party imports never
    collide with a same-named local package.
    """
    normalized = import_path.strip("/")
    if not normalized:
        return ""
    matches: set[str] = set()
    for directory, package in package_dirs.items():
        for candidate in _directory_import_candidates(directory):
            if normalized == candidate or normalized.endswith("/" + candidate):
                matches.add(package)
                break
    if len(matches) == 1:
        return next(iter(matches))
    return ""


def _parse_file_imports(
    text: str,
    package_dirs: Mapping[str, str],
) -> tuple[dict[str, str], frozenset[str]]:
    """Parse a Go file's imports into ``(local_aliases, external_qualifiers)``.

    ``local_aliases`` maps each project-local import qualifier to its declared
    package clause. ``external_qualifiers`` records qualifiers of standard-
    library and third-party imports so calls through them (e.g. ``http.Get``)
    are never misidentified as same-package receiver method calls.
    """
    local_aliases: dict[str, str] = {}
    external_qualifiers: set[str] = set()
    specs: list[str] = []
    for block in re.finditer(r"\bimport\s*\((.*?)\)", text, re.DOTALL):
        specs.extend(line.strip() for line in block.group(1).splitlines() if line.strip())
    for line_match in re.finditer(r"^\s*import\s+([^\s(].*)$", text, re.MULTILINE):
        specs.append(line_match.group(1).strip())
    for spec in specs:
        spec = spec.split("//")[0].strip()
        match = re.match(
            r'^(?:(?P<alias>[A-Za-z_]\w*)\s+)?"(?P<path>[^"]+)"$',
            spec,
        )
        if not match:
            continue
        path = match.group("path")
        alias = match.group("alias")
        if alias == "_":
            continue
        package = _package_name_for_import(path, package_dirs)
        if package:
            local_aliases[alias or package] = package
        else:
            tail = path.rsplit("/", 1)[-1]
            qualifier = alias or tail
            if qualifier:
                external_qualifiers.add(qualifier)
    return local_aliases, frozenset(external_qualifiers)


def _import_alias_map(text: str, package_dirs: Mapping[str, str]) -> dict[str, str]:
    """Map every project-local import qualifier of a Go file to its package."""
    local_aliases, _ = _parse_file_imports(text, package_dirs)
    return local_aliases


def extract_go_functions(text: str, file_path: str) -> list[GoFunction]:
    """Extract Go top-level functions and receiver methods with their body line ranges."""
    lines = text.splitlines()
    package = _extract_package_name(text)
    functions: list[GoFunction] = []
    for idx, line in enumerate(lines):
        stripped = line.lstrip()
        if stripped.startswith("//") or stripped.startswith("/*"):
            continue
        match = _GO_FUNC_RE.match(line)
        if not match:
            continue
        name = match.group("name")
        receiver = (match.group("recv_type") or "").strip()
        end_line = find_brace_block_end(lines, idx, wait_for_params=True)
        functions.append(
            GoFunction(
                name=name,
                receiver=receiver,
                package=package,
                file=file_path,
                start_line=idx + 1,
                end_line=end_line,
            )
        )
    return functions


def _extract_auth_middlewares(exprs: list[str]) -> list[str]:
    result: list[str] = []
    for expr in exprs:
        name = _clean_callable_name(expr)
        if not name or name == "<inline>":
            continue
        if is_auth_middleware_name(name) and name not in result:
            result.append(name)
    return result


def _extract_trailing_group_middlewares(lines: list[str], close_line: int) -> list[str]:
    """Extract auth middlewares passed after ``}`` in ``m.Group("/p", func() { ... }, mw...)``."""
    close_idx = close_line - 1
    if close_idx < 0 or close_idx >= len(lines):
        return []
    close_pos = lines[close_idx].find("}")
    if close_pos < 0:
        return []
    tail_first = lines[close_idx][close_pos + 1 :]
    window = "\n".join([tail_first, *lines[close_idx + 1 : close_idx + 40]]).lstrip()
    if not window.startswith(","):
        return []
    args = _split_top_level_args(window[1:])
    return _extract_auth_middlewares(args)


def _extract_in_handler_auth_guards(snippet: str) -> list[str]:
    """Detect explicit early-return authentication/authorization guards inside a Go handler body."""
    if not snippet:
        return []
    lines = snippet.splitlines()
    found: list[str] = []
    for idx, line in enumerate(lines):
        stripped = line.lstrip()
        if not stripped or stripped.startswith("//") or stripped.startswith("/*"):
            continue
        match = _IN_HANDLER_AUTH_GUARD_RE.match(line)
        if not match:
            continue
        block_end = find_brace_block_end(lines, idx, wait_for_params=False)
        block_text = "\n".join(lines[idx : max(idx + 1, block_end)])
        if not _EARLY_AUTH_EXIT_RE.search(block_text):
            continue
        guard_expr = re.sub(r"\s*\(\s*\)$", "", match.group("guard").strip())
        if guard_expr and guard_expr not in found:
            found.append(guard_expr)
    return found


def _extract_auth_middlewares_from_snippet(snippet: str) -> list[str]:
    """Extract auth middleware identifiers referenced inside a multi-line ``.Use(...)`` block."""
    found: list[str] = []
    for match in _CALL_IDENT_RE.finditer(snippet):
        obj = (match.group("obj") or "").strip()
        name = match.group("name").strip()
        if name in _GO_KEYWORDS:
            continue
        full = f"{obj}.{name}" if obj else name
        if is_auth_middleware_name(full) and full not in found:
            found.append(full)
        elif is_auth_middleware_name(name) and name not in found:
            found.append(name)
    return found


def _extract_path_params_from_route(path: str) -> tuple[str, ...]:
    found: list[str] = []
    for match in _COLON_PATH_PARAM_RE.finditer(path):
        name = match.group(1)
        if name not in found:
            found.append(name)
    for match in _BRACE_PATH_PARAM_RE.finditer(path):
        name = match.group(1)
        if name not in found:
            found.append(name)
    return tuple(found)


def _extract_go_body_params(snippet: str, route_path: str) -> dict[str, tuple[str, ...]]:
    path_params = list(_extract_path_params_from_route(route_path))
    query_params: list[str] = []
    header_params: list[str] = []
    body_params: list[str] = []

    for match in _GO_PATH_PARAM_CALL_RE.finditer(snippet):
        name = match.group(1)
        if name not in path_params:
            path_params.append(name)
    for match in _GO_QUERY_PARAM_CALL_RE.finditer(snippet):
        name = match.group(1)
        if name not in query_params:
            query_params.append(name)
    for match in _GO_HEADER_PARAM_CALL_RE.finditer(snippet):
        name = match.group(1)
        if name not in header_params:
            header_params.append(name)
    for match in _GO_BODY_PARAM_CALL_RE.finditer(snippet):
        name = match.group(1)
        if name not in body_params:
            body_params.append(name)

    return {
        "path_params": tuple(path_params),
        "query_params": tuple(query_params),
        "header_params": tuple(header_params),
        "body_params": tuple(body_params),
    }


def _active_scope(scopes: dict[str, list[_GroupScope]], var: str, line_no: int) -> _GroupScope:
    stack = scopes.get(var)
    if not stack:
        return _GroupScope(prefix="", middlewares=())
    for scope in reversed(stack):
        if scope.start_line <= line_no <= scope.end_line:
            return scope
    return _GroupScope(prefix="", middlewares=())


def _push_scope(scopes: dict[str, list[_GroupScope]], var: str, scope: _GroupScope) -> None:
    scopes.setdefault(var, []).append(scope)


def _merge_middlewares(base: tuple[str, ...], extra: list[str]) -> tuple[str, ...]:
    merged = list(base)
    for item in extra:
        if item not in merged:
            merged.append(item)
    return tuple(merged)


def _collect_group_delegate_bindings(
    source_texts: dict[str, str],
    parsed_imports: Mapping[str, tuple[dict[str, str], frozenset[str]]] | None = None,
) -> dict[tuple[str, str], _GroupScope]:
    """Scan all Go files for route-group definitions passed into helper registration functions."""
    bindings: dict[tuple[str, str], _GroupScope] = {}
    for rel_label, text in source_texts.items():
        file_pkg = _extract_package_name(text)
        lines = text.splitlines()
        local_aliases = (parsed_imports or {}).get(rel_label, ({}, frozenset()))[0]
        scopes: dict[str, list[_GroupScope]] = {}
        for idx, line in enumerate(lines):
            line_no = idx + 1
            stripped = line.lstrip()
            if not stripped or stripped.startswith("//") or stripped.startswith("/*"):
                continue

            group_match = _GROUP_ASSIGN_RE.match(line)
            if group_match:
                var = group_match.group("var")
                parent = group_match.group("parent")
                prefix = group_match.group("prefix")
                rest = group_match.group("rest")
                parent_scope = _active_scope(scopes, parent, line_no)
                extra_args = _split_top_level_args(rest.lstrip(", ")) if rest.strip() else []
                auth_mws = _extract_auth_middlewares(extra_args)
                _push_scope(
                    scopes,
                    var,
                    _GroupScope(
                        prefix=join_route_paths(parent_scope.prefix, prefix),
                        middlewares=_merge_middlewares(parent_scope.middlewares, auth_mws),
                    ),
                )
                continue

            macaron_group = _MACARON_GROUP_RE.match(line)
            if macaron_group:
                parent = macaron_group.group("parent")
                prefix = macaron_group.group("prefix")
                parent_scope = _active_scope(scopes, parent, line_no)
                block_end = find_brace_block_end(lines, idx, wait_for_params=False)
                trailing_auth = _extract_trailing_group_middlewares(lines, block_end)
                _push_scope(
                    scopes,
                    parent,
                    _GroupScope(
                        prefix=join_route_paths(parent_scope.prefix, prefix),
                        middlewares=_merge_middlewares(parent_scope.middlewares, trailing_auth),
                        start_line=line_no,
                        end_line=block_end,
                    ),
                )
                continue

            chi_route = _CHI_ROUTE_RE.match(line)
            if chi_route:
                parent = chi_route.group("parent")
                prefix = chi_route.group("prefix")
                subvar = chi_route.group("subvar")
                parent_scope = _active_scope(scopes, parent, line_no)
                block_end = find_brace_block_end(lines, idx, wait_for_params=False)
                _push_scope(
                    scopes,
                    subvar,
                    _GroupScope(
                        prefix=join_route_paths(parent_scope.prefix, prefix),
                        middlewares=parent_scope.middlewares,
                        start_line=line_no,
                        end_line=block_end,
                    ),
                )
                continue

            use_match = _USE_RE.match(line)
            if use_match:
                var = use_match.group("var")
                args = _split_top_level_args(use_match.group("args"))
                auth_mws = _extract_auth_middlewares(args)
                if auth_mws:
                    cur = _active_scope(scopes, var, line_no)
                    _push_scope(
                        scopes,
                        var,
                        _GroupScope(
                            prefix=cur.prefix,
                            middlewares=_merge_middlewares(cur.middlewares, auth_mws),
                            end_line=cur.end_line,
                            start_line=cur.start_line,
                        ),
                    )
                continue

            use_open = _USE_OPEN_RE.match(line)
            if use_open:
                var = use_open.group("var")
                block_end = find_brace_block_end(lines, idx, wait_for_params=False)
                snippet = "\n".join(lines[idx : max(idx + 1, block_end)])
                auth_mws = _extract_auth_middlewares_from_snippet(snippet)
                if auth_mws:
                    cur = _active_scope(scopes, var, line_no)
                    _push_scope(
                        scopes,
                        var,
                        _GroupScope(
                            prefix=cur.prefix,
                            middlewares=_merge_middlewares(cur.middlewares, auth_mws),
                            end_line=cur.end_line,
                            start_line=cur.start_line,
                        ),
                    )
                continue

            delegate_match = _DELEGATE_CALL_RE.match(line)
            if delegate_match:
                qual = (delegate_match.group("qual") or "").strip()
                callee = delegate_match.group("callee")
                arg = delegate_match.group("arg")
                if callee in _GO_KEYWORDS:
                    continue
                scope = _active_scope(scopes, arg, line_no)
                if not scope.prefix and not scope.middlewares and "." in arg:
                    scope = _active_scope(scopes, arg.split(".", 1)[0], line_no)
                if scope.prefix or scope.middlewares:
                    target_pkg = local_aliases.get(qual, file_pkg) if qual else file_pkg
                    bindings[(target_pkg, callee)] = _GroupScope(
                        prefix=scope.prefix,
                        middlewares=scope.middlewares,
                    )
    return bindings


def _seed_delegate_scopes(
    text: str,
    delegate_bindings: dict[tuple[str, str], _GroupScope],
    *,
    file_pkg: str = "",
) -> dict[str, list[_GroupScope]]:
    """Pre-seed router parameter scopes for functions invoked with a cross-file group."""
    if not delegate_bindings:
        return {}
    pkg = file_pkg or _extract_package_name(text)
    lines = text.splitlines()
    seeded: dict[str, list[_GroupScope]] = {}
    for idx, line in enumerate(lines):
        stripped = line.lstrip()
        if stripped.startswith("//") or stripped.startswith("/*"):
            continue
        fn_match = _FUNC_GROUP_PARAM_RE.match(line)
        if not fn_match:
            continue
        fn_name = fn_match.group("name")
        inherited = delegate_bindings.get((pkg, fn_name))
        if inherited is None and not pkg:
            inherited = delegate_bindings.get(("", fn_name))
        if inherited is None:
            continue
        param_match = _GROUP_PARAM_TYPE_RE.search(fn_match.group("params"))
        if not param_match:
            continue
        param_var = param_match.group("param")
        fn_end = find_brace_block_end(lines, idx, wait_for_params=True)
        _push_scope(
            seeded,
            param_var,
            _GroupScope(
                prefix=inherited.prefix,
                middlewares=inherited.middlewares,
                start_line=idx + 1,
                end_line=fn_end,
            ),
        )
    return seeded


def _extract_go_route_records(
    text: str,
    file_path: str,
    *,
    initial_scopes: dict[str, list[_GroupScope]] | None = None,
) -> list[_GoRouteRecord]:
    """Extract Go route registrations with inherited group prefixes and auth middlewares."""
    lines = text.splitlines()
    default_framework = _detect_go_framework(text)
    scopes: dict[str, list[_GroupScope]] = {
        k: list(v) for k, v in (initial_scopes or {}).items()
    }
    records: list[_GoRouteRecord] = []

    for idx, line in enumerate(lines):
        line_no = idx + 1
        stripped = line.lstrip()
        if not stripped or stripped.startswith("//") or stripped.startswith("/*"):
            continue

        # 1. Gin/Echo group assignment: g := r.Group("/api", Auth())
        group_match = _GROUP_ASSIGN_RE.match(line)
        if group_match:
            var = group_match.group("var")
            parent = group_match.group("parent")
            prefix = group_match.group("prefix")
            rest = group_match.group("rest")
            parent_scope = _active_scope(scopes, parent, line_no)
            extra_args = _split_top_level_args(rest.lstrip(", ")) if rest.strip() else []
            auth_mws = _extract_auth_middlewares(extra_args)
            new_scope = _GroupScope(
                prefix=join_route_paths(parent_scope.prefix, prefix),
                middlewares=_merge_middlewares(parent_scope.middlewares, auth_mws),
            )
            _push_scope(scopes, var, new_scope)
            continue

        # 1b. Macaron block-scoped route group: m.Group("/api", func() { ... }, reqSignIn)
        macaron_group = _MACARON_GROUP_RE.match(line)
        if macaron_group:
            parent = macaron_group.group("parent")
            prefix = macaron_group.group("prefix")
            parent_scope = _active_scope(scopes, parent, line_no)
            block_end = find_brace_block_end(lines, idx, wait_for_params=False)
            trailing_auth = _extract_trailing_group_middlewares(lines, block_end)
            new_scope = _GroupScope(
                prefix=join_route_paths(parent_scope.prefix, prefix),
                middlewares=_merge_middlewares(parent_scope.middlewares, trailing_auth),
                start_line=line_no,
                end_line=block_end,
            )
            _push_scope(scopes, parent, new_scope)
            continue

        # 2. Chi block-scoped route group: r.Route("/api", func(sub chi.Router) { ... })
        chi_route_match = _CHI_ROUTE_RE.match(line)
        if chi_route_match:
            parent = chi_route_match.group("parent")
            prefix = chi_route_match.group("prefix")
            subvar = chi_route_match.group("subvar")
            parent_scope = _active_scope(scopes, parent, line_no)
            block_end = find_brace_block_end(lines, idx, wait_for_params=False)
            new_scope = _GroupScope(
                prefix=join_route_paths(parent_scope.prefix, prefix),
                middlewares=parent_scope.middlewares,
                start_line=line_no,
                end_line=block_end,
            )
            _push_scope(scopes, subvar, new_scope)
            continue

        # 3. Router/group middleware registration: g.Use(JWTAuth()) or multi-line g.Use(func(...) { ... })
        use_match = _USE_RE.match(line)
        if use_match:
            var = use_match.group("var")
            args = _split_top_level_args(use_match.group("args"))
            auth_mws = _extract_auth_middlewares(args)
            if auth_mws:
                cur = _active_scope(scopes, var, line_no)
                _push_scope(
                    scopes,
                    var,
                    _GroupScope(
                        prefix=cur.prefix,
                        middlewares=_merge_middlewares(cur.middlewares, auth_mws),
                        end_line=cur.end_line,
                        start_line=cur.start_line,
                    ),
                )
            continue

        use_open = _USE_OPEN_RE.match(line)
        if use_open:
            var = use_open.group("var")
            block_end = find_brace_block_end(lines, idx, wait_for_params=False)
            snippet = "\n".join(lines[idx : max(idx + 1, block_end)])
            auth_mws = _extract_auth_middlewares_from_snippet(snippet)
            if auth_mws:
                cur = _active_scope(scopes, var, line_no)
                _push_scope(
                    scopes,
                    var,
                    _GroupScope(
                        prefix=cur.prefix,
                        middlewares=_merge_middlewares(cur.middlewares, auth_mws),
                        end_line=cur.end_line,
                        start_line=cur.start_line,
                    ),
                )
            continue

        # 4. Gin r.Handle("GET", "/path", ...)
        gin_handle = _GIN_HANDLE_RE.search(line)
        if gin_handle:
            var = gin_handle.group("var")
            method = gin_handle.group("method").upper()
            raw_path = gin_handle.group("path")
            rest = gin_handle.group("rest")
            scope = _active_scope(scopes, var, line_no)
            args = _split_top_level_args(rest)
            handler_name, inline_range, route_auth = _resolve_route_args(
                args, lines=lines, start_idx=idx, framework="gin"
            )
            all_auth = _merge_middlewares(scope.middlewares, route_auth)
            full_path = join_route_paths(scope.prefix, raw_path)
            records.append(
                _GoRouteRecord(
                    route=ExtractedRoute(
                        method=method,
                        path=full_path,
                        handler=handler_name,
                        file=file_path,
                        line=line_no,
                        framework="gin",
                        auth_required=bool(all_auth),
                        auth_middlewares=all_auth,
                        path_params=_extract_path_params_from_route(full_path),
                    ),
                    inline_start_line=inline_range[0],
                    inline_end_line=inline_range[1],
                )
            )
            continue

        # 5. Gin / Echo / Chi route registration: r.GET(...) / r.With(mw).Get(...)
        router_call = _ROUTER_CALL_RE.search(line)
        if router_call:
            var = router_call.group("var")
            raw_method = router_call.group("method")
            method = "ANY" if raw_method.lower() == "any" else raw_method.upper()
            raw_path = router_call.group("path")
            rest = router_call.group("rest")
            with_args_raw = router_call.group("with_args") or ""

            framework = default_framework
            if with_args_raw or (
                framework != "macaron"
                and raw_method[0].isupper()
                and raw_method[1:].islower()
                and raw_method != "Any"
            ):
                framework = "chi"
            elif framework == "net_http":
                framework = "gin"

            scope = _active_scope(scopes, var, line_no)
            with_auth = _extract_auth_middlewares(_split_top_level_args(with_args_raw)) if with_args_raw else []
            args = _split_top_level_args(rest)
            handler_name, inline_range, route_auth = _resolve_route_args(
                args, lines=lines, start_idx=idx, framework=framework
            )
            all_auth = _merge_middlewares(_merge_middlewares(scope.middlewares, with_auth), route_auth)
            full_path = join_route_paths(scope.prefix, raw_path)
            records.append(
                _GoRouteRecord(
                    route=ExtractedRoute(
                        method=method,
                        path=full_path,
                        handler=handler_name,
                        file=file_path,
                        line=line_no,
                        framework=framework,
                        auth_required=bool(all_auth),
                        auth_middlewares=all_auth,
                        path_params=_extract_path_params_from_route(full_path),
                    ),
                    inline_start_line=inline_range[0],
                    inline_end_line=inline_range[1],
                )
            )
            continue

        # 6. net/http HandleFunc / Handle
        net_match = _NET_HTTP_RE.search(line)
        if net_match:
            pattern = net_match.group("pattern").strip()
            rest = net_match.group("rest")
            go122 = _GO122_PATTERN_RE.match(pattern)
            if go122:
                method = go122.group("method").upper()
                full_path = join_route_paths("", go122.group("path"))
            else:
                method = "ANY"
                full_path = join_route_paths("", pattern)
            args = _split_top_level_args(rest)
            raw_handler = args[0] if args else ""
            unwrapped, wrappers = _unwrap_handler_chain(raw_handler)
            wrapped_auth = tuple(_extract_auth_middlewares(wrappers))
            inline_start = inline_end = 0
            if unwrapped == "<inline>":
                inline_start = line_no
                inline_end = find_brace_block_end(lines, idx, wait_for_params=False)
                handler_name = f"<inline>@{line_no}"
            else:
                handler_name = _clean_callable_name(unwrapped)
            records.append(
                _GoRouteRecord(
                    route=ExtractedRoute(
                        method=method,
                        path=full_path,
                        handler=handler_name,
                        file=file_path,
                        line=line_no,
                        framework="net_http",
                        auth_required=bool(wrapped_auth),
                        auth_middlewares=wrapped_auth,
                        path_params=_extract_path_params_from_route(full_path),
                    ),
                    inline_start_line=inline_start,
                    inline_end_line=inline_end,
                )
            )

    return records


def _resolve_route_args(
    args: list[str],
    *,
    lines: list[str],
    start_idx: int,
    framework: str,
) -> tuple[str, tuple[int, int], list[str]]:
    """Split route registration arguments into (handler_name, inline_range, auth_middlewares)."""
    if not args:
        return "", (0, 0), []

    # Echo places handler first and middlewares after: e.GET("/path", handler, AuthMw)
    # Gin places middlewares first and handler last:   r.GET("/path", AuthMw(), handler)
    if framework == "echo" and len(args) > 1:
        handler_expr = args[0]
        mw_exprs = args[1:]
    else:
        handler_expr = args[-1]
        mw_exprs = args[:-1]

    # If the chosen handler looks like an inline closure, capture its brace block.
    stripped_handler = handler_expr.strip()
    if stripped_handler.startswith("func(") or stripped_handler.startswith("func ("):
        end_line = find_brace_block_end(lines, start_idx, wait_for_params=False)
        return f"<inline>@{start_idx + 1}", (start_idx + 1, end_line), _extract_auth_middlewares(mw_exprs)

    # Handle wrapped handler expressions (e.g. AuthWrap(h.GetOrder))
    unwrapped, wrappers = _unwrap_handler_chain(stripped_handler)
    auth_mws = _extract_auth_middlewares([*mw_exprs, *wrappers])
    if unwrapped == "<inline>":
        end_line = find_brace_block_end(lines, start_idx, wait_for_params=False)
        return f"<inline>@{start_idx + 1}", (start_idx + 1, end_line), auth_mws
    return _clean_callable_name(unwrapped), (0, 0), auth_mws


def extract_go_routes(text: str, file_path: str) -> list[ExtractedRoute]:
    """Public helper returning extracted Go routes from a single source file."""
    return [rec.route for rec in _extract_go_route_records(text, file_path)]


def _sinks_in_range(
    file_path: str,
    start_line: int,
    end_line: int,
    sinks: list[tuple[SecurityNode, str, int]],
) -> list[tuple[SecurityNode, str, int]]:
    return [
        sink
        for sink in sinks
        if files_match(file_path, sink[1]) and start_line <= sink[2] <= end_line
    ]


def _resolve_handler_function(
    handler_name: str,
    route_file: str,
    route_pkg: str,
    functions: list[GoFunction],
) -> GoFunction | None:
    if not handler_name or handler_name.startswith("<inline>"):
        return None
    short_name = handler_name.rsplit(".", 1)[-1]
    qualifier = handler_name.rsplit(".", 1)[0] if "." in handler_name else ""

    candidates = [fn for fn in functions if fn.name == short_name]
    if not candidates:
        return None
    if len(candidates) == 1:
        return candidates[0]

    # Prefer exact receiver match (e.g. OrderHandler.GetOrder)
    if qualifier:
        recv_matches = [
            fn
            for fn in candidates
            if fn.receiver.lower() == qualifier.lower()
            or (fn.receiver and qualifier.lower() in fn.receiver.lower())
            or fn.package == qualifier
        ]
        if len(recv_matches) == 1:
            return recv_matches[0]
        if recv_matches:
            candidates = recv_matches

    # Prefer same file, then same package
    same_file = [fn for fn in candidates if fn.file == route_file]
    if same_file:
        return same_file[0]
    same_pkg = [fn for fn in candidates if fn.package == route_pkg]
    if same_pkg:
        return same_pkg[0]
    return candidates[0]


def _one_hop_helpers(
    snippet: str,
    owner_name: str,
    owner_pkg: str,
    functions: list[GoFunction],
    import_aliases: Mapping[str, str] | None = None,
    external_qualifiers: frozenset[str] = frozenset(),
) -> list[GoFunction]:
    """Find 1-hop helper functions called inside the given snippet.

    Unqualified calls resolve to top-level functions in the caller's package.
    Qualified calls through a local import alias (``getter.GetImage(...)``)
    resolve to top-level functions in the imported package. Qualified calls
    through a non-import receiver/variable (``h.runQuery(...)``) resolve to
    receiver methods in the caller's package. External package qualifiers
    (e.g. ``http.Get(...)``) never link to local functions or methods.
    """
    aliases = dict(import_aliases or {})
    same_pkg_calls: set[str] = set()
    same_pkg_method_calls: set[str] = set()
    qualified_calls: set[tuple[str, str]] = set()
    for match in _CALL_IDENT_RE.finditer(snippet):
        name = match.group("name")
        qualifier = (match.group("obj") or "").strip()
        if qualifier:
            target_pkg = aliases.get(qualifier, "")
            if target_pkg:
                if target_pkg == owner_pkg and name == owner_name:
                    continue
                qualified_calls.add((name, target_pkg))
                continue
            if qualifier in external_qualifiers or name in _GO_KEYWORDS or name == owner_name:
                continue
            same_pkg_method_calls.add(name)
            continue
        if name in _GO_KEYWORDS or name == owner_name:
            continue
        same_pkg_calls.add(name)
    if not same_pkg_calls and not same_pkg_method_calls and not qualified_calls:
        return []

    helpers: list[GoFunction] = []
    seen_keys: set[tuple[str, int]] = set()
    for fn in functions:
        matched = False
        if not fn.receiver and fn.name in same_pkg_calls and fn.package == owner_pkg:
            matched = True
        elif fn.receiver and fn.name in same_pkg_method_calls and fn.package == owner_pkg:
            matched = True
        elif not fn.receiver and (fn.name, fn.package) in qualified_calls:
            matched = True
        if not matched:
            continue
        key = (fn.file, fn.start_line)
        if key not in seen_keys:
            seen_keys.add(key)
            helpers.append(fn)
    return helpers


class GoEndpointExtractor:
    """Zero-dependency Go HTTP endpoint, auth middleware, and ``CALLS`` extractor."""

    language: str = "go"
    file_suffixes: tuple[str, ...] = (".go",)

    def extract(
        self,
        source_texts: dict[str, str],
        sinks: list[tuple[SecurityNode, str, int]],
        *,
        service: str,
        project_id: str,
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        records: list[_GoRouteRecord] = []
        functions: list[GoFunction] = []
        pkg_by_file: dict[str, str] = {}

        package_dirs = _package_dirs(source_texts)
        parsed_imports = {
            rel_label: _parse_file_imports(text, package_dirs)
            for rel_label, text in source_texts.items()
        }
        delegate_bindings = _collect_group_delegate_bindings(source_texts, parsed_imports)

        for rel_label, text in source_texts.items():
            file_pkg = _extract_package_name(text)
            pkg_by_file[rel_label] = file_pkg
            seeded = _seed_delegate_scopes(text, delegate_bindings, file_pkg=file_pkg)
            records.extend(_extract_go_route_records(text, rel_label, initial_scopes=seeded))
            functions.extend(extract_go_functions(text, rel_label))

        if not records:
            return [], []

        nodes_by_id: dict[str, SecurityNode] = {}
        auth_nodes_by_id: dict[str, SecurityNode] = {}
        edges: list[SecurityEdge] = []
        seen_edges: set[tuple[str, str, str]] = set()

        for rec in records:
            route = rec.route
            http_method = route.method.lower()
            base_endpoint_id = f"ep:{http_method}:{route.path}"
            endpoint_id = (
                f"{base_endpoint_id}@{route.file}:{route.line}"
                if base_endpoint_id in nodes_by_id
                else base_endpoint_id
            )

            handler_file = ""
            handler_start = 0
            handler_end = 0
            handler_pkg = pkg_by_file.get(route.file, "main")
            handler_sinks: list[tuple[SecurityNode, str, int]] = []
            body_snippets: list[str] = []

            if rec.inline_start_line > 0:
                handler_file = route.file
                handler_start = rec.inline_start_line
                handler_end = rec.inline_end_line
                handler_sinks.extend(_sinks_in_range(handler_file, handler_start, handler_end, sinks))
                src_lines = source_texts.get(handler_file, "").splitlines()
                body_snippets.append("\n".join(src_lines[handler_start - 1 : handler_end]))
                local_aliases, ext_qualifiers = parsed_imports.get(handler_file, ({}, frozenset()))
                helpers = _one_hop_helpers(
                    body_snippets[0],
                    "<inline>",
                    handler_pkg,
                    functions,
                    local_aliases,
                    ext_qualifiers,
                )
            else:
                fn = _resolve_handler_function(route.handler, route.file, handler_pkg, functions)
                helpers = []
                if fn is not None:
                    handler_file = fn.file
                    handler_start = fn.start_line
                    handler_end = fn.end_line
                    handler_pkg = fn.package
                    handler_sinks.extend(_sinks_in_range(fn.file, fn.start_line, fn.end_line, sinks))
                    src_lines = source_texts.get(fn.file, "").splitlines()
                    snippet = "\n".join(src_lines[fn.start_line - 1 : fn.end_line])
                    body_snippets.append(snippet)
                    local_aliases, ext_qualifiers = parsed_imports.get(fn.file, ({}, frozenset()))
                    helpers = _one_hop_helpers(
                        snippet,
                        fn.name,
                        fn.package,
                        functions,
                        local_aliases,
                        ext_qualifiers,
                    )

            seen_sink_ids = {s[0].node_id for s in handler_sinks}
            for helper in helpers:
                helper_lines = source_texts.get(helper.file, "").splitlines()
                body_snippets.append("\n".join(helper_lines[helper.start_line - 1 : helper.end_line]))
                for sink_tuple in _sinks_in_range(helper.file, helper.start_line, helper.end_line, sinks):
                    if sink_tuple[0].node_id not in seen_sink_ids:
                        seen_sink_ids.add(sink_tuple[0].node_id)
                        handler_sinks.append(sink_tuple)

            combined_snippet = "\n".join(body_snippets)
            in_handler_guards = _extract_in_handler_auth_guards(
                body_snippets[0] if body_snippets else ""
            )
            all_auth_middlewares = _merge_middlewares(route.auth_middlewares, in_handler_guards)
            auth_required = route.auth_required or bool(all_auth_middlewares)
            extracted_params = _extract_go_body_params(combined_snippet, route.path)
            param_attrs: dict[str, list[str]] = {
                k: list(v) for k, v in extracted_params.items() if v
            }

            attrs: dict[str, object] = {
                "method": route.method,
                "path": route.path,
                "service": service,
                "framework": route.framework,
                "language": "go",
                "file": route.file,
                "line": route.line,
                "handler": route.handler,
                "handler_file": handler_file,
                "handler_start_line": handler_start,
                "handler_end_line": handler_end,
                "auth_required": auth_required,
                **({"auth_middlewares": list(all_auth_middlewares)} if all_auth_middlewares else {}),
                **param_attrs,
            }

            nodes_by_id[endpoint_id] = SecurityNode(
                node_id=endpoint_id,
                node_type=NodeType.CODE_ENDPOINT,
                layer=ControlLayer.CODE,
                name=f"{route.method} {route.path}",
                attributes=attrs,
                project_id=project_id,
                evidence=(
                    Evidence(
                        source="go-route-extractor",
                        location=f"{route.file}:{route.line}",
                        summary=f"{route.framework} route {route.method} {route.path} -> {route.handler}",
                    ),
                ),
            )

            if all_auth_middlewares:
                emit_auth_guard_nodes_and_edges(
                    endpoint_id=endpoint_id,
                    route_path=route.path,
                    auth_middlewares=all_auth_middlewares,
                    source_name="go-route-extractor",
                    file_path=route.file,
                    line=route.line,
                    project_id=project_id,
                    auth_nodes_by_id=auth_nodes_by_id,
                    edges=edges,
                    seen_edges=seen_edges,
                )

            for sink_node, sink_file, sink_line in handler_sinks:
                edge_key = (endpoint_id, sink_node.node_id, RelationType.CALLS.value)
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
                                source="go-route-extractor",
                                location=f"{sink_file}:{sink_line}",
                                summary=(
                                    f"{route.method} {route.path} handler "
                                    f"{route.handler} reaches sink {sink_node.node_id}"
                                ),
                            ),
                        ),
                        origin=EdgeOrigin.DETERMINISTIC,
                        confidence=1.0,
                        project_id=project_id,
                    )
                )

        return [*nodes_by_id.values(), *auth_nodes_by_id.values()], edges


__all__ = [
    "GoEndpointExtractor",
    "GoFunction",
    "extract_go_functions",
    "extract_go_routes",
]
