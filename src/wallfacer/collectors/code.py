"""Code, SARIF, and Python web-route/auth AST collector."""

from __future__ import annotations

import ast
import json
import re
from collections import deque
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from wallfacer.collectors import CollectorHealth
from wallfacer.collectors.code_ts import (
    ExpressRoute,
    HandlerFunction,
    collect_express_endpoints,
    extract_express_routes,
    extract_handler_functions,
)
from wallfacer.models import (
    ConnectorMode,
    ControlLayer,
    DataSourceConfig,
    EdgeOrigin,
    Evidence,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
)
from wallfacer.paths import (
    canonical_path,
    canonicalize_uri,
    files_match,
    finding_fingerprint,
    sink_node_id,
)
from wallfacer.vulns import (
    AST_RULESET,
    AST_RULESET_VERSION,
    classify_vuln_type,
    extract_cwes,
    normalize_vuln_type,
)

_ROUTE_METHODS = frozenset({"get", "post", "put", "delete", "patch", "route", "options", "head"})
_AUTH_HINT_TOKENS = (
    "auth",
    "login_required",
    "jwt",
    "permission",
    "rbac",
    "current_user",
    "verify_token",
)
_SQL_KEYWORD_RE = re.compile(r"\b(select|insert|update|delete|where|from)\b", re.IGNORECASE)
_HTTP_CLIENT_METHODS = frozenset({"get", "post", "put", "delete", "head", "patch", "request"})
_SUBPROCESS_FUNCS = frozenset(
    {
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_output",
        "subprocess.check_call",
    }
)
_EXEC_FUNCS = frozenset({"eval", "exec", "pickle.loads"})


@dataclass(frozen=True, slots=True)
class _FunctionRecord:
    """Indexed Python function definition used for cross-file call-graph resolution."""

    qual_id: str
    file_label: str
    name: str
    start_line: int
    end_line: int
    callees: tuple[str, ...]
    stmt: ast.FunctionDef | ast.AsyncFunctionDef
    class_name: str | None = None


@dataclass(frozen=True, slots=True)
class _FileImports:
    """Per-file imported symbols and module aliases for call resolution."""

    module_aliases: dict[str, str]
    symbol_aliases: dict[str, tuple[str, str]]


def _infer_vuln_type(
    rule_id: str,
    message: str,
    explicit: str | None = None,
    cwes: Sequence[str] = (),
) -> tuple[str, str]:
    """Classify a finding into ``(canonical_vuln_type, raw_label)``.

    The canonical value comes from the controlled vocabulary (see
    :mod:`wallfacer.vulns`); CWE identifiers take precedence over the
    producer-supplied label, which takes precedence over rule id / message
    token heuristics.
    """
    return classify_vuln_type(rule_id, message, cwes, explicit)


def _normalize_uri(uri: str) -> str:
    cleaned = uri.removeprefix("file://").lstrip("./")
    return cleaned.replace("\\", "/")


def _path_matches(candidate: str, target: str) -> bool:
    """Strict canonical-coordinate comparison (no cross-repository suffix matching)."""
    return files_match(candidate, target)


def _decorator_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_decorator_name(node.value)}.{node.attr}"
    if isinstance(node, ast.Call):
        return _decorator_name(node.func)
    return ""


def _decorator_router_var(dec: ast.AST) -> str | None:
    if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
        if isinstance(dec.func.value, ast.Name):
            return dec.func.value.id
    return None


def _extract_route_from_decorator(dec: ast.AST) -> tuple[str, str] | None:
    if not isinstance(dec, ast.Call):
        return None
    full_name = _decorator_name(dec.func)
    attr = full_name.split(".")[-1].lower()
    if attr not in _ROUTE_METHODS:
        return None
    method = "ANY" if attr == "route" else attr.upper()
    route_path = ""
    if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
        route_path = dec.args[0].value
    for kw in dec.keywords:
        if kw.arg in ("path", "rule") and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
            route_path = kw.value.value
        if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)) and kw.value.elts:
            first = kw.value.elts[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                method = first.value.upper()
    if not route_path:
        return None
    return method, route_path


def _extract_auth_from_expr(expr: ast.AST) -> str | None:
    name = _decorator_name(expr).lower()
    if "depends" in name and isinstance(expr, ast.Call) and expr.args:
        dep_name = _decorator_name(expr.args[0]).lower()
        if any(tok in dep_name for tok in _AUTH_HINT_TOKENS):
            return _decorator_name(expr.args[0])
    elif any(tok in name for tok in _AUTH_HINT_TOKENS):
        return _decorator_name(expr)
    return None


def _extract_router_auth_guards(tree: ast.Module) -> dict[str, str]:
    """Detect router instances initialized with auth dependencies, e.g. APIRouter(dependencies=[Depends(...)])."""
    guards: dict[str, str] = {}
    for stmt in ast.walk(tree):
        target_name: str | None = None
        value: ast.AST | None = None
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            target_name = stmt.targets[0].id
            value = stmt.value
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            target_name = stmt.target.id
            value = stmt.value
        if target_name is None or not isinstance(value, ast.Call):
            continue
        for kw in value.keywords:
            if kw.arg != "dependencies":
                continue
            elts = kw.value.elts if isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)) else [kw.value]
            for elt in elts:
                guard = _extract_auth_from_expr(elt)
                if guard is not None:
                    guards[target_name] = guard
                    break
    return guards


def _has_auth_guard(func: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    for dec in func.decorator_list:
        name = _decorator_name(dec).lower()
        if any(tok in name for tok in _AUTH_HINT_TOKENS):
            return _decorator_name(dec)
    for default in list(func.args.defaults) + [d for d in func.args.kw_defaults if d is not None]:
        guard = _extract_auth_from_expr(default)
        if guard is not None:
            return guard
    return None


def _is_dynamic_expr(expr: ast.AST) -> bool:
    if isinstance(expr, ast.JoinedStr):
        return True
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "format":
        return True
    return False


def _is_non_constant(expr: ast.AST) -> bool:
    return not isinstance(expr, ast.Constant)


def _contains_sql_keyword(expr: ast.AST) -> bool:
    for sub in ast.walk(expr):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            if _SQL_KEYWORD_RE.search(sub.value):
                return True
    return False


def _get_kwarg(call: ast.Call, name: str) -> ast.AST | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _iter_scope_nodes(stmts: Sequence[ast.stmt]) -> Iterator[ast.AST]:
    """Yield AST nodes within the current lexical scope without entering nested defs/classes."""
    stack: list[ast.AST] = list(reversed(stmts))
    while stack:
        node = stack.pop()
        yield node
        children = list(ast.iter_child_nodes(node))
        for child in reversed(children):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            stack.append(child)


def _is_dynamic_path_expr(expr: ast.AST, dynamic_path_vars: set[str]) -> bool:
    if _is_dynamic_expr(expr):
        return True
    if isinstance(expr, ast.Name) and expr.id in dynamic_path_vars:
        return True
    if isinstance(expr, ast.Call):
        dotted = _decorator_name(expr.func)
        if dotted == "os.path.join" and any(_is_non_constant(a) for a in expr.args):
            return True
        if dotted.split(".")[-1] == "Path" and expr.args and any(
            _is_dynamic_path_expr(a, dynamic_path_vars) or _is_non_constant(a) for a in expr.args
        ):
            return True
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Div):
        return _is_non_constant(expr.right) or _is_dynamic_path_expr(expr.left, dynamic_path_vars)
    return False


def _references_any_var(expr: ast.AST, names: set[str]) -> bool:
    if not names:
        return False
    for sub in ast.walk(expr):
        if isinstance(sub, ast.Name) and sub.id in names:
            return True
    return False


def _detect_call_vuln(
    call: ast.Call,
    has_params: bool,
    param_names: set[str],
    const_vars: set[str],
    dynamic_sql_vars: set[str],
    dynamic_path_vars: set[str],
) -> tuple[str, str, str, str] | None:
    """Return ``(vuln_type, rule_id, sink_name, message)`` if ``call`` is a static sink pattern."""
    dotted = _decorator_name(call.func)
    if not dotted:
        return None
    parts = dotted.split(".")
    attr = parts[-1]

    # SQLi: *.execute / *.executemany / *.raw (supporting direct dynamic SQL, propagated vars, and text())
    if attr in {"execute", "executemany", "raw"} and call.args:
        arg0 = call.args[0]
        is_sqlalchemy_text = (
            isinstance(arg0, ast.Call)
            and _decorator_name(arg0.func) in {"text", "sqlalchemy.text"}
            and bool(arg0.args)
            and (
                (_is_dynamic_expr(arg0.args[0]) and _contains_sql_keyword(arg0.args[0]))
                or (
                    isinstance(arg0.args[0], ast.Name)
                    and arg0.args[0].id in dynamic_sql_vars
                )
            )
        )
        is_dynamic_var = isinstance(arg0, ast.Name) and arg0.id in dynamic_sql_vars
        is_direct_dynamic = _is_dynamic_expr(arg0) and _contains_sql_keyword(arg0)
        if is_direct_dynamic or is_dynamic_var or is_sqlalchemy_text:
            return (
                "SQLi",
                "python.ast.sqli",
                dotted,
                f"Detected dynamic SQL query passed to {dotted}()",
            )

    # Direct sqlalchemy text(f"SELECT ...") sink outside execute
    if dotted in {"text", "sqlalchemy.text"} and call.args:
        arg0 = call.args[0]
        if (_is_dynamic_expr(arg0) and _contains_sql_keyword(arg0)) or (
            isinstance(arg0, ast.Name) and arg0.id in dynamic_sql_vars
        ):
            return (
                "SQLi",
                "python.ast.sqli",
                dotted,
                f"Detected dynamic SQL expression inside {dotted}()",
            )

    # CMD_INJECTION: os.system / os.popen / subprocess.*(shell=True)
    if dotted in {"os.system", "os.popen"} and call.args:
        cmd_arg = call.args[0]
        if _is_non_constant(cmd_arg) and not (
            isinstance(cmd_arg, ast.Name) and cmd_arg.id in const_vars
        ):
            return (
                "CMD_INJECTION",
                "python.ast.cmd-injection",
                dotted,
                f"Detected non-constant command passed to {dotted}()",
            )
    if dotted in _SUBPROCESS_FUNCS and call.args:
        cmd_arg = call.args[0]
        shell_val = _get_kwarg(call, "shell")
        if (
            isinstance(shell_val, ast.Constant)
            and shell_val.value is True
            and _is_non_constant(cmd_arg)
            and not (isinstance(cmd_arg, ast.Name) and cmd_arg.id in const_vars)
        ):
            return (
                "CMD_INJECTION",
                "python.ast.cmd-injection",
                dotted,
                f"Detected {dotted}(..., shell=True) with dynamic command",
            )

    # SSRF: requests.* / httpx.* / urllib.request.urlopen (skip constant vars & ALL_CAPS constants)
    if (
        len(parts) == 2 and parts[0] in {"requests", "httpx"} and attr in _HTTP_CLIENT_METHODS
    ) or dotted == "urllib.request.urlopen":
        url_arg = _get_kwarg(call, "url")
        if url_arg is None:
            pos = 1 if attr == "request" else 0
            if len(call.args) > pos:
                url_arg = call.args[pos]
        if url_arg is not None and _is_non_constant(url_arg):
            is_known_const = isinstance(url_arg, ast.Name) and (
                url_arg.id in const_vars
                or (url_arg.id.isupper() and url_arg.id not in param_names)
            )
            if not is_known_const:
                return (
                    "SSRF",
                    "python.ast.ssrf",
                    dotted,
                    f"Detected outbound HTTP request via {dotted}() with dynamic URL",
                )

    # PATH_TRAVERSAL: open(...) or Path.read_text()/read_bytes()/open() inside parameterized function
    if has_params and dotted == "open":
        path_arg = _get_kwarg(call, "file")
        if path_arg is None and call.args:
            path_arg = call.args[0]
        if path_arg is not None and _is_dynamic_path_expr(path_arg, dynamic_path_vars):
            return (
                "PATH_TRAVERSAL",
                "python.ast.path-traversal",
                dotted,
                "Detected open() with dynamically constructed file path",
            )
    if has_params and isinstance(call.func, ast.Attribute) and attr in {"read_text", "read_bytes", "open"}:
        receiver = call.func.value
        if _is_dynamic_path_expr(receiver, dynamic_path_vars):
            return (
                "PATH_TRAVERSAL",
                "python.ast.path-traversal",
                f"Path.{attr}",
                f"Detected Path.{attr}() on dynamically constructed path",
            )

    # CODE_EXEC: eval / exec / pickle.loads / unsafe yaml.load
    if dotted in _EXEC_FUNCS and call.args:
        return (
            "CODE_EXEC",
            "python.ast.code-exec",
            dotted,
            f"Detected unsafe code/deserialization sink {dotted}()",
        )
    if dotted == "yaml.load":
        loader_arg = _get_kwarg(call, "Loader")
        loader_name = _decorator_name(loader_arg).split(".")[-1] if loader_arg is not None else ""
        if loader_name not in {"SafeLoader", "CSafeLoader"}:
            return (
                "CODE_EXEC",
                "python.ast.unsafe-yaml-load",
                dotted,
                "Detected yaml.load() without SafeLoader/CSafeLoader",
            )

    return None


def _extract_file_imports(tree: ast.Module) -> _FileImports:
    module_aliases: dict[str, str] = {}
    symbol_aliases: dict[str, tuple[str, str]] = {}
    for stmt in ast.walk(tree):
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                key = alias.asname or alias.name.split(".")[0]
                module_aliases[key] = alias.name
        elif isinstance(stmt, ast.ImportFrom) and stmt.module:
            for alias in stmt.names:
                key = alias.asname or alias.name
                symbol_aliases[key] = (stmt.module, alias.name)
    return _FileImports(module_aliases=module_aliases, symbol_aliases=symbol_aliases)


def _extract_callees(func: ast.FunctionDef | ast.AsyncFunctionDef) -> tuple[str, ...]:
    callees: list[str] = []
    seen: set[str] = set()
    for node in _iter_scope_nodes(func.body):
        if not isinstance(node, ast.Call):
            continue
        name = _decorator_name(node.func)
        if name and name not in seen:
            seen.add(name)
            callees.append(name)
    return tuple(callees)


def _collect_function_records(tree: ast.Module, rel_label: str) -> list[_FunctionRecord]:
    """Collect function/method records with enclosing ``class_name`` metadata."""
    records: list[_FunctionRecord] = []

    def _visit_stmts(stmts: Sequence[ast.stmt], class_name: str | None) -> None:
        for stmt in stmts:
            if isinstance(stmt, ast.ClassDef):
                _visit_stmts(stmt.body, stmt.name)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                end_line = getattr(stmt, "end_lineno", stmt.lineno) or stmt.lineno
                records.append(
                    _FunctionRecord(
                        qual_id=f"{rel_label}:{stmt.lineno}:{stmt.name}",
                        file_label=rel_label,
                        name=stmt.name,
                        start_line=stmt.lineno,
                        end_line=end_line,
                        callees=_extract_callees(stmt),
                        stmt=stmt,
                        class_name=class_name,
                    )
                )
                _visit_stmts(stmt.body, None)

    _visit_stmts(tree.body, None)
    return records


def _scan_scope_sinks(
    stmts: Sequence[ast.stmt],
    has_params: bool,
    param_names: set[str],
    inherited_consts: set[str],
    rel_label: str,
    default_service: str,
    project_id: str,
    existing_sarif_keys: set[tuple[str, int]],
    existing_sinks: list[tuple[SecurityNode, str, int]],
    seen_lines: set[tuple[int, str]],
) -> tuple[
    list[SecurityNode],
    list[SecurityEdge],
    list[tuple[SecurityNode, str, int]],
    set[str],
]:
    """Analyze a single isolated Python scope (module or function) for AST sinks."""
    nodes: list[SecurityNode] = []
    edges: list[SecurityEdge] = []
    discovered: list[tuple[SecurityNode, str, int]] = []
    const_vars: set[str] = set(inherited_consts) - set(param_names)
    dynamic_sql_vars: set[str] = set()
    dynamic_path_vars: set[str] = set()

    def _process_assign(target_name: str, val: ast.AST) -> None:
        if isinstance(val, ast.Constant):
            const_vars.add(target_name)
            dynamic_sql_vars.discard(target_name)
            dynamic_path_vars.discard(target_name)
            return
        const_vars.discard(target_name)
        is_text_call = (
            isinstance(val, ast.Call)
            and _decorator_name(val.func) in {"text", "sqlalchemy.text"}
            and bool(val.args)
            and (
                (_is_dynamic_expr(val.args[0]) and _contains_sql_keyword(val.args[0]))
                or _references_any_var(val.args[0], dynamic_sql_vars)
            )
        )
        if (
            (_is_dynamic_expr(val) and _contains_sql_keyword(val))
            or _references_any_var(val, dynamic_sql_vars)
            or is_text_call
        ):
            dynamic_sql_vars.add(target_name)
        if _is_dynamic_path_expr(val, dynamic_path_vars):
            dynamic_path_vars.add(target_name)

    for node in _iter_scope_nodes(stmts):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            _process_assign(node.targets[0].id, node.value)
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.value is not None
        ):
            _process_assign(node.target.id, node.value)

    for node in _iter_scope_nodes(stmts):
        if not isinstance(node, ast.Call):
            continue
        finding = _detect_call_vuln(
            node,
            has_params=has_params,
            param_names=param_names,
            const_vars=const_vars,
            dynamic_sql_vars=dynamic_sql_vars,
            dynamic_path_vars=dynamic_path_vars,
        )
        if finding is None:
            continue
        vuln_type, rule_id, sink_name, msg = finding
        vuln_type = normalize_vuln_type(vuln_type)
        lineno = node.lineno
        if any(
            _path_matches(rel_label, sarif_uri) and sarif_line == lineno
            for sarif_uri, sarif_line in existing_sarif_keys
        ):
            continue
        if any(
            _path_matches(rel_label, s_uri) and s_line == lineno
            for _, s_uri, s_line in existing_sinks
        ):
            continue
        if (lineno, vuln_type) in seen_lines:
            continue
        seen_lines.add((lineno, vuln_type))

        finding_key = finding_fingerprint(rel_label, lineno, lineno)
        sink_id = sink_node_id(finding_key, vuln_type)
        ev = Evidence(
            source="python-ast-sast",
            location=f"{rel_label}:{lineno}",
            summary=msg,
        )
        sink_node = SecurityNode(
            node_id=sink_id,
            node_type=NodeType.CODE_SINK,
            layer=ControlLayer.CODE,
            name=sink_name,
            attributes={
                "rule_id": rule_id,
                "finding_key": finding_key,
                "file": rel_label,
                "line": lineno,
                "vuln_type": vuln_type,
                "vuln_type_raw": vuln_type,
                "service": default_service,
                "message": msg,
                "detector": "python-ast-sast",
                "ruleset": AST_RULESET,
                "ruleset_version": AST_RULESET_VERSION,
            },
            project_id=project_id,
            evidence=(ev,),
        )
        vuln_id = f"vuln:{sink_id}"
        vuln_node = SecurityNode(
            node_id=vuln_id,
            node_type=NodeType.VULNERABILITY,
            layer=ControlLayer.CODE,
            name=f"{vuln_type} ({rule_id})",
            attributes={
                "rule_id": rule_id,
                "vuln_type": vuln_type,
                "vuln_type_raw": vuln_type,
                "file": rel_label,
                "line": lineno,
                "detector": "python-ast-sast",
                "ruleset": AST_RULESET,
                "ruleset_version": AST_RULESET_VERSION,
            },
            project_id=project_id,
            evidence=(ev,),
        )
        nodes.extend([sink_node, vuln_node])
        edges.append(
            SecurityEdge(
                source_id=sink_id,
                target_id=vuln_id,
                relation=RelationType.HAS_VULNERABILITY,
                evidence=(ev,),
                origin=EdgeOrigin.DETERMINISTIC,
                confidence=1.0,
                project_id=project_id,
            )
        )
        discovered.append((sink_node, rel_label, lineno))

    return nodes, edges, discovered, const_vars


def _scan_python_sinks(
    tree: ast.Module,
    rel_label: str,
    default_service: str,
    project_id: str,
    existing_sarif_keys: set[tuple[str, int]],
    existing_sinks: list[tuple[SecurityNode, str, int]],
) -> tuple[list[SecurityNode], list[SecurityEdge], list[tuple[SecurityNode, str, int]]]:
    """Scan module top-level and each function scope independently for AST sinks."""
    nodes: list[SecurityNode] = []
    edges: list[SecurityEdge] = []
    discovered: list[tuple[SecurityNode, str, int]] = []
    seen_lines: set[tuple[int, str]] = set()

    # 1. Scan module top-level scope first (captures module constants & top-level sinks)
    mod_nodes, mod_edges, mod_sinks, module_consts = _scan_scope_sinks(
        stmts=tree.body,
        has_params=False,
        param_names=set(),
        inherited_consts=set(),
        rel_label=rel_label,
        default_service=default_service,
        project_id=project_id,
        existing_sarif_keys=existing_sarif_keys,
        existing_sinks=existing_sinks,
        seen_lines=seen_lines,
    )
    nodes.extend(mod_nodes)
    edges.extend(mod_edges)
    discovered.extend(mod_sinks)

    # 2. Recursively scan each function/method in isolation (preventing nested scope pollution)
    def _walk_defs(stmts: Sequence[ast.stmt]) -> None:
        for stmt in stmts:
            if isinstance(stmt, ast.ClassDef):
                _walk_defs(stmt.body)
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                param_names = {
                    *(a.arg for a in stmt.args.posonlyargs),
                    *(a.arg for a in stmt.args.args),
                    *(a.arg for a in stmt.args.kwonlyargs),
                }
                if stmt.args.vararg is not None:
                    param_names.add(stmt.args.vararg.arg)
                if stmt.args.kwarg is not None:
                    param_names.add(stmt.args.kwarg.arg)
                fn_nodes, fn_edges, fn_sinks, _ = _scan_scope_sinks(
                    stmts=stmt.body,
                    has_params=bool(param_names),
                    param_names=param_names,
                    inherited_consts=module_consts,
                    rel_label=rel_label,
                    default_service=default_service,
                    project_id=project_id,
                    existing_sarif_keys=existing_sarif_keys,
                    existing_sinks=existing_sinks,
                    seen_lines=seen_lines,
                )
                nodes.extend(fn_nodes)
                edges.extend(fn_edges)
                discovered.extend(fn_sinks)
                _walk_defs(stmt.body)

    _walk_defs(tree.body)
    return nodes, edges, discovered


class CodeCollector:
    """Read-only collector parsing SARIF findings, Python AST sinks, auth guards, and call graphs."""

    layer: ControlLayer = ControlLayer.CODE

    def __init__(self) -> None:
        self.unparsed_files: list[tuple[str, str]] = []
        """Files that could not be analysed, as ``(canonical_file, reason)`` pairs."""

    def health_check(self, config: DataSourceConfig) -> CollectorHealth:
        """Verify SARIF/snapshot path or configured local repo paths exist."""
        loc = Path(config.location) if config.location else None
        repo_paths = [Path(p) for p in config.options.get("repo_paths", [])]
        if loc is not None and loc.exists():
            return CollectorHealth(
                source_id=config.source_id,
                ok=True,
                message=f"Code snapshot readable at {loc}",
                mode=config.mode,
            )
        if any(p.exists() for p in repo_paths):
            return CollectorHealth(
                source_id=config.source_id,
                ok=True,
                message="Local repository path(s) readable",
                mode=config.mode,
            )
        return CollectorHealth(
            source_id=config.source_id,
            ok=False,
            message=f"Code source location not found: {config.location!r}",
            mode=ConnectorMode(config.mode),
        )

    def collect(
        self,
        config: DataSourceConfig,
        project_id: str = "default",
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        """Extract ``CODE_ENDPOINT``, ``AUTH_MIDDLEWARE``, ``CODE_SINK``, and ``VULNERABILITY`` nodes."""
        nodes: list[SecurityNode] = []
        edges: list[SecurityEdge] = []
        default_service = str(config.options.get("service") or "")
        ast_scan_enabled = bool(config.options.get("ast_scan", True))

        sarif_files = self._discover_sarif_files(config)
        repo_ids = self._repo_ids(config)
        self.unparsed_files = []
        sinks: list[tuple[SecurityNode, str, int]] = []
        sarif_keys: set[tuple[str, int]] = set()

        for sarif_file in sarif_files:
            data = json.loads(sarif_file.read_text(encoding="utf-8"))
            for run in data.get("runs", []):
                rules_meta: dict[str, dict[str, Any]] = {
                    str(rule.get("id")): rule
                    for rule in run.get("tool", {}).get("driver", {}).get("rules", [])
                    if rule.get("id")
                }
                driver = run.get("tool", {}).get("driver", {})
                ruleset = str(driver.get("name") or "sarif")
                ruleset_version = str(
                    driver.get("semanticVersion") or driver.get("version") or "unknown"
                )
                for idx, res in enumerate(run.get("results", []), start=1):
                    rule_id = str(res.get("ruleId", f"rule-{idx}"))
                    msg = str(res.get("message", {}).get("text", rule_id))
                    props = dict(res.get("properties", {}))
                    locs = res.get("locations", [])
                    phys = locs[0].get("physicalLocation", {}) if locs else {}
                    raw_uri = str(phys.get("artifactLocation", {}).get("uri", "unknown.py"))
                    uri = canonicalize_uri(raw_uri, repo_ids)
                    region = phys.get("region", {})
                    line = int(region.get("startLine", 1))
                    end_line = int(region.get("endLine", line) or line)
                    finding_key = finding_fingerprint(uri, line, end_line)
                    ev = Evidence(
                        source=f"sarif:{sarif_file.name}",
                        location=f"{uri}:{line}",
                        summary=msg,
                    )
                    rule_info = rules_meta.get(rule_id, {})
                    rule_props = rule_info.get("properties", {})
                    cwes = extract_cwes(props, rule_props)
                    vuln_type, vuln_type_raw = _infer_vuln_type(
                        rule_id, msg, props.get("vuln_type"), cwes
                    )
                    sink_id = str(props.get("node_id") or sink_node_id(finding_key, vuln_type))
                    service = str(props.get("service") or default_service)
                    sink_node = SecurityNode(
                        node_id=sink_id,
                        node_type=NodeType.CODE_SINK,
                        layer=ControlLayer.CODE,
                        name=str(props.get("sink_name") or rule_id),
                        attributes={
                            "rule_id": rule_id,
                            "finding_key": finding_key,
                            "file": uri,
                            "line": line,
                            "end_line": end_line,
                            "vuln_type": vuln_type,
                            "vuln_type_raw": vuln_type_raw,
                            "service": service,
                            "message": msg,
                            "cwe": cwes or props.get("cwe") or rule_props.get("cwe", []),
                            "ruleset": ruleset,
                            "ruleset_version": ruleset_version,
                        },
                        project_id=project_id,
                        evidence=(ev,),
                    )
                    vuln_id = f"vuln:{sink_id}"
                    vuln_node = SecurityNode(
                        node_id=vuln_id,
                        node_type=NodeType.VULNERABILITY,
                        layer=ControlLayer.CODE,
                        name=f"{vuln_type} ({rule_id})",
                        attributes={
                            "rule_id": rule_id,
                            "vuln_type": vuln_type,
                            "vuln_type_raw": vuln_type_raw,
                            "file": uri,
                            "line": line,
                            "ruleset": ruleset,
                            "ruleset_version": ruleset_version,
                        },
                        project_id=project_id,
                        evidence=(ev,),
                    )
                    nodes.extend([sink_node, vuln_node])
                    edges.append(
                        SecurityEdge(
                            source_id=sink_id,
                            target_id=vuln_id,
                            relation=RelationType.HAS_VULNERABILITY,
                            evidence=(ev,),
                            origin=EdgeOrigin.DETERMINISTIC,
                            confidence=1.0,
                            project_id=project_id,
                        )
                    )
                    sinks.append((sink_node, uri, line))
                    sarif_keys.add((uri, line))

        # TypeScript/Express targets: extract HTTP routes and bind the sinks of their handlers
        ts_nodes, ts_edges = self._collect_express_endpoints(
            config,
            sinks,
            default_service,
            project_id,
        )
        nodes.extend(ts_nodes)
        edges.extend(ts_edges)

        # Parse all Python files: AST sinks (deduped vs SARIF), function index, imports, router auth
        py_files = self._discover_python_files(config)
        parsed_files: list[tuple[str, ast.Module, dict[str, str], _FileImports]] = []
        funcs_by_name: dict[str, list[_FunctionRecord]] = {}
        file_imports_map: dict[str, _FileImports] = {}

        for py_file, rel_label in py_files:
            try:
                tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            except SyntaxError as exc:
                # Never drop a file silently: an unparsable file is an analysis blind spot.
                self.unparsed_files.append((rel_label, f"SyntaxError: {exc.msg}"))
                continue
            except (OSError, UnicodeDecodeError) as exc:
                self.unparsed_files.append((rel_label, f"Unreadable: {exc}"))
                continue

            if ast_scan_enabled:
                ast_nodes, ast_edges, ast_sinks = _scan_python_sinks(
                    tree=tree,
                    rel_label=rel_label,
                    default_service=default_service,
                    project_id=project_id,
                    existing_sarif_keys=sarif_keys,
                    existing_sinks=sinks,
                )
                nodes.extend(ast_nodes)
                edges.extend(ast_edges)
                sinks.extend(ast_sinks)

            router_auth = _extract_router_auth_guards(tree)
            file_imports = _extract_file_imports(tree)
            file_imports_map[rel_label] = file_imports
            parsed_files.append((rel_label, tree, router_auth, file_imports))

            for rec in _collect_function_records(tree, rel_label):
                funcs_by_name.setdefault(rec.name, []).append(rec)

        records_by_qual_id: dict[str, _FunctionRecord] = {
            rec.qual_id: rec for recs in funcs_by_name.values() for rec in recs
        }

        # Bind routes to auth middleware and direct/cross-file sinks
        for rel_label, tree, router_auth, _ in parsed_files:
            for stmt in ast.walk(tree):
                if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                route_info: tuple[str, str] | None = None
                matched_dec: ast.AST | None = None
                for dec in stmt.decorator_list:
                    route_info = _extract_route_from_decorator(dec)
                    if route_info is not None:
                        matched_dec = dec
                        break
                if route_info is None:
                    continue

                method, route_path = route_info
                ep_id = f"ep:{method.lower()}:{route_path}"
                start_line = stmt.lineno
                end_line = getattr(stmt, "end_lineno", start_line) or start_line
                ep_qual_id = f"{rel_label}:{start_line}:{stmt.name}"
                ep_rec = records_by_qual_id.get(ep_qual_id)
                ep_class = ep_rec.class_name if ep_rec is not None else None
                ep_callees = ep_rec.callees if ep_rec is not None else _extract_callees(stmt)

                direct_sinks = [
                    sink
                    for sink, sink_uri, sink_line in sinks
                    if _path_matches(rel_label, sink_uri) and start_line <= sink_line <= end_line
                ]
                direct_sink_ids = {s.node_id for s in direct_sinks}

                transitive_matches = self._trace_transitive_sinks(
                    start_qual_id=ep_qual_id,
                    start_file=rel_label,
                    start_name=stmt.name,
                    start_class=ep_class,
                    direct_callees=ep_callees,
                    funcs_by_name=funcs_by_name,
                    file_imports_map=file_imports_map,
                    sinks=sinks,
                    exclude_sink_ids=direct_sink_ids,
                )

                inferred_service = default_service
                for sink in direct_sinks:
                    if sink.attributes.get("service"):
                        inferred_service = str(sink.attributes["service"])
                        break
                if not inferred_service:
                    for sink, _, _, _ in transitive_matches:
                        if sink.attributes.get("service"):
                            inferred_service = str(sink.attributes["service"])
                            break

                ep_node = SecurityNode(
                    node_id=ep_id,
                    node_type=NodeType.CODE_ENDPOINT,
                    layer=ControlLayer.CODE,
                    name=f"{method} {route_path}",
                    attributes={
                        "method": method,
                        "path": route_path,
                        "function": stmt.name,
                        "file": rel_label,
                        "line": start_line,
                        "end_line": end_line,
                        "service": inferred_service,
                    },
                    project_id=project_id,
                )
                nodes.append(ep_node)

                auth_name = _has_auth_guard(stmt)
                if auth_name is None and matched_dec is not None:
                    router_var = _decorator_router_var(matched_dec)
                    if router_var is not None:
                        auth_name = router_auth.get(router_var)
                if auth_name is not None:
                    auth_id = f"auth:{auth_name}"
                    auth_node = SecurityNode(
                        node_id=auth_id,
                        node_type=NodeType.AUTH_MIDDLEWARE,
                        layer=ControlLayer.CODE,
                        name=auth_name,
                        attributes={"enforced": True, "file": rel_label, "line": start_line},
                        project_id=project_id,
                    )
                    nodes.append(auth_node)
                    edges.append(
                        SecurityEdge(
                            source_id=ep_id,
                            target_id=auth_id,
                            relation=RelationType.GUARDED_BY_AUTH,
                            evidence=(
                                Evidence(
                                    source="python-ast",
                                    location=f"{rel_label}:{start_line}",
                                    summary=f"Endpoint {route_path} guarded by {auth_name}",
                                ),
                            ),
                            origin=EdgeOrigin.DETERMINISTIC,
                            confidence=1.0,
                            project_id=project_id,
                        )
                    )

                for sink in direct_sinks:
                    edges.append(
                        SecurityEdge(
                            source_id=ep_id,
                            target_id=sink.node_id,
                            relation=RelationType.CALLS,
                            evidence=(
                                Evidence(
                                    source="python-ast",
                                    location=f"{rel_label}:{start_line}-{end_line}",
                                    summary=f"Route {route_path} encloses sink {sink.node_id}",
                                ),
                            ),
                            origin=EdgeOrigin.DETERMINISTIC,
                            confidence=1.0,
                            project_id=project_id,
                        )
                    )

                for sink, sink_file, sink_line, call_chain in transitive_matches:
                    edges.append(
                        SecurityEdge(
                            source_id=ep_id,
                            target_id=sink.node_id,
                            relation=RelationType.CALLS,
                            evidence=(
                                Evidence(
                                    source="python-ast-callgraph",
                                    location=f"{rel_label}:{start_line}->{sink_file}:{sink_line}",
                                    summary=(
                                        f"Route {route_path} reaches sink {sink.node_id} "
                                        f"via {' -> '.join(call_chain)}"
                                    ),
                                ),
                            ),
                            origin=EdgeOrigin.DETERMINISTIC,
                            confidence=1.0,
                            project_id=project_id,
                        )
                    )

        return nodes, edges

    def _trace_transitive_sinks(
        self,
        start_qual_id: str,
        start_file: str,
        start_name: str,
        start_class: str | None,
        direct_callees: tuple[str, ...],
        funcs_by_name: dict[str, list[_FunctionRecord]],
        file_imports_map: dict[str, _FileImports],
        sinks: list[tuple[SecurityNode, str, int]],
        exclude_sink_ids: set[str],
        max_depth: int = 6,
    ) -> list[tuple[SecurityNode, str, int, tuple[str, ...]]]:
        """BFS across resolved Python function calls (depth<=6) to locate downstream sinks."""
        visited: set[str] = {start_qual_id}
        queue: deque[tuple[_FunctionRecord | None, str, tuple[str, ...], int, tuple[str, ...]]] = deque()
        for callee in direct_callees:
            for target in self._resolve_callee_records(
                start_file, start_class, callee, funcs_by_name, file_imports_map
            ):
                if target.qual_id not in visited:
                    visited.add(target.qual_id)
                    queue.append((target, target.file_label, target.callees, 1, (start_name, target.name)))

        results: list[tuple[SecurityNode, str, int, tuple[str, ...]]] = []
        seen_sink_ids: set[str] = set(exclude_sink_ids)

        while queue:
            fn_rec, fn_file, callees, depth, chain = queue.popleft()
            if fn_rec is None:
                continue
            for sink, sink_uri, sink_line in sinks:
                if sink.node_id in seen_sink_ids:
                    continue
                if _path_matches(fn_file, sink_uri) and fn_rec.start_line <= sink_line <= fn_rec.end_line:
                    seen_sink_ids.add(sink.node_id)
                    results.append((sink, fn_file, sink_line, chain))

            if depth >= max_depth:
                continue
            for callee in callees:
                for target in self._resolve_callee_records(
                    fn_file, fn_rec.class_name, callee, funcs_by_name, file_imports_map
                ):
                    if target.qual_id not in visited:
                        visited.add(target.qual_id)
                        queue.append(
                            (target, target.file_label, target.callees, depth + 1, (*chain, target.name))
                        )

        return results

    @staticmethod
    def _matches_module(file_label: str, mod_path: str) -> bool:
        mod_rel = mod_path.replace(".", "/")
        mod_py = f"{mod_rel}.py"
        mod_init = f"{mod_rel}/__init__.py"
        return (
            file_label == mod_py
            or file_label.endswith("/" + mod_py)
            or file_label == mod_init
            or file_label.endswith("/" + mod_init)
        )

    @classmethod
    def _resolve_callee_records(
        cls,
        caller_file: str,
        caller_class: str | None,
        callee_expr: str,
        funcs_by_name: dict[str, list[_FunctionRecord]],
        file_imports_map: dict[str, _FileImports],
    ) -> list[_FunctionRecord]:
        """Resolve Python call expressions strictly by import bindings, same-class self/cls, or same-file scope."""
        imports = file_imports_map.get(caller_file)
        parts = callee_expr.split(".")
        short_name = parts[-1]
        candidates = funcs_by_name.get(short_name, [])

        # Case 1: direct bare function call `fn(...)`
        if len(parts) == 1:
            if imports is not None and short_name in imports.symbol_aliases:
                mod_name, real_name = imports.symbol_aliases[short_name]
                real_candidates = funcs_by_name.get(real_name, [])
                return [c for c in real_candidates if cls._matches_module(c.file_label, mod_name)]
            return [c for c in candidates if c.file_label == caller_file and c.class_name is None]

        # Case 2: 2-part call `obj.fn(...)` (either `self/cls.method` or imported module `mod.fn`)
        if len(parts) == 2:
            prefix = parts[0]
            if prefix in ("self", "cls"):
                if caller_class is None:
                    return []
                return [
                    c
                    for c in candidates
                    if c.file_label == caller_file and c.class_name == caller_class
                ]
            if imports is not None:
                mod_path = imports.module_aliases.get(prefix)
                if mod_path is None and prefix in imports.symbol_aliases:
                    base_mod, sub_sym = imports.symbol_aliases[prefix]
                    mod_path = f"{base_mod}.{sub_sym}"
                if mod_path:
                    return [c for c in candidates if cls._matches_module(c.file_label, mod_path)]
            return []

        # Case 3: 3+ part call `a.b.fn(...)` -> resolve only if module chain matches an import
        if imports is not None:
            mod_prefix = ".".join(parts[:-1])
            root_mod = imports.module_aliases.get(parts[0])
            resolved_mod: str | None = None
            if mod_prefix in imports.module_aliases.values():
                resolved_mod = mod_prefix
            elif root_mod:
                resolved_mod = f"{root_mod}.{'.'.join(parts[1:-1])}" if len(parts) > 2 else root_mod
            if resolved_mod:
                return [c for c in candidates if cls._matches_module(c.file_label, resolved_mod)]
        return []

    @staticmethod
    def _repo_ids(config: DataSourceConfig) -> list[str]:
        """Return the repository identifiers that own the scanned artefacts."""
        repo_ids: list[str] = []
        for raw in config.options.get("repo_paths", []):
            name = Path(str(raw)).name
            if name and name not in repo_ids:
                repo_ids.append(name)
        return repo_ids

    def _discover_sarif_files(self, config: DataSourceConfig) -> list[Path]:
        if not config.location:
            return []
        loc = Path(config.location)
        if loc.is_file():
            return [loc]
        if loc.is_dir():
            return sorted(
                p for p in loc.rglob("*.json") if "sarif" in p.name.lower()
            ) + sorted(loc.rglob("*.sarif"))
        return []

    def _discover_python_files(self, config: DataSourceConfig) -> list[tuple[Path, str]]:
        search_roots: list[Path] = [Path(p) for p in config.options.get("repo_paths", [])]
        if config.location:
            loc = Path(config.location)
            if loc.is_dir():
                search_roots.append(loc)
        seen: set[Path] = set()
        results: list[tuple[Path, str]] = []
        for root in search_roots:
            if not root.exists():
                continue
            if root.is_file() and root.suffix == ".py":
                resolved = root.resolve()
                if resolved not in seen:
                    seen.add(resolved)
                    results.append((resolved, root.name))
            elif root.is_dir():
                for py_file in sorted(root.rglob("*.py")):
                    resolved = py_file.resolve()
                    if resolved not in seen:
                        seen.add(resolved)
                        rel = str(py_file.relative_to(root)).replace("\\", "/")
                        results.append((resolved, canonical_path(root.name, rel)))
        return results


    def _discover_typescript_files(self, config: DataSourceConfig) -> list[tuple[Path, str]]:
        """Discover TypeScript/JavaScript sources of the analysed repositories."""
        search_roots: list[Path] = [Path(p) for p in config.options.get("repo_paths", [])]
        if config.location:
            loc = Path(config.location)
            if loc.is_dir():
                search_roots.append(loc)
        seen: set[Path] = set()
        results: list[tuple[Path, str]] = []
        for root in search_roots:
            if not root.exists():
                continue
            if root.is_file() and root.suffix in (".ts", ".js"):
                resolved = root.resolve()
                if resolved not in seen:
                    seen.add(resolved)
                    results.append((resolved, root.name))
            elif root.is_dir():
                for src_file in sorted(
                    list(root.rglob("*.ts")) + list(root.rglob("*.js")),
                ):
                    resolved = src_file.resolve()
                    if resolved not in seen:
                        seen.add(resolved)
                        rel = str(src_file.relative_to(root)).replace("\\", "/")
                        results.append((resolved, canonical_path(root.name, rel)))
        return results

    def _collect_express_endpoints(
        self,
        config: DataSourceConfig,
        sinks: list[tuple[SecurityNode, str, int]],
        service: str,
        project_id: str,
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        """Extract Express/TypeScript routes and bind the sinks of their handlers."""
        routes: list[ExpressRoute] = []
        handlers: list[HandlerFunction] = []
        for src_file, rel_label in self._discover_typescript_files(config):
            try:
                text = src_file.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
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
        )

__all__ = ["CodeCollector"]
