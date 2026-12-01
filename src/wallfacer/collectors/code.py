"""Code, SARIF, and Python web-route/auth AST collector."""

from __future__ import annotations

import ast
import json
import re
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from wallfacer.collectors import CollectorHealth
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


@dataclass(frozen=True, slots=True)
class _FileImports:
    """Per-file imported symbols and module aliases for call resolution."""

    module_aliases: dict[str, str]
    symbol_aliases: dict[str, tuple[str, str]]


def _infer_vuln_type(rule_id: str, message: str, explicit: str | None = None) -> str:
    if explicit:
        return explicit
    combined = f"{rule_id} {message}".lower()
    if "sql" in combined or "sqli" in combined or "cwe-89" in combined:
        return "SQLi"
    if "ssrf" in combined or "cwe-918" in combined:
        return "SSRF"
    if "command" in combined or "subprocess" in combined or "os.system" in combined or "cwe-78" in combined:
        return "CMD_INJECTION"
    if "traversal" in combined or "path" in combined or "cwe-22" in combined:
        return "PATH_TRAVERSAL"
    return rule_id or "UNKNOWN"


def _normalize_uri(uri: str) -> str:
    cleaned = uri.removeprefix("file://").lstrip("./")
    return cleaned.replace("\\", "/")


def _path_matches(candidate: str, target: str) -> bool:
    c = _normalize_uri(candidate)
    t = _normalize_uri(target)
    return c == t or c.endswith("/" + t) or t.endswith("/" + c)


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


def _detect_call_vuln(
    call: ast.Call,
    has_params: bool,
    dynamic_sql_vars: set[str],
) -> tuple[str, str, str, str] | None:
    """Return ``(vuln_type, rule_id, sink_name, message)`` if ``call`` is a static sink pattern."""
    dotted = _decorator_name(call.func)
    if not dotted:
        return None
    parts = dotted.split(".")
    attr = parts[-1]

    # SQLi: *.execute / *.executemany / *.raw
    if attr in {"execute", "executemany", "raw"} and call.args:
        arg0 = call.args[0]
        if (_is_dynamic_expr(arg0) and _contains_sql_keyword(arg0)) or (
            isinstance(arg0, ast.Name) and arg0.id in dynamic_sql_vars
        ):
            return (
                "SQLi",
                "python.ast.sqli",
                dotted,
                f"Detected dynamic SQL query passed to {dotted}()",
            )

    # CMD_INJECTION: os.system / os.popen / subprocess.*(shell=True)
    if dotted in {"os.system", "os.popen"} and call.args and _is_non_constant(call.args[0]):
        return (
            "CMD_INJECTION",
            "python.ast.cmd-injection",
            dotted,
            f"Detected non-constant command passed to {dotted}()",
        )
    if dotted in _SUBPROCESS_FUNCS and call.args and _is_non_constant(call.args[0]):
        shell_val = _get_kwarg(call, "shell")
        if isinstance(shell_val, ast.Constant) and shell_val.value is True:
            return (
                "CMD_INJECTION",
                "python.ast.cmd-injection",
                dotted,
                f"Detected {dotted}(..., shell=True) with dynamic command",
            )

    # SSRF: requests.* / httpx.* / urllib.request.urlopen
    if (
        len(parts) == 2 and parts[0] in {"requests", "httpx"} and attr in _HTTP_CLIENT_METHODS
    ) or dotted == "urllib.request.urlopen":
        url_arg = _get_kwarg(call, "url")
        if url_arg is None:
            pos = 1 if attr == "request" else 0
            if len(call.args) > pos:
                url_arg = call.args[pos]
        if url_arg is not None and _is_non_constant(url_arg):
            return (
                "SSRF",
                "python.ast.ssrf",
                dotted,
                f"Detected outbound HTTP request via {dotted}() with dynamic URL",
            )

    # PATH_TRAVERSAL: open(...) inside parameterized function
    if has_params and dotted == "open":
        path_arg = _get_kwarg(call, "file")
        if path_arg is None and call.args:
            path_arg = call.args[0]
        if path_arg is not None:
            is_join = (
                isinstance(path_arg, ast.Call)
                and _decorator_name(path_arg.func) == "os.path.join"
                and any(_is_non_constant(a) for a in path_arg.args)
            )
            if _is_dynamic_expr(path_arg) or is_join:
                return (
                    "PATH_TRAVERSAL",
                    "python.ast.path-traversal",
                    dotted,
                    "Detected open() with dynamically constructed file path",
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
    for node in ast.walk(func):
        if not isinstance(node, ast.Call):
            continue
        name = _decorator_name(node.func)
        if name and name not in seen:
            seen.add(name)
            callees.append(name)
    return tuple(callees)


def _scan_python_sinks(
    tree: ast.Module,
    rel_label: str,
    default_service: str,
    project_id: str,
    existing_sarif_keys: set[tuple[str, int]],
    existing_sinks: list[tuple[SecurityNode, str, int]],
) -> tuple[list[SecurityNode], list[SecurityEdge], list[tuple[SecurityNode, str, int]]]:
    """Scan Python AST for high-signal sinks, skipping file+line pairs covered by SARIF."""
    nodes: list[SecurityNode] = []
    edges: list[SecurityEdge] = []
    discovered: list[tuple[SecurityNode, str, int]] = []
    seen_lines: set[tuple[int, str]] = set()

    def _visit_func(func: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        has_params = bool(func.args.args or func.args.posonlyargs or func.args.kwonlyargs)
        dynamic_sql_vars: set[str] = set()
        for node in ast.walk(func):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                if _is_dynamic_expr(node.value) and _contains_sql_keyword(node.value):
                    dynamic_sql_vars.add(node.targets[0].id)
            elif (
                isinstance(node, ast.AnnAssign)
                and isinstance(node.target, ast.Name)
                and node.value is not None
                and _is_dynamic_expr(node.value)
                and _contains_sql_keyword(node.value)
            ):
                dynamic_sql_vars.add(node.target.id)

        for node in ast.walk(func):
            if not isinstance(node, ast.Call):
                continue
            finding = _detect_call_vuln(node, has_params=has_params, dynamic_sql_vars=dynamic_sql_vars)
            if finding is None:
                continue
            vuln_type, rule_id, sink_name, msg = finding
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

            sink_id = f"sink:ast:{vuln_type.lower()}:{rel_label}:{lineno}"
            sink_node = SecurityNode(
                node_id=sink_id,
                node_type=NodeType.CODE_SINK,
                layer=ControlLayer.CODE,
                name=sink_name,
                attributes={
                    "rule_id": rule_id,
                    "file": rel_label,
                    "line": lineno,
                    "vuln_type": vuln_type,
                    "service": default_service,
                    "message": msg,
                    "detector": "python-ast-sast",
                },
                project_id=project_id,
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
                    "file": rel_label,
                    "line": lineno,
                    "detector": "python-ast-sast",
                },
                project_id=project_id,
            )
            ev = Evidence(
                source="python-ast-sast",
                location=f"{rel_label}:{lineno}",
                summary=msg,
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

    for stmt in ast.walk(tree):
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _visit_func(stmt)

    return nodes, edges, discovered


class CodeCollector:
    """Read-only collector parsing SARIF findings, Python AST sinks, auth guards, and call graphs."""

    layer: ControlLayer = ControlLayer.CODE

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
                for idx, res in enumerate(run.get("results", []), start=1):
                    rule_id = str(res.get("ruleId", f"rule-{idx}"))
                    msg = str(res.get("message", {}).get("text", rule_id))
                    props = dict(res.get("properties", {}))
                    locs = res.get("locations", [])
                    phys = locs[0].get("physicalLocation", {}) if locs else {}
                    uri = _normalize_uri(str(phys.get("artifactLocation", {}).get("uri", "unknown.py")))
                    region = phys.get("region", {})
                    line = int(region.get("startLine", 1))
                    sink_id = str(props.get("node_id") or f"sink:{rule_id}:{uri}:{line}")
                    vuln_type = _infer_vuln_type(rule_id, msg, props.get("vuln_type"))
                    service = str(props.get("service") or default_service)
                    rule_info = rules_meta.get(rule_id, {})
                    sink_node = SecurityNode(
                        node_id=sink_id,
                        node_type=NodeType.CODE_SINK,
                        layer=ControlLayer.CODE,
                        name=str(props.get("sink_name") or rule_id),
                        attributes={
                            "rule_id": rule_id,
                            "file": uri,
                            "line": line,
                            "vuln_type": vuln_type,
                            "service": service,
                            "message": msg,
                            "cwe": props.get("cwe") or rule_info.get("properties", {}).get("cwe", []),
                        },
                        project_id=project_id,
                    )
                    vuln_id = f"vuln:{sink_id}"
                    vuln_node = SecurityNode(
                        node_id=vuln_id,
                        node_type=NodeType.VULNERABILITY,
                        layer=ControlLayer.CODE,
                        name=f"{vuln_type} ({rule_id})",
                        attributes={"rule_id": rule_id, "vuln_type": vuln_type, "file": uri, "line": line},
                        project_id=project_id,
                    )
                    ev = Evidence(
                        source=f"sarif:{sarif_file.name}",
                        location=f"{uri}:{line}",
                        summary=msg,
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

        # Parse all Python files: AST sinks (deduped vs SARIF), function index, imports, router auth
        py_files = self._discover_python_files(config)
        parsed_files: list[tuple[str, ast.Module, dict[str, str], _FileImports]] = []
        funcs_by_name: dict[str, list[_FunctionRecord]] = {}
        file_imports_map: dict[str, _FileImports] = {}

        for py_file, rel_label in py_files:
            try:
                tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            except SyntaxError:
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

            for stmt in ast.walk(tree):
                if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                end_line = getattr(stmt, "end_lineno", stmt.lineno) or stmt.lineno
                rec = _FunctionRecord(
                    qual_id=f"{rel_label}:{stmt.lineno}:{stmt.name}",
                    file_label=rel_label,
                    name=stmt.name,
                    start_line=stmt.lineno,
                    end_line=end_line,
                    callees=_extract_callees(stmt),
                    stmt=stmt,
                )
                funcs_by_name.setdefault(stmt.name, []).append(rec)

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
                    direct_callees=_extract_callees(stmt),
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
            for target in self._resolve_callee_records(start_file, callee, funcs_by_name, file_imports_map):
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
                for target in self._resolve_callee_records(fn_file, callee, funcs_by_name, file_imports_map):
                    if target.qual_id not in visited:
                        visited.add(target.qual_id)
                        queue.append(
                            (target, target.file_label, target.callees, depth + 1, (*chain, target.name))
                        )

        return results

    @staticmethod
    def _resolve_callee_records(
        caller_file: str,
        callee_expr: str,
        funcs_by_name: dict[str, list[_FunctionRecord]],
        file_imports_map: dict[str, _FileImports],
    ) -> list[_FunctionRecord]:
        imports = file_imports_map.get(caller_file)
        parts = callee_expr.split(".")
        short_name = parts[-1]
        candidates = funcs_by_name.get(short_name, [])

        # Handle `from mod import real_fn as alias`
        if imports is not None and len(parts) == 1 and short_name in imports.symbol_aliases:
            mod_name, real_name = imports.symbol_aliases[short_name]
            mod_suffix = mod_name.replace(".", "/") + ".py"
            real_candidates = funcs_by_name.get(real_name, [])
            narrowed = [c for c in real_candidates if c.file_label.endswith(mod_suffix) or c.file_label == mod_suffix]
            if narrowed:
                return narrowed
            if real_candidates:
                candidates = real_candidates

        # Handle `mod_alias.fn(...)` where `import pkg.mod as mod_alias` or `from pkg import mod as mod_alias`
        if imports is not None and len(parts) == 2:
            prefix = parts[0]
            mod_path = imports.module_aliases.get(prefix)
            if mod_path is None and prefix in imports.symbol_aliases:
                base_mod, sub_sym = imports.symbol_aliases[prefix]
                mod_path = f"{base_mod}.{sub_sym}"
            if mod_path:
                mod_suffix = mod_path.replace(".", "/") + ".py"
                narrowed = [c for c in candidates if c.file_label.endswith(mod_suffix) or c.file_label == mod_suffix]
                if narrowed:
                    return narrowed

        same_file = [c for c in candidates if c.file_label == caller_file]
        return same_file if same_file else candidates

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
                        results.append((resolved, f"{root.name}/{rel}"))
        return results


__all__ = ["CodeCollector"]
