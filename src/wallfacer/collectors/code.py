"""Code, SARIF, and Python web-route/auth AST collector."""

from __future__ import annotations

import ast
import json
import re
import warnings
from collections import deque
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from wallfacer.collectors import CollectorHealth
from wallfacer.collectors.code_extractors import (
    LanguageEndpointExtractor,
    default_language_extractors,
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
    classify_vuln_type,
    extract_cwes,
)

_ROUTE_METHODS = frozenset({"get", "post", "put", "delete", "patch", "route", "options", "head"})
_AUTH_HINT_RE = re.compile(
    r"(?:^|[^a-z0-9])(?:auth(?!or\b|ored\b|oring\b|orship\b)|oauth|login_required|jwt|permission|rbac|current_user|verify_token)",
    re.IGNORECASE,
)
_OPTIONAL_AUTH_RE = re.compile(
    r"(?:^|[^a-z0-9])(?:optional|anonymous|anon|public|no_auth|unauth|allow_any|skip_auth|bypass_auth)",
    re.IGNORECASE,
)


def _is_python_auth_hint(raw_name: str) -> bool:
    """Return True when ``raw_name`` looks like a mandatory auth guard (not optional/author)."""
    cleaned = raw_name.strip()
    if not cleaned:
        return False
    # Split camelCase so `OptionalCurrentUser` -> `Optional Current User`
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", cleaned)
    if _OPTIONAL_AUTH_RE.search(spaced):
        return False
    return bool(_AUTH_HINT_RE.search(spaced))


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


_SARIF_WEBROOT_PREFIXES = ("htdocs/", "www/", "public/", "webroot/")
_SARIF_NOISE_SEGMENTS = ("/template/", "/templates/", "/modulebuilder/template/", "/fixtures/", "/examples/")


def _is_sarif_template_noise(uri: str) -> bool:
    norm = "/" + uri.strip().replace("\\", "/").lstrip("/").lower()
    return any(seg in norm for seg in _SARIF_NOISE_SEGMENTS)


def _derive_sarif_route_hint(uri: str) -> str:
    """Derive a best-effort web route hint from a relative SARIF URI without language parsing."""
    norm = uri.strip().replace("\\", "/")
    if not norm or _is_sarif_template_noise(norm):
        return ""
    lower = norm.lower()
    # Skip obvious library/class-only files that are not direct HTTP routes.
    if ".class." in lower or ".lib." in lower or ".inc." in lower:
        return ""
    for prefix in _SARIF_WEBROOT_PREFIXES:
        idx = lower.find(prefix)
        if idx >= 0:
            rel = norm[idx + len(prefix) :].lstrip("/")
            if rel:
                return "/" + rel
    return ""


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


_MOCK_PATCH_NAMES = frozenset({"patch", "mock.patch", "unittest.mock.patch"})


def _extract_routes_from_decorator(dec: ast.AST) -> list[tuple[str, str]]:
    if not isinstance(dec, ast.Call):
        return []
    full_name = _decorator_name(dec.func)
    if full_name.lower() in _MOCK_PATCH_NAMES or full_name.lower().endswith(".mock.patch"):
        return []
    attr = full_name.split(".")[-1].lower()
    if attr not in _ROUTE_METHODS:
        return []
    methods: list[str] = ["ANY" if attr == "route" else attr.upper()]
    route_path = ""
    if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
        route_path = dec.args[0].value
    for kw in dec.keywords:
        if kw.arg in ("path", "rule") and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
            route_path = kw.value.value
        if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)):
            parsed_methods = [
                elt.value.upper()
                for elt in kw.value.elts
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str) and elt.value.strip()
            ]
            if parsed_methods:
                methods = parsed_methods
    if not route_path or (attr == "patch" and not route_path.startswith("/")):
        return []
    return [(m, route_path) for m in dict.fromkeys(methods)]


def _extract_route_from_decorator(dec: ast.AST) -> tuple[str, str] | None:
    routes = _extract_routes_from_decorator(dec)
    return routes[0] if routes else None


def _extract_auth_from_expr(expr: ast.AST) -> str | None:
    name = _decorator_name(expr)
    if "depends" in name.lower() and isinstance(expr, ast.Call) and expr.args:
        dep_name = _decorator_name(expr.args[0])
        if _is_python_auth_hint(dep_name):
            return dep_name
    elif _is_python_auth_hint(name):
        return name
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
        name = _decorator_name(dec)
        if _is_python_auth_hint(name):
            return name
        if isinstance(dec, ast.Call):
            for kw in dec.keywords:
                if kw.arg != "dependencies":
                    continue
                elts = kw.value.elts if isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)) else [kw.value]
                for elt in elts:
                    guard = _extract_auth_from_expr(elt)
                    if guard is not None:
                        return guard
    for default in list(func.args.defaults) + [d for d in func.args.kw_defaults if d is not None]:
        guard = _extract_auth_from_expr(default)
        if guard is not None:
            return guard
    for arg in list(func.args.posonlyargs) + list(func.args.args) + list(func.args.kwonlyargs):
        ann = arg.annotation
        if isinstance(ann, ast.Subscript) and _decorator_name(ann.value).split(".")[-1] == "Annotated":
            slice_node = ann.slice
            meta_nodes = (
                slice_node.elts[1:] if isinstance(slice_node, ast.Tuple) else [slice_node]
            )
            for meta in meta_nodes:
                guard = _extract_auth_from_expr(meta)
                if guard is not None:
                    return guard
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


def _extract_file_imports(tree: ast.Module, rel_label: str = "") -> _FileImports:
    module_aliases: dict[str, str] = {}
    symbol_aliases: dict[str, tuple[str, str]] = {}
    pkg_parts = rel_label.replace("\\", "/").split("/")[:-1] if rel_label else []
    for stmt in ast.walk(tree):
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                key = alias.asname or alias.name.split(".")[0]
                module_aliases[key] = alias.name
        elif isinstance(stmt, ast.ImportFrom):
            mod_name = stmt.module or ""
            if stmt.level > 0 and pkg_parts:
                # Strip repo_id prefix (first segment) for package resolution if present
                rel_pkg = pkg_parts[1:] if len(pkg_parts) > 1 else pkg_parts
                trim = max(0, len(rel_pkg) - (stmt.level - 1))
                base_parts = rel_pkg[:trim]
                if mod_name:
                    mod_name = ".".join([*base_parts, mod_name]) if base_parts else mod_name
                elif base_parts:
                    mod_name = ".".join(base_parts)
            for alias in stmt.names:
                key = alias.asname or alias.name
                if mod_name:
                    symbol_aliases[key] = (mod_name, alias.name)
                elif stmt.level > 0:
                    module_aliases[key] = alias.name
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


_EXCLUDED_SOURCE_DIRS = frozenset(
    {"node_modules", ".git", "dist", "build", ".venv", "venv", "__pycache__"}
)


def _is_excluded_rel_path(rel_parts: tuple[str, ...]) -> bool:
    return any(part in _EXCLUDED_SOURCE_DIRS for part in rel_parts[:-1])


class CodeCollector:
    """Read-only collector parsing SARIF findings alongside Python/Express routes, auth guards, and call graphs."""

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

    def parse_sarif_data(
        self,
        data: dict[str, Any],
        *,
        source_name: str = "semgrep.sarif.json",
        project_id: str = "default",
        default_service: str = "",
        repo_ids: Sequence[str] = (),
        repo_roots: Sequence[Path] = (),
    ) -> tuple[list[SecurityNode], list[SecurityEdge], list[tuple[SecurityNode, str, int]]]:
        """Normalize an in-memory SARIF 2.1.0 payload into graph nodes, edges, and sinks."""
        nodes: list[SecurityNode] = []
        edges: list[SecurityEdge] = []
        sinks: list[tuple[SecurityNode, str, int]] = []
        clustered_sinks: dict[tuple[str, str], tuple[SecurityNode, SecurityNode, list[int]]] = {}
        for run in data.get("runs") or []:
            if not isinstance(run, dict):
                continue
            rules_meta: dict[str, dict[str, Any]] = {
                str(rule.get("id")): rule
                for rule in run.get("tool", {}).get("driver", {}).get("rules", [])
                if isinstance(rule, dict) and rule.get("id")
            }
            driver = run.get("tool", {}).get("driver", {})
            ruleset = str(driver.get("name") or "sarif")
            ruleset_version = str(
                driver.get("semanticVersion") or driver.get("version") or "unknown"
            )
            for idx, res in enumerate(run.get("results") or [], start=1):
                if not isinstance(res, dict):
                    continue
                rule_id = str(res.get("ruleId") or f"rule-{idx}")
                msg_obj = res.get("message") or {}
                msg = str((msg_obj.get("text") if isinstance(msg_obj, dict) else None) or rule_id)
                props = dict(res.get("properties") or {})
                locs = res.get("locations") or []
                first_loc = locs[0] if locs and isinstance(locs[0], dict) else {}
                phys = first_loc.get("physicalLocation") or {}
                art_loc = phys.get("artifactLocation") or {}
                raw_uri = str(
                    (art_loc.get("uri") if isinstance(art_loc, dict) else None) or "unknown.py"
                )
                uri = canonicalize_uri(raw_uri, repo_ids, repo_roots=repo_roots)
                region = phys.get("region") or {}
                line = int((region.get("startLine") if isinstance(region, dict) else None) or 1)
                end_line = int((region.get("endLine") if isinstance(region, dict) else None) or line)
                cluster_key = (uri, rule_id)
                if cluster_key in clustered_sinks and not props.get("node_id"):
                    existing_sink, existing_vuln, lines = clustered_sinks[cluster_key]
                    if line not in lines:
                        lines.append(line)
                    existing_sink.attributes["occurrence_count"] = len(lines)
                    existing_sink.attributes["lines"] = sorted(lines)
                    existing_vuln.attributes["occurrence_count"] = len(lines)
                    existing_vuln.attributes["lines"] = sorted(lines)
                    # Preserve every occurrence's (uri, line) so distinct enclosing handlers
                    # still receive CALLS edges onto the clustered sink node.
                    sinks.append((existing_sink, uri, line))
                    continue
                finding_key = finding_fingerprint(uri, line, end_line)
                ev = Evidence(
                    source=f"sarif:{source_name}",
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
                route_hint = _derive_sarif_route_hint(uri)
                is_noise = _is_sarif_template_noise(uri)
                sink_attrs: dict[str, Any] = {
                    "rule_id": rule_id,
                    "finding_key": finding_key,
                    "file": uri,
                    "line": line,
                    "end_line": end_line,
                    "lines": [line],
                    "occurrence_count": 1,
                    "vuln_type": vuln_type,
                    "vuln_type_raw": vuln_type_raw,
                    "service": service,
                    "message": msg,
                    "cwe": cwes or props.get("cwe") or rule_props.get("cwe", []),
                    "ruleset": ruleset,
                    "ruleset_version": ruleset_version,
                }
                if route_hint:
                    sink_attrs["route_hint"] = route_hint
                if is_noise:
                    sink_attrs["is_template_noise"] = True
                sink_node = SecurityNode(
                    node_id=sink_id,
                    node_type=NodeType.CODE_SINK,
                    layer=ControlLayer.CODE,
                    name=str(props.get("sink_name") or rule_id),
                    attributes=sink_attrs,
                    project_id=project_id,
                    evidence=(ev,),
                )
                vuln_id = f"vuln:{sink_id}"
                vuln_attrs: dict[str, Any] = {
                    "rule_id": rule_id,
                    "vuln_type": vuln_type,
                    "vuln_type_raw": vuln_type_raw,
                    "file": uri,
                    "line": line,
                    "lines": [line],
                    "occurrence_count": 1,
                    "ruleset": ruleset,
                    "ruleset_version": ruleset_version,
                }
                if route_hint:
                    vuln_attrs["route_hint"] = route_hint
                if is_noise:
                    vuln_attrs["is_template_noise"] = True
                vuln_node = SecurityNode(
                    node_id=vuln_id,
                    node_type=NodeType.VULNERABILITY,
                    layer=ControlLayer.CODE,
                    name=f"{vuln_type} ({rule_id})",
                    attributes=vuln_attrs,
                    project_id=project_id,
                    evidence=(ev,),
                )
                clustered_sinks[cluster_key] = (sink_node, vuln_node, [line])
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
        return nodes, edges, sinks

    def collect(
        self,
        config: DataSourceConfig,
        project_id: str = "default",
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        """Extract ``CODE_ENDPOINT``, ``AUTH_MIDDLEWARE``, ``CODE_SINK``, and ``VULNERABILITY`` nodes."""
        nodes: list[SecurityNode] = []
        edges: list[SecurityEdge] = []
        default_service = str(config.options.get("service") or "")

        sarif_files = self._discover_sarif_files(config)
        repo_roots = self._repo_roots(config)
        repo_ids = self._repo_ids(config)
        self.unparsed_files = []
        sinks: list[tuple[SecurityNode, str, int]] = []

        for sarif_file in sarif_files:
            data = json.loads(sarif_file.read_text(encoding="utf-8"))
            sarif_nodes, sarif_edges, sarif_sinks = self.parse_sarif_data(
                data,
                source_name=sarif_file.name,
                project_id=project_id,
                default_service=default_service,
                repo_ids=repo_ids,
                repo_roots=repo_roots,
            )
            nodes.extend(sarif_nodes)
            edges.extend(sarif_edges)
            sinks.extend(sarif_sinks)

        # Non-Python targets (TypeScript/Express, Go, Java/Spring): extract HTTP routes and bind sinks
        lang_nodes, lang_edges = self._collect_language_endpoints(
            config,
            sinks,
            default_service,
            project_id,
        )
        nodes.extend(lang_nodes)
        edges.extend(lang_edges)

        # Parse all Python files: routes, function index, imports, and router auth guards
        py_files = self._discover_python_files(config)
        parsed_files: list[tuple[str, ast.Module, dict[str, str], _FileImports]] = []
        funcs_by_name: dict[str, list[_FunctionRecord]] = {}
        file_imports_map: dict[str, _FileImports] = {}

        for py_file, rel_label in py_files:
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", SyntaxWarning)
                    tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            except SyntaxError as exc:
                # Never drop a file silently: an unparsable file is an analysis blind spot.
                self.unparsed_files.append((rel_label, f"SyntaxError: {exc.msg}"))
                continue
            except (OSError, UnicodeDecodeError) as exc:
                self.unparsed_files.append((rel_label, f"Unreadable: {exc}"))
                continue

            router_auth = _extract_router_auth_guards(tree)
            file_imports = _extract_file_imports(tree, rel_label=rel_label)
            file_imports_map[rel_label] = file_imports
            parsed_files.append((rel_label, tree, router_auth, file_imports))

            for rec in _collect_function_records(tree, rel_label):
                funcs_by_name.setdefault(rec.name, []).append(rec)

        records_by_qual_id: dict[str, _FunctionRecord] = {
            rec.qual_id: rec for recs in funcs_by_name.values() for rec in recs
        }

        # Bind routes to auth middleware and direct/cross-file sinks
        seen_ep_ids: set[str] = set()
        for rel_label, tree, router_auth, _ in parsed_files:
            for stmt in ast.walk(tree):
                if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                matched_routes: list[tuple[str, str, ast.AST]] = []
                for dec in stmt.decorator_list:
                    for method, route_path in _extract_routes_from_decorator(dec):
                        matched_routes.append((method, route_path, dec))
                if not matched_routes:
                    continue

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

                func_auth = _has_auth_guard(stmt)
                for method, route_path, matched_dec in matched_routes:
                    base_ep_id = f"ep:{method.lower()}:{route_path}"
                    ep_id = (
                        f"{base_ep_id}@{rel_label}:{start_line}"
                        if base_ep_id in seen_ep_ids
                        else base_ep_id
                    )
                    if ep_id in seen_ep_ids:
                        continue
                    seen_ep_ids.add(ep_id)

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

                    auth_name = func_auth
                    if auth_name is None:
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
    def _repo_roots(config: DataSourceConfig) -> list[Path]:
        """Return configured local repository root paths for URI canonicalisation."""
        roots = [
            Path(str(raw))
            for raw in config.options.get("repo_paths", [])
            if str(raw).strip()
        ]
        if not roots and config.location:
            loc = Path(config.location)
            if loc.is_dir():
                roots.append(loc)
        return roots

    @classmethod
    def _repo_ids(cls, config: DataSourceConfig) -> list[str]:
        """Return the repository identifiers that own the scanned artefacts."""
        repo_ids: list[str] = []
        for root in cls._repo_roots(config):
            name = root.name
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
                    rel_parts = py_file.relative_to(root).parts
                    if _is_excluded_rel_path(rel_parts):
                        continue
                    resolved = py_file.resolve()
                    if resolved not in seen:
                        seen.add(resolved)
                        rel = "/".join(rel_parts)
                        results.append((resolved, canonical_path(root.name, rel)))
        return results


    def _discover_source_files(
        self,
        config: DataSourceConfig,
        suffixes: tuple[str, ...],
    ) -> list[tuple[Path, str]]:
        """Discover source files matching ``suffixes`` across configured repositories."""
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
            if root.is_file() and root.suffix in suffixes:
                resolved = root.resolve()
                if resolved not in seen:
                    seen.add(resolved)
                    results.append((resolved, root.name))
            elif root.is_dir():
                matched: list[Path] = []
                for suffix in suffixes:
                    matched.extend(root.rglob(f"*{suffix}"))
                for src_file in sorted(matched):
                    rel_parts = src_file.relative_to(root).parts
                    if _is_excluded_rel_path(rel_parts):
                        continue
                    resolved = src_file.resolve()
                    if resolved not in seen:
                        seen.add(resolved)
                        rel = "/".join(rel_parts)
                        results.append((resolved, canonical_path(root.name, rel)))
        return results

    def _collect_language_endpoints(
        self,
        config: DataSourceConfig,
        sinks: list[tuple[SecurityNode, str, int]],
        service: str,
        project_id: str,
        extractors: Sequence[LanguageEndpointExtractor] | None = None,
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        """Dispatch non-Python endpoint extraction across registered language extractors."""
        all_nodes: list[SecurityNode] = []
        all_edges: list[SecurityEdge] = []
        for extractor in extractors or default_language_extractors():
            files = self._discover_source_files(config, extractor.file_suffixes)
            if not files:
                continue
            source_texts: dict[str, str] = {}
            for src_file, rel_label in files:
                try:
                    source_texts[rel_label] = src_file.read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError):
                    continue
            if not source_texts:
                continue
            lang_nodes, lang_edges = extractor.extract(
                source_texts,
                sinks,
                service=service,
                project_id=project_id,
            )
            all_nodes.extend(lang_nodes)
            all_edges.extend(lang_edges)
        return all_nodes, all_edges

__all__ = ["CodeCollector"]
