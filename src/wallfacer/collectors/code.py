"""Code, SARIF, and Python web-route/auth AST collector."""

from __future__ import annotations

import ast
import json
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
_AUTH_HINT_TOKENS = ("auth", "login_required", "jwt", "permission", "rbac", "current_user", "verify_token")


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


def _has_auth_guard(func: ast.FunctionDef | ast.AsyncFunctionDef) -> str | None:
    for dec in func.decorator_list:
        name = _decorator_name(dec).lower()
        if any(tok in name for tok in _AUTH_HINT_TOKENS):
            return _decorator_name(dec)
    for default in list(func.args.defaults) + [d for d in func.args.kw_defaults if d is not None]:
        name = _decorator_name(default).lower()
        if "depends" in name and isinstance(default, ast.Call) and default.args:
            dep_name = _decorator_name(default.args[0]).lower()
            if any(tok in dep_name for tok in _AUTH_HINT_TOKENS):
                return _decorator_name(default.args[0])
        elif any(tok in name for tok in _AUTH_HINT_TOKENS):
            return _decorator_name(default)
    return None


class CodeCollector:
    """Read-only collector parsing Semgrep SARIF findings and Python web routes/auth via AST."""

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

        sarif_files = self._discover_sarif_files(config)
        sinks: list[tuple[SecurityNode, str, int]] = []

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

        # Parse Python files for routes and auth middleware, then bind enclosing endpoints to sinks
        py_files = self._discover_python_files(config)
        for py_file, rel_label in py_files:
            try:
                tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            except SyntaxError:
                continue
            for stmt in ast.walk(tree):
                if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                route_info = None
                for dec in stmt.decorator_list:
                    route_info = _extract_route_from_decorator(dec)
                    if route_info is not None:
                        break
                if route_info is None:
                    continue

                method, route_path = route_info
                ep_id = f"ep:{method.lower()}:{route_path}"
                start_line = stmt.lineno
                end_line = getattr(stmt, "end_lineno", start_line) or start_line
                matched_sinks = [
                    sink
                    for sink, sink_uri, sink_line in sinks
                    if _path_matches(rel_label, sink_uri) and start_line <= sink_line <= end_line
                ]
                inferred_service = default_service
                for sink in matched_sinks:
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

                for sink in matched_sinks:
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

        return nodes, edges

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
