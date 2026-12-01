"""Controlled Wallbreaker agent tools with workspace confinement, redaction, and evidence gates."""

from __future__ import annotations

import ast
import os
import re
from pathlib import Path
from typing import Any

from wallfacer.agentcore import (
    AgentGuardrailError,
    AgentTool,
    Redactor,
    RegexRedactor,
    enforce_verdict_evidence,
)
from wallfacer.graph import GraphStore
from wallfacer.models import (
    ControlGate,
    ControlLayer,
    EdgeOrigin,
    Evidence,
    GateVerdict,
    KillChainStage,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
    VerificationLevel,
)
from wallfacer.sandbox import VerificationSandbox

_SKIP_DIRS = frozenset(
    {".git", "__pycache__", ".venv", "venv", "node_modules", ".mypy_cache", ".ruff_cache"}
)


def _is_secret_env_file(path: Path) -> bool:
    name = path.name
    return name == ".env" or (name.startswith(".env.") and not name.endswith(".example"))


def _resolve_confined_path(root: Path, raw_path: str | None) -> Path:
    resolved_root = root.resolve()
    if raw_path is None or not str(raw_path).strip():
        return resolved_root
    rel = Path(str(raw_path))
    candidate = rel.resolve() if rel.is_absolute() else (resolved_root / rel).resolve()
    if not candidate.is_relative_to(resolved_root):
        raise AgentGuardrailError(
            f"Path escape blocked: {raw_path!r} is outside workspace root {resolved_root}."
        )
    if _is_secret_env_file(candidate):
        raise AgentGuardrailError(f"Secret env file access blocked: {raw_path!r}.")
    return candidate


def _normalize_extensions(raw_exts: Any) -> set[str] | None:
    if not raw_exts:
        return None
    normalized: set[str] = set()
    for ext in raw_exts:
        text = str(ext).strip().lower()
        if not text:
            continue
        normalized.add(text if text.startswith(".") else f".{text}")
    return normalized or None


def _iter_confined_files(
    root: Path,
    subdir: str | None = None,
    extensions: set[str] | None = None,
) -> list[tuple[Path, str]]:
    resolved_root = root.resolve()
    base = _resolve_confined_path(resolved_root, subdir)
    if not base.exists():
        raise AgentGuardrailError(f"Workspace path not found: {subdir!r}.")
    if base.is_file():
        if extensions and base.suffix.lower() not in extensions:
            return []
        return [(base, str(base.relative_to(resolved_root)).replace("\\", "/"))]

    collected: list[tuple[Path, str]] = []
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        cur = Path(dirpath)
        for fname in sorted(filenames):
            fpath = cur / fname
            if _is_secret_env_file(fpath):
                continue
            resolved = fpath.resolve()
            if not resolved.is_relative_to(resolved_root):
                continue
            if extensions and resolved.suffix.lower() not in extensions:
                continue
            collected.append((resolved, str(resolved.relative_to(resolved_root)).replace("\\", "/")))
    return collected


def _call_dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _call_dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    if isinstance(node, ast.Call):
        return _call_dotted_name(node.func)
    return ""


class QueryGraphTool:
    """List security graph nodes filtered by optional node_type, layer, or service."""

    name = "query_graph"
    description = "Query nodes in the project security graph by optional node_type, layer, or service."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "node_type": {"type": "string"},
            "layer": {"type": "string"},
            "service": {"type": "string"},
        },
    }

    def __init__(self, store: GraphStore, project_id: str, redactor: Redactor) -> None:
        self._store = store
        self._project_id = project_id
        self._redactor = redactor

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        node_type = args.get("node_type")
        layer = args.get("layer")
        service = args.get("service")
        matched: list[dict[str, Any]] = []
        for node in self._store.list_nodes(project_id=self._project_id):
            if node_type and node.node_type.value != node_type:
                continue
            if layer and node.layer.value != layer:
                continue
            if service and str(node.attributes.get("service", "")) != service:
                continue
            matched.append(
                {
                    "node_id": node.node_id,
                    "node_type": node.node_type.value,
                    "layer": node.layer.value,
                    "name": node.name,
                    "attributes": self._redactor.redact_mapping(node.attributes),
                }
            )
        return {"count": len(matched), "nodes": matched}


class GetBackwardPathsTool:
    """Trace cycle-free entry paths ending at a target node."""

    name = "get_backward_paths"
    description = "Find entry-to-target backward paths in the security graph."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "target_id": {"type": "string"},
            "max_depth": {"type": "integer", "default": 8},
            "min_confidence": {"type": "number", "default": 0.75},
        },
        "required": ["target_id"],
    }

    def __init__(self, store: GraphStore, project_id: str) -> None:
        self._store = store
        self._project_id = project_id

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        target_id = str(args["target_id"])
        max_depth = int(args.get("max_depth", 8))
        min_conf = float(args.get("min_confidence", 0.75))
        paths = self._store.find_backward_paths(
            target_id=target_id,
            project_id=self._project_id,
            max_depth=max_depth,
            min_confidence=min_conf,
        )
        return {"target_id": target_id, "paths": paths}


class GetBlastRadiusTool:
    """Compute forward downstream reachability from a code anchor or workload."""

    name = "get_blast_radius"
    description = "Compute downstream blast radius including IAM roles, EDR coverage, and crown jewels."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "anchor_id": {"type": "string"},
            "max_depth": {"type": "integer", "default": 8},
            "min_confidence": {"type": "number", "default": 0.75},
        },
        "required": ["anchor_id"],
    }

    def __init__(self, store: GraphStore, project_id: str, redactor: Redactor) -> None:
        self._store = store
        self._project_id = project_id
        self._redactor = redactor

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        anchor_id = str(args["anchor_id"])
        max_depth = int(args.get("max_depth", 8))
        min_conf = float(args.get("min_confidence", 0.75))
        nodes = self._store.find_blast_radius(
            anchor_id=anchor_id,
            project_id=self._project_id,
            max_depth=max_depth,
            min_confidence=min_conf,
        )
        return {
            "anchor_id": anchor_id,
            "reachable": [
                {
                    "node_id": n.node_id,
                    "node_type": n.node_type.value,
                    "layer": n.layer.value,
                    "attributes": self._redactor.redact_mapping(n.attributes),
                }
                for n in nodes
            ],
        }


class ReadCodeContextTool:
    """Read redacted source code lines strictly confined within the workspace root."""

    name = "read_code_context"
    description = "Read redacted source snippet within the project workspace directory."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "start_line": {"type": "integer", "default": 1},
            "end_line": {"type": "integer", "default": 50},
        },
        "required": ["path"],
    }

    def __init__(self, workspace_root: str | Path, redactor: Redactor) -> None:
        self._root = Path(workspace_root).resolve()
        self._redactor = redactor

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        candidate = _resolve_confined_path(self._root, str(args["path"]))
        if not candidate.is_file():
            raise AgentGuardrailError(f"Source file not found inside workspace: {args['path']!r}")

        lines = candidate.read_text(encoding="utf-8").splitlines()
        start = max(1, int(args.get("start_line", 1)))
        end = min(len(lines), int(args.get("end_line", start + 49)))
        snippet = "\n".join(f"{idx}: {lines[idx - 1]}" for idx in range(start, end + 1))
        redacted_snippet = self._redactor.redact_text(snippet)
        rel_display = str(candidate.relative_to(self._root)).replace("\\", "/")
        return {
            "path": rel_display,
            "start_line": start,
            "end_line": end,
            "content": redacted_snippet,
            "evidences": [
                {
                    "source": "workspace-code",
                    "location": f"{rel_display}:{start}-{end}",
                    "summary": f"Inspected source lines {start}-{end}",
                }
            ],
        }


class InspectWafRulesTool:
    """Inspect WAF policy mode and child SecRule expressions in the security graph."""

    name = "inspect_waf_rules"
    description = "Inspect WAF policies and attached WAF rules in the security graph."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {"policy_id": {"type": "string"}},
    }

    def __init__(self, store: GraphStore, project_id: str, redactor: Redactor) -> None:
        self._store = store
        self._project_id = project_id
        self._redactor = redactor

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        policy_filter = args.get("policy_id")
        policies: list[dict[str, Any]] = []
        for node in self._store.list_nodes(project_id=self._project_id):
            if node.node_type != NodeType.WAF_POLICY:
                continue
            if policy_filter and node.node_id != policy_filter:
                continue
            rules: list[dict[str, Any]] = []
            for edge in self._store.outgoing(node.node_id, project_id=self._project_id):
                rel = edge.relation.value if isinstance(edge.relation, RelationType) else str(edge.relation)
                if rel != RelationType.HAS_RULE.value:
                    continue
                rule_node = self._store.get_node(edge.target_id, project_id=self._project_id)
                if rule_node is not None:
                    rules.append(
                        {
                            "node_id": rule_node.node_id,
                            "name": rule_node.name,
                            "attributes": self._redactor.redact_mapping(rule_node.attributes),
                        }
                    )
            policies.append(
                {
                    "policy_id": node.node_id,
                    "mode": node.attributes.get("mode", "unknown"),
                    "attributes": self._redactor.redact_mapping(node.attributes),
                    "rules": rules,
                }
            )
        return {"policies": policies}


class ReplayInSandboxTool:
    """Replay an attack chain inside the isolated verification sandbox."""

    name = "replay_in_sandbox"
    description = "Execute deterministic exploit replay inside the isolated sandbox."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {"chain_id": {"type": "string"}},
        "required": ["chain_id"],
    }

    def __init__(
        self,
        store: GraphStore,
        project_id: str,
        sandbox: VerificationSandbox | None,
    ) -> None:
        self._store = store
        self._project_id = project_id
        self._sandbox = sandbox

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        if self._sandbox is None:
            raise AgentGuardrailError("No VerificationSandbox configured for replay_in_sandbox.")
        chain_id = str(args["chain_id"])
        chain = self._store.get_chain(chain_id, project_id=self._project_id)
        if chain is None:
            raise AgentGuardrailError(f"AttackChain '{chain_id}' not found in project '{self._project_id}'.")
        result = self._sandbox.replay_chain(chain)
        return {
            "chain_id": result.chain_id,
            "gate_id": result.gate_id,
            "waf_blocked": result.waf_blocked,
            "sink_triggered": result.sink_triggered,
            "http_status": result.http_status,
            "matched_rule_ids": list(result.matched_rule_ids),
            "evidences": [
                {
                    "source": ev.source,
                    "location": ev.location,
                    "summary": ev.summary,
                }
                for ev in result.evidences
            ],
        }


class RecordGateVerdictTool:
    """Record or update an evidence-backed ControlGate verdict on a persisted AttackChain."""

    name = "record_gate_verdict"
    description = "Record a ControlGate verdict on an AttackChain after passing evidence guardrails."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "chain_id": {"type": "string"},
            "gate_id": {"type": "string"},
            "layer": {"type": "string"},
            "stage": {"type": "string"},
            "verdict": {"type": "string"},
            "verification_level": {"type": "string"},
            "description": {"type": "string"},
            "evidences": {"type": "array"},
        },
        "required": ["chain_id", "gate_id", "layer", "stage", "verdict", "description", "evidences"],
    }

    def __init__(self, store: GraphStore, project_id: str) -> None:
        self._store = store
        self._project_id = project_id

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        chain_id = str(args["chain_id"])
        chain = self._store.get_chain(chain_id, project_id=self._project_id)
        if chain is None:
            raise AgentGuardrailError(f"AttackChain '{chain_id}' not found in project '{self._project_id}'.")

        evidences = [
            Evidence(
                source=str(ev["source"]),
                location=str(ev["location"]),
                summary=str(ev["summary"]),
                raw_ref=ev.get("raw_ref"),
            )
            for ev in args.get("evidences", [])
        ]
        gate = ControlGate(
            gate_id=str(args["gate_id"]),
            layer=ControlLayer(args["layer"]),
            stage=KillChainStage(args["stage"]),
            description=str(args["description"]),
            verdict=GateVerdict(args["verdict"]),
            verification_level=VerificationLevel(
                args.get("verification_level", VerificationLevel.STATIC_ANALYSIS.value)
            ),
            evidences=evidences,
            node_id=args.get("node_id"),
        )
        enforce_verdict_evidence(gate)

        replaced = False
        for idx, existing in enumerate(chain.gates):
            if existing.gate_id == gate.gate_id:
                chain.gates[idx] = gate
                replaced = True
                break
        if not replaced:
            chain.gates.append(gate)

        status = chain.refresh_status()
        self._store.save_chain(chain)
        return {
            "chain_id": chain.chain_id,
            "gate_id": gate.gate_id,
            "verdict": gate.verdict.value,
            "chain_status": status.value,
            "evidence_count": len(gate.evidences),
        }


class ListWorkspaceFilesTool:
    """List source and configuration files confined inside the project workspace."""

    name = "list_workspace_files"
    description = "List files inside the workspace directory excluding caches and secret .env files."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "subdir": {"type": "string"},
            "extensions": {"type": "array", "items": {"type": "string"}},
            "max_results": {"type": "integer", "default": 100},
        },
    }

    def __init__(self, workspace_root: str | Path) -> None:
        self._root = Path(workspace_root).resolve()

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        subdir = str(args["subdir"]) if args.get("subdir") is not None else None
        extensions = _normalize_extensions(args.get("extensions"))
        max_results = min(200, max(1, int(args.get("max_results", 100))))
        all_files = _iter_confined_files(self._root, subdir=subdir, extensions=extensions)
        selected = [rel for _, rel in all_files[:max_results]]
        return {
            "count": len(selected),
            "truncated": len(all_files) > max_results,
            "files": selected,
        }


class SearchCodeTool:
    """Search confined workspace files with literal or regex matching and automatic secret redaction."""

    name = "search_code"
    description = "Search source files inside the workspace for a literal or regex pattern."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "pattern": {"type": "string"},
            "subdir": {"type": "string"},
            "extensions": {"type": "array", "items": {"type": "string"}},
            "is_regex": {"type": "boolean", "default": False},
            "max_matches": {"type": "integer", "default": 50},
        },
        "required": ["pattern"],
    }

    def __init__(self, workspace_root: str | Path, redactor: Redactor) -> None:
        self._root = Path(workspace_root).resolve()
        self._redactor = redactor

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        pattern = str(args["pattern"])
        if not pattern.strip():
            raise AgentGuardrailError("Search pattern must be non-empty.")
        is_regex = bool(args.get("is_regex", False))
        compiled: re.Pattern[str] | None = None
        if is_regex:
            try:
                compiled = re.compile(pattern)
            except re.error as exc:
                raise AgentGuardrailError(f"Invalid search regex {pattern!r}: {exc}") from exc

        subdir = str(args["subdir"]) if args.get("subdir") is not None else None
        extensions = _normalize_extensions(args.get("extensions"))
        max_matches = min(200, max(1, int(args.get("max_matches", 50))))

        matches: list[dict[str, Any]] = []
        evidences: list[dict[str, str]] = []
        for fpath, rel in _iter_confined_files(self._root, subdir=subdir, extensions=extensions):
            try:
                raw = fpath.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            if "\x00" in raw:
                continue
            for idx, line in enumerate(raw.splitlines(), start=1):
                matched = bool(compiled.search(line)) if compiled is not None else (pattern in line)
                if not matched:
                    continue
                redacted = self._redactor.redact_text(line.strip())
                matches.append({"path": rel, "line": idx, "snippet": redacted})
                if len(evidences) < 25:
                    evidences.append(
                        {
                            "source": "workspace-code-search",
                            "location": f"{rel}:{idx}",
                            "summary": redacted[:160],
                        }
                    )
                if len(matches) >= max_matches:
                    return {
                        "pattern": pattern,
                        "count": len(matches),
                        "matches": matches,
                        "evidences": evidences,
                    }

        return {
            "pattern": pattern,
            "count": len(matches),
            "matches": matches,
            "evidences": evidences,
        }


class FindCallersTool:
    """Locate callers of a target function or method symbol across workspace files."""

    name = "find_callers"
    description = "Find callers of a function or method symbol across files in the workspace."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "symbol": {"type": "string"},
            "subdir": {"type": "string"},
            "max_results": {"type": "integer", "default": 50},
        },
        "required": ["symbol"],
    }

    def __init__(self, workspace_root: str | Path, redactor: Redactor) -> None:
        self._root = Path(workspace_root).resolve()
        self._redactor = redactor

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_symbol = str(args["symbol"]).strip().removesuffix("()")
        if not raw_symbol:
            raise AgentGuardrailError("Target symbol for find_callers must be non-empty.")
        short_symbol = raw_symbol.split(".")[-1]
        subdir = str(args["subdir"]) if args.get("subdir") is not None else None
        max_results = min(200, max(1, int(args.get("max_results", 50))))
        fallback_re = re.compile(rf"\b{re.escape(short_symbol)}\s*\(")

        callers: list[dict[str, Any]] = []
        evidences: list[dict[str, str]] = []

        for fpath, rel in _iter_confined_files(self._root, subdir=subdir):
            try:
                text = fpath.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            if "\x00" in text:
                continue
            lines = text.splitlines()

            if fpath.suffix.lower() == ".py":
                try:
                    tree = ast.parse(text, filename=str(fpath))
                except SyntaxError:
                    tree = None
                if tree is not None:
                    self._collect_python_callers(
                        tree=tree,
                        lines=lines,
                        rel=rel,
                        raw_symbol=raw_symbol,
                        short_symbol=short_symbol,
                        callers=callers,
                        evidences=evidences,
                        max_results=max_results,
                    )
                    if len(callers) >= max_results:
                        break
                    continue

            for idx, line in enumerate(lines, start=1):
                if fallback_re.search(line):
                    snippet = self._redactor.redact_text(line.strip())
                    callers.append(
                        {
                            "path": rel,
                            "enclosing_function": "<file>",
                            "line": idx,
                            "snippet": snippet,
                        }
                    )
                    if len(evidences) < 25:
                        evidences.append(
                            {
                                "source": "workspace-callgraph",
                                "location": f"{rel}:{idx}",
                                "summary": f"Call pattern matching '{raw_symbol}'",
                            }
                        )
                    if len(callers) >= max_results:
                        break
            if len(callers) >= max_results:
                break

        return {
            "symbol": raw_symbol,
            "count": len(callers),
            "callers": callers,
            "evidences": evidences,
        }

    def _collect_python_callers(
        self,
        tree: ast.Module,
        lines: list[str],
        rel: str,
        raw_symbol: str,
        short_symbol: str,
        callers: list[dict[str, Any]],
        evidences: list[dict[str, str]],
        max_results: int,
    ) -> None:
        def _walk(node: ast.AST, enclosing: str) -> None:
            if len(callers) >= max_results:
                return
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                next_enclosing = node.name
                for child in ast.iter_child_nodes(node):
                    _walk(child, next_enclosing)
                return
            if isinstance(node, ast.Call):
                dotted = _call_dotted_name(node.func)
                if dotted and (
                    dotted == raw_symbol
                    or dotted.endswith(f".{raw_symbol}")
                    or ("." not in raw_symbol and dotted.split(".")[-1] == short_symbol)
                ):
                    lineno = node.lineno
                    raw_line = lines[lineno - 1].strip() if 1 <= lineno <= len(lines) else dotted
                    snippet = self._redactor.redact_text(raw_line)
                    callers.append(
                        {
                            "path": rel,
                            "enclosing_function": enclosing,
                            "line": lineno,
                            "snippet": snippet,
                        }
                    )
                    if len(evidences) < 25:
                        evidences.append(
                            {
                                "source": "workspace-callgraph",
                                "location": f"{rel}:{lineno}",
                                "summary": f"Caller '{enclosing}' invokes '{dotted}'",
                            }
                        )
            for child in ast.iter_child_nodes(node):
                _walk(child, enclosing)

        _walk(tree, "<module>")


class RecordCodeFindingTool:
    """Persist an evidence-backed discovered CODE_SINK and optional CALLS link in the graph."""

    name = "record_code_finding"
    description = (
        "Persist a verified code sink finding (CODE_SINK, VULNERABILITY, and optional endpoint CALLS edge) "
        "after verifying file path and line range on disk."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "file_path": {"type": "string"},
            "start_line": {"type": "integer"},
            "end_line": {"type": "integer"},
            "vuln_type": {"type": "string"},
            "sink_name": {"type": "string"},
            "summary": {"type": "string"},
            "service": {"type": "string"},
            "endpoint_node_id": {"type": "string"},
            "sink_id": {"type": "string"},
            "confidence": {"type": "number", "default": 0.85},
        },
        "required": ["file_path", "start_line", "vuln_type", "sink_name", "summary"],
    }

    def __init__(
        self,
        store: GraphStore,
        project_id: str,
        workspace_root: str | Path,
        redactor: Redactor,
    ) -> None:
        self._store = store
        self._project_id = project_id
        self._root = Path(workspace_root).resolve()
        self._redactor = redactor

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        candidate = _resolve_confined_path(self._root, str(args["file_path"]))
        if not candidate.is_file():
            raise AgentGuardrailError(
                f"Verified source file does not exist inside workspace: {args['file_path']!r}."
            )
        lines = candidate.read_text(encoding="utf-8").splitlines()
        start_line = int(args["start_line"])
        if start_line < 1 or start_line > len(lines):
            raise AgentGuardrailError(
                f"start_line {start_line} out of range (1..{len(lines)}) for {args['file_path']!r}."
            )
        end_line = int(args.get("end_line", start_line))
        if end_line < start_line or end_line > len(lines):
            raise AgentGuardrailError(
                f"end_line {end_line} out of range ({start_line}..{len(lines)}) for {args['file_path']!r}."
            )

        vuln_type = str(args["vuln_type"]).strip()
        sink_name = self._redactor.redact_text(str(args["sink_name"]).strip())
        summary = self._redactor.redact_text(str(args["summary"]).strip())
        if not vuln_type or not sink_name or not summary:
            raise AgentGuardrailError("vuln_type, sink_name, and summary must all be non-empty.")

        confidence = float(args.get("confidence", 0.85))
        if not (0.0 <= confidence <= 1.0):
            raise AgentGuardrailError(f"confidence must be between 0.0 and 1.0, got {confidence!r}.")

        endpoint_node_id = str(args.get("endpoint_node_id") or "").strip() or None
        if endpoint_node_id is not None:
            ep_node = self._store.get_node(endpoint_node_id, project_id=self._project_id)
            if ep_node is None:
                raise AgentGuardrailError(
                    f"endpoint_node_id '{endpoint_node_id}' not found in project '{self._project_id}'."
                )
        else:
            ep_node = None

        rel_path = str(candidate.relative_to(self._root)).replace("\\", "/")
        raw_snippet = "\n".join(lines[start_line - 1 : end_line])
        redacted_snippet = self._redactor.redact_text(raw_snippet)
        service = str(
            args.get("service")
            or (ep_node.attributes.get("service", "") if ep_node is not None else "")
        )
        sink_id = str(
            args.get("sink_id") or f"sink:agent:{vuln_type.lower()}:{rel_path}:{start_line}"
        )
        vuln_id = f"vuln:{sink_id}"
        rule_id = f"agent.code-audit.{vuln_type.lower()}"
        ev = Evidence(
            source="code-audit-agent",
            location=f"{rel_path}:{start_line}-{end_line}",
            summary=summary,
        )

        sink_node = SecurityNode(
            node_id=sink_id,
            node_type=NodeType.CODE_SINK,
            layer=ControlLayer.CODE,
            name=sink_name,
            attributes={
                "rule_id": rule_id,
                "file": rel_path,
                "line": start_line,
                "end_line": end_line,
                "vuln_type": vuln_type,
                "service": service,
                "message": summary,
                "snippet": redacted_snippet,
                "detector": "code-audit-agent",
            },
            project_id=self._project_id,
        )
        vuln_node = SecurityNode(
            node_id=vuln_id,
            node_type=NodeType.VULNERABILITY,
            layer=ControlLayer.CODE,
            name=f"{vuln_type} ({rule_id})",
            attributes={
                "rule_id": rule_id,
                "vuln_type": vuln_type,
                "file": rel_path,
                "line": start_line,
                "detector": "code-audit-agent",
            },
            project_id=self._project_id,
        )
        self._store.upsert_node(sink_node)
        self._store.upsert_node(vuln_node)
        self._store.upsert_edge(
            SecurityEdge(
                source_id=sink_id,
                target_id=vuln_id,
                relation=RelationType.HAS_VULNERABILITY,
                evidence=(ev,),
                origin=EdgeOrigin.LLM_INFERRED,
                confidence=confidence,
                project_id=self._project_id,
            )
        )
        if endpoint_node_id is not None:
            self._store.upsert_edge(
                SecurityEdge(
                    source_id=endpoint_node_id,
                    target_id=sink_id,
                    relation=RelationType.CALLS,
                    evidence=(ev,),
                    origin=EdgeOrigin.LLM_INFERRED,
                    confidence=confidence,
                    project_id=self._project_id,
                )
            )

        return {
            "sink_id": sink_id,
            "vuln_id": vuln_id,
            "endpoint_node_id": endpoint_node_id,
            "origin": EdgeOrigin.LLM_INFERRED.value,
            "confidence": confidence,
            "evidences": [
                {
                    "source": ev.source,
                    "location": ev.location,
                    "summary": ev.summary,
                }
            ],
        }


def build_wallbreaker_tools(
    store: GraphStore,
    project_id: str,
    workspace_root: str | Path,
    sandbox: VerificationSandbox | None = None,
    redactor: Redactor | None = None,
) -> list[AgentTool]:
    """Build the standard 10 controlled Wallbreaker tools for a workspace."""
    active_redactor = redactor if redactor is not None else RegexRedactor()
    return [
        QueryGraphTool(store, project_id, active_redactor),
        GetBackwardPathsTool(store, project_id),
        GetBlastRadiusTool(store, project_id, active_redactor),
        ListWorkspaceFilesTool(workspace_root),
        SearchCodeTool(workspace_root, active_redactor),
        ReadCodeContextTool(workspace_root, active_redactor),
        FindCallersTool(workspace_root, active_redactor),
        InspectWafRulesTool(store, project_id, active_redactor),
        ReplayInSandboxTool(store, project_id, sandbox),
        RecordGateVerdictTool(store, project_id),
    ]


def build_code_audit_tools(
    store: GraphStore,
    project_id: str,
    workspace_root: str | Path,
    redactor: Redactor | None = None,
) -> list[AgentTool]:
    """Build the 7 controlled source-code audit tools for a local workspace."""
    active_redactor = redactor if redactor is not None else RegexRedactor()
    return [
        ListWorkspaceFilesTool(workspace_root),
        SearchCodeTool(workspace_root, active_redactor),
        ReadCodeContextTool(workspace_root, active_redactor),
        FindCallersTool(workspace_root, active_redactor),
        QueryGraphTool(store, project_id, active_redactor),
        GetBackwardPathsTool(store, project_id),
        RecordCodeFindingTool(store, project_id, workspace_root, active_redactor),
    ]


__all__ = [
    "FindCallersTool",
    "GetBackwardPathsTool",
    "GetBlastRadiusTool",
    "InspectWafRulesTool",
    "ListWorkspaceFilesTool",
    "QueryGraphTool",
    "ReadCodeContextTool",
    "RecordCodeFindingTool",
    "RecordGateVerdictTool",
    "ReplayInSandboxTool",
    "SearchCodeTool",
    "build_code_audit_tools",
    "build_wallbreaker_tools",
]
