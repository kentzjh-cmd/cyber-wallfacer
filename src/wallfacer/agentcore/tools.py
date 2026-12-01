"""Controlled Wallbreaker and CodeAudit tools with confinement, redaction, and evidence gates."""

from __future__ import annotations

import ast
import os
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from wallfacer.agentcore import (
    AgentGuardrailError,
    AgentTool,
    Redactor,
    RegexRedactor,
    ToolInputError,
    enforce_verdict_evidence,
)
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

if TYPE_CHECKING:
    from wallfacer.graph import GraphStore
    from wallfacer.sandbox import VerificationSandbox

_SKIP_DIRS = frozenset(
    {".git", "__pycache__", ".venv", "venv", "node_modules", ".mypy_cache", ".ruff_cache"}
)
_OUTLINE_FALLBACK_RE = re.compile(
    r"^\s*(?:export\s+)?(?:async\s+)?(?:function|def|func|class|struct|type)\s+([A-Za-z_][A-Za-z0-9_]*)"
)
DEFAULT_MAX_FILE_BYTES: int = 2 * 1024 * 1024


def _read_confined_text(path: Path, raw_name: str, max_file_bytes: int) -> str:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise ToolInputError(f"Unable to stat source file {raw_name!r}: {exc}") from exc
    if size > max_file_bytes:
        raise ToolInputError(
            f"File {raw_name!r} exceeds size limit ({size} > {max_file_bytes} bytes)."
        )
    try:
        text = path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError) as exc:
        raise ToolInputError(f"File {raw_name!r} is binary or unreadable as UTF-8 text: {exc}") from exc
    if "\x00" in text:
        raise ToolInputError(f"File {raw_name!r} contains null bytes and appears binary.")
    return text


@dataclass(slots=True)
class CodeAuditSessionState:
    """Shared per-session state tracking inspected files and parsed Python AST caches."""

    inspected_files: set[Path] = field(default_factory=set)
    ast_cache: dict[Path, tuple[list[str], ast.Module | None]] = field(default_factory=dict)
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES

    def mark_inspected(self, path: Path) -> None:
        """Record that ``path`` has been read/inspected by an agent tool."""
        self.inspected_files.add(path.resolve())

    def has_inspected(self, path: Path) -> bool:
        """Return whether ``path`` has been inspected during this audit session."""
        return path.resolve() in self.inspected_files

    def load_python_ast(
        self,
        path: Path,
        max_file_bytes: int | None = None,
    ) -> tuple[list[str], ast.Module | None] | None:
        """Load cached text lines and optional parsed AST for ``path`` respecting size limits."""
        resolved = path.resolve()
        if resolved in self.ast_cache:
            return self.ast_cache[resolved]
        limit = self.max_file_bytes if max_file_bytes is None else max_file_bytes
        try:
            if resolved.stat().st_size > limit:
                return None
            text = resolved.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            return None
        if "\x00" in text:
            return None
        lines = text.splitlines()
        tree: ast.Module | None = None
        if resolved.suffix.lower() == ".py":
            try:
                tree = ast.parse(text, filename=str(resolved))
            except SyntaxError:
                tree = None
        entry = (lines, tree)
        self.ast_cache[resolved] = entry
        return entry


def _is_secret_env_file(path: Path) -> bool:
    name = path.name
    return name == ".env" or (name.startswith(".env.") and not name.endswith(".example"))


def _normalize_roots(
    workspace_root: str | Path,
    allowed_roots: Sequence[str | Path] | None = None,
) -> tuple[Path, ...]:
    roots: list[Path] = []
    seen: set[Path] = set()
    for raw in (workspace_root, *(allowed_roots or ())):
        resolved = Path(raw).resolve()
        if resolved not in seen:
            seen.add(resolved)
            roots.append(resolved)
    return tuple(roots)


def _display_path(candidate: Path, matched_root: Path, primary_root: Path) -> str:
    rel = candidate.relative_to(matched_root).as_posix()
    if matched_root == primary_root:
        return rel
    return f"{matched_root.name}/{rel}" if rel != "." else matched_root.name


def _paths_match(a: str, b: str) -> bool:
    ca = a.removeprefix("file://").lstrip("./").replace("\\", "/")
    cb = b.removeprefix("file://").lstrip("./").replace("\\", "/")
    return bool(ca and cb and (ca == cb or ca.endswith("/" + cb) or cb.endswith("/" + ca)))


def _resolve_confined_path(roots: Sequence[Path], raw_path: str | None) -> tuple[Path, Path]:
    """Resolve ``raw_path`` inside ``roots`` blocking path escape and secret ``.env*`` files."""
    primary_root = roots[0]
    if raw_path is None or not str(raw_path).strip():
        return primary_root, primary_root

    raw_str = str(raw_path).strip()
    rel = Path(raw_str)

    if rel.is_absolute():
        candidate = rel.resolve()
        for root in roots:
            if candidate.is_relative_to(root):
                if _is_secret_env_file(candidate):
                    raise AgentGuardrailError(f"Secret env file access blocked: {raw_path!r}.")
                return candidate, root
        raise AgentGuardrailError(
            f"Path escape blocked: {raw_path!r} is outside allowed workspace roots."
        )

    # Relative paths must never escape the primary workspace root via '..'
    primary_candidate = (primary_root / rel).resolve()
    if not primary_candidate.is_relative_to(primary_root):
        raise AgentGuardrailError(
            f"Path escape blocked: {raw_path!r} escapes workspace root {primary_root}."
        )
    if _is_secret_env_file(primary_candidate):
        raise AgentGuardrailError(f"Secret env file access blocked: {raw_path!r}.")
    if primary_candidate.exists():
        return primary_candidate, primary_root

    # Check additional repo_paths roots (matching either '<repo_name>/<rel>' or '<rel>')
    normalized_posix = raw_str.lstrip("./").replace("\\", "/")
    for ext_root in roots[1:]:
        prefix = f"{ext_root.name}/"
        sub_raw = normalized_posix[len(prefix) :] if normalized_posix.startswith(prefix) else normalized_posix
        ext_candidate = (ext_root / sub_raw).resolve()
        if not ext_candidate.is_relative_to(ext_root):
            continue
        if _is_secret_env_file(ext_candidate):
            raise AgentGuardrailError(f"Secret env file access blocked: {raw_path!r}.")
        if ext_candidate.exists():
            return ext_candidate, ext_root

    return primary_candidate, primary_root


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
    roots: Sequence[Path],
    subdir: str | None = None,
    extensions: set[str] | None = None,
) -> list[tuple[Path, str]]:
    primary_root = roots[0]
    seen_files: set[Path] = set()
    collected: list[tuple[Path, str]] = []

    if subdir is not None and str(subdir).strip():
        base, matched_root = _resolve_confined_path(roots, subdir)
        if not base.exists():
            raise ToolInputError(f"Workspace path not found: {subdir!r}.")
        targets: list[tuple[Path, Path]] = [(base, matched_root)]
    else:
        targets = [(root, root) for root in roots if root.exists()]

    for base, matched_root in targets:
        if base.is_file():
            resolved = base.resolve()
            if resolved in seen_files or _is_secret_env_file(resolved):
                continue
            if extensions and resolved.suffix.lower() not in extensions:
                continue
            seen_files.add(resolved)
            collected.append((resolved, _display_path(resolved, matched_root, primary_root)))
            continue

        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
            cur = Path(dirpath)
            for fname in sorted(filenames):
                fpath = cur / fname
                if _is_secret_env_file(fpath):
                    continue
                resolved = fpath.resolve()
                if resolved in seen_files or not resolved.is_relative_to(matched_root):
                    continue
                if extensions and resolved.suffix.lower() not in extensions:
                    continue
                seen_files.add(resolved)
                collected.append((resolved, _display_path(resolved, matched_root, primary_root)))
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


def _edge_relation_name(edge: SecurityEdge) -> str:
    return edge.relation.value if isinstance(edge.relation, RelationType) else str(edge.relation)


def _merge_preserving_authoritative_edge(
    store: GraphStore,
    project_id: str,
    candidate: SecurityEdge,
) -> SecurityEdge:
    """Upsert ``candidate`` without overwriting ``DETERMINISTIC`` or ``MANUAL_OVERRIDE`` authority."""
    rel_val = _edge_relation_name(candidate)
    existing = next(
        (
            e
            for e in store.outgoing(candidate.source_id, project_id=project_id)
            if e.target_id == candidate.target_id and _edge_relation_name(e) == rel_val
        ),
        None,
    )
    if existing is None:
        store.upsert_edge(candidate)
        return candidate

    existing_keys = {(ev.source, ev.location, ev.summary) for ev in existing.evidence}
    merged_evidence = list(existing.evidence)
    for ev in candidate.evidence:
        key = (ev.source, ev.location, ev.summary)
        if key not in existing_keys:
            existing_keys.add(key)
            merged_evidence.append(ev)

    preserve_auth = existing.origin in (EdgeOrigin.DETERMINISTIC, EdgeOrigin.MANUAL_OVERRIDE)
    merged = SecurityEdge(
        source_id=candidate.source_id,
        target_id=candidate.target_id,
        relation=candidate.relation,
        evidence=tuple(merged_evidence),
        origin=existing.origin if preserve_auth else candidate.origin,
        confidence=existing.confidence if preserve_auth else max(existing.confidence, candidate.confidence),
        project_id=project_id,
    )
    store.upsert_edge(merged)
    return merged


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
    """Read redacted source code lines strictly confined within allowed workspace roots."""

    name = "read_code_context"
    description = "Read redacted source snippet within the project workspace or configured repo paths."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "start_line": {"type": "integer", "default": 1},
            "end_line": {"type": "integer", "default": 50},
        },
        "required": ["path"],
    }

    def __init__(
        self,
        workspace_root: str | Path,
        redactor: Redactor,
        allowed_roots: Sequence[str | Path] | None = None,
        session: CodeAuditSessionState | None = None,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    ) -> None:
        self._roots = _normalize_roots(workspace_root, allowed_roots)
        self._redactor = redactor
        self._session = session
        self._max_file_bytes = max(1, max_file_bytes)

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        candidate, matched_root = _resolve_confined_path(self._roots, str(args["path"]))
        if not candidate.is_file():
            raise ToolInputError(f"Source file not found inside workspace: {args['path']!r}")

        lines = _read_confined_text(candidate, str(args["path"]), self._max_file_bytes).splitlines()
        if not lines:
            start, end = 0, 0
            redacted_snippet = ""
        else:
            start = max(1, min(len(lines), int(args.get("start_line", 1))))
            end = max(start, min(len(lines), int(args.get("end_line", start + 49))))
            snippet = "\n".join(f"{idx}: {lines[idx - 1]}" for idx in range(start, end + 1))
            redacted_snippet = self._redactor.redact_text(snippet)

        if self._session is not None:
            self._session.mark_inspected(candidate)

        rel_display = _display_path(candidate, matched_root, self._roots[0])
        return {
            "path": rel_display,
            "start_line": start,
            "end_line": end,
            "total_lines": len(lines),
            "content": redacted_snippet,
            "evidences": [
                {
                    "source": "workspace-code",
                    "location": f"{rel_display}:{start}-{end}",
                    "summary": f"Inspected source lines {start}-{end}",
                }
            ],
        }


class GetFileOutlineTool:
    """Return high-signal AST outline (classes, functions, decorators, line ranges) for a file."""

    name = "get_file_outline"
    description = "Get classes, functions, decorators, signatures, and line ranges for a workspace file."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {"path": {"type": "string"}},
        "required": ["path"],
    }

    def __init__(
        self,
        workspace_root: str | Path,
        redactor: Redactor,
        allowed_roots: Sequence[str | Path] | None = None,
        session: CodeAuditSessionState | None = None,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    ) -> None:
        self._roots = _normalize_roots(workspace_root, allowed_roots)
        self._redactor = redactor
        self._session = session or CodeAuditSessionState()
        self._max_file_bytes = max(1, max_file_bytes)

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        candidate, matched_root = _resolve_confined_path(self._roots, str(args["path"]))
        if not candidate.is_file():
            raise ToolInputError(f"Source file not found inside workspace: {args['path']!r}")

        try:
            size = candidate.stat().st_size
        except OSError as exc:
            raise ToolInputError(f"Unable to stat source file {args['path']!r}: {exc}") from exc
        if size > self._max_file_bytes:
            raise ToolInputError(
                f"File {args['path']!r} exceeds size limit ({size} > {self._max_file_bytes} bytes)."
            )

        loaded = self._session.load_python_ast(candidate, max_file_bytes=self._max_file_bytes)
        if loaded is None:
            raise ToolInputError(f"File is binary or unreadable as UTF-8 text: {args['path']!r}")
        lines, tree = loaded
        rel_display = _display_path(candidate, matched_root, self._roots[0])

        symbols: list[dict[str, Any]] = []
        if tree is not None:
            for stmt in ast.walk(tree):
                if isinstance(stmt, ast.ClassDef):
                    symbols.append(
                        {
                            "kind": "class",
                            "name": stmt.name,
                            "signature": f"class {stmt.name}",
                            "decorators": [
                                self._redactor.redact_text(ast.unparse(d))
                                for d in stmt.decorator_list
                            ],
                            "start_line": stmt.lineno,
                            "end_line": getattr(stmt, "end_lineno", stmt.lineno) or stmt.lineno,
                        }
                    )
                elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    params = [
                        *(a.arg for a in stmt.args.posonlyargs),
                        *(a.arg for a in stmt.args.args),
                        *(a.arg for a in stmt.args.kwonlyargs),
                    ]
                    if stmt.args.vararg is not None:
                        params.append(f"*{stmt.args.vararg.arg}")
                    if stmt.args.kwarg is not None:
                        params.append(f"**{stmt.args.kwarg.arg}")
                    prefix = "async def" if isinstance(stmt, ast.AsyncFunctionDef) else "def"
                    symbols.append(
                        {
                            "kind": "function",
                            "name": stmt.name,
                            "signature": f"{prefix} {stmt.name}({', '.join(params)})",
                            "decorators": [
                                self._redactor.redact_text(ast.unparse(d))
                                for d in stmt.decorator_list
                            ],
                            "start_line": stmt.lineno,
                            "end_line": getattr(stmt, "end_lineno", stmt.lineno) or stmt.lineno,
                        }
                    )
        else:
            for idx, raw_line in enumerate(lines, start=1):
                match = _OUTLINE_FALLBACK_RE.match(raw_line)
                if match:
                    symbols.append(
                        {
                            "kind": "symbol",
                            "name": match.group(1),
                            "signature": self._redactor.redact_text(raw_line.strip()),
                            "decorators": [],
                            "start_line": idx,
                            "end_line": idx,
                        }
                    )

        symbols.sort(key=lambda item: int(item["start_line"]))
        return {
            "path": rel_display,
            "total_lines": len(lines),
            "symbol_count": len(symbols),
            "symbols": symbols,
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
                if _edge_relation_name(edge) != RelationType.HAS_RULE.value:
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
            raise ToolInputError(f"AttackChain '{chain_id}' not found in project '{self._project_id}'.")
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
            raise ToolInputError(f"AttackChain '{chain_id}' not found in project '{self._project_id}'.")

        try:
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
        except (KeyError, TypeError, ValueError) as exc:
            raise ToolInputError(f"Invalid ControlGate argument: {exc}") from exc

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
    """List source and configuration files confined inside allowed workspace roots."""

    name = "list_workspace_files"
    description = "List files inside the workspace and configured repo paths excluding caches and secret .env files."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "subdir": {"type": "string"},
            "extensions": {"type": "array", "items": {"type": "string"}},
            "max_results": {"type": "integer", "default": 100},
        },
    }

    def __init__(
        self,
        workspace_root: str | Path,
        allowed_roots: Sequence[str | Path] | None = None,
    ) -> None:
        self._roots = _normalize_roots(workspace_root, allowed_roots)

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        subdir = str(args["subdir"]) if args.get("subdir") is not None else None
        extensions = _normalize_extensions(args.get("extensions"))
        max_results = min(200, max(1, int(args.get("max_results", 100))))
        all_files = _iter_confined_files(self._roots, subdir=subdir, extensions=extensions)
        selected = [rel for _, rel in all_files[:max_results]]
        return {
            "count": len(selected),
            "truncated": len(all_files) > max_results,
            "files": selected,
        }


class SearchCodeTool:
    """Search confined workspace files with literal or regex matching and automatic secret redaction."""

    name = "search_code"
    description = "Search source files inside allowed workspace roots for a literal or regex pattern."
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

    def __init__(
        self,
        workspace_root: str | Path,
        redactor: Redactor,
        allowed_roots: Sequence[str | Path] | None = None,
        session: CodeAuditSessionState | None = None,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    ) -> None:
        self._roots = _normalize_roots(workspace_root, allowed_roots)
        self._redactor = redactor
        self._session = session
        self._max_file_bytes = max(1, max_file_bytes)

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        pattern = str(args["pattern"])
        if not pattern.strip():
            raise ToolInputError("Search pattern must be non-empty.")
        is_regex = bool(args.get("is_regex", False))
        compiled: re.Pattern[str] | None = None
        if is_regex:
            try:
                compiled = re.compile(pattern)
            except re.error as exc:
                raise ToolInputError(f"Invalid search regex {pattern!r}: {exc}") from exc

        subdir = str(args["subdir"]) if args.get("subdir") is not None else None
        extensions = _normalize_extensions(args.get("extensions"))
        max_matches = min(200, max(1, int(args.get("max_matches", 50))))

        matches: list[dict[str, Any]] = []
        evidences: list[dict[str, str]] = []
        skipped_large_files = 0
        for fpath, rel in _iter_confined_files(self._roots, subdir=subdir, extensions=extensions):
            try:
                if fpath.stat().st_size > self._max_file_bytes:
                    skipped_large_files += 1
                    continue
                raw = fpath.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            if "\x00" in raw:
                continue
            file_matched = False
            for idx, line in enumerate(raw.splitlines(), start=1):
                matched = bool(compiled.search(line)) if compiled is not None else (pattern in line)
                if not matched:
                    continue
                file_matched = True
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
                    if self._session is not None:
                        self._session.mark_inspected(fpath)
                    return {
                        "pattern": pattern,
                        "count": len(matches),
                        "skipped_large_files": skipped_large_files,
                        "matches": matches,
                        "evidences": evidences,
                    }
            if file_matched and self._session is not None:
                self._session.mark_inspected(fpath)

        return {
            "pattern": pattern,
            "count": len(matches),
            "skipped_large_files": skipped_large_files,
            "matches": matches,
            "evidences": evidences,
        }


class FindCallersTool:
    """Locate callers of a target function or method symbol across allowed workspace files."""

    name = "find_callers"
    description = "Find callers of a function or method symbol across files in allowed workspace roots."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "symbol": {"type": "string"},
            "subdir": {"type": "string"},
            "max_results": {"type": "integer", "default": 50},
        },
        "required": ["symbol"],
    }

    def __init__(
        self,
        workspace_root: str | Path,
        redactor: Redactor,
        allowed_roots: Sequence[str | Path] | None = None,
        session: CodeAuditSessionState | None = None,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    ) -> None:
        self._roots = _normalize_roots(workspace_root, allowed_roots)
        self._redactor = redactor
        self._session = session or CodeAuditSessionState()
        self._max_file_bytes = max(1, max_file_bytes)

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_symbol = str(args["symbol"]).strip().removesuffix("()")
        if not raw_symbol:
            raise ToolInputError("Target symbol for find_callers must be non-empty.")
        short_symbol = raw_symbol.split(".")[-1]
        subdir = str(args["subdir"]) if args.get("subdir") is not None else None
        max_results = min(200, max(1, int(args.get("max_results", 50))))
        fallback_re = re.compile(rf"\b{re.escape(short_symbol)}\s*\(")

        callers: list[dict[str, Any]] = []
        evidences: list[dict[str, str]] = []

        for fpath, rel in _iter_confined_files(self._roots, subdir=subdir):
            loaded = self._session.load_python_ast(fpath, max_file_bytes=self._max_file_bytes)
            if loaded is None:
                continue
            lines, tree = loaded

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
    """Persist an evidence-backed CODE_SINK and optional CALLS link preserving authoritative edges."""

    name = "record_code_finding"
    description = (
        "Persist a verified code sink finding (CODE_SINK, VULNERABILITY, and optional endpoint CALLS edge) "
        "after verifying file inspection, line range, and node validity."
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
            "call_chain": {"type": "array", "items": {"type": "string"}},
            "exploit_hypothesis": {"type": "object"},
            "auth_bypass_summary": {"type": "string"},
        },
        "required": ["file_path", "start_line", "vuln_type", "sink_name", "summary"],
    }

    def __init__(
        self,
        store: GraphStore,
        project_id: str,
        workspace_root: str | Path,
        redactor: Redactor,
        allowed_roots: Sequence[str | Path] | None = None,
        session: CodeAuditSessionState | None = None,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    ) -> None:
        self._store = store
        self._project_id = project_id
        self._roots = _normalize_roots(workspace_root, allowed_roots)
        self._redactor = redactor
        self._session = session
        self._max_file_bytes = max(1, max_file_bytes)

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        candidate, matched_root = _resolve_confined_path(self._roots, str(args["file_path"]))
        if not candidate.is_file():
            raise ToolInputError(
                f"Verified source file does not exist inside workspace: {args['file_path']!r}."
            )
        if self._session is not None and not self._session.has_inspected(candidate):
            raise ToolInputError(
                f"File {args['file_path']!r} must be inspected via read_code_context or search_code "
                "before calling record_code_finding."
            )

        lines = _read_confined_text(candidate, str(args["file_path"]), self._max_file_bytes).splitlines()
        start_line = int(args["start_line"])
        if start_line < 1 or start_line > len(lines):
            raise ToolInputError(
                f"start_line {start_line} out of range (1..{len(lines)}) for {args['file_path']!r}."
            )
        end_line = int(args.get("end_line", start_line))
        if end_line < start_line or end_line > len(lines):
            raise ToolInputError(
                f"end_line {end_line} out of range ({start_line}..{len(lines)}) for {args['file_path']!r}."
            )

        vuln_type = str(args["vuln_type"]).strip()
        sink_name = self._redactor.redact_text(str(args["sink_name"]).strip())
        summary = self._redactor.redact_text(str(args["summary"]).strip())
        if not vuln_type or not sink_name or not summary:
            raise ToolInputError("vuln_type, sink_name, and summary must all be non-empty.")

        confidence = float(args.get("confidence", 0.85))
        if not (0.0 <= confidence <= 1.0):
            raise ToolInputError(f"confidence must be between 0.0 and 1.0, got {confidence!r}.")

        endpoint_node_id = str(args.get("endpoint_node_id") or "").strip() or None
        ep_node: SecurityNode | None = None
        if endpoint_node_id is not None:
            ep_node = self._store.get_node(endpoint_node_id, project_id=self._project_id)
            if ep_node is None:
                raise ToolInputError(
                    f"endpoint_node_id '{endpoint_node_id}' not found in project '{self._project_id}'."
                )
            if ep_node.node_type != NodeType.CODE_ENDPOINT:
                raise ToolInputError(
                    f"endpoint_node_id '{endpoint_node_id}' has type '{ep_node.node_type.value}', "
                    "expected 'code_endpoint'."
                )

        rel_path = _display_path(candidate, matched_root, self._roots[0])
        raw_snippet = "\n".join(lines[start_line - 1 : end_line])
        redacted_snippet = self._redactor.redact_text(raw_snippet)
        service = str(
            args.get("service")
            or (ep_node.attributes.get("service", "") if ep_node is not None else "")
        )

        # Deduplicate against any existing SARIF/AST CODE_SINK on the same file + start_line
        requested_sink_id = str(args.get("sink_id") or "").strip() or None
        existing_same_loc = next(
            (
                n
                for n in self._store.list_nodes(project_id=self._project_id)
                if n.node_type == NodeType.CODE_SINK
                and _paths_match(str(n.attributes.get("file", "")), rel_path)
                and int(n.attributes.get("line", 0)) == start_line
            ),
            None,
        )
        deduplicated = False
        if existing_same_loc is not None and (
            requested_sink_id is None or requested_sink_id == existing_same_loc.node_id
        ):
            sink_id = existing_same_loc.node_id
            base_attrs = dict(existing_same_loc.attributes)
            deduplicated = True
        else:
            sink_id = requested_sink_id or f"sink:agent:{vuln_type.lower()}:{rel_path}:{start_line}"
            existing_by_id = self._store.get_node(sink_id, project_id=self._project_id)
            base_attrs = dict(existing_by_id.attributes) if existing_by_id is not None else {}

        vuln_id = f"vuln:{sink_id}"
        rule_id = str(base_attrs.get("rule_id") or f"agent.code-audit.{vuln_type.lower()}")
        ev = Evidence(
            source="code-audit-agent",
            location=f"{rel_path}:{start_line}-{end_line}",
            summary=summary,
        )

        merged_attrs = {
            **base_attrs,
            "rule_id": rule_id,
            "file": str(base_attrs.get("file") or rel_path),
            "line": int(base_attrs.get("line") or start_line),
            "end_line": end_line,
            "vuln_type": str(base_attrs.get("vuln_type") or vuln_type),
            "service": service or str(base_attrs.get("service") or ""),
            "message": summary,
            "snippet": redacted_snippet,
            "detector": str(base_attrs.get("detector") or "code-audit-agent"),
            "agent_reviewed": True,
        }
        raw_call_chain = args.get("call_chain")
        if isinstance(raw_call_chain, list) and raw_call_chain:
            merged_attrs["call_chain"] = [
                self._redactor.redact_text(str(step)) for step in raw_call_chain
            ]
        raw_hyp = args.get("exploit_hypothesis")
        if isinstance(raw_hyp, dict) and raw_hyp:
            merged_attrs["exploit_hypothesis"] = self._redactor.redact_mapping(raw_hyp)
        auth_bypass_summary = str(args.get("auth_bypass_summary") or "").strip()
        if auth_bypass_summary:
            merged_attrs["auth_bypass_summary"] = self._redactor.redact_text(auth_bypass_summary)

        sink_node = SecurityNode(
            node_id=sink_id,
            node_type=NodeType.CODE_SINK,
            layer=ControlLayer.CODE,
            name=(existing_same_loc.name if deduplicated and existing_same_loc else sink_name),
            attributes=merged_attrs,
            project_id=self._project_id,
        )
        vuln_node = SecurityNode(
            node_id=vuln_id,
            node_type=NodeType.VULNERABILITY,
            layer=ControlLayer.CODE,
            name=f"{merged_attrs['vuln_type']} ({rule_id})",
            attributes={
                "rule_id": rule_id,
                "vuln_type": merged_attrs["vuln_type"],
                "file": merged_attrs["file"],
                "line": merged_attrs["line"],
                "detector": merged_attrs["detector"],
            },
            project_id=self._project_id,
        )
        self._store.upsert_node(sink_node)
        self._store.upsert_node(vuln_node)

        vuln_edge = _merge_preserving_authoritative_edge(
            self._store,
            self._project_id,
            SecurityEdge(
                source_id=sink_id,
                target_id=vuln_id,
                relation=RelationType.HAS_VULNERABILITY,
                evidence=(ev,),
                origin=EdgeOrigin.LLM_INFERRED,
                confidence=confidence,
                project_id=self._project_id,
            ),
        )

        final_origin = vuln_edge.origin
        final_confidence = vuln_edge.confidence
        if endpoint_node_id is not None:
            calls_edge = _merge_preserving_authoritative_edge(
                self._store,
                self._project_id,
                SecurityEdge(
                    source_id=endpoint_node_id,
                    target_id=sink_id,
                    relation=RelationType.CALLS,
                    evidence=(ev,),
                    origin=EdgeOrigin.LLM_INFERRED,
                    confidence=confidence,
                    project_id=self._project_id,
                ),
            )
            final_origin = calls_edge.origin
            final_confidence = calls_edge.confidence

        return {
            "sink_id": sink_id,
            "vuln_id": vuln_id,
            "endpoint_node_id": endpoint_node_id,
            "deduplicated": deduplicated,
            "origin": final_origin.value,
            "confidence": final_confidence,
            "evidences": [
                {
                    "source": ev.source,
                    "location": ev.location,
                    "summary": ev.summary,
                }
            ],
        }


class ReviewAstFindingTool:
    """Allow CodeAuditAgent to confirm or mark noisy static AST/SARIF sinks as false positives."""

    name = "review_ast_finding"
    description = (
        "Confirm or suppress a static AST/SARIF CODE_SINK after verifying source lines on disk "
        "(marks false positives so Wallbreaker skips noisy candidates)."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "sink_id": {"type": "string"},
            "verdict": {"type": "string", "enum": ["confirmed", "false_positive", "needs_review"]},
            "file_path": {"type": "string"},
            "start_line": {"type": "integer"},
            "reason": {"type": "string"},
            "confidence": {"type": "number"},
            "exploit_hypothesis": {"type": "object"},
        },
        "required": ["sink_id", "verdict", "file_path", "start_line", "reason"],
    }

    _VALID_VERDICTS = frozenset({"confirmed", "false_positive", "needs_review"})

    def __init__(
        self,
        store: GraphStore,
        project_id: str,
        workspace_root: str | Path,
        redactor: Redactor,
        allowed_roots: Sequence[str | Path] | None = None,
        session: CodeAuditSessionState | None = None,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    ) -> None:
        self._store = store
        self._project_id = project_id
        self._roots = _normalize_roots(workspace_root, allowed_roots)
        self._redactor = redactor
        self._session = session
        self._max_file_bytes = max(1, max_file_bytes)

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        sink_id = str(args["sink_id"]).strip()
        sink_node = self._store.get_node(sink_id, project_id=self._project_id)
        if sink_node is None:
            raise ToolInputError(f"CODE_SINK '{sink_id}' not found in project '{self._project_id}'.")
        if sink_node.node_type != NodeType.CODE_SINK:
            raise ToolInputError(
                f"Node '{sink_id}' has type '{sink_node.node_type.value}', expected 'code_sink'."
            )

        verdict = str(args["verdict"]).strip()
        if verdict not in self._VALID_VERDICTS:
            raise ToolInputError(
                f"Invalid review verdict {verdict!r}; must be one of {sorted(self._VALID_VERDICTS)}."
            )

        reason = self._redactor.redact_text(str(args["reason"]).strip())
        if not reason:
            raise ToolInputError("review reason must be non-empty.")

        candidate, matched_root = _resolve_confined_path(self._roots, str(args["file_path"]))
        if not candidate.is_file():
            raise ToolInputError(
                f"Source file does not exist inside workspace: {args['file_path']!r}."
            )
        if self._session is not None and not self._session.has_inspected(candidate):
            raise ToolInputError(
                f"File {args['file_path']!r} must be inspected via read_code_context or search_code "
                "before calling review_ast_finding."
            )

        rel_path = _display_path(candidate, matched_root, self._roots[0])
        sink_file = str(sink_node.attributes.get("file") or "").strip()
        if sink_file and not (
            _paths_match(rel_path, sink_file) or _paths_match(str(candidate), sink_file)
        ):
            raise ToolInputError(
                f"file_path {rel_path!r} does not match target CODE_SINK '{sink_id}' file {sink_file!r}."
            )

        lines = _read_confined_text(candidate, str(args["file_path"]), self._max_file_bytes).splitlines()
        start_line = int(args["start_line"])
        if start_line < 1 or start_line > len(lines):
            raise ToolInputError(
                f"start_line {start_line} out of range (1..{len(lines)}) for {args['file_path']!r}."
            )
        updated_attrs = dict(sink_node.attributes)
        updated_attrs["review_status"] = verdict
        updated_attrs["review_reason"] = reason
        updated_attrs["review_location"] = f"{rel_path}:{start_line}"
        updated_attrs["false_positive"] = verdict == "false_positive"

        raw_hyp = args.get("exploit_hypothesis")
        if verdict == "confirmed" and isinstance(raw_hyp, dict) and raw_hyp:
            updated_attrs["exploit_hypothesis"] = self._redactor.redact_mapping(raw_hyp)

        self._store.upsert_node(
            SecurityNode(
                node_id=sink_node.node_id,
                node_type=sink_node.node_type,
                layer=sink_node.layer,
                name=sink_node.name,
                attributes=updated_attrs,
                project_id=self._project_id,
            )
        )

        ev = Evidence(
            source="code-audit-review",
            location=f"{rel_path}:{start_line}",
            summary=f"[{verdict}] {reason}",
        )
        default_conf = 0.1 if verdict == "false_positive" else 0.95
        target_conf = float(args.get("confidence", default_conf))
        if not (0.0 <= target_conf <= 1.0):
            raise ToolInputError(f"confidence must be between 0.0 and 1.0, got {target_conf!r}.")

        for edge in self._store.outgoing(sink_id, project_id=self._project_id):
            if _edge_relation_name(edge) != RelationType.HAS_VULNERABILITY.value:
                continue
            merged_evidence = (*edge.evidence, ev)
            new_conf = (
                target_conf
                if verdict == "false_positive"
                else (
                    edge.confidence
                    if edge.origin == EdgeOrigin.DETERMINISTIC
                    else max(edge.confidence, target_conf)
                )
            )
            self._store.upsert_edge(
                SecurityEdge(
                    source_id=edge.source_id,
                    target_id=edge.target_id,
                    relation=edge.relation,
                    evidence=merged_evidence,
                    origin=edge.origin,
                    confidence=new_conf,
                    project_id=self._project_id,
                )
            )

        return {
            "sink_id": sink_id,
            "verdict": verdict,
            "false_positive": verdict == "false_positive",
            "confidence": target_conf,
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
    allowed_roots: Sequence[str | Path] | None = None,
    session: CodeAuditSessionState | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> list[AgentTool]:
    """Build the standard 11 controlled Wallbreaker tools for a workspace."""
    active_redactor = redactor if redactor is not None else RegexRedactor()
    active_session = session if session is not None else CodeAuditSessionState(max_file_bytes=max_file_bytes)
    return [
        QueryGraphTool(store, project_id, active_redactor),
        GetBackwardPathsTool(store, project_id),
        GetBlastRadiusTool(store, project_id, active_redactor),
        ListWorkspaceFilesTool(workspace_root, allowed_roots=allowed_roots),
        GetFileOutlineTool(
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
        ),
        SearchCodeTool(
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
        ),
        ReadCodeContextTool(
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
        ),
        FindCallersTool(
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
        ),
        InspectWafRulesTool(store, project_id, active_redactor),
        ReplayInSandboxTool(store, project_id, sandbox),
        RecordGateVerdictTool(store, project_id),
    ]


def build_code_audit_tools(
    store: GraphStore,
    project_id: str,
    workspace_root: str | Path,
    redactor: Redactor | None = None,
    allowed_roots: Sequence[str | Path] | None = None,
    session: CodeAuditSessionState | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> list[AgentTool]:
    """Build the 9 controlled source-code audit tools for a local workspace."""
    active_redactor = redactor if redactor is not None else RegexRedactor()
    active_session = session if session is not None else CodeAuditSessionState(max_file_bytes=max_file_bytes)
    return [
        ListWorkspaceFilesTool(workspace_root, allowed_roots=allowed_roots),
        GetFileOutlineTool(
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
        ),
        SearchCodeTool(
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
        ),
        ReadCodeContextTool(
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
        ),
        FindCallersTool(
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
        ),
        QueryGraphTool(store, project_id, active_redactor),
        GetBackwardPathsTool(store, project_id),
        RecordCodeFindingTool(
            store,
            project_id,
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
        ),
        ReviewAstFindingTool(
            store,
            project_id,
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
        ),
    ]


__all__ = [
    "CodeAuditSessionState",
    "FindCallersTool",
    "GetBackwardPathsTool",
    "GetBlastRadiusTool",
    "GetFileOutlineTool",
    "InspectWafRulesTool",
    "ListWorkspaceFilesTool",
    "QueryGraphTool",
    "ReadCodeContextTool",
    "RecordCodeFindingTool",
    "RecordGateVerdictTool",
    "ReplayInSandboxTool",
    "ReviewAstFindingTool",
    "SearchCodeTool",
    "build_code_audit_tools",
    "build_wallbreaker_tools",
]
