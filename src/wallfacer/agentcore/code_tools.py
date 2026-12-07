"""Confined workspace file helpers and code navigation / audit tools."""

from __future__ import annotations

import ast
import os
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from wallfacer.agentcore import AgentGuardrailError, Redactor, ToolInputError
from wallfacer.agentcore.graph_tools import (
    _edge_relation_name,
    _merge_preserving_authoritative_edge,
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
from wallfacer.paths import (
    canonical_path,
    files_match,
    finding_fingerprint,
    normalize_rel_path,
    sink_node_id,
)
from wallfacer.vulns import (
    AGENT_RULESET,
    AGENT_RULESET_VERSION,
    normalize_vuln_type,
)

AGENT_OWNED_ATTRIBUTES = frozenset(
    {
        "agent_reviewed",
        "agent_summary",
        "agent_confidence",
        "snippet",
        "call_chain",
        "auth_bypass_summary",
        "exploit_hypothesis",
        "review_status",
        "review_reason",
        "review_location",
        "false_positive",
        "suppressed",
        "review_evidence",
        "evidence_refs",
    }
)
"""Attribute keys owned by the LLM review layer.

A deterministic re-scan refreshes the facts it owns but must never erase a
review verdict, a hypothesis, or the evidence trail that explains it.
"""

if TYPE_CHECKING:
    from wallfacer.graph import GraphStore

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


def _merge_line_ranges(ranges: Sequence[tuple[int, int]]) -> list[tuple[int, int]]:
    """Merge overlapping or adjacent inclusive line ranges into a sorted minimal list."""
    merged: list[tuple[int, int]] = []
    for low, high in sorted(ranges):
        if merged and low <= merged[-1][1] + 1:
            prev_low, prev_high = merged[-1]
            merged[-1] = (prev_low, max(prev_high, high))
            continue
        merged.append((low, high))
    return merged


@dataclass(slots=True)
class CodeAuditSessionState:
    """Shared per-session state tracking inspected files, read ranges, and parsed AST caches.

    ``inspected_files`` is the file-level "a tool looked at this" set kept for the
    configuration-recon tools. The code-audit write-back contract is stricter: it
    only trusts :meth:`mark_read`, which records the exact line ranges actually
    returned by ``read_code_context``. A ``search_code`` hit is recorded in
    ``searched_files`` and deliberately does **not** unlock a write-back.
    """

    inspected_files: set[Path] = field(default_factory=set)
    ast_cache: dict[Path, tuple[list[str], ast.Module | None]] = field(default_factory=dict)
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    read_ranges: dict[Path, list[tuple[int, int]]] = field(default_factory=dict)
    searched_files: set[Path] = field(default_factory=set)

    def mark_inspected(self, path: Path) -> None:
        """Record that ``path`` has been read/inspected by an agent tool."""
        self.inspected_files.add(path.resolve())

    def has_inspected(self, path: Path) -> bool:
        """Return whether ``path`` has been inspected during this audit session."""
        return path.resolve() in self.inspected_files

    def mark_read(self, path: Path, start_line: int, end_line: int) -> None:
        """Record that inclusive lines ``start_line..end_line`` of ``path`` were actually read."""
        resolved = path.resolve()
        self.inspected_files.add(resolved)
        if start_line < 1:
            return
        end = max(start_line, end_line)
        self.read_ranges[resolved] = _merge_line_ranges(
            [*(self.read_ranges.get(resolved) or []), (start_line, end)]
        )

    def mark_searched(self, path: Path) -> None:
        """Record that ``path`` produced a search hit without its lines being read."""
        self.searched_files.add(path.resolve())

    def has_searched(self, path: Path) -> bool:
        """Return whether ``path`` produced a search hit in this session."""
        return path.resolve() in self.searched_files

    def has_read(self, path: Path) -> bool:
        """Return whether any line of ``path`` was actually read in this session."""
        return path.resolve() in self.read_ranges

    def read_ranges_for(self, path: Path) -> tuple[tuple[int, int], ...]:
        """Return the merged inclusive line ranges actually read from ``path``."""
        return tuple(self.read_ranges.get(path.resolve()) or ())

    def has_read_range(self, path: Path, start_line: int, end_line: int) -> bool:
        """Return whether ``start_line..end_line`` is fully covered by actual reads."""
        if start_line < 1 or end_line < start_line:
            return False
        cursor = start_line
        for low, high in self.read_ranges.get(path.resolve()) or ():
            if high < cursor:
                continue
            if low > cursor:
                return False
            cursor = high + 1
            if cursor > end_line:
                return True
        return cursor > end_line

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


def normalize_roots(
    workspace_root: str | Path,
    allowed_roots: Sequence[str | Path] | None = None,
) -> tuple[Path, ...]:
    """Resolve and deduplicate workspace root and allowed code roots."""
    roots: list[Path] = []
    seen: set[Path] = set()
    for raw in (workspace_root, *(allowed_roots or ())):
        resolved = Path(raw).resolve()
        if resolved not in seen:
            seen.add(resolved)
            roots.append(resolved)
    return tuple(roots)


def display_path(candidate: Path, matched_root: Path) -> str:
    """Return the canonical ``{repo_id}/{rel_path}`` coordinate of ``candidate``."""
    rel = candidate.relative_to(matched_root).as_posix()
    if rel == ".":
        return matched_root.name
    return canonical_path(matched_root.name, rel)


def _line_ranges_overlap(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    """Return True when two source line ranges intersect; 0 means "unknown"."""
    if a_start <= 0 or b_start <= 0:
        return False
    a_end = max(a_end, a_start)
    b_end = max(b_end, b_start)
    return a_start <= b_end and b_start <= a_end


def _paths_match(a: str, b: str) -> bool:
    """Return whether two file references denote the same canonical coordinate."""
    return files_match(a, b)


def resolve_confined_path(roots: Sequence[Path], raw_path: str | None) -> tuple[Path, Path]:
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

    # Canonical coordinates '{repo_id}/{rel_path}' resolve against the owning root.
    normalized_posix = normalize_rel_path(raw_str)
    for root in roots:
        if root.is_file():
            if normalized_posix == root.name:
                if _is_secret_env_file(root):
                    raise AgentGuardrailError(f"Secret env file access blocked: {raw_path!r}.")
                return root, root
            continue
        prefix = f"{root.name}/"
        if not normalized_posix.startswith(prefix):
            continue
        candidate = (root / normalized_posix[len(prefix) :]).resolve()
        if not candidate.is_relative_to(root):
            continue
        if _is_secret_env_file(candidate):
            raise AgentGuardrailError(f"Secret env file access blocked: {raw_path!r}.")
        if candidate.exists():
            return candidate, root

    if primary_candidate.exists():
        return primary_candidate, primary_root

    # Check additional repo_paths roots (matching either '<repo_name>/<rel>' or '<rel>')
    for ext_root in roots[1:]:
        if ext_root.is_file():
            if normalized_posix == ext_root.name:
                if _is_secret_env_file(ext_root):
                    raise AgentGuardrailError(f"Secret env file access blocked: {raw_path!r}.")
                return ext_root, ext_root
            continue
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


def iter_confined_files(
    roots: Sequence[Path],
    subdir: str | None = None,
    extensions: set[str] | None = None,
) -> list[tuple[Path, str]]:
    """List workspace-confined source files under ``roots`` as ``(resolved_path, canonical_rel)``."""
    seen_files: set[Path] = set()
    collected: list[tuple[Path, str]] = []

    if subdir is not None and str(subdir).strip():
        base, matched_root = resolve_confined_path(roots, subdir)
        if not base.exists():
            raise ToolInputError(f"Workspace path not found: {subdir!r}.")
        targets: list[tuple[Path, Path]] = [(base, matched_root)]
    else:
        # Walk the most specific root first so a nested repository owns its files
        # (the collector attributes them to the repository root, not the workspace).
        targets = [
            (root, root)
            for root in sorted(roots, key=lambda r: len(str(r)), reverse=True)
            if root.exists()
        ]
    for base, matched_root in targets:
        if base.is_file():
            resolved = base.resolve()
            if resolved in seen_files or _is_secret_env_file(resolved):
                continue
            if extensions and resolved.suffix.lower() not in extensions:
                continue
            seen_files.add(resolved)
            collected.append((resolved, display_path(resolved, matched_root)))
            continue

        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
            cur = Path(dirpath)
            for fname in sorted(filenames):
                fpath = cur / fname
                if _is_secret_env_file(fpath):
                    continue
                resolved = fpath.resolve()
                if (
                    resolved in seen_files
                    or not resolved.is_relative_to(matched_root)
                    or _is_secret_env_file(resolved)
                ):
                    continue
                if extensions and resolved.suffix.lower() not in extensions:
                    continue
                seen_files.add(resolved)
                collected.append((resolved, display_path(resolved, matched_root)))
    return collected


_normalize_roots = normalize_roots
_display_path = display_path
_resolve_confined_path = resolve_confined_path
_iter_confined_files = iter_confined_files


def _call_dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _call_dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    if isinstance(node, ast.Call):
        return _call_dotted_name(node.func)
    return ""


EVIDENCE_REFS_HINT = (
    "evidence_refs must be a non-empty list of references to source you actually read, "
    "each as 'path:start-end' (or {'path': ..., 'start_line': ..., 'end_line': ...})."
)


def parse_evidence_ref(raw: Any) -> tuple[str, int, int]:
    """Parse one evidence reference into ``(path, start_line, end_line)``."""
    if isinstance(raw, dict):
        path = str(raw.get("path") or raw.get("file_path") or "").strip()
        if not path:
            raise ToolInputError(f"evidence_refs entry is missing 'path': {raw!r}.")
        try:
            start = int(raw["start_line"])
            end = int(raw.get("end_line", start))
        except (KeyError, TypeError, ValueError) as exc:
            raise ToolInputError(
                f"evidence_refs entry needs integer 'start_line'/'end_line': {raw!r}."
            ) from exc
        return path, start, end

    text = str(raw).strip()
    if not text:
        raise ToolInputError("evidence_refs entries must be non-empty.")
    path, sep, span = text.rpartition(":")
    if not sep or not path.strip():
        raise ToolInputError(f"evidence_refs entry must look like 'path:start-end': {raw!r}.")
    start_text, dash, end_text = span.partition("-")
    try:
        start = int(start_text)
        end = int(end_text) if dash and end_text.strip() else start
    except ValueError as exc:
        raise ToolInputError(f"evidence_refs entry has a non-integer line span: {raw!r}.") from exc
    return path.strip(), start, end


def verify_evidence_refs(
    raw_refs: Any,
    *,
    roots: Sequence[Path],
    session: CodeAuditSessionState | None,
    max_file_bytes: int,
    anchor_path: Path,
    anchor_display: str,
    anchor_start: int,
    anchor_end: int,
    tool_name: str,
) -> tuple[tuple[str, ...], tuple[Evidence, ...]]:
    """Validate machine-checkable ``evidence_refs`` for a write-back tool call.

    Every reference must resolve inside the confined workspace, point at a real file
    with an in-range line span, and — when a session is present — be covered by lines
    the agent actually read through ``read_code_context``. At least one reference must
    cover the anchor range being written back, so a finding can never be justified by
    unrelated evidence.

    Returns the canonical ``path:start-end`` references and matching :class:`Evidence`.
    """
    if not isinstance(raw_refs, (list, tuple)) or not raw_refs:
        raise ToolInputError(f"{tool_name} requires evidence_refs. {EVIDENCE_REFS_HINT}")

    canonical: list[str] = []
    evidences: list[Evidence] = []
    seen: set[str] = set()
    anchor_resolved = anchor_path.resolve()
    anchor_covered = False

    for raw in raw_refs:
        ref_path, start, end = parse_evidence_ref(raw)
        try:
            candidate, matched_root = _resolve_confined_path(roots, ref_path)
        except AgentGuardrailError as exc:
            raise ToolInputError(f"evidence_refs entry rejected: {exc}") from exc
        if not candidate.is_file():
            raise ToolInputError(f"evidence_refs entry points at a missing file: {ref_path!r}.")
        lines = _read_confined_text(candidate, ref_path, max_file_bytes).splitlines()
        if start < 1 or end < start or end > len(lines):
            raise ToolInputError(
                f"evidence_refs entry {ref_path}:{start}-{end} is out of range (1..{len(lines)})."
            )
        if session is not None and not session.has_read_range(candidate, start, end):
            raise ToolInputError(
                f"evidence_refs entry {ref_path}:{start}-{end} was not read via read_code_context; "
                "a search_code hit does not count as reading those lines."
            )

        rel = _display_path(candidate, matched_root)
        ref = f"{rel}:{start}-{end}"
        if candidate.resolve() == anchor_resolved and start <= anchor_start and end >= anchor_end:
            anchor_covered = True
        if ref in seen:
            continue
        seen.add(ref)
        canonical.append(ref)
        evidences.append(
            Evidence(
                source="code-audit-read",
                location=ref,
                summary=f"Agent read {rel} lines {start}-{end} before write-back",
                raw_ref=ref,
            )
        )

    if not anchor_covered:
        raise ToolInputError(
            f"{tool_name} requires an evidence_refs entry covering the written range "
            f"{anchor_display}:{anchor_start}-{anchor_end}."
        )
    return tuple(canonical), tuple(evidences)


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
            self._session.mark_read(candidate, start, end)

        rel_display = _display_path(candidate, matched_root)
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
        rel_display = _display_path(candidate, matched_root)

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
                        self._session.mark_searched(fpath)
                    return {
                        "pattern": pattern,
                        "count": len(matches),
                        "skipped_large_files": skipped_large_files,
                        "matches": matches,
                        "evidences": evidences,
                    }
            if file_matched and self._session is not None:
                self._session.mark_searched(fpath)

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
            "evidence_refs": {
                "type": "array",
                "items": {"type": "string"},
                "description": (
                    "Source ranges actually read via read_code_context, as 'path:start-end'. "
                    "At least one entry must cover the recorded line range."
                ),
            },
        },
        "required": [
            "file_path",
            "start_line",
            "vuln_type",
            "sink_name",
            "summary",
            "evidence_refs",
        ],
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
        if self._session is not None and not self._session.has_read_range(
            candidate, start_line, end_line
        ):
            raise ToolInputError(
                f"Lines {start_line}-{end_line} of {args['file_path']!r} must be read via "
                "read_code_context before calling record_code_finding; a search_code hit does "
                "not count as reading those lines."
            )

        vuln_type_raw = str(args["vuln_type"]).strip()
        vuln_type = normalize_vuln_type(vuln_type_raw)
        sink_name = self._redactor.redact_text(str(args["sink_name"]).strip())
        summary = self._redactor.redact_text(str(args["summary"]).strip())
        if not vuln_type_raw or not sink_name or not summary:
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

        rel_path = _display_path(candidate, matched_root)
        evidence_refs, ref_evidences = verify_evidence_refs(
            args.get("evidence_refs"),
            roots=self._roots,
            session=self._session,
            max_file_bytes=self._max_file_bytes,
            anchor_path=candidate,
            anchor_display=rel_path,
            anchor_start=start_line,
            anchor_end=end_line,
            tool_name="record_code_finding",
        )
        raw_snippet = "\n".join(lines[start_line - 1 : end_line])
        redacted_snippet = self._redactor.redact_text(raw_snippet)
        service = str(
            args.get("service")
            or (ep_node.attributes.get("service", "") if ep_node is not None else "")
        )

        # Deduplicate against any existing SARIF/AST CODE_SINK whose line range
        # overlaps the audited finding on the same file: an agent finding that
        # re-reports a known sink (with a wider or narrower range) must reuse the
        # existing sink node instead of creating a duplicate chain.
        requested_sink_id = str(args.get("sink_id") or "").strip() or None
        existing_same_loc = next(
            (
                n
                for n in self._store.list_nodes(project_id=self._project_id)
                if n.node_type == NodeType.CODE_SINK
                and _paths_match(str(n.attributes.get("file", "")), rel_path)
                and _line_ranges_overlap(
                    int(n.attributes.get("line") or 0),
                    int(n.attributes.get("end_line") or 0) or int(n.attributes.get("line") or 0),
                    start_line,
                    end_line,
                )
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
            finding_key = finding_fingerprint(rel_path, start_line, end_line)
            sink_id = requested_sink_id or sink_node_id(finding_key, vuln_type)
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
            "finding_key": str(base_attrs.get("finding_key") or finding_fingerprint(rel_path, start_line, end_line)),
            "file": str(base_attrs.get("file") or rel_path),
            "line": int(base_attrs.get("line") or start_line),
            "end_line": end_line,
            "vuln_type": str(base_attrs.get("vuln_type") or vuln_type),
            "vuln_type_raw": str(base_attrs.get("vuln_type_raw") or vuln_type_raw),
            "service": service or str(base_attrs.get("service") or ""),
            "message": str(base_attrs.get("message") or summary),
            "agent_summary": summary,
            "snippet": redacted_snippet,
            "detector": str(base_attrs.get("detector") or "code-audit-agent"),
            "ruleset": str(base_attrs.get("ruleset") or AGENT_RULESET),
            "ruleset_version": str(base_attrs.get("ruleset_version") or AGENT_RULESET_VERSION),
            "agent_reviewed": True,
            "evidence_refs": list(evidence_refs),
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
            attr_owners={key: "agent" for key in AGENT_OWNED_ATTRIBUTES if key in merged_attrs},
            evidence=(ev, *ref_evidences),
        )
        vuln_node = SecurityNode(
            node_id=vuln_id,
            node_type=NodeType.VULNERABILITY,
            layer=ControlLayer.CODE,
            name=f"{merged_attrs['vuln_type']} ({rule_id})",
            attributes={
                "rule_id": rule_id,
                "vuln_type": merged_attrs["vuln_type"],
                "vuln_type_raw": merged_attrs["vuln_type_raw"],
                "file": merged_attrs["file"],
                "line": merged_attrs["line"],
                "detector": merged_attrs["detector"],
                "ruleset": merged_attrs["ruleset"],
                "ruleset_version": merged_attrs["ruleset_version"],
            },
            project_id=self._project_id,
            evidence=(ev,),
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
            "evidence_refs": list(evidence_refs),
            "evidences": [
                {
                    "source": item.source,
                    "location": item.location,
                    "summary": item.summary,
                }
                for item in (ev, *ref_evidences)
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
            "evidence_refs": {
                "type": "array",
                "items": {"type": "string"},
                "description": (
                    "Source ranges actually read via read_code_context, as 'path:start-end'. "
                    "At least one entry must cover the reviewed line."
                ),
            },
        },
        "required": [
            "sink_id",
            "verdict",
            "file_path",
            "start_line",
            "reason",
            "evidence_refs",
        ],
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

        rel_path = _display_path(candidate, matched_root)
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
        if self._session is not None and not self._session.has_read_range(
            candidate, start_line, start_line
        ):
            raise ToolInputError(
                f"Line {start_line} of {args['file_path']!r} must be read via read_code_context "
                "before calling review_ast_finding; a search_code hit does not count as reading "
                "that line."
            )
        default_conf = 0.1 if verdict == "false_positive" else 0.95
        raw_conf = args.get("confidence", default_conf)
        try:
            target_conf = float(default_conf if raw_conf is None else raw_conf)
        except (TypeError, ValueError) as exc:
            raise ToolInputError(f"confidence must be a number, got {raw_conf!r}.") from exc
        if not (0.0 <= target_conf <= 1.0):
            raise ToolInputError(f"confidence must be between 0.0 and 1.0, got {target_conf!r}.")

        evidence_refs, ref_evidences = verify_evidence_refs(
            args.get("evidence_refs"),
            roots=self._roots,
            session=self._session,
            max_file_bytes=self._max_file_bytes,
            anchor_path=candidate,
            anchor_display=rel_path,
            anchor_start=start_line,
            anchor_end=start_line,
            tool_name="review_ast_finding",
        )
        updated_attrs = dict(sink_node.attributes)
        updated_attrs["review_status"] = verdict
        updated_attrs["review_reason"] = reason
        updated_attrs["review_location"] = f"{rel_path}:{start_line}"
        updated_attrs["false_positive"] = verdict == "false_positive"
        updated_attrs["suppressed"] = verdict == "false_positive"
        updated_attrs["evidence_refs"] = list(evidence_refs)

        raw_hyp = args.get("exploit_hypothesis")
        if verdict == "confirmed" and isinstance(raw_hyp, dict) and raw_hyp:
            updated_attrs["exploit_hypothesis"] = self._redactor.redact_mapping(raw_hyp)

        ev = Evidence(
            source="code-audit-review",
            location=f"{rel_path}:{start_line}",
            summary=f"[{verdict}] {reason}",
        )
        updated_attrs["review_evidence"] = {
            "source": ev.source,
            "location": ev.location,
            "summary": ev.summary,
        }

        self._store.upsert_node(
            SecurityNode(
                node_id=sink_node.node_id,
                node_type=sink_node.node_type,
                layer=sink_node.layer,
                name=sink_node.name,
                attributes=updated_attrs,
                project_id=self._project_id,
                attr_owners={
                    key: "agent"
                    for key in AGENT_OWNED_ATTRIBUTES
                    if key in updated_attrs
                },
                evidence=(ev, *ref_evidences),
            )
        )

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
            "evidence_refs": list(evidence_refs),
            "evidences": [
                {
                    "source": item.source,
                    "location": item.location,
                    "summary": item.summary,
                }
                for item in (ev, *ref_evidences)
            ],
        }


__all__ = [
    "DEFAULT_MAX_FILE_BYTES",
    "EVIDENCE_REFS_HINT",
    "CodeAuditSessionState",
    "FindCallersTool",
    "GetFileOutlineTool",
    "ListWorkspaceFilesTool",
    "ReadCodeContextTool",
    "RecordCodeFindingTool",
    "ReviewAstFindingTool",
    "SearchCodeTool",
    "_call_dotted_name",
    "_display_path",
    "_is_secret_env_file",
    "_iter_confined_files",
    "_merge_line_ranges",
    "_normalize_extensions",
    "_normalize_roots",
    "_paths_match",
    "_read_confined_text",
    "_resolve_confined_path",
    "display_path",
    "iter_confined_files",
    "normalize_roots",
    "parse_evidence_ref",
    "resolve_confined_path",
    "verify_evidence_refs",
]
