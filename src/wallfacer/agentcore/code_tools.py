"""Confined workspace file helpers and read-only code navigation tools."""

from __future__ import annotations

import ast
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from wallfacer.agentcore import Redactor, ToolInputError
from wallfacer.agentcore.code_write_tools import (
    AGENT_OWNED_ATTRIBUTES,
    RecordCodeFindingTool,
    ReviewAstFindingTool,
)
from wallfacer.agentcore.confinement import (
    DEFAULT_MAX_FILE_BYTES,
    EVIDENCE_REFS_HINT,
    CodeAuditSessionState,
    _display_path,
    _is_secret_env_file,
    _iter_confined_files,
    _merge_line_ranges,
    _normalize_extensions,
    _normalize_roots,
    _paths_match,
    _read_confined_text,
    _resolve_confined_path,
    display_path,
    iter_confined_files,
    normalize_roots,
    parse_evidence_ref,
    resolve_confined_path,
    verify_evidence_refs,
)

_OUTLINE_FALLBACK_RE = re.compile(
    r"^\s*(?:export\s+)?(?:async\s+)?(?:function|def|func|class|struct|type)\s+([A-Za-z_][A-Za-z0-9_]*)"
)


def _call_dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _call_dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    if isinstance(node, ast.Call):
        return _call_dotted_name(node.func)
    return ""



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
            truncated = False
        else:
            raw_start = args.get("start_line", 1)
            raw_end = args.get("end_line")
            try:
                start = max(1, min(len(lines), int(1 if raw_start is None else raw_start)))
                requested_end = start + 49 if raw_end is None else int(raw_end)
            except (TypeError, ValueError) as exc:
                raise ToolInputError(f"start_line/end_line must be integers: {exc}") from exc
            max_read_lines = 200
            max_read_chars = 16_000
            capped_end = max(start, min(len(lines), requested_end, start + max_read_lines - 1))
            truncated = requested_end > capped_end
            collected: list[str] = []
            total_chars = 0
            actual_end = start - 1
            for idx in range(start, capped_end + 1):
                formatted = self._redactor.redact_text(f"{idx}: {lines[idx - 1]}")
                projected = total_chars + len(formatted) + (1 if collected else 0)
                if collected and projected > max_read_chars:
                    truncated = True
                    break
                collected.append(formatted)
                total_chars = projected
                actual_end = idx
            end = actual_end
            redacted_snippet = "\n".join(collected)

        if self._session is not None and end >= start and start > 0:
            self._session.mark_read(candidate, start, end)

        rel_display = _display_path(candidate, matched_root)
        return {
            "path": rel_display,
            "start_line": start,
            "end_line": end,
            "total_lines": len(lines),
            "truncated": truncated,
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



__all__ = [
    "AGENT_OWNED_ATTRIBUTES",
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
