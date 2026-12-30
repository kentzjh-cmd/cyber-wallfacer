"""Confined workspace file helpers and read-only code navigation tools."""

from __future__ import annotations

import ast
import re
import shutil
from collections.abc import Sequence
from pathlib import Path, PurePosixPath
from typing import Any

from wallfacer.agentcore import Redactor, ToolInputError
from wallfacer.agentcore.code_files import (
    _MAX_SEARCH_LINE_CHARS,
    _clip_line,
    _fast_list_confined_files,
    _matches_any_glob,
    _matches_glob_pattern,
    _split_glob_list,
    fast_candidate_files,
)
from wallfacer.agentcore.code_search import CodeSearchEngine
from wallfacer.agentcore.code_search import _parse_rg_null_line as _parse_rg_null_line
from wallfacer.agentcore.code_write_tools import (
    AGENT_OWNED_ATTRIBUTES,
    RecordCodeFindingTool,
    ReviewAstFindingTool,
)
from wallfacer.agentcore.tool_context import (
    ToolContext,
    parse_bounded_int,
    require_non_empty_str,
)
from wallfacer.guardrails.confinement import (
    DEFAULT_MAX_FILE_BYTES,
    EVIDENCE_REFS_HINT,
    CodeAuditSessionState,
    _display_path,
    _iter_confined_files,
    _merge_line_ranges,
    _normalize_extensions,
    _normalize_roots,
    _paths_match,
    _read_confined_text,
    _resolve_confined_path,
    display_path,
    is_secret_env_file,
    iter_confined_files,
    normalize_roots,
    parse_evidence_ref,
    resolve_confined_path,
    verify_evidence_refs,
)

_DEFAULT_READ_LINES = 80
_MAX_READ_LINES = 80
_MAX_READ_LINE_CHARS = 2_000

_OUTLINE_FALLBACK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "class",
        re.compile(
            r"^\s*(?:export\s+)?(?:default\s+)?"
            r"(?:(?:public|protected|private|abstract|final|sealed|readonly|static)\s+)*"
            r"(?:class|interface|trait|enum|struct|type)\s+([A-Za-z_][A-Za-z0-9_]*)"
        ),
    ),
    (
        "method",
        re.compile(
            r"^\s*func\s+\([^)]+\)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("
        ),
    ),
    (
        "function",
        re.compile(
            r"^\s*(?:export\s+)?(?:default\s+)?"
            r"(?:(?:public|protected|private|static|abstract|final|override|async|synchronized|extern|inline)\s+)*"
            r"(?:function|def|func|fn)\s+(?:&\s*)?([A-Za-z_][A-Za-z0-9_]*)"
        ),
    ),
    (
        "function",
        re.compile(
            r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>"
        ),
    ),
)
_RG_EXECUTABLE: str | None = shutil.which("rg")
_GREP_EXECUTABLE: str | None = shutil.which("grep")
_UNSET: Any = object()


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
    description = (
        "Read redacted source snippet within the project workspace or configured repo paths "
        "(supports start_line/end_line or offset/limit; defaults to and hard-caps at 80 lines "
        "per call, hinting remaining_range when more lines exist)."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "start_line": {"type": "integer", "default": 1},
            "end_line": {"type": "integer", "default": _DEFAULT_READ_LINES},
            "offset": {
                "type": "integer",
                "minimum": 1,
                "description": "1-based starting line alias for start_line.",
            },
            "limit": {
                "type": "integer",
                "minimum": 1,
                "maximum": _MAX_READ_LINES,
                "description": "Optional maximum lines to read when end_line is omitted.",
            },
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
        self._ctx = ToolContext.create(
            workspace_root,
            redactor=redactor,
            allowed_roots=allowed_roots,
            session=session,
            max_file_bytes=max_file_bytes,
        )
        self._roots = self._ctx.roots
        self._redactor = self._ctx.redactor
        self._session = self._ctx.session
        self._max_file_bytes = self._ctx.max_file_bytes

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_path = str(args["path"])
        candidate, matched_root = self._ctx.resolve_path(
            raw_path, require_file=True, label="Source file"
        )

        lines = self._ctx.read_text(candidate, raw_path).splitlines()
        if not lines:
            start, end = 0, 0
            redacted_snippet = ""
            truncated = False
        else:
            raw_start = args.get("start_line")
            if raw_start is None:
                raw_start = args.get("offset", 1)
            raw_end = args.get("end_line")
            raw_limit = args.get("limit")
            try:
                start = max(1, min(len(lines), int(1 if raw_start is None else raw_start)))
                if raw_end is not None:
                    requested_end = int(raw_end)
                elif raw_limit is not None:
                    requested_end = start + max(1, int(raw_limit)) - 1
                else:
                    requested_end = start + _DEFAULT_READ_LINES - 1
            except (TypeError, ValueError) as exc:
                raise ToolInputError(f"start_line/end_line/offset/limit must be integers: {exc}") from exc
            max_read_chars = 32_000
            capped_end = max(start, min(len(lines), requested_end, start + _MAX_READ_LINES - 1))
            truncated = requested_end > capped_end
            collected: list[str] = []
            total_chars = 0
            actual_end = start - 1
            for idx in range(start, capped_end + 1):
                clipped = _clip_line(lines[idx - 1], _MAX_READ_LINE_CHARS)
                formatted = self._redactor.redact_text(f"{idx}: {clipped}")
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
        result: dict[str, Any] = {
            "path": rel_display,
            "start_line": start,
            "end_line": end,
            "total_lines": len(lines),
            "truncated": truncated,
            "content": redacted_snippet,
            "evidence_count": 1 if end >= start and start > 0 else 0,
        }
        if end < len(lines):
            result["next_start_line"] = end + 1
            result["remaining_range"] = f"{end + 1}-{len(lines)}"
        return result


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
        self._ctx = ToolContext.create(
            workspace_root,
            redactor=redactor,
            allowed_roots=allowed_roots,
            session=session,
            max_file_bytes=max_file_bytes,
            require_session=True,
        )
        self._roots = self._ctx.roots
        self._redactor = self._ctx.redactor
        self._session: CodeAuditSessionState = (
            self._ctx.session if self._ctx.session is not None else CodeAuditSessionState()
        )
        self._max_file_bytes = self._ctx.max_file_bytes

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        candidate, matched_root = self._ctx.resolve_path(
            str(args["path"]), require_file=True, label="Source file"
        )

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
                for sym_kind, sym_re in _OUTLINE_FALLBACK_PATTERNS:
                    match = sym_re.match(raw_line)
                    if match:
                        symbols.append(
                            {
                                "kind": sym_kind,
                                "name": match.group(1),
                                "signature": _clip_line(
                                    self._redactor.redact_text(raw_line.strip()),
                                    240,
                                ),
                                "decorators": [],
                                "start_line": idx,
                                "end_line": idx,
                            }
                        )
                        break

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
    description = (
        "List files inside the workspace and configured repo paths excluding caches and secret "
        ".env files. Supports glob 'pattern' filtering and 'max_depth' directory-tree summaries "
        "for fast navigation of large repositories."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "subdir": {"type": "string"},
            "pattern": {
                "type": "string",
                "description": "Optional glob pattern (e.g. '*.php', '**/admin/**', '*caddy*').",
            },
            "exclude_pattern": {
                "type": "string",
                "description": (
                    "Optional glob pattern (or comma-separated globs) to exclude noisy paths "
                    "(e.g. '**/includes/**,**/vendor/**,**/langs/**')."
                ),
            },
            "extensions": {"type": "array", "items": {"type": "string"}},
            "max_depth": {
                "type": "integer",
                "minimum": 1,
                "description": (
                    "Optional max path depth (1=top-level). Deeper files are rolled up into "
                    "compact subdirectory counts so large repos fit in a single call."
                ),
            },
            "max_results": {"type": "integer", "default": 150},
        },
    }

    def __init__(
        self,
        workspace_root: str | Path,
        allowed_roots: Sequence[str | Path] | None = None,
        rg_executable: str | None = _UNSET,
    ) -> None:
        self._ctx = ToolContext.create(workspace_root, allowed_roots=allowed_roots)
        self._roots = self._ctx.roots
        self._rg_executable = _RG_EXECUTABLE if rg_executable is _UNSET else rg_executable

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        subdir = str(args["subdir"]) if args.get("subdir") is not None else None
        pattern = str(args.get("pattern") or "").strip()
        exclude_patterns = _split_glob_list(str(args.get("exclude_pattern") or ""))
        extensions = _normalize_extensions(args.get("extensions"))
        raw_depth = args.get("max_depth")
        max_depth = (
            parse_bounded_int(args, "max_depth", 1, minimum=1)
            if raw_depth is not None
            else None
        )
        max_results = parse_bounded_int(args, "max_results", 150, minimum=1, maximum=300)
        all_files = _fast_list_confined_files(
            self._roots, subdir=subdir, extensions=extensions, rg_executable=self._rg_executable
        )
        if pattern:
            all_files = [(fp, rel) for fp, rel in all_files if _matches_glob_pattern(rel, pattern)]
        if exclude_patterns:
            all_files = [
                (fp, rel) for fp, rel in all_files if not _matches_any_glob(rel, exclude_patterns)
            ]

        if max_depth is not None:
            sub_parts = (
                PurePosixPath(subdir.strip().replace("\\", "/").strip("/")).parts
                if subdir is not None and subdir.strip()
                else ()
            )
            if sub_parts == (".",):
                sub_parts = ()
            depth_base_len = len(sub_parts)
            shallow_files: list[str] = []
            dir_counts: dict[str, int] = {}
            for _, rel in all_files:
                parts = PurePosixPath(rel).parts
                # Account for optional prepended workspace root name in display_path.
                if sub_parts and len(parts) > depth_base_len and parts[:depth_base_len] == sub_parts:
                    rel_parts = parts[depth_base_len:]
                    base_prefix_len = depth_base_len
                elif (
                    sub_parts
                    and len(parts) > depth_base_len + 1
                    and parts[1 : 1 + depth_base_len] == sub_parts
                ):
                    rel_parts = parts[1 + depth_base_len :]
                    base_prefix_len = 1 + depth_base_len
                else:
                    rel_parts = parts[1:] if len(parts) > 1 else parts
                    base_prefix_len = 1
                if len(rel_parts) <= max_depth:
                    shallow_files.append(rel)
                else:
                    dir_key = "/".join(parts[: base_prefix_len + max_depth]) + "/"
                    dir_counts[dir_key] = dir_counts.get(dir_key, 0) + 1
            selected_files = shallow_files[:max_results]
            dir_summary = [
                {"dir": d, "file_count": dir_counts[d]}
                for d in sorted(dir_counts)[:max_results]
            ]
            return {
                "count": len(selected_files),
                "total_matching_files": len(all_files),
                "truncated": len(shallow_files) > max_results or len(dir_counts) > max_results,
                "files": selected_files,
                "directories": dir_summary,
            }

        selected = [rel for _, rel in all_files[:max_results]]
        return {
            "count": len(selected),
            "total_matching_files": len(all_files),
            "truncated": len(all_files) > max_results,
            "files": selected,
        }


class SearchCodeTool:
    """Search confined workspace files with literal or regex matching and automatic secret redaction."""

    name = "search_code"
    description = (
        "Search source files inside allowed workspace roots for a literal or regex pattern. "
        "Supports 'glob'/'exclude_glob' filtering, 'case_sensitive', 'output_mode' "
        "('content' | 'files_with_matches' | 'count'), 'context_lines' (0-5), "
        "'max_matches_per_file' (prevents one noisy file from consuming all results), and 'offset' pagination."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "pattern": {"type": "string"},
            "subdir": {"type": "string"},
            "glob": {
                "type": "string",
                "description": "Optional glob pattern restricting searched files (e.g. '*.php').",
            },
            "exclude_glob": {
                "type": "string",
                "description": (
                    "Optional glob (or comma-separated globs) excluding noisy directories/files "
                    "(e.g. '**/includes/**,**/vendor/**,**/langs/**')."
                ),
            },
            "extensions": {"type": "array", "items": {"type": "string"}},
            "is_regex": {"type": "boolean", "default": False},
            "case_sensitive": {"type": "boolean", "default": True},
            "output_mode": {
                "type": "string",
                "enum": ["content", "files_with_matches", "count"],
                "default": "content",
            },
            "context_lines": {
                "type": "integer",
                "default": 3,
                "minimum": 0,
                "maximum": 5,
            },
            "max_matches": {"type": "integer", "default": 20},
            "max_matches_per_file": {
                "type": "integer",
                "minimum": 1,
                "description": (
                    "Optional cap on returned content matches per file so a single large file "
                    "cannot drown out hits in other files."
                ),
            },
            "offset": {
                "type": "integer",
                "default": 0,
                "minimum": 0,
                "description": "Skip the first N matching items/files for pagination.",
            },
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
        rg_executable: str | None = _UNSET,
        grep_executable: str | None = _UNSET,
    ) -> None:
        self._roots = _normalize_roots(workspace_root, allowed_roots)
        self._redactor = redactor
        self._session = session
        self._max_file_bytes = max(1, max_file_bytes)
        self._rg_executable = _RG_EXECUTABLE if rg_executable is _UNSET else rg_executable
        self._grep_executable = _GREP_EXECUTABLE if grep_executable is _UNSET else grep_executable

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        engine = CodeSearchEngine(
            self._roots,
            self._redactor,
            session=self._session,
            max_file_bytes=self._max_file_bytes,
            rg_executable=self._rg_executable,
            grep_executable=self._grep_executable,
        )
        return engine.execute(args)


class FindCallersTool:
    """Locate callers of a target function or method symbol across allowed workspace files."""

    name = "find_callers"
    description = (
        "Find callers of a function or method symbol across files in allowed workspace roots "
        "(pre-filtered with rg/grep for fast large-repo lookup)."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "symbol": {"type": "string"},
            "subdir": {"type": "string"},
            "glob": {
                "type": "string",
                "description": "Optional glob pattern restricting searched files (e.g. '*.php').",
            },
            "exclude_glob": {
                "type": "string",
                "description": "Optional glob (or comma-separated globs) to exclude noisy paths.",
            },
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
        rg_executable: str | None = _UNSET,
        grep_executable: str | None = _UNSET,
    ) -> None:
        self._rg_executable = _RG_EXECUTABLE if rg_executable is _UNSET else rg_executable
        self._grep_executable = _GREP_EXECUTABLE if grep_executable is _UNSET else grep_executable
        self._ctx = ToolContext.create(
            workspace_root,
            redactor=redactor,
            allowed_roots=allowed_roots,
            session=session,
            max_file_bytes=max_file_bytes,
            require_session=True,
        )
        self._roots = self._ctx.roots
        self._redactor = self._ctx.redactor
        self._session: CodeAuditSessionState = (
            self._ctx.session if self._ctx.session is not None else CodeAuditSessionState()
        )
        self._max_file_bytes = self._ctx.max_file_bytes

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_symbol = require_non_empty_str(args, "symbol").removesuffix("()")
        if not raw_symbol:
            raise ToolInputError("Target symbol for find_callers must be non-empty.")
        short_symbol = raw_symbol.split(".")[-1]
        subdir = str(args["subdir"]) if args.get("subdir") is not None else None
        glob_pat = str(args.get("glob") or "").strip()
        exclude_globs = _split_glob_list(str(args.get("exclude_glob") or ""))
        max_results = min(200, max(1, int(args.get("max_results", 50))))
        fallback_re = re.compile(rf"\b{re.escape(short_symbol)}\s*\(")

        callers: list[dict[str, Any]] = []
        evidences: list[dict[str, str]] = []

        fast_hits = fast_candidate_files(
            self._roots,
            pattern=short_symbol,
            fixed_strings=True,
            case_sensitive=True,
            subdir=subdir,
            glob_pat=glob_pat,
            exclude_globs=exclude_globs,
            max_file_bytes=self._max_file_bytes,
            rg_executable=self._rg_executable,
            grep_executable=self._grep_executable,
        )
        if fast_hits is not None:
            candidate_files = fast_hits[0]
        else:
            candidate_files = [
                (fp, rel)
                for fp, rel in _iter_confined_files(self._roots, subdir=subdir)
                if (not glob_pat or _matches_glob_pattern(rel, glob_pat))
                and (not exclude_globs or not _matches_any_glob(rel, exclude_globs))
            ]

        for fpath, rel in candidate_files:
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
                    snippet = _clip_line(
                        self._redactor.redact_text(line.strip()),
                        _MAX_SEARCH_LINE_CHARS,
                    )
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
            "evidence_count": min(25, len(callers)),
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
    "is_secret_env_file",
    "_iter_confined_files",
    "_merge_line_ranges",
    "_normalize_extensions",
    "_normalize_roots",
    "_paths_match",
    "_read_confined_text",
    "_resolve_confined_path",
    "display_path",
    "fast_candidate_files",
    "iter_confined_files",
    "normalize_roots",
    "parse_evidence_ref",
    "resolve_confined_path",
    "verify_evidence_refs",
]
