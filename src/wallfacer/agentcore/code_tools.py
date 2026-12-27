"""Confined workspace file helpers and read-only code navigation tools."""

from __future__ import annotations

import ast
import fnmatch
import re
import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path, PurePosixPath
from typing import Any

from wallfacer.agentcore import Redactor, ToolInputError
from wallfacer.agentcore.code_write_tools import (
    AGENT_OWNED_ATTRIBUTES,
    RecordCodeFindingTool,
    ReviewAstFindingTool,
)
from wallfacer.agentcore.confinement import (
    _SKIP_DIRS,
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

_MAX_READ_LINE_CHARS = 2_000
_MAX_SEARCH_LINE_CHARS = 500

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
_PCRE_ONLY_RE = re.compile(r"\\(?:[dDwWsSbBAZ]|x[0-9a-fA-F]{2})|\(\?")


def _clip_line(text: str, limit: int) -> str:
    """Truncate excessively long single lines (e.g. minified bundles) cleanly."""
    if len(text) <= limit:
        return text
    omitted = len(text) - limit
    return f"{text[:limit]}... [+{omitted} chars]"


def _split_glob_list(raw: str) -> tuple[str, ...]:
    """Parse a single or comma-separated glob pattern string into a clean tuple."""
    if not raw or not raw.strip():
        return ()
    return tuple(part.strip() for part in raw.split(",") if part.strip())


def _matches_glob_pattern(rel_posix: str, pattern: str) -> bool:
    """Match ``rel_posix`` (or its basename) against a glob ``pattern``."""
    pat = pattern.strip().replace("\\", "/")
    if not pat:
        return True
    p = PurePosixPath(rel_posix)
    if fnmatch.fnmatch(rel_posix, pat) or fnmatch.fnmatch(p.name, pat):
        return True
    try:
        if p.match(pat):
            return True
    except ValueError:
        pass
    if pat.startswith("**/") and fnmatch.fnmatch(rel_posix, pat[3:]):
        return True
    return False


def _matches_any_glob(rel_posix: str, patterns: Sequence[str]) -> bool:
    return any(_matches_glob_pattern(rel_posix, pat) for pat in patterns)


def _resolve_root_targets(
    roots: Sequence[Path],
    subdir: str | None,
) -> list[tuple[Path, Path]]:
    if subdir is not None and str(subdir).strip():
        base, matched_root = _resolve_confined_path(roots, subdir)
        if not base.exists():
            raise ToolInputError(f"Workspace path not found: {subdir!r}.")
        return [(base, matched_root)]
    return [
        (root, root)
        for root in sorted(roots, key=lambda r: len(str(r)), reverse=True)
        if root.exists()
    ]


def _fast_list_confined_files(
    roots: Sequence[Path],
    *,
    subdir: str | None = None,
    extensions: set[str] | None = None,
) -> list[tuple[Path, str]]:
    """List confined workspace files using ``rg --files`` when available, falling back to Python."""
    if not _RG_EXECUTABLE:
        return _iter_confined_files(roots, subdir=subdir, extensions=extensions)
    targets = _resolve_root_targets(roots, subdir)
    if not targets:
        return []

    argv_base: list[str] = [
        _RG_EXECUTABLE,
        "--files",
        "--no-config",
        "--no-messages",
        "--no-ignore",
        "--hidden",
        "--null",
        "--color=never",
    ]
    for skip_dir in sorted(_SKIP_DIRS):
        argv_base.extend(["--glob", f"!{skip_dir}/**", "--glob", f"!**/{skip_dir}/**"])
    if extensions:
        for ext in sorted(extensions):
            argv_base.extend(["--glob", f"*{ext}"])

    seen: set[Path] = set()
    results: list[tuple[Path, str]] = []
    for base, matched_root in targets:
        try:
            proc = subprocess.run(  # noqa: S603
                [*argv_base, str(base)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return _iter_confined_files(roots, subdir=subdir, extensions=extensions)
        if proc.returncode not in (0, 1):
            return _iter_confined_files(roots, subdir=subdir, extensions=extensions)
        if not proc.stdout:
            continue
        for raw_path in proc.stdout.split("\x00"):
            if not raw_path:
                continue
            fpath = Path(raw_path).resolve()
            if (
                fpath in seen
                or not fpath.is_file()
                or not fpath.is_relative_to(matched_root)
                or _has_skipped_dir(fpath, matched_root)
                or _is_secret_env_file(fpath)
            ):
                continue
            if extensions and fpath.suffix.lower() not in extensions:
                continue
            seen.add(fpath)
            results.append((fpath, _display_path(fpath, matched_root)))
    results.sort(key=lambda item: item[1])
    return results


def fast_candidate_files(
    roots: Sequence[Path],
    *,
    pattern: str,
    fixed_strings: bool = True,
    case_sensitive: bool = True,
    subdir: str | None = None,
    extensions: set[str] | None = None,
    glob_pat: str = "",
    exclude_globs: Sequence[str] = (),
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> tuple[list[tuple[Path, str]], int] | None:
    """Use ``rg`` or GNU ``grep`` to locate matching confined files in milliseconds.

    Returns ``(candidates, skipped_large_files)`` or ``None`` when neither CLI backend
    is available/usable so callers can transparently fall back to Python scanning.
    """
    targets = _resolve_root_targets(roots, subdir)
    if not targets:
        return [], 0

    argv_prefix: list[str] | None = None
    if _RG_EXECUTABLE:
        argv_prefix = [
            _RG_EXECUTABLE,
            "--no-config",
            "--no-messages",
            "--no-ignore",
            "--hidden",
            "--null",
            "--files-with-matches",
            "--color=never",
            "--max-filesize",
            str(max(max_file_bytes, DEFAULT_MAX_FILE_BYTES)),
        ]
        for skip_dir in sorted(_SKIP_DIRS):
            argv_prefix.extend(["--glob", f"!{skip_dir}/**", "--glob", f"!**/{skip_dir}/**"])
        if fixed_strings:
            argv_prefix.append("--fixed-strings")
        if not case_sensitive:
            argv_prefix.append("--ignore-case")
        if glob_pat:
            argv_prefix.extend(["--glob", glob_pat])
        for ex in exclude_globs:
            argv_prefix.extend(["--glob", f"!{ex}"])
        if extensions:
            for ext in sorted(extensions):
                argv_prefix.extend(["--glob", f"*{ext}"])
        argv_prefix.extend(["--", pattern])
    elif _GREP_EXECUTABLE:
        argv_prefix = [
            _GREP_EXECUTABLE,
            "-r",
            "-l",
            "-I",
            "-s",
            "-Z",
            "--color=never",
            "--binary-files=without-match",
        ]
        for skip_dir in sorted(_SKIP_DIRS):
            argv_prefix.extend(["--exclude-dir", skip_dir])
        if fixed_strings:
            argv_prefix.append("-F")
        elif _PCRE_ONLY_RE.search(pattern):
            argv_prefix.append("-P")
        else:
            argv_prefix.append("-E")
        if not case_sensitive:
            argv_prefix.append("-i")
        if extensions:
            for ext in sorted(extensions):
                argv_prefix.extend(["--include", f"*{ext}"])
        argv_prefix.extend(["-e", pattern, "--"])
    else:
        return None

    seen: set[Path] = set()
    skipped_large: set[Path] = set()
    candidates: list[tuple[Path, str]] = []
    for base, matched_root in targets:
        try:
            proc = subprocess.run(  # noqa: S603
                [*argv_prefix, str(base)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=20,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return None
        if proc.returncode not in (0, 1):
            return None
        if proc.returncode == 1 or not proc.stdout:
            continue
        for raw_fpath in proc.stdout.split("\x00"):
            if not raw_fpath:
                continue
            fpath = Path(raw_fpath).resolve()
            if (
                fpath in seen
                or not fpath.is_file()
                or not fpath.is_relative_to(matched_root)
                or _has_skipped_dir(fpath, matched_root)
                or _is_secret_env_file(fpath)
            ):
                continue
            if extensions and fpath.suffix.lower() not in extensions:
                continue
            try:
                if fpath.stat().st_size > max_file_bytes:
                    skipped_large.add(fpath)
                    continue
            except OSError:
                continue
            rel = _display_path(fpath, matched_root)
            if glob_pat and not _matches_glob_pattern(rel, glob_pat):
                continue
            if exclude_globs and _matches_any_glob(rel, exclude_globs):
                continue
            seen.add(fpath)
            candidates.append((fpath, rel))
    candidates.sort(key=lambda item: item[1])
    return candidates, len(skipped_large)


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
        "(supports start_line/end_line or offset/limit; defaults to 200 lines, up to 600 lines "
        "per call, with per-line length protection for minified files)."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "start_line": {"type": "integer", "default": 1},
            "end_line": {"type": "integer", "default": 200},
            "offset": {
                "type": "integer",
                "minimum": 1,
                "description": "1-based starting line alias for start_line.",
            },
            "limit": {
                "type": "integer",
                "minimum": 1,
                "maximum": 600,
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
                    requested_end = start + 199
            except (TypeError, ValueError) as exc:
                raise ToolInputError(f"start_line/end_line/offset/limit must be integers: {exc}") from exc
            max_read_lines = 600
            max_read_chars = 32_000
            capped_end = max(start, min(len(lines), requested_end, start + max_read_lines - 1))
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
        if truncated and end < len(lines):
            result["next_start_line"] = end + 1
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
    ) -> None:
        self._roots = _normalize_roots(workspace_root, allowed_roots)

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        subdir = str(args["subdir"]) if args.get("subdir") is not None else None
        pattern = str(args.get("pattern") or "").strip()
        exclude_patterns = _split_glob_list(str(args.get("exclude_pattern") or ""))
        extensions = _normalize_extensions(args.get("extensions"))
        raw_depth = args.get("max_depth")
        max_depth: int | None = None
        if raw_depth is not None:
            try:
                max_depth = max(1, int(raw_depth))
            except (TypeError, ValueError) as exc:
                raise ToolInputError(f"max_depth must be an integer: {exc}") from exc
        max_results = min(300, max(1, int(args.get("max_results", 150))))
        all_files = _fast_list_confined_files(self._roots, subdir=subdir, extensions=extensions)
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


def _parse_rg_null_line(raw_line: str, *, count_mode: bool) -> tuple[str, int, str] | None:
    """Parse one line emitted by ``rg --null`` safely across Windows drive paths and colons.

    With ``--null``, ripgrep emits ``<path>\\0<count>`` in ``--count`` mode and
    ``<path>\\0<lineno>:<text>`` in ``--line-number`` mode.
    """
    if "\x00" not in raw_line:
        return None
    raw_fpath, rest = raw_line.split("\x00", 1)
    if not raw_fpath:
        return None
    if count_mode:
        try:
            return raw_fpath, int(rest.strip()), ""
        except ValueError:
            return None
    if ":" not in rest:
        return None
    raw_lineno, text_line = rest.split(":", 1)
    try:
        return raw_fpath, int(raw_lineno), text_line
    except ValueError:
        return None


def _has_skipped_dir(fpath: Path, matched_root: Path) -> bool:
    """Return True if any parent directory of ``fpath`` under ``matched_root`` is in ``_SKIP_DIRS``."""
    try:
        rel_parts = fpath.relative_to(matched_root).parts[:-1]
    except ValueError:
        return True
    return any(part in _SKIP_DIRS for part in rel_parts)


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
                "default": 0,
                "minimum": 0,
                "maximum": 5,
            },
            "max_matches": {"type": "integer", "default": 50},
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
    ) -> None:
        self._roots = _normalize_roots(workspace_root, allowed_roots)
        self._redactor = redactor
        self._session = session
        self._max_file_bytes = max(1, max_file_bytes)

    def _resolve_search_targets(self, subdir: str | None) -> list[tuple[Path, Path]]:
        if subdir is not None and str(subdir).strip():
            base, matched_root = _resolve_confined_path(self._roots, subdir)
            if not base.exists():
                raise ToolInputError(f"Workspace path not found: {subdir!r}.")
            return [(base, matched_root)]
        return [
            (root, root)
            for root in sorted(self._roots, key=lambda r: len(str(r)), reverse=True)
            if root.exists()
        ]

    def _run_null_delimited_backend(
        self,
        *,
        argv_prefix: list[str],
        targets: list[tuple[Path, Path]],
        pattern: str,
        glob_pat: str,
        exclude_globs: Sequence[str],
        extensions: set[str] | None,
        output_mode: str,
        context_lines: int,
        max_matches: int,
        max_matches_per_file: int | None,
        offset: int,
        check_file_size: bool = False,
    ) -> dict[str, Any] | None:
        """Run a NUL-delimited CLI searcher (``rg`` or GNU ``grep -Z``) with full confinement."""
        seen_files: set[Path] = set()
        skipped_large_files: set[Path] = set()
        matches: list[dict[str, Any]] = []
        file_counts: dict[str, int] = {}
        per_file_emitted: dict[str, int] = {}
        total_matches = 0
        matched_seen_for_offset = 0
        file_lines_cache: dict[Path, list[str]] = {}
        truncated = False

        for base, matched_root in targets:
            if truncated:
                break
            cmd = [*argv_prefix, str(base)]
            try:
                proc = subprocess.run(  # noqa: S603
                    cmd,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=20,
                    check=False,
                )
            except (OSError, subprocess.SubprocessError):
                return None
            if proc.returncode not in (0, 1):
                return None
            if proc.returncode == 1 or not proc.stdout:
                continue

            for raw_line in proc.stdout.splitlines():
                if output_mode in ("files_with_matches", "count"):
                    parsed_cnt = _parse_rg_null_line(raw_line, count_mode=True)
                    if parsed_cnt is None:
                        continue
                    raw_fpath, cnt, _ = parsed_cnt
                    if cnt <= 0:
                        continue
                    fpath = Path(raw_fpath).resolve()
                    if (
                        fpath in seen_files
                        or not fpath.is_relative_to(matched_root)
                        or _has_skipped_dir(fpath, matched_root)
                        or _is_secret_env_file(fpath)
                    ):
                        continue
                    if extensions and fpath.suffix.lower() not in extensions:
                        continue
                    if check_file_size:
                        try:
                            if fpath.stat().st_size > self._max_file_bytes:
                                skipped_large_files.add(fpath)
                                continue
                        except OSError:
                            continue
                    seen_files.add(fpath)
                    rel = _display_path(fpath, matched_root)
                    if glob_pat and not _matches_glob_pattern(rel, glob_pat):
                        continue
                    if exclude_globs and _matches_any_glob(rel, exclude_globs):
                        continue
                    file_counts[rel] = cnt
                    total_matches += cnt
                    if self._session is not None:
                        self._session.mark_searched(fpath)
                    continue

                parsed_line = _parse_rg_null_line(raw_line, count_mode=False)
                if parsed_line is None:
                    continue
                raw_fpath, lineno, text_line = parsed_line
                fpath = Path(raw_fpath).resolve()
                if (
                    not fpath.is_relative_to(matched_root)
                    or _has_skipped_dir(fpath, matched_root)
                    or _is_secret_env_file(fpath)
                ):
                    continue
                if extensions and fpath.suffix.lower() not in extensions:
                    continue
                if check_file_size:
                    try:
                        if fpath.stat().st_size > self._max_file_bytes:
                            skipped_large_files.add(fpath)
                            continue
                    except OSError:
                        continue
                rel = _display_path(fpath, matched_root)
                if glob_pat and not _matches_glob_pattern(rel, glob_pat):
                    continue
                if exclude_globs and _matches_any_glob(rel, exclude_globs):
                    continue
                if (
                    max_matches_per_file is not None
                    and per_file_emitted.get(rel, 0) >= max_matches_per_file
                ):
                    continue
                matched_seen_for_offset += 1
                if matched_seen_for_offset <= offset:
                    per_file_emitted[rel] = per_file_emitted.get(rel, 0) + 1
                    continue
                if len(matches) >= max_matches:
                    truncated = True
                    break
                per_file_emitted[rel] = per_file_emitted.get(rel, 0) + 1
                if fpath not in seen_files:
                    seen_files.add(fpath)
                    if self._session is not None:
                        self._session.mark_searched(fpath)
                redacted = _clip_line(
                    self._redactor.redact_text(text_line.strip()),
                    _MAX_SEARCH_LINE_CHARS,
                )
                entry: dict[str, Any] = {"path": rel, "line": lineno, "snippet": redacted}
                if context_lines > 0:
                    lines = file_lines_cache.get(fpath)
                    if lines is None:
                        try:
                            lines = fpath.read_text(encoding="utf-8", errors="replace").splitlines()
                        except OSError:
                            lines = []
                        file_lines_cache[fpath] = lines
                    if lines:
                        lo = max(1, lineno - context_lines)
                        hi = min(len(lines), lineno + context_lines)
                        entry["context"] = [
                            _clip_line(
                                self._redactor.redact_text(f"{ln}: {lines[ln - 1]}"),
                                _MAX_SEARCH_LINE_CHARS,
                            )
                            for ln in range(lo, hi + 1)
                        ]
                matches.append(entry)

        if output_mode in ("files_with_matches", "count"):
            ordered = sorted(file_counts.items(), key=lambda kv: (-kv[1], kv[0]))
            ranked = ordered[offset : offset + max_matches]
            is_trunc = len(ordered) > offset + max_matches
            res: dict[str, Any] = {
                "pattern": pattern,
                "output_mode": output_mode,
                "file_count": len(file_counts),
                "total_matches": total_matches,
                "skipped_large_files": len(skipped_large_files),
                "truncated": is_trunc,
                "files": [{"path": p, "matches": c} for p, c in ranked],
                "evidence_count": min(25, len(ranked)),
            }
            if is_trunc:
                res["next_offset"] = offset + len(ranked)
            return res

        res = {
            "pattern": pattern,
            "output_mode": "content",
            "count": len(matches),
            "skipped_large_files": len(skipped_large_files),
            "truncated": truncated,
            "matches": matches,
            "evidence_count": min(25, len(matches)),
        }
        if truncated:
            res["next_offset"] = offset + len(matches)
        return res

    def _search_with_rg(
        self,
        *,
        pattern: str,
        is_regex: bool,
        case_sensitive: bool,
        subdir: str | None,
        glob_pat: str,
        exclude_globs: Sequence[str],
        extensions: set[str] | None,
        output_mode: str,
        context_lines: int,
        max_matches: int,
        max_matches_per_file: int | None,
        offset: int,
    ) -> dict[str, Any] | None:
        """Fast read-only ripgrep backend strictly confined to authorized roots."""
        if not _RG_EXECUTABLE:
            return None
        targets = self._resolve_search_targets(subdir)
        if not targets:
            return None

        argv: list[str] = [
            _RG_EXECUTABLE,
            "--no-config",
            "--no-messages",
            "--no-ignore",
            "--hidden",
            "--null",
            "--color=never",
            "--with-filename",
            "--line-number",
            "--max-filesize",
            str(max(self._max_file_bytes, DEFAULT_MAX_FILE_BYTES)),
        ]
        for skip_dir in sorted(_SKIP_DIRS):
            argv.extend(["--glob", f"!{skip_dir}/**", "--glob", f"!**/{skip_dir}/**"])
        if not is_regex:
            argv.append("--fixed-strings")
        if not case_sensitive:
            argv.append("--ignore-case")
        if glob_pat:
            argv.extend(["--glob", glob_pat])
        for ex in exclude_globs:
            argv.extend(["--glob", f"!{ex}"])
        if extensions:
            for ext in sorted(extensions):
                argv.extend(["--glob", f"*{ext}"])
        if output_mode in ("files_with_matches", "count"):
            argv.append("--count")
        argv.extend(["--", pattern])

        return self._run_null_delimited_backend(
            argv_prefix=argv,
            targets=targets,
            pattern=pattern,
            glob_pat=glob_pat,
            exclude_globs=exclude_globs,
            extensions=extensions,
            output_mode=output_mode,
            context_lines=context_lines,
            max_matches=max_matches,
            max_matches_per_file=max_matches_per_file,
            offset=offset,
            check_file_size=True,
        )

    def _search_with_grep(
        self,
        *,
        pattern: str,
        is_regex: bool,
        case_sensitive: bool,
        subdir: str | None,
        glob_pat: str,
        exclude_globs: Sequence[str],
        extensions: set[str] | None,
        output_mode: str,
        context_lines: int,
        max_matches: int,
        max_matches_per_file: int | None,
        offset: int,
    ) -> dict[str, Any] | None:
        """Fast read-only GNU grep fallback when ripgrep is unavailable."""
        if not _GREP_EXECUTABLE:
            return None
        targets = self._resolve_search_targets(subdir)
        if not targets:
            return None

        argv: list[str] = [
            _GREP_EXECUTABLE,
            "-r",
            "-H",
            "-n",
            "-I",
            "-s",
            "-Z",
            "--color=never",
            "--binary-files=without-match",
        ]
        for skip_dir in sorted(_SKIP_DIRS):
            argv.extend(["--exclude-dir", skip_dir])
        if not is_regex:
            argv.append("-F")
        elif _PCRE_ONLY_RE.search(pattern):
            argv.append("-P")
        else:
            argv.append("-E")
        if not case_sensitive:
            argv.append("-i")
        if extensions:
            for ext in sorted(extensions):
                argv.extend(["--include", f"*{ext}"])
        if output_mode in ("files_with_matches", "count"):
            argv.append("-c")
        argv.extend(["-e", pattern, "--"])

        return self._run_null_delimited_backend(
            argv_prefix=argv,
            targets=targets,
            pattern=pattern,
            glob_pat=glob_pat,
            exclude_globs=exclude_globs,
            extensions=extensions,
            output_mode=output_mode,
            context_lines=context_lines,
            max_matches=max_matches,
            max_matches_per_file=max_matches_per_file,
            offset=offset,
            check_file_size=True,
        )

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        pattern = str(args["pattern"])
        if not pattern.strip():
            raise ToolInputError("Search pattern must be non-empty.")
        is_regex = bool(args.get("is_regex", False))
        case_sensitive = bool(args.get("case_sensitive", True))
        compiled: re.Pattern[str] | None = None
        if is_regex:
            flags = 0 if case_sensitive else re.IGNORECASE
            try:
                compiled = re.compile(pattern, flags)
            except re.error as exc:
                raise ToolInputError(f"Invalid search regex {pattern!r}: {exc}") from exc

        subdir = str(args["subdir"]) if args.get("subdir") is not None else None
        glob_pat = str(args.get("glob") or "").strip()
        exclude_globs = _split_glob_list(str(args.get("exclude_glob") or ""))
        extensions = _normalize_extensions(args.get("extensions"))
        raw_mode = str(args.get("output_mode") or "content").strip().lower()
        output_mode = (
            raw_mode if raw_mode in ("content", "files_with_matches", "count") else "content"
        )
        raw_ctx = args.get("context_lines", 0)
        try:
            context_lines = min(5, max(0, int(0 if raw_ctx is None else raw_ctx)))
        except (TypeError, ValueError) as exc:
            raise ToolInputError(f"context_lines must be an integer: {exc}") from exc
        max_matches = min(200, max(1, int(args.get("max_matches", 50))))
        raw_per_file = args.get("max_matches_per_file")
        max_matches_per_file: int | None = None
        if raw_per_file is not None:
            try:
                max_matches_per_file = max(1, int(raw_per_file))
            except (TypeError, ValueError) as exc:
                raise ToolInputError(f"max_matches_per_file must be an integer: {exc}") from exc
        try:
            offset = max(0, int(args.get("offset", 0) or 0))
        except (TypeError, ValueError) as exc:
            raise ToolInputError(f"offset must be an integer: {exc}") from exc

        rg_res = self._search_with_rg(
            pattern=pattern,
            is_regex=is_regex,
            case_sensitive=case_sensitive,
            subdir=subdir,
            glob_pat=glob_pat,
            exclude_globs=exclude_globs,
            extensions=extensions,
            output_mode=output_mode,
            context_lines=context_lines,
            max_matches=max_matches,
            max_matches_per_file=max_matches_per_file,
            offset=offset,
        )
        if rg_res is not None:
            return rg_res

        grep_res = self._search_with_grep(
            pattern=pattern,
            is_regex=is_regex,
            case_sensitive=case_sensitive,
            subdir=subdir,
            glob_pat=glob_pat,
            exclude_globs=exclude_globs,
            extensions=extensions,
            output_mode=output_mode,
            context_lines=context_lines,
            max_matches=max_matches,
            max_matches_per_file=max_matches_per_file,
            offset=offset,
        )
        if grep_res is not None:
            return grep_res

        matches: list[dict[str, Any]] = []
        file_counts: dict[str, int] = {}
        total_matches = 0
        matched_seen_for_offset = 0
        skipped_large_files = 0
        truncated = False
        needle_lower = pattern.lower()
        for fpath, rel in _iter_confined_files(self._roots, subdir=subdir, extensions=extensions):
            if truncated:
                break
            if glob_pat and not _matches_glob_pattern(rel, glob_pat):
                continue
            if exclude_globs and _matches_any_glob(rel, exclude_globs):
                continue
            try:
                if fpath.stat().st_size > self._max_file_bytes:
                    skipped_large_files += 1
                    continue
                raw = fpath.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            if "\x00" in raw:
                continue
            lines = raw.splitlines()
            file_hit_count = 0
            for idx, line in enumerate(lines, start=1):
                if compiled is not None:
                    matched = bool(compiled.search(line))
                elif case_sensitive:
                    matched = pattern in line
                else:
                    matched = needle_lower in line.lower()
                if not matched:
                    continue
                if output_mode == "content":
                    if max_matches_per_file is not None and file_hit_count >= max_matches_per_file:
                        break
                    file_hit_count += 1
                    matched_seen_for_offset += 1
                    if matched_seen_for_offset <= offset:
                        continue
                    if len(matches) >= max_matches:
                        truncated = True
                        break
                    total_matches += 1
                    redacted = _clip_line(
                        self._redactor.redact_text(line.strip()),
                        _MAX_SEARCH_LINE_CHARS,
                    )
                    entry: dict[str, Any] = {"path": rel, "line": idx, "snippet": redacted}
                    if context_lines > 0:
                        lo = max(1, idx - context_lines)
                        hi = min(len(lines), idx + context_lines)
                        entry["context"] = [
                            _clip_line(
                                self._redactor.redact_text(f"{ln}: {lines[ln - 1]}"),
                                _MAX_SEARCH_LINE_CHARS,
                            )
                            for ln in range(lo, hi + 1)
                        ]
                    matches.append(entry)
                else:
                    file_hit_count += 1
                    total_matches += 1
            if file_hit_count > 0:
                file_counts[rel] = file_hit_count
                if self._session is not None:
                    self._session.mark_searched(fpath)

        if output_mode in ("files_with_matches", "count"):
            ordered = sorted(file_counts.items(), key=lambda kv: (-kv[1], kv[0]))
            ranked = ordered[offset : offset + max_matches]
            is_trunc = len(ordered) > offset + max_matches
            res_py: dict[str, Any] = {
                "pattern": pattern,
                "output_mode": output_mode,
                "file_count": len(file_counts),
                "total_matches": total_matches,
                "truncated": is_trunc,
                "skipped_large_files": skipped_large_files,
                "files": [{"path": p, "matches": c} for p, c in ranked],
                "evidence_count": min(25, len(ranked)),
            }
            if is_trunc:
                res_py["next_offset"] = offset + len(ranked)
            return res_py

        res_content: dict[str, Any] = {
            "pattern": pattern,
            "output_mode": "content",
            "count": len(matches),
            "truncated": truncated,
            "skipped_large_files": skipped_large_files,
            "matches": matches,
            "evidence_count": min(25, len(matches)),
        }
        if truncated:
            res_content["next_offset"] = offset + len(matches)
        return res_content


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
    "_is_secret_env_file",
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
