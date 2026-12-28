"""Stateless ripgrep/grep/Python code search engine backing ``SearchCodeTool``."""

from __future__ import annotations

import re
import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from wallfacer.agentcore import Redactor, ToolInputError
from wallfacer.agentcore.code_files import (
    _MAX_SEARCH_LINE_CHARS,
    _clip_line,
    _matches_any_glob,
    _matches_glob_pattern,
    _resolve_root_targets,
    _split_glob_list,
)
from wallfacer.agentcore.confinement import (
    _SKIP_DIRS,
    DEFAULT_MAX_FILE_BYTES,
    CodeAuditSessionState,
    _display_path,
    _is_secret_env_file,
    _iter_confined_files,
    _normalize_extensions,
)

_RG_EXECUTABLE: str | None = shutil.which("rg")
_GREP_EXECUTABLE: str | None = shutil.which("grep")
_PCRE_ONLY_RE = re.compile(r"\\(?:[dDwWsSbBAZ]|x[0-9a-fA-F]{2})|\(\?")
_UNSET: Any = object()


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



class CodeSearchEngine:
    """Stateless search executor backing ``SearchCodeTool`` (rg -> grep -> Python fallback)."""

    def __init__(
        self,
        roots: tuple[Path, ...],
        redactor: Redactor,
        *,
        session: CodeAuditSessionState | None = None,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        rg_executable: str | None = _UNSET,
        grep_executable: str | None = _UNSET,
    ) -> None:
        self._roots = roots
        self._redactor = redactor
        self._session = session
        self._max_file_bytes = max(1, max_file_bytes)
        self._rg_executable = _RG_EXECUTABLE if rg_executable is _UNSET else rg_executable
        self._grep_executable = _GREP_EXECUTABLE if grep_executable is _UNSET else grep_executable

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
        if not self._rg_executable:
            return None
        targets = _resolve_root_targets(self._roots, subdir)
        if not targets:
            return None

        argv: list[str] = [
            self._rg_executable,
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
        if not self._grep_executable:
            return None
        targets = _resolve_root_targets(self._roots, subdir)
        if not targets:
            return None

        argv: list[str] = [
            self._grep_executable,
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





__all__ = [
    "CodeSearchEngine",
    "_has_skipped_dir",
    "_matches_any_glob",
    "_matches_glob_pattern",
    "_parse_rg_null_line",
]
