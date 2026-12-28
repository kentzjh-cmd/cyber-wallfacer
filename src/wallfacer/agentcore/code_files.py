"""Fast confined workspace file listing, glob matching, and token candidate scanning."""

from __future__ import annotations

import fnmatch
import re
import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path, PurePosixPath
from typing import Any

from wallfacer.agentcore import ToolInputError
from wallfacer.agentcore.confinement import (
    _SKIP_DIRS,
    DEFAULT_MAX_FILE_BYTES,
    _display_path,
    _is_secret_env_file,
    _iter_confined_files,
    _resolve_confined_path,
)

_MAX_SEARCH_LINE_CHARS = 500
_RG_EXECUTABLE: str | None = shutil.which("rg")
_GREP_EXECUTABLE: str | None = shutil.which("grep")
_PCRE_ONLY_RE = re.compile(r"\\(?:[dDwWsSbBAZ]|x[0-9a-fA-F]{2})|\(\?")
_UNSET: Any = object()


def _has_skipped_dir(path: Path, root: Path) -> bool:
    try:
        rel_parts = path.relative_to(root).parts
    except ValueError:
        return True
    return any(part in _SKIP_DIRS for part in rel_parts)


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
    rg_executable: str | None = _UNSET,
) -> list[tuple[Path, str]]:
    """List confined workspace files using ``rg --files`` when available, falling back to Python."""
    active_rg = _RG_EXECUTABLE if rg_executable is _UNSET else rg_executable
    if not active_rg:
        return _iter_confined_files(roots, subdir=subdir, extensions=extensions)
    targets = _resolve_root_targets(roots, subdir)
    if not targets:
        return []

    argv_base: list[str] = [
        active_rg,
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
    rg_executable: str | None = _UNSET,
    grep_executable: str | None = _UNSET,
) -> tuple[list[tuple[Path, str]], int] | None:
    """Use ``rg`` or GNU ``grep`` to locate matching confined files in milliseconds.

    Returns ``(candidates, skipped_large_files)`` or ``None`` when neither CLI backend
    is available/usable so callers can transparently fall back to Python scanning.
    """
    active_rg = _RG_EXECUTABLE if rg_executable is _UNSET else rg_executable
    active_grep = _GREP_EXECUTABLE if grep_executable is _UNSET else grep_executable
    targets = _resolve_root_targets(roots, subdir)
    if not targets:
        return [], 0

    argv_prefix: list[str] | None = None
    if active_rg:
        argv_prefix = [
            active_rg,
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
    elif active_grep:
        argv_prefix = [
            active_grep,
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




__all__ = [
    "_MAX_SEARCH_LINE_CHARS",
    "_clip_line",
    "_fast_list_confined_files",
    "_matches_any_glob",
    "_matches_glob_pattern",
    "_resolve_root_targets",
    "_split_glob_list",
    "fast_candidate_files",
]
