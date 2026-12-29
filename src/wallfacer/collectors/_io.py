"""Shared confined file traversal and safe reading primitives for collectors.

All file-walking collectors route directory discovery and UTF-8 / JSON reads
through this module so exclusion pruning, symlink confinement, deterministic
ordering, and file-size limits are enforced in one place.
"""

from __future__ import annotations

import json
import logging
import os
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from wallfacer._yaml_fallback import load_all_yaml_or_json
from wallfacer.paths import canonical_path

DEFAULT_EXCLUDED_DIRS: frozenset[str] = frozenset(
    {"node_modules", ".git", "dist", "build", ".venv", "venv", "__pycache__"}
)
DEFAULT_MAX_FILE_BYTES: int = 10 * 1024 * 1024  # 10 MiB


class FileTooLargeError(OSError):
    """Raised when a collector input file exceeds the configured byte cap."""


def is_excluded_rel_path(
    rel_parts: tuple[str, ...],
    excluded_dirs: frozenset[str] = DEFAULT_EXCLUDED_DIRS,
) -> bool:
    """Return True when any parent directory segment in ``rel_parts`` is excluded."""
    return any(part in excluded_dirs for part in rel_parts[:-1])


def _matches_suffixes(path: Path, suffixes: tuple[str, ...]) -> bool:
    if not suffixes:
        return True
    name = path.name
    return any(name.endswith(suffix) for suffix in suffixes)


def _walk_confined_files(
    roots: Sequence[Path],
    *,
    suffixes: tuple[str, ...] = (),
    predicate: Callable[[Path], bool] | None = None,
    excluded_dirs: frozenset[str] = DEFAULT_EXCLUDED_DIRS,
    match_single_file_suffix: bool = False,
    confine_symlinks: bool = True,
) -> list[tuple[Path, Path, str]]:
    """Return ``(candidate_path, resolved_path, label)`` tuples across ``roots``."""
    seen: set[Path] = set()
    results: list[tuple[Path, Path, str]] = []

    for root in roots:
        if not root.exists():
            continue
        if root.is_file():
            if match_single_file_suffix and not _matches_suffixes(root, suffixes):
                continue
            if predicate is not None and not predicate(root):
                continue
            resolved = root.resolve()
            if resolved not in seen:
                seen.add(resolved)
                results.append((root, resolved, root.name))
            continue

        if not root.is_dir():
            continue

        root_resolved = root.resolve()
        matched_in_root: list[tuple[Path, Path, str]] = []
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            current_dir = Path(dirpath)
            dirnames[:] = sorted(
                name
                for name in dirnames
                if name not in excluded_dirs and not (current_dir / name).is_symlink()
            )
            for filename in filenames:
                candidate = current_dir / filename
                if not _matches_suffixes(candidate, suffixes):
                    continue
                if predicate is not None and not predicate(candidate):
                    continue
                rel_parts = candidate.relative_to(root).parts
                if is_excluded_rel_path(rel_parts, excluded_dirs):
                    continue
                try:
                    resolved = candidate.resolve()
                except OSError:
                    continue
                if confine_symlinks and not resolved.is_relative_to(root_resolved):
                    continue
                if not resolved.is_file():
                    continue
                label = canonical_path(root.name, "/".join(rel_parts))
                matched_in_root.append((candidate, resolved, label))

        # Prefer real files over in-root symlink aliases when deduplicating by resolved path.
        matched_in_root.sort(key=lambda item: (item[0].is_symlink(), str(item[0])))
        for candidate, resolved, label in matched_in_root:
            if resolved not in seen:
                seen.add(resolved)
                results.append((candidate, resolved, label))

    return results


def discover_files(
    roots: Sequence[Path],
    *,
    suffixes: tuple[str, ...] = (),
    predicate: Callable[[Path], bool] | None = None,
    excluded_dirs: frozenset[str] = DEFAULT_EXCLUDED_DIRS,
    match_single_file_suffix: bool = False,
    confine_symlinks: bool = True,
) -> list[Path]:
    """Discover files under ``roots`` with dir pruning, symlink confinement, and dedup."""
    return [
        candidate
        for candidate, _resolved, _label in _walk_confined_files(
            roots,
            suffixes=suffixes,
            predicate=predicate,
            excluded_dirs=excluded_dirs,
            match_single_file_suffix=match_single_file_suffix,
            confine_symlinks=confine_symlinks,
        )
    ]


def discover_labeled_files(
    roots: Sequence[Path],
    *,
    suffixes: tuple[str, ...] = (),
    excluded_dirs: frozenset[str] = DEFAULT_EXCLUDED_DIRS,
    confine_symlinks: bool = True,
) -> list[tuple[Path, str]]:
    """Discover ``(resolved_path, canonical_label)`` pairs across repository roots."""
    return [
        (resolved, label)
        for _candidate, resolved, label in _walk_confined_files(
            roots,
            suffixes=suffixes,
            excluded_dirs=excluded_dirs,
            match_single_file_suffix=True,
            confine_symlinks=confine_symlinks,
        )
    ]


def safe_read_text(
    path: Path,
    *,
    max_bytes: int | None = DEFAULT_MAX_FILE_BYTES,
    encoding: str = "utf-8",
    root: Path | None = None,
) -> str:
    """Read UTF-8 text from ``path`` enforcing optional root confinement and byte cap."""
    target = path
    if root is not None:
        resolved = path.resolve()
        if not resolved.is_relative_to(root.resolve()):
            raise PermissionError(f"Path escapes collector root {root}: {path}")
        target = resolved
    if max_bytes is not None:
        size = target.stat().st_size
        if size > max_bytes:
            raise FileTooLargeError(
                f"File exceeds collector byte limit ({size} > {max_bytes}): {path}"
            )
    return target.read_text(encoding=encoding)


def safe_read_json(
    path: Path,
    *,
    max_bytes: int | None = DEFAULT_MAX_FILE_BYTES,
    root: Path | None = None,
) -> Any:
    """Parse JSON from ``path`` via :func:`safe_read_text`."""
    return json.loads(safe_read_text(path, max_bytes=max_bytes, root=root))


def safe_read_json_optional(path: Path, logger: logging.Logger, label: str) -> Any:
    """Read JSON from ``path``, warning and returning ``None`` on corrupt input."""
    try:
        return safe_read_json(path)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        logger.warning("Skipping invalid %s file %s: %s", label, path, exc)
        return None


def safe_load_docs(
    file_path: Path, logger: logging.Logger, label: str, *, json_suffixes: tuple[str, ...] = (".json",),
) -> list[dict[str, Any]]:
    """Load dict documents from JSON or (multi-doc) YAML, skipping corrupt files with a warning."""
    try:
        text = safe_read_text(file_path)
    except (OSError, UnicodeDecodeError) as exc:
        logger.warning("Skipping unreadable %s file %s: %s", label, file_path, exc)
        return []
    if not text.strip():
        return []
    if file_path.suffix.lower() in json_suffixes:
        try:
            loaded = json.loads(text)
        except ValueError as exc:
            logger.warning("Skipping malformed %s JSON file %s: %s", label, file_path, exc)
            return []
        return loaded if isinstance(loaded, list) else ([loaded] if isinstance(loaded, dict) else [])
    try:
        import yaml

        docs: Any = list(yaml.safe_load_all(text))
    except ImportError:
        try:
            docs = load_all_yaml_or_json(text)
        except ValueError as exc:
            logger.warning("Skipping malformed %s YAML file %s: %s", label, file_path, exc)
            return []
    except Exception as exc:  # noqa: BLE001 — PyYAML YAMLError
        logger.warning("Skipping malformed %s YAML file %s: %s", label, file_path, exc)
        return []
    return [d for d in docs if isinstance(d, dict)]


__all__ = [
    "DEFAULT_EXCLUDED_DIRS", "DEFAULT_MAX_FILE_BYTES", "FileTooLargeError",
    "discover_files", "discover_labeled_files", "is_excluded_rel_path",
    "safe_load_docs", "safe_read_json", "safe_read_json_optional", "safe_read_text",
]
