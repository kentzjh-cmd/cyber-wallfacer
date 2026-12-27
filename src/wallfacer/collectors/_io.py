"""Shared pure-stdlib snapshot I/O confinement and loopback-host helpers for collectors."""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Sequence
from pathlib import Path

_log = logging.getLogger(__name__)

MAX_SNAPSHOT_FILE_BYTES: int = 32 * 1024 * 1024


def iter_confined_files(
    loc: Path,
    patterns: Sequence[str],
    *,
    max_bytes: int = MAX_SNAPSHOT_FILE_BYTES,
) -> list[Path]:
    """Return regular, size-bounded files under ``loc`` without following escaping symlinks."""
    if loc.is_file():
        try:
            if loc.stat().st_size > max_bytes:
                _log.warning("Skipping oversized snapshot file (>%d bytes): %s", max_bytes, loc)
                return []
        except OSError:
            return []
        return [loc]
    if not loc.is_dir():
        return []
    root = loc.resolve()
    seen: set[Path] = set()
    files: list[Path] = []
    for pattern in patterns:
        for candidate in sorted(loc.rglob(pattern)):
            try:
                resolved = candidate.resolve()
                if not resolved.is_relative_to(root):
                    _log.warning("Skipping symlink escaping snapshot directory: %s", candidate)
                    continue
                if not resolved.is_file():
                    continue
                if resolved.stat().st_size > max_bytes:
                    _log.warning(
                        "Skipping oversized snapshot file (>%d bytes): %s",
                        max_bytes,
                        candidate,
                    )
                    continue
            except OSError:
                continue
            if resolved not in seen:
                seen.add(resolved)
                files.append(resolved)
    return sorted(files)


def read_bounded_text(
    file_path: Path,
    *,
    max_bytes: int = MAX_SNAPSHOT_FILE_BYTES,
) -> str | None:
    """Read UTF-8 text from ``file_path`` if it is within ``max_bytes``, else return ``None``."""
    try:
        if file_path.stat().st_size > max_bytes:
            _log.warning("Skipping oversized snapshot file (>%d bytes): %s", max_bytes, file_path)
            return None
        return file_path.read_text(encoding="utf-8")
    except OSError as exc:
        _log.warning("Failed to read snapshot file %s: %s", file_path, exc)
        return None


def is_loopback_or_unspecified_host(value: str) -> bool:
    """Return True for ``localhost``, loopback IPs (127.0.0.0/8, ::1), or unspecified IPs."""
    raw = str(value or "").strip().lower()
    if not raw:
        return False
    if raw == "localhost":
        return True
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_unspecified
