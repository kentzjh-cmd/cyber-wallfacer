"""Zero-token workspace skeleton and shared parallel-worker claim ledger."""

from __future__ import annotations

import os
import threading
from collections.abc import Sequence
from pathlib import Path, PurePosixPath

from wallfacer.paths import canonical_path

SKIP_DIRS = frozenset(
    {".git", "__pycache__", ".venv", "venv", "node_modules", ".mypy_cache", ".ruff_cache", "runs"}
)

_SECRET_FILE_SUFFIXES: frozenset[str] = frozenset(
    {".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"}
)
_SECRET_FILE_NAMES: frozenset[str] = frozenset(
    {
        ".env",
        ".envrc",
        ".netrc",
        ".npmrc",
        ".pypirc",
        ".htpasswd",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
    }
)
_WORKSPACE_ARTIFACT_FILENAMES: frozenset[str] = frozenset(
    {"wallfacer.yaml", "wallfacer.yml", ".env", ".env.local", ".env.local.example"}
)


def is_secret_env_file(path: Path) -> bool:
    """Return True when ``path`` refers to a secret env, key, or credential file."""
    name_lower = path.name.lower()
    if name_lower in _SECRET_FILE_NAMES:
        return True
    if name_lower.startswith(".env.") and not any(
        name_lower.endswith(suffix) for suffix in (".example", ".sample", ".template")
    ):
        return True
    if path.suffix.lower() in _SECRET_FILE_SUFFIXES:
        return True
    parts_lower = tuple(part.lower() for part in path.parts)
    if len(parts_lower) >= 2 and parts_lower[-2] == ".aws" and parts_lower[-1] == "credentials":
        return True
    return False


def is_workspace_control_file(candidate: Path, matched_root: Path) -> bool:
    """Return True for Wallfacer manifests, secret env files, and top-level run artifacts."""
    name_low = candidate.name.lower()
    if name_low in _WORKSPACE_ARTIFACT_FILENAMES:
        return True
    try:
        rel_parts = candidate.resolve().relative_to(matched_root.resolve()).parts
    except ValueError:
        return False
    return len(rel_parts) > 1 and rel_parts[0].lower() in {"runs", ".wallfacer"}


def _display_path(candidate: Path, matched_root: Path) -> str:
    rel = candidate.relative_to(matched_root).as_posix()
    if rel == ".":
        return matched_root.name
    return canonical_path(matched_root.name, rel)


class SharedWorkLedger:
    """Thread-safe lightweight coordination ledger shared across concurrent worker batches.

    Tracks which worker first persisted an edge, config finding, code finding, or
    audit handoff so sibling parallel batches receive an immediate ``peer_duplicate``
    hint instead of repeatedly re-auditing the same items.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._claims: dict[tuple[str, str], str] = {}
        self._recent: list[tuple[str, str, str]] = []

    def claim(self, kind: str, key: str, worker_id: str) -> str | None:
        """Record ``(kind, key)`` for ``worker_id``; return the peer ID if another worker claimed it first."""
        norm_key = str(key).strip()
        if not norm_key:
            return None
        owner = str(worker_id or "worker").strip() or "worker"
        slot = (kind, norm_key)
        with self._lock:
            existing = self._claims.get(slot)
            if existing is not None:
                return existing if existing != owner else None
            self._claims[slot] = owner
            self._recent.append((owner, kind, norm_key))
            if len(self._recent) > 200:
                self._recent = self._recent[-200:]
            return None

    def peer_updates(self, worker_id: str, *, limit: int = 8) -> list[str]:
        """Return compact summaries of recent items claimed by sibling workers."""
        owner = str(worker_id or "").strip()
        with self._lock:
            entries = [
                f"{w}:{k}:{key}"
                for w, k, key in self._recent
                if not owner or w != owner
            ]
        return entries[-max(1, limit) :]

    def stats(self) -> dict[str, int]:
        """Return count of recorded claims grouped by kind."""
        counts: dict[str, int] = {}
        with self._lock:
            for kind, _ in self._claims:
                counts[kind] = counts.get(kind, 0) + 1
        return counts


def build_workspace_map(
    roots: Sequence[Path],
    *,
    max_depth: int = 2,
    max_entries: int = 40,
) -> list[str]:
    """Build a zero-token bounded directory/file skeleton across allowed roots.

    Injected into parallel worker initial prompts so workers do not waste early
    turns issuing identical ``list_workspace_files`` calls.
    """
    entries: list[str] = []
    seen: set[str] = set()
    limit = max(1, int(max_entries))
    depth_cap = max(1, int(max_depth))

    for root in roots:
        if len(entries) >= limit:
            break
        if root.is_file():
            if not is_secret_env_file(root):
                label = _display_path(root, root)
                if label not in seen:
                    seen.add(label)
                    entries.append(label)
            continue
        if not root.exists():
            continue
        for current, dirnames, filenames in os.walk(root):
            if len(entries) >= limit:
                break
            cur_path = Path(current)
            try:
                rel_parts = cur_path.relative_to(root).parts
            except ValueError:
                dirnames[:] = []
                continue
            depth = len(rel_parts)
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            if depth > 0:
                dir_label = _display_path(cur_path, root).rstrip("/") + "/"
                if dir_label not in seen:
                    seen.add(dir_label)
                    entries.append(dir_label)
                    if len(entries) >= limit:
                        break
            if depth >= depth_cap:
                dirnames[:] = []
                continue
            for fname in sorted(filenames):
                if len(entries) >= limit:
                    break
                fpath = cur_path / fname
                if is_secret_env_file(fpath) or is_workspace_control_file(fpath, root):
                    continue
                flabel = _display_path(fpath, root)
                if flabel not in seen:
                    seen.add(flabel)
                    entries.append(flabel)

    return entries



_PROXY_CONFIG_BASENAMES: frozenset[str] = frozenset(
    {
        "nginx.conf",
        "httpd.conf",
        "apache2.conf",
        "caddyfile",
        "envoy.yaml",
        "envoy.yml",
        "haproxy.cfg",
        "traefik.yaml",
        "traefik.yml",
        "web.xml",
        ".htaccess",
    }
)
_PROXY_PATH_HINTS: tuple[str, ...] = (
    "/nginx/",
    "/proxy/",
    "/vhost",
    "/sites-available/",
    "/sites-enabled/",
    "/apache",
    "/httpd",
    "/caddy",
    "/envoy",
    "/haproxy",
    "/web-inf/",
)


def is_proxy_or_web_config_path(rel_path: str) -> bool:
    """Return True when ``rel_path`` points to a web-server or reverse-proxy config."""
    text = str(rel_path or "").strip().replace("\\", "/")
    if not text:
        return False
    lower = text.lower()
    name = PurePosixPath(lower).name
    if name in _PROXY_CONFIG_BASENAMES:
        return True
    if name.endswith(".conf") and any(hint in f"/{lower}" for hint in _PROXY_PATH_HINTS):
        return True
    return False


__all__ = [
    "SKIP_DIRS",
    "SharedWorkLedger",
    "build_workspace_map",
    "_WORKSPACE_ARTIFACT_FILENAMES",
    "is_proxy_or_web_config_path",
    "is_secret_env_file",
    "is_workspace_control_file",
]
