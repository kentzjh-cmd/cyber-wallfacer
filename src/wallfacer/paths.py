"""Canonical source-coordinate primitives shared by collectors, agent tools, and aligners.

Every artefact that references a source file (SARIF result, AST finding, agent-confirmed
finding, deployment binding) must agree on **one** coordinate system, otherwise the same
defect is counted several times or not at all.

Canonical form::

    {repo_id}/{rel_path}

* ``repo_id`` — the name of the repository root the file belongs to (the directory name).
* ``rel_path`` — POSIX-style path of the file relative to that root.

The historical implementation compared paths with a *suffix* rule (``a/app.py`` matched
``app.py``), which silently merged findings across repositories that share a file name.
All comparisons now use strict equality on the canonical form.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass

__all__ = [
    "SourceCoord",
    "canonical_path",
    "canonicalize_uri",
    "files_match",
    "finding_fingerprint",
    "normalize_rel_path",
    "sink_node_id",
]


def normalize_rel_path(raw: str) -> str:
    """Normalize a raw path fragment into a POSIX-style relative path."""
    text = str(raw).strip()
    if text.startswith("file://"):
        text = text[len("file://") :]
    text = text.replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    text = text.lstrip("/")
    while "//" in text:
        text = text.replace("//", "/")
    return text.strip("/") if text != "/" else ""


@dataclass(frozen=True, slots=True)
class SourceCoord:
    """A canonical ``(repo_id, rel_path)`` coordinate for one source file."""

    repo_id: str
    rel_path: str

    @property
    def canonical(self) -> str:
        """Return the canonical ``{repo_id}/{rel_path}`` string."""
        if not self.repo_id:
            return self.rel_path
        if not self.rel_path:
            return self.repo_id
        return f"{self.repo_id}/{self.rel_path}"

    @classmethod
    def parse(cls, raw: str) -> SourceCoord | None:
        """Split a canonical string into its parts; return ``None`` when unusable."""
        normalized = normalize_rel_path(raw)
        if not normalized:
            return None
        repo_id, _, rel_path = normalized.partition("/")
        if not repo_id:
            return None
        return cls(repo_id=repo_id, rel_path=rel_path)


def canonical_path(repo_id: str, rel_path: str) -> str:
    """Build the canonical coordinate for ``rel_path`` inside ``repo_id``."""
    normalized = normalize_rel_path(rel_path)
    clean_repo = str(repo_id).strip().strip("/")
    if not clean_repo:
        return normalized
    if not normalized:
        return clean_repo
    return f"{clean_repo}/{normalized}"


def canonicalize_uri(uri: str, repo_ids: Sequence[str]) -> str:
    """Map a scanner artifact URI onto the canonical coordinate space.

    * A URI that already starts with a known ``repo_id`` is kept as-is.
    * A repository-relative URI is prefixed with the only configured ``repo_id``.
    * With several repositories, a ``repo_id`` occurring as a path segment anchors the
      mapping; otherwise the URI stays untouched (ambiguous attribution is never guessed).
    """
    normalized = normalize_rel_path(uri)
    if not normalized:
        return normalized
    candidates = [rid for rid in (str(r).strip().strip("/") for r in repo_ids) if rid]
    if not candidates:
        return normalized
    head = normalized.split("/", 1)[0]
    if head in candidates:
        return normalized
    if len(candidates) == 1:
        return canonical_path(candidates[0], normalized)
    parts = normalized.split("/")
    for repo_id in sorted(candidates, key=len, reverse=True):
        if repo_id in parts:
            index = parts.index(repo_id)
            rest = "/".join(parts[index + 1 :])
            return canonical_path(repo_id, rest)
    return normalized


def files_match(left: str, right: str) -> bool:
    """Return whether two file references denote the same canonical coordinate."""
    left_norm = normalize_rel_path(left)
    right_norm = normalize_rel_path(right)
    if not left_norm or not right_norm:
        return False
    return left_norm == right_norm


def finding_fingerprint(canonical_file: str, start_line: int, end_line: int) -> str:
    """Return a stable, source-agnostic fingerprint for one code location."""
    payload = f"{normalize_rel_path(canonical_file)}|{int(start_line)}|{int(end_line)}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def sink_node_id(finding_key: str, vuln_type: str) -> str:
    """Derive the graph node id of a sink from its location fingerprint and class."""
    normalized_type = str(vuln_type or "unknown").strip().lower().replace(" ", "_")
    return f"sink:{finding_key}:{normalized_type}"
