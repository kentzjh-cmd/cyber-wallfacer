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
import json
import posixpath
import urllib.parse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

__all__ = [
    "SourceCoord",
    "asset_fingerprint",
    "canonical_path",
    "content_fingerprint",
    "semantic_asset_fingerprint",
    "canonicalize_uri",
    "files_match",
    "finding_fingerprint",
    "normalize_rel_path",
    "sink_node_id",
]


def _strip_uri_scheme(uri: str) -> str:
    raw = str(uri).strip()
    if raw.lower().startswith("file://"):
        parsed = urllib.parse.urlsplit(raw)
        path_part = urllib.parse.unquote(parsed.path or "")
        netloc = urllib.parse.unquote(parsed.netloc or "")
        if netloc and netloc.lower() != "localhost":
            # Windows UNC or drive-less host form (e.g. file://C:/... -> /C:/...)
            if len(netloc) == 2 and netloc[1] == ":":
                return f"{netloc}{path_part}"
            return f"/{netloc}{path_part}"
        return path_part
    return urllib.parse.unquote(raw)


def normalize_rel_path(raw: str) -> str:
    """Normalize a raw path fragment into a POSIX-style relative path."""
    text = _strip_uri_scheme(raw)
    text = text.replace("\\", "/")
    while "//" in text:
        text = text.replace("//", "/")
    text = text.lstrip("/")
    if not text:
        return ""
    norm = posixpath.normpath(text)
    if norm in (".", "/"):
        return ""
    while norm.startswith("./"):
        norm = norm[2:]
    cleaned = norm.strip("/")
    if not cleaned or cleaned == ".." or cleaned.startswith("../") or "/../" in cleaned or cleaned.endswith("/.."):
        return ""
    return cleaned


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
    clean_repo = normalize_rel_path(str(repo_id))
    if not clean_repo:
        return normalized
    if not normalized:
        return clean_repo
    return f"{clean_repo}/{normalized}"


def _is_absolute_uri(uri: str) -> bool:
    raw_no_scheme = _strip_uri_scheme(uri)
    return raw_no_scheme.startswith("/") or (
        len(raw_no_scheme) >= 3 and raw_no_scheme[1] == ":" and raw_no_scheme[2] in ("/", "\\")
    )


def _try_relative_to_roots(uri: str, repo_roots: Sequence[str | Path]) -> str | None:
    raw_path = Path(_strip_uri_scheme(uri))
    try:
        resolved_path = raw_path.resolve()
    except OSError:
        resolved_path = raw_path
    ordered_roots = sorted(
        (Path(r) for r in repo_roots if str(r).strip()),
        key=lambda p: len(str(p)),
        reverse=True,
    )
    for root in ordered_roots:
        repo_id = root.name.strip().strip("/")
        if not repo_id:
            continue
        try:
            resolved_root = root.resolve()
        except OSError:
            resolved_root = root
        for cand_path, cand_root in ((resolved_path, resolved_root), (raw_path, root)):
            try:
                rel = cand_path.relative_to(cand_root)
            except ValueError:
                continue
            return canonical_path(repo_id, rel.as_posix())
    return None


def canonicalize_uri(
    uri: str,
    repo_ids: Sequence[str],
    repo_roots: Sequence[str | Path] = (),
) -> str:
    """Map a scanner artifact URI onto the canonical coordinate space.

    * An absolute URI matching one of ``repo_roots`` is converted via ``relative_to`` into
      ``{repo_id}/{rel_path}`` (most specific root wins); a cwd-relative URI sharing a
      2+-segment leading slice of one of ``repo_roots`` is stripped the same way.
    * A URI that already starts with a known ``repo_id`` is kept as-is.
    * A repository-relative URI is prefixed with the only configured ``repo_id``.
    * With several repositories, or an absolute URI from another host/container, a
      ``repo_id`` occurring as a path segment anchors the mapping; otherwise the URI stays
      untouched (ambiguous attribution is never guessed).
    * When the ``repo_id`` segment occurs several times, the **deepest** occurrence anchors
      the mapping: a container path such as ``/workspace/app/repos/app/src/main.py`` repeats
      the repository name, and only the last one is the repository root.
    """
    is_absolute = _is_absolute_uri(uri)
    if is_absolute and repo_roots:
        resolved = _try_relative_to_roots(uri, repo_roots)
        if resolved is not None:
            return resolved
    normalized = normalize_rel_path(uri)
    if not normalized:
        return normalized
    if not is_absolute and repo_roots:
        parts = normalized.split("/")
        for r in sorted(repo_roots, key=lambda x: len(str(x)), reverse=True):
            rp = [p for p in Path(r).as_posix().split("/") if p]
            for k in range(min(len(parts) - 1, len(rp)), 1, -1):
                if parts[:k] == rp[-k:]:
                    return canonical_path(rp[-1], "/".join(parts[k:]))
    candidates = [rid for rid in (str(r).strip().strip("/") for r in repo_ids) if rid]
    if not candidates:
        return normalized
    head = normalized.split("/", 1)[0]
    if not is_absolute and head in candidates:
        return normalized
    if len(candidates) == 1 and not is_absolute:
        return canonical_path(candidates[0], normalized)
    parts = normalized.split("/")
    max_dir_idx = len(parts) - 2 if len(parts) > 1 else 0
    for repo_id in sorted(candidates, key=len, reverse=True):
        # Anchor on the deepest matching directory segment (excluding the leaf filename):
        # an outer container directory may repeat the repository name, and only the last
        # directory occurrence is the repository root itself.
        for index in range(max_dir_idx, -1, -1):
            if parts[index] != repo_id:
                continue
            rest = "/".join(parts[index + 1 :])
            return canonical_path(repo_id, rest)
    if head in candidates:
        return normalized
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


def content_fingerprint(canonical_file: str, content: str | bytes) -> str:
    """Return a stable fingerprint of the *content* of one canonical asset file.

    The fingerprint binds the canonical coordinate to the byte content, so a
    moved-but-unchanged file keeps its fingerprint while an edited file in the
    same place does not. This is what lets an incremental resume decide that a
    previously refuted intent is still refuted.
    """
    payload = content.encode("utf-8") if isinstance(content, str) else bytes(content)
    digest = hashlib.sha256()
    digest.update(normalize_rel_path(canonical_file).encode("utf-8"))
    digest.update(b"\x00")
    digest.update(payload)
    return digest.hexdigest()[:16]


def asset_fingerprint(canonical_asset_id: str) -> str:
    """Return a stable fingerprint of a non-file asset identity.

    Configuration, IAM, WAF and EDR assets have no file content to hash, so
    their identity string itself is the fingerprint.
    """
    return hashlib.sha256(str(canonical_asset_id).strip().encode("utf-8")).hexdigest()[:16]


#: Collection-run metadata stamped by ``sync_sources()`` that says *when* and
#: *how* a node was observed, not what the asset semantically is (N4-0).
#: Hashing it would make two identical synchronisations one second apart
#: produce different fingerprints, so a resume would silently stop reusing
#: a proven refutation.
_VOLATILE_ASSET_ATTRIBUTES: frozenset[str] = frozenset(
    {
        "collected_at",
        "collection_mode",
        "snapshot_id",
        "stale_snapshot",
        "stale_since_snapshot",
    }
)


def semantic_asset_fingerprint(
    node_type: str,
    layer: str,
    attributes: Mapping[str, Any],
) -> str:
    """Return a stable fingerprint of the semantic state of a non-file asset.

    Configuration, IAM, WAF and EDR assets carry no file content to hash,
    so their fingerprint is derived from a canonical snapshot of their type,
    layer and attributes.  Collection-run metadata (collected_at, snapshot
    id, staleness flags) is excluded: it describes the observation, not the
    asset, and would otherwise turn every re-sync into a semantic change.
    A WAF policy drifting from block to detect_only therefore still changes
    the fingerprint, which is what lets an incremental resume invalidate a
    stale refutation instead of silently reusing it.
    """
    payload = json.dumps(
        {
            "node_type": str(node_type),
            "layer": str(layer),
            "attributes": {
                str(key): value
                for key, value in sorted(dict(attributes or {}).items())
                if str(key) not in _VOLATILE_ASSET_ATTRIBUTES
            },
        },
        sort_keys=True,
        ensure_ascii=False,
        default=str,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def sink_node_id(finding_key: str, vuln_type: str) -> str:
    """Derive the graph node id of a sink from its location fingerprint and class."""
    normalized_type = str(vuln_type or "unknown").strip().lower().replace(" ", "_")
    return f"sink:{finding_key}:{normalized_type}"
