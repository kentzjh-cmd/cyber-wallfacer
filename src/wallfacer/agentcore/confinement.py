"""Workspace path confinement, secret-file filtering, and evidence-ref verification."""

from __future__ import annotations

import ast
import os
import threading
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wallfacer.agentcore import AgentGuardrailError, ToolInputError
from wallfacer.models import Evidence
from wallfacer.paths import canonical_path, content_fingerprint, files_match, normalize_rel_path

_SKIP_DIRS = frozenset(
    {".git", "__pycache__", ".venv", "venv", "node_modules", ".mypy_cache", ".ruff_cache", "runs"}
)

DEFAULT_MAX_FILE_BYTES: int = 2 * 1024 * 1024


def _read_confined_text(path: Path, raw_name: str, max_file_bytes: int) -> str:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise ToolInputError(f"Unable to stat source file {raw_name!r}: {exc}") from exc
    if size > max_file_bytes:
        raise ToolInputError(
            f"File {raw_name!r} exceeds size limit ({size} > {max_file_bytes} bytes)."
        )
    try:
        text = path.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError) as exc:
        raise ToolInputError(f"File {raw_name!r} is binary or unreadable as UTF-8 text: {exc}") from exc
    if "\x00" in text:
        raise ToolInputError(f"File {raw_name!r} contains null bytes and appears binary.")
    return text


def _merge_line_ranges(ranges: Sequence[tuple[int, int]]) -> list[tuple[int, int]]:
    """Merge overlapping or adjacent inclusive line ranges into a sorted minimal list."""
    merged: list[tuple[int, int]] = []
    for low, high in sorted(ranges):
        if merged and low <= merged[-1][1] + 1:
            prev_low, prev_high = merged[-1]
            merged[-1] = (prev_low, max(prev_high, high))
            continue
        merged.append((low, high))
    return merged


@dataclass(slots=True)
class CodeAuditSessionState:
    """Shared per-session state tracking inspected files, read ranges, and parsed AST caches.

    ``inspected_files`` is the file-level "a tool looked at this" set kept for the
    configuration-recon tools. The code-audit write-back contract is stricter: it
    only trusts :meth:`mark_read`, which records the exact line ranges actually
    returned by ``read_code_context``. A ``search_code`` hit is recorded in
    ``searched_files`` and deliberately does **not** unlock a write-back.
    """

    inspected_files: set[Path] = field(default_factory=set)
    ast_cache: dict[Path, tuple[list[str], ast.Module | None]] = field(default_factory=dict)
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES
    read_ranges: dict[Path, list[tuple[int, int]]] = field(default_factory=dict)
    searched_files: set[Path] = field(default_factory=set)
    _lock: threading.RLock = field(default_factory=threading.RLock, repr=False, compare=False)

    def mark_inspected(self, path: Path) -> None:
        """Record that ``path`` has been read/inspected by an agent tool."""
        resolved = path.resolve()
        with self._lock:
            self.inspected_files.add(resolved)

    def has_inspected(self, path: Path) -> bool:
        """Return whether ``path`` has been inspected during this audit session."""
        resolved = path.resolve()
        with self._lock:
            return resolved in self.inspected_files

    def mark_read(self, path: Path, start_line: int, end_line: int) -> None:
        """Record that inclusive lines ``start_line..end_line`` of ``path`` were actually read."""
        resolved = path.resolve()
        with self._lock:
            self.inspected_files.add(resolved)
            if start_line < 1:
                return
            end = max(start_line, end_line)
            self.read_ranges[resolved] = _merge_line_ranges(
                [*(self.read_ranges.get(resolved) or []), (start_line, end)]
            )

    def mark_searched(self, path: Path) -> None:
        """Record that ``path`` produced a search hit without its lines being read."""
        resolved = path.resolve()
        with self._lock:
            self.searched_files.add(resolved)

    def has_searched(self, path: Path) -> bool:
        """Return whether ``path`` produced a search hit in this session."""
        resolved = path.resolve()
        with self._lock:
            return resolved in self.searched_files

    def has_read(self, path: Path) -> bool:
        """Return whether any line of ``path`` was actually read in this session."""
        resolved = path.resolve()
        with self._lock:
            return resolved in self.read_ranges

    def read_ranges_for(self, path: Path) -> tuple[tuple[int, int], ...]:
        """Return the merged inclusive line ranges actually read from ``path``."""
        resolved = path.resolve()
        with self._lock:
            return tuple(self.read_ranges.get(resolved) or ())

    def has_read_range(self, path: Path, start_line: int, end_line: int) -> bool:
        """Return whether ``start_line..end_line`` is fully covered by actual reads."""
        if start_line < 1 or end_line < start_line:
            return False
        resolved = path.resolve()
        with self._lock:
            ranges = list(self.read_ranges.get(resolved) or ())
        cursor = start_line
        for low, high in ranges:
            if high < cursor:
                continue
            if low > cursor:
                return False
            cursor = high + 1
            if cursor > end_line:
                return True
        return cursor > end_line

    def load_python_ast(
        self,
        path: Path,
        max_file_bytes: int | None = None,
    ) -> tuple[list[str], ast.Module | None] | None:
        """Load cached text lines and optional parsed AST for ``path`` respecting size limits."""
        resolved = path.resolve()
        with self._lock:
            cached = self.ast_cache.get(resolved)
        if cached is not None:
            return cached
        limit = self.max_file_bytes if max_file_bytes is None else max_file_bytes
        try:
            if resolved.stat().st_size > limit:
                return None
            text = resolved.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            return None
        if "\x00" in text:
            return None
        lines = text.splitlines()
        tree: ast.Module | None = None
        if resolved.suffix.lower() == ".py":
            import warnings

            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore", SyntaxWarning)
                    tree = ast.parse(text, filename=str(resolved))
            except SyntaxError:
                tree = None
        entry = (lines, tree)
        with self._lock:
            self.ast_cache[resolved] = entry
        return entry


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


def _is_secret_env_file(path: Path) -> bool:
    name_lower = path.name.lower()
    if name_lower in _SECRET_FILE_NAMES:
        return True
    if name_lower.startswith(".env.") and not any(
        name_lower.endswith(suffix) for suffix in (".example", ".sample", ".template")
    ):
        return True
    if name_lower.endswith(".env") and not any(
        name_lower.endswith(suffix) for suffix in (".example.env", ".sample.env", ".template.env")
    ):
        return True
    if path.suffix.lower() in _SECRET_FILE_SUFFIXES:
        return True
    parts_lower = tuple(part.lower() for part in path.parts)
    if len(parts_lower) >= 2 and parts_lower[-2] == ".aws" and parts_lower[-1] == "credentials":
        return True
    return False


def normalize_roots(
    workspace_root: str | Path,
    allowed_roots: Sequence[str | Path] | None = None,
) -> tuple[Path, ...]:
    """Resolve and deduplicate workspace root and allowed code roots."""
    roots: list[Path] = []
    seen: set[Path] = set()
    for raw in (workspace_root, *(allowed_roots or ())):
        resolved = Path(raw).resolve()
        if resolved not in seen:
            seen.add(resolved)
            roots.append(resolved)
    return tuple(roots)


def display_path(candidate: Path, matched_root: Path) -> str:
    """Return the canonical ``{repo_id}/{rel_path}`` coordinate of ``candidate``."""
    rel = candidate.relative_to(matched_root).as_posix()
    if rel == ".":
        return matched_root.name
    return canonical_path(matched_root.name, rel)


def _line_ranges_overlap(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    """Return True when two source line ranges intersect; 0 means "unknown"."""
    if a_start <= 0 or b_start <= 0:
        return False
    a_end = max(a_end, a_start)
    b_end = max(b_end, b_start)
    return a_start <= b_end and b_start <= a_end


def _paths_match(a: str, b: str) -> bool:
    """Return whether two file references denote the same canonical coordinate."""
    return files_match(a, b)


def _most_specific_root(candidate: Path, roots: Sequence[Path]) -> Path | None:
    """Return the deepest root in ``roots`` that contains ``candidate``."""
    matching = [r for r in roots if candidate.is_relative_to(r)]
    if not matching:
        return None
    return max(matching, key=lambda r: len(r.parts))


def resolve_confined_path(roots: Sequence[Path], raw_path: str | None) -> tuple[Path, Path]:
    """Resolve ``raw_path`` inside ``roots`` blocking path escape and secret ``.env*`` files."""
    primary_root = roots[0]
    if raw_path is None or not str(raw_path).strip():
        return primary_root, primary_root

    raw_str = str(raw_path).strip()
    rel = Path(raw_str)

    if rel.is_absolute():
        candidate = rel.resolve()
        matched_root = _most_specific_root(candidate, roots)
        if matched_root is not None:
            if _is_secret_env_file(candidate):
                raise AgentGuardrailError(f"Secret env file access blocked: {raw_path!r}.")
            return candidate, matched_root
        raise AgentGuardrailError(
            f"Path escape blocked: {raw_path!r} is outside allowed workspace roots."
        )

    # Relative paths must never escape the primary workspace root via '..'
    primary_candidate = (primary_root / rel).resolve()
    if not primary_candidate.is_relative_to(primary_root):
        raise AgentGuardrailError(
            f"Path escape blocked: {raw_path!r} escapes workspace root {primary_root}."
        )
    if _is_secret_env_file(primary_candidate):
        raise AgentGuardrailError(f"Secret env file access blocked: {raw_path!r}.")

    # Canonical coordinates '{repo_id}/{rel_path}' (and bare '{repo_id}') resolve
    # directly against the owning root without failing on directory lookups.
    normalized_posix = normalize_rel_path(raw_str)
    for root in roots:
        if root.is_file():
            if normalized_posix == root.name:
                if _is_secret_env_file(root):
                    raise AgentGuardrailError(f"Secret env file access blocked: {raw_path!r}.")
                return root, root
            continue
        if normalized_posix == root.name:
            return root, root
        prefix = f"{root.name}/"
        if not normalized_posix.startswith(prefix):
            continue
        candidate = (root / normalized_posix[len(prefix) :]).resolve()
        if not candidate.is_relative_to(root):
            continue
        if _is_secret_env_file(candidate):
            raise AgentGuardrailError(f"Secret env file access blocked: {raw_path!r}.")
        if candidate.exists():
            return candidate, root

    if primary_candidate.exists():
        best_root = _most_specific_root(primary_candidate, roots) or primary_root
        return primary_candidate, best_root

    # Also allow '<workspace_root.name>/<repo_id>/<rel>' nested coordinates emitted
    # when a workspace contains repos/ or sources/ sub-roots.
    primary_prefix = f"{primary_root.name}/"
    lookup_variants = [normalized_posix]
    if normalized_posix.startswith(primary_prefix):
        lookup_variants.append(normalized_posix[len(primary_prefix) :])

    # Check additional repo_paths roots (matching either '<repo_name>/<rel>' or '<rel>')
    for ext_root in roots[1:]:
        if ext_root.is_file():
            if any(v == ext_root.name for v in lookup_variants):
                if _is_secret_env_file(ext_root):
                    raise AgentGuardrailError(f"Secret env file access blocked: {raw_path!r}.")
                return ext_root, ext_root
            continue
        prefix = f"{ext_root.name}/"
        for variant in lookup_variants:
            if variant == ext_root.name:
                return ext_root, ext_root
            sub_raw = variant[len(prefix) :] if variant.startswith(prefix) else variant
            ext_candidate = (ext_root / sub_raw).resolve()
            if not ext_candidate.is_relative_to(ext_root):
                continue
            if _is_secret_env_file(ext_candidate):
                raise AgentGuardrailError(f"Secret env file access blocked: {raw_path!r}.")
            if ext_candidate.exists():
                return ext_candidate, ext_root

    # Recover leading-slash-stripped absolute paths that remain strictly inside allowed roots
    # (e.g. an LLM passing 'home/user/workspace/sub' instead of '/home/user/workspace/sub').
    if not raw_str.startswith("/"):
        abs_candidate = Path("/" + raw_str).resolve()
        abs_best_root = _most_specific_root(abs_candidate, roots)
        if abs_best_root is not None:
            if _is_secret_env_file(abs_candidate):
                raise AgentGuardrailError(f"Secret env file access blocked: {raw_path!r}.")
            if abs_candidate.exists():
                return abs_candidate, abs_best_root

    return primary_candidate, primary_root


def confined_file_fingerprint(
    roots: Sequence[Path],
    raw_path: str | None,
) -> tuple[str, str]:
    """Return the canonical coordinate and content fingerprint of one confined file.

    Both values are empty when the file cannot be resolved inside the roots;
    callers then fall back to the asset identity fingerprint instead of
    pretending that an unreadable file is unchanged.
    """
    if raw_path is None or not str(raw_path).strip():
        return "", ""
    try:
        candidate, matched_root = resolve_confined_path(roots, raw_path)
    except AgentGuardrailError:
        return "", ""
    if not candidate.is_file():
        return "", ""
    try:
        payload = candidate.read_bytes()
    except OSError:
        return "", ""
    canonical = display_path(candidate, matched_root)
    return canonical, content_fingerprint(canonical, payload)


def _normalize_extensions(raw_exts: Any) -> set[str] | None:
    if not raw_exts:
        return None
    normalized: set[str] = set()
    for ext in raw_exts:
        text = str(ext).strip().lower()
        if not text:
            continue
        normalized.add(text if text.startswith(".") else f".{text}")
    return normalized or None


def iter_confined_files(
    roots: Sequence[Path],
    subdir: str | None = None,
    extensions: set[str] | None = None,
) -> list[tuple[Path, str]]:
    """List workspace-confined source files under ``roots`` as ``(resolved_path, canonical_rel)``."""
    seen_files: set[Path] = set()
    collected: list[tuple[Path, str]] = []

    if subdir is not None and str(subdir).strip():
        base, matched_root = resolve_confined_path(roots, subdir)
        if not base.exists():
            raise ToolInputError(f"Workspace path not found: {subdir!r}.")
        targets: list[tuple[Path, Path]] = [(base, matched_root)]
    else:
        # Walk the most specific root first so a nested repository owns its files
        # (the collector attributes them to the repository root, not the workspace).
        targets = [
            (root, root)
            for root in sorted(roots, key=lambda r: len(str(r)), reverse=True)
            if root.exists()
        ]
    for base, matched_root in targets:
        if base.is_file():
            resolved = base.resolve()
            if resolved in seen_files or _is_secret_env_file(resolved):
                continue
            if extensions and resolved.suffix.lower() not in extensions:
                continue
            seen_files.add(resolved)
            collected.append((resolved, display_path(resolved, matched_root)))
            continue

        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
            cur = Path(dirpath)
            for fname in sorted(filenames):
                fpath = cur / fname
                if _is_secret_env_file(fpath):
                    continue
                resolved = fpath.resolve()
                if (
                    resolved in seen_files
                    or not resolved.is_relative_to(matched_root)
                    or _is_secret_env_file(resolved)
                ):
                    continue
                if extensions and resolved.suffix.lower() not in extensions:
                    continue
                seen_files.add(resolved)
                collected.append((resolved, display_path(resolved, matched_root)))
    return collected


_normalize_roots = normalize_roots
_display_path = display_path
_resolve_confined_path = resolve_confined_path
_iter_confined_files = iter_confined_files


EVIDENCE_REFS_HINT = (
    "evidence_refs must be a non-empty list of references to source you actually read, "
    "each as 'path:start-end' (or {'path': ..., 'start_line': ..., 'end_line': ...})."
)


def parse_evidence_ref(raw: Any) -> tuple[str, int, int]:
    """Parse one evidence reference into ``(path, start_line, end_line)``."""
    if isinstance(raw, dict):
        path = str(raw.get("path") or raw.get("file_path") or "").strip()
        if not path:
            raise ToolInputError(f"evidence_refs entry is missing 'path': {raw!r}.")
        try:
            start = int(raw["start_line"])
            end = int(raw.get("end_line", start))
        except (KeyError, TypeError, ValueError) as exc:
            raise ToolInputError(
                f"evidence_refs entry needs integer 'start_line'/'end_line': {raw!r}."
            ) from exc
        return path, start, end

    text = str(raw).strip()
    if not text:
        raise ToolInputError("evidence_refs entries must be non-empty.")
    path, sep, span = text.rpartition(":")
    if not sep or not path.strip():
        raise ToolInputError(f"evidence_refs entry must look like 'path:start-end': {raw!r}.")
    start_text, dash, end_text = span.partition("-")
    try:
        start = int(start_text)
        end = int(end_text) if dash and end_text.strip() else start
    except ValueError as exc:
        raise ToolInputError(f"evidence_refs entry has a non-integer line span: {raw!r}.") from exc
    return path.strip(), start, end


def format_read_ranges_hint(
    session: CodeAuditSessionState | None,
    candidate: Path,
    canonical_display: str,
) -> str:
    """Return a concise self-healing hint listing exact ranges already read."""
    if session is None:
        return ""
    ranges = session.read_ranges_for(candidate)
    if not ranges:
        return f" Call read_code_context(path={canonical_display!r}, start_line=..., end_line=...) first."
    formatted = ", ".join(f"{lo}-{hi}" for lo, hi in ranges[:8])
    return f" Already read on {canonical_display!r}: [{formatted}]."


def verify_evidence_refs(
    raw_refs: Any,
    *,
    roots: Sequence[Path],
    session: CodeAuditSessionState | None,
    max_file_bytes: int,
    anchor_path: Path,
    anchor_display: str,
    anchor_start: int,
    anchor_end: int,
    tool_name: str,
) -> tuple[tuple[str, ...], tuple[Evidence, ...]]:
    """Validate machine-checkable ``evidence_refs`` for a write-back tool call.

    Every reference must resolve inside the confined workspace, point at a real file
    with an in-range line span, and — when a session is present — be covered by lines
    the agent actually read through ``read_code_context``. At least one reference must
    cover the anchor range being written back, so a finding can never be justified by
    unrelated evidence.

    Returns the canonical ``path:start-end`` references and matching :class:`Evidence`.
    """
    if not isinstance(raw_refs, (list, tuple)) or not raw_refs:
        raise ToolInputError(f"{tool_name} requires evidence_refs. {EVIDENCE_REFS_HINT}")

    canonical: list[str] = []
    evidences: list[Evidence] = []
    seen: set[str] = set()
    anchor_resolved = anchor_path.resolve()
    anchor_covered = False

    for raw in raw_refs:
        ref_path, start, end = parse_evidence_ref(raw)
        try:
            candidate, matched_root = _resolve_confined_path(roots, ref_path)
        except AgentGuardrailError as exc:
            raise ToolInputError(f"evidence_refs entry rejected: {exc}") from exc
        if not candidate.is_file():
            raise ToolInputError(f"evidence_refs entry points at a missing file: {ref_path!r}.")
        lines = _read_confined_text(candidate, ref_path, max_file_bytes).splitlines()
        if start < 1 or end < start or end > len(lines):
            raise ToolInputError(
                f"evidence_refs entry {ref_path}:{start}-{end} is out of range (1..{len(lines)})."
            )
        if session is not None and not session.has_read_range(candidate, start, end):
            canonical_disp = _display_path(candidate, matched_root)
            hint = format_read_ranges_hint(session, candidate, canonical_disp)
            raise ToolInputError(
                f"evidence_refs entry {ref_path}:{start}-{end} was not read via read_code_context; "
                f"a search_code hit does not count as reading those lines.{hint}"
            )

        rel = _display_path(candidate, matched_root)
        ref = f"{rel}:{start}-{end}"
        if candidate.resolve() == anchor_resolved and start <= anchor_start and end >= anchor_end:
            anchor_covered = True
        if ref in seen:
            continue
        seen.add(ref)
        canonical.append(ref)
        evidences.append(
            Evidence(
                source="code-audit-read",
                location=ref,
                summary=f"Agent read {rel} lines {start}-{end} before write-back",
                raw_ref=ref,
            )
        )

    if not anchor_covered:
        raise ToolInputError(
            f"{tool_name} requires an evidence_refs entry covering the written range "
            f"{anchor_display}:{anchor_start}-{anchor_end}."
        )
    return tuple(canonical), tuple(evidences)


_ALWAYS_NON_CODE_ANCHOR_SUFFIXES: frozenset[str] = frozenset(
    {
        ".md",
        ".markdown",
        ".rst",
        ".txt",
        ".csv",
        ".log",
        ".lock",
    }
)
_CONFIG_ANCHOR_SUFFIXES: frozenset[str] = frozenset(
    {
        ".yaml",
        ".yml",
        ".json",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
    }
)
_NON_CODE_ANCHOR_SUFFIXES: frozenset[str] = (
    _ALWAYS_NON_CODE_ANCHOR_SUFFIXES | _CONFIG_ANCHOR_SUFFIXES
)
_WORKSPACE_ARTIFACT_FILENAMES: frozenset[str] = frozenset(
    {"wallfacer.yaml", "wallfacer.yml", ".env", ".env.local", ".env.local.example"}
)
_WORKSPACE_ARTIFACT_DIRS: frozenset[str] = frozenset(
    {"sources", "probes", "runs", ".wallfacer"}
)
_MIN_CODE_QUOTE_CHARS = 4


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


def _is_rejected_code_anchor(
    candidate: Path,
    matched_root: Path,
    workspace_root: Path | None = None,
) -> bool:
    """Return True for docs, logs, workspace manifests, and offline snapshots.

    Application-bundled configuration files inside a source repository (e.g.,
    ``src/main/resources/application-druid.yml`` or ``config/security.yaml``)
    remain anchorable once verified by confinement + line-range + read/quote.
    """
    name_low = candidate.name.lower()
    suffix = candidate.suffix.lower()
    if name_low in _WORKSPACE_ARTIFACT_FILENAMES:
        return True
    if name_low.endswith((".probes.json", ".sarif.json", ".sarif")):
        return True
    if suffix in _ALWAYS_NON_CODE_ANCHOR_SUFFIXES:
        return True
    resolved = candidate.resolve()
    roots_to_check: list[Path] = [matched_root.resolve()]
    if workspace_root is not None:
        ws_resolved = workspace_root.resolve()
        if ws_resolved not in roots_to_check and resolved.is_relative_to(ws_resolved):
            roots_to_check.append(ws_resolved)
    matched_rel_parts: tuple[str, ...] | None = None
    for check_root in roots_to_check:
        try:
            rel_parts = resolved.relative_to(check_root).parts
        except ValueError:
            continue
        if matched_rel_parts is None:
            matched_rel_parts = rel_parts
        if len(rel_parts) > 1 and rel_parts[0].lower() in {"runs", ".wallfacer"}:
            return True
        if suffix in _CONFIG_ANCHOR_SUFFIXES:
            # Only reject workspace-level snapshot directories at the top level of the root,
            # so legitimate nested repository directories (e.g., src/main/resources/sources/app.yml)
            # remain anchorable. Real web-proxy/server configs mounted under `sources/` (e.g.,
            # `sources/proxy/kanboard.conf`, `sources/nginx/default.conf`, `sources/proxy/Caddyfile`)
            # are also legitimate anchorable perimeter configs, whereas collector JSON/YAML snapshots
            # and run artifacts remain rejected.
            if len(rel_parts) > 1 and rel_parts[0].lower() in _WORKSPACE_ARTIFACT_DIRS:
                from wallfacer.agentcore.topology import is_proxy_or_web_config_path

                rel_posix = "/".join(rel_parts)
                if rel_parts[0].lower() == "sources" and is_proxy_or_web_config_path(rel_posix):
                    continue
                return True
    return matched_rel_parts is None


def _normalize_code_ws(text: str) -> str:
    return " ".join(text.split())


def verify_code_anchor(
    raw_refs: Any,
    *,
    roots: Sequence[Path],
    session: CodeAuditSessionState | None = None,
    code_quotes: Any = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    tool_name: str = "anchor_runtime_observation",
) -> tuple[tuple[str, ...], tuple[Evidence, ...], str, int, int]:
    """Validate machine-checkable code anchors for runtime-observation promotion.

    - Every ref must resolve inside ``roots``, point to an existing source-code
      file (rejecting manifests, docs, and config snapshots), and have a valid
      in-range line span.
    - When ``session`` is provided (internal agent), every line span must have
      been read via ``read_code_context``.
    - When ``session`` is ``None`` (external MCP agent), ``code_quotes`` must
      supply a verbatim snippet (>= 4 non-whitespace chars) for each ref that
      matches the file's text in that line range after whitespace normalization.

    Returns ``(canonical_refs, evidences, primary_rel_path, primary_start, primary_end)``.
    """
    if not isinstance(raw_refs, (list, tuple)) or not raw_refs:
        raise ToolInputError(f"{tool_name} requires non-empty evidence_refs.")
    if not roots:
        raise ToolInputError(f"{tool_name} requires at least one confined code root.")

    quotes_map: dict[str, str] = {}
    if session is None:
        if not isinstance(code_quotes, dict) or not code_quotes:
            raise ToolInputError(
                f"{tool_name} requires code_quotes mapping each evidence_ref to a "
                "verbatim code snippet from that line range."
            )
        for k, v in code_quotes.items():
            quotes_map[str(k).strip()] = str(v or "")

    canonical: list[str] = []
    evidences: list[Evidence] = []
    seen: set[str] = set()
    primary_rel = ""
    primary_start = 0
    primary_end = 0

    for raw in raw_refs:
        ref_path, start, end = parse_evidence_ref(raw)
        raw_str = raw.strip() if isinstance(raw, str) else f"{ref_path}:{start}-{end}"
        try:
            candidate, matched_root = _resolve_confined_path(roots, ref_path)
        except AgentGuardrailError as exc:
            raise ToolInputError(f"evidence_refs entry rejected: {exc}") from exc
        if not candidate.is_file():
            raise ToolInputError(f"evidence_refs entry points at a missing file: {ref_path!r}.")
        if _is_rejected_code_anchor(candidate, matched_root, workspace_root=roots[0]):
            raise ToolInputError(
                f"evidence_refs entry {ref_path!r} is not a source code or application config file; "
                "workspace manifests, documentation, and collector snapshots cannot serve as code anchors."
            )
        lines = _read_confined_text(candidate, ref_path, max_file_bytes).splitlines()
        if start < 1 or end < start or end > len(lines):
            raise ToolInputError(
                f"evidence_refs entry {ref_path}:{start}-{end} is out of range (1..{len(lines)})."
            )

        rel = _display_path(candidate, matched_root)
        ref = f"{rel}:{start}-{end}"

        if session is not None:
            if not session.has_read_range(candidate, start, end):
                raise ToolInputError(
                    f"evidence_refs entry {ref_path}:{start}-{end} was not read via "
                    "read_code_context; a search_code hit does not count as reading those lines."
                )
        else:
            candidate_keys = [raw_str, ref, f"{ref_path}:{start}-{end}"]
            if start == end:
                candidate_keys.extend([f"{rel}:{start}", f"{ref_path}:{start}"])
            quote = ""
            for key in candidate_keys:
                if key in quotes_map:
                    quote = quotes_map[key]
                    break
            norm_quote = _normalize_code_ws(quote)
            if len(norm_quote.replace(" ", "")) < _MIN_CODE_QUOTE_CHARS:
                raise ToolInputError(
                    f"code_quotes must provide a verbatim snippet (at least "
                    f"{_MIN_CODE_QUOTE_CHARS} non-whitespace characters) for {raw_str!r}."
                )
            excerpt = _normalize_code_ws("\n".join(lines[start - 1 : end]))
            if norm_quote not in excerpt:
                raise ToolInputError(
                    f"code_quotes mismatch for {ref}: snippet does not appear in lines {start}-{end}."
                )

        if not primary_rel:
            primary_rel = rel
            primary_start = start
            primary_end = end

        if ref in seen:
            continue
        seen.add(ref)
        canonical.append(ref)
        evidences.append(
            Evidence(
                source="code-anchor-verified",
                location=ref,
                summary=f"Verified code anchor at {rel} lines {start}-{end}",
                raw_ref=ref,
            )
        )

    return tuple(canonical), tuple(evidences), primary_rel, primary_start, primary_end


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
            if not _is_secret_env_file(root):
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
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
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
                if _is_secret_env_file(fpath) or is_workspace_control_file(fpath, root):
                    continue
                flabel = _display_path(fpath, root)
                if flabel not in seen:
                    seen.add(flabel)
                    entries.append(flabel)

    return entries


__all__ = [
    "DEFAULT_MAX_FILE_BYTES",
    "EVIDENCE_REFS_HINT",
    "CodeAuditSessionState",
    "SharedWorkLedger",
    "_SKIP_DIRS",
    "_display_path",
    "_is_secret_env_file",
    "_iter_confined_files",
    "_line_ranges_overlap",
    "_merge_line_ranges",
    "_normalize_extensions",
    "_normalize_roots",
    "_paths_match",
    "_read_confined_text",
    "_resolve_confined_path",
    "build_workspace_map",
    "confined_file_fingerprint",
    "display_path",
    "format_read_ranges_hint",
    "is_workspace_control_file",
    "iter_confined_files",
    "normalize_roots",
    "parse_evidence_ref",
    "resolve_confined_path",
    "verify_code_anchor",
    "verify_evidence_refs",
]
