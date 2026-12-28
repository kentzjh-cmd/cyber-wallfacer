"""Shared tool execution context and argument-validation helpers for Agent tools."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from wallfacer.agentcore import Redactor, RegexRedactor, ToolInputError
from wallfacer.guardrails.confinement import (
    DEFAULT_MAX_FILE_BYTES,
    CodeAuditSessionState,
    _display_path,
    _normalize_roots,
    _read_confined_text,
    _resolve_confined_path,
)


def require_non_empty_str(args: Mapping[str, Any], key: str, *, label: str = "") -> str:
    """Return a stripped non-empty string argument or raise ``ToolInputError``."""
    raw = str(args.get(key) if args.get(key) is not None else "").strip()
    if not raw:
        name = label or key
        raise ToolInputError(f"'{name}' must be a non-empty string.")
    return raw


def parse_bounded_int(
    args: Mapping[str, Any],
    key: str,
    default: int,
    *,
    minimum: int = 0,
    maximum: int | None = None,
) -> int:
    """Parse an integer argument and clamp it to ``[minimum, maximum]``."""
    raw = args.get(key, default)
    if isinstance(raw, bool):
        raise ToolInputError(f"{key} must be an integer, got bool.")
    try:
        value = int(default if raw is None else raw)
    except (TypeError, ValueError) as exc:
        raise ToolInputError(f"{key} must be an integer: {exc}") from exc
    if value < minimum:
        value = minimum
    if maximum is not None and value > maximum:
        value = maximum
    return value


def parse_optional_float(
    args: Mapping[str, Any],
    key: str,
    default: float | None = None,
    *,
    minimum: float | None = None,
    maximum: float | None = None,
) -> float | None:
    """Parse an optional float argument and validate optional bounds."""
    raw = args.get(key, default)
    if raw is None:
        return None
    if isinstance(raw, bool):
        raise ToolInputError(f"{key} must be a number, got bool.")
    try:
        value = float(raw)
    except (TypeError, ValueError) as exc:
        raise ToolInputError(f"{key} must be a number: {exc}") from exc
    if minimum is not None and value < minimum:
        raise ToolInputError(f"{key} must be >= {minimum}, got {value}.")
    if maximum is not None and value > maximum:
        raise ToolInputError(f"{key} must be <= {maximum}, got {value}.")
    return value


def parse_optional_str_list(args: Mapping[str, Any], key: str) -> list[str]:
    """Parse an optional list of strings argument, stripping blanks."""
    raw = args.get(key)
    if raw is None:
        return []
    if not isinstance(raw, (list, tuple)):
        raise ToolInputError(f"{key} must be a list of strings.")
    return [str(item).strip() for item in raw if str(item).strip()]


@dataclass(slots=True)
class ToolContext:
    """Unified execution context eliminating boilerplate across Agent tools."""

    workspace_root: Path
    roots: tuple[Path, ...]
    redactor: Redactor
    store: Any = None
    project_id: str = "default"
    session: CodeAuditSessionState | None = None
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES

    @classmethod
    def create(
        cls,
        workspace_root: str | Path,
        *,
        redactor: Redactor | None = None,
        allowed_roots: Sequence[str | Path] | None = None,
        store: Any = None,
        project_id: str = "default",
        session: CodeAuditSessionState | None = None,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        require_session: bool = False,
    ) -> ToolContext:
        """Normalize roots, redactor, session, and byte limit into one shared context."""
        roots = _normalize_roots(workspace_root, allowed_roots)
        active_redactor: Redactor = redactor if redactor is not None else RegexRedactor()
        active_session = (
            session
            if session is not None
            else (CodeAuditSessionState(max_file_bytes=max_file_bytes) if require_session else None)
        )
        return cls(
            workspace_root=Path(workspace_root),
            roots=roots,
            redactor=active_redactor,
            store=store,
            project_id=project_id,
            session=active_session,
            max_file_bytes=max(1, int(max_file_bytes)),
        )

    def resolve_path(self, raw_path: str, *, require_file: bool = False, label: str = "file") -> tuple[Path, Path]:
        """Resolve ``raw_path`` under confined roots, optionally requiring a regular file."""
        candidate, matched_root = _resolve_confined_path(self.roots, raw_path)
        if require_file and not candidate.is_file():
            raise ToolInputError(f"{label} not found inside workspace: {raw_path!r}.")
        return candidate, matched_root

    def read_text(self, candidate: Path, raw_path: str) -> str:
        """Read a confined UTF-8 file respecting ``max_file_bytes``."""
        return _read_confined_text(candidate, raw_path, self.max_file_bytes)

    def display_path(self, candidate: Path, matched_root: Path) -> str:
        """Return the canonical relative display path under ``matched_root``."""
        return _display_path(candidate, matched_root)

    def redact_text(self, text: str) -> str:
        return self.redactor.redact_text(text)

    def redact_mapping(self, data: dict[str, Any]) -> dict[str, Any]:
        return self.redactor.redact_mapping(data)


__all__ = [
    "ToolContext",
    "parse_bounded_int",
    "parse_optional_float",
    "parse_optional_str_list",
    "require_non_empty_str",
]
