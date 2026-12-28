"""Read-only configuration inspection and cross-file reference lookup tools."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

from wallfacer.agentcore import Redactor
from wallfacer.agentcore.code_files import (
    _MAX_SEARCH_LINE_CHARS,
    _clip_line,
    _matches_any_glob,
    _matches_glob_pattern,
    _split_glob_list,
    fast_candidate_files,
)
from wallfacer.agentcore.config_sections import (
    _extract_config_sections,
    _is_config_priority_file,
)
from wallfacer.agentcore.tool_context import (
    ToolContext,
    parse_bounded_int,
    require_non_empty_str,
)
from wallfacer.agentcore.tools import (
    DEFAULT_MAX_FILE_BYTES,
    CodeAuditSessionState,
    _iter_confined_files,
    _normalize_extensions,
)


class InspectConfigSectionTool:
    """Inspect structural sections of YAML/JSON/Terraform/Nginx/WAF/Dockerfile configs."""

    name = "inspect_config_section"
    description = (
        "Inspect structured sections with line ranges in configuration/IaC files "
        "(omit section for outline only, or provide section substring to inspect redacted lines)."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "section": {"type": "string"},
            "max_sections": {"type": "integer", "default": 60},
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
        self._ctx = ToolContext.create(
            workspace_root,
            redactor=redactor,
            allowed_roots=allowed_roots,
            session=session,
            max_file_bytes=max_file_bytes,
        )
        self._roots = self._ctx.roots
        self._redactor = self._ctx.redactor
        self._session = self._ctx.session
        self._max_file_bytes = self._ctx.max_file_bytes

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_path = str(args["path"])
        candidate, matched_root = self._ctx.resolve_path(
            raw_path, require_file=True, label="Config file"
        )

        text = self._ctx.read_text(candidate, raw_path)
        lines = text.splitlines()
        rel_display = self._ctx.display_path(candidate, matched_root)
        max_sections = parse_bounded_int(args, "max_sections", 60, minimum=1, maximum=200)

        all_sections = _extract_config_sections(candidate, lines)
        section_query = str(args.get("section") or "").strip()

        if not section_query:
            outline = [
                {
                    "kind": str(sec["kind"]),
                    "name": self._redactor.redact_text(str(sec["name"])),
                    "start_line": int(sec["start_line"]),
                    "end_line": int(sec["end_line"]),
                }
                for sec in all_sections[:max_sections]
            ]
            return {
                "path": rel_display,
                "total_lines": len(lines),
                "section_count": len(outline),
                "truncated": len(all_sections) > max_sections,
                "sections": outline,
            }

        query_lower = section_query.lower()
        matched_sections = [
            sec
            for sec in all_sections
            if query_lower in str(sec["name"]).lower() or query_lower in str(sec["kind"]).lower()
        ][:max_sections]

        detailed: list[dict[str, Any]] = []
        evidences: list[dict[str, str]] = []
        for sec in matched_sections:
            start_ln = max(1, int(sec["start_line"]))
            end_ln = min(len(lines), max(start_ln, int(sec["end_line"])))
            capped_end = min(end_ln, start_ln + 79)
            preview = sec.get("preview_content")
            if isinstance(preview, str) and preview:
                preview_lines = preview.splitlines()
                snippet = "\n".join(preview_lines[:80])
                truncated = len(preview_lines) > 80
            else:
                snippet = "\n".join(f"{idx}: {lines[idx - 1]}" for idx in range(start_ln, capped_end + 1))
                truncated = capped_end < end_ln
            redacted_content = self._redactor.redact_text(snippet)
            sec_name = self._redactor.redact_text(str(sec["name"]))
            detailed.append(
                {
                    "kind": str(sec["kind"]),
                    "name": sec_name,
                    "start_line": start_ln,
                    "end_line": capped_end,
                    "truncated": truncated,
                    "content": redacted_content,
                }
            )
            if len(evidences) < 25:
                evidences.append(
                    {
                        "source": "workspace-config",
                        "location": f"{rel_display}:{start_ln}-{capped_end}",
                        "summary": f"Inspected config section '{sec_name}'",
                    }
                )

        if detailed and self._session is not None:
            self._session.mark_inspected(candidate)

        return {
            "path": rel_display,
            "total_lines": len(lines),
            "query": section_query,
            "section_count": len(detailed),
            "sections": detailed,
            "evidences": evidences,
        }


class FindConfigReferencesTool:
    """Search configuration and workspace files for service, host, image, role, or policy identifiers."""

    name = "find_config_references"
    description = (
        "Trace references to a service, route, image, hostname, IAM role, or policy ID "
        "across configuration and IaC files in allowed workspace roots (pre-filtered with "
        "rg/grep with config files prioritized first)."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "identifier": {"type": "string"},
            "subdir": {"type": "string"},
            "glob": {
                "type": "string",
                "description": "Optional glob pattern restricting searched files.",
            },
            "exclude_glob": {
                "type": "string",
                "description": "Optional glob (or comma-separated globs) to exclude noisy paths.",
            },
            "extensions": {"type": "array", "items": {"type": "string"}},
            "case_sensitive": {"type": "boolean", "default": False},
            "context_lines": {
                "type": "integer",
                "default": 0,
                "minimum": 0,
                "maximum": 5,
            },
            "max_results": {"type": "integer", "default": 50},
        },
        "required": ["identifier"],
    }

    def __init__(
        self,
        workspace_root: str | Path,
        redactor: Redactor,
        allowed_roots: Sequence[str | Path] | None = None,
        session: CodeAuditSessionState | None = None,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    ) -> None:
        self._ctx = ToolContext.create(
            workspace_root,
            redactor=redactor,
            allowed_roots=allowed_roots,
            session=session,
            max_file_bytes=max_file_bytes,
        )
        self._roots = self._ctx.roots
        self._redactor = self._ctx.redactor
        self._session = self._ctx.session
        self._max_file_bytes = self._ctx.max_file_bytes

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        identifier = require_non_empty_str(
            args, "identifier", label="identifier for find_config_references"
        )

        subdir = str(args["subdir"]) if args.get("subdir") is not None else None
        glob_pat = str(args.get("glob") or "").strip()
        exclude_globs = _split_glob_list(str(args.get("exclude_glob") or ""))
        extensions = _normalize_extensions(args.get("extensions"))
        case_sensitive = bool(args.get("case_sensitive", False))
        context_lines = parse_bounded_int(args, "context_lines", 0, minimum=0, maximum=5)
        max_results = parse_bounded_int(args, "max_results", 50, minimum=1, maximum=200)
        needle = identifier if case_sensitive else identifier.lower()

        fast_hits = fast_candidate_files(
            self._roots,
            pattern=identifier,
            fixed_strings=True,
            case_sensitive=case_sensitive,
            subdir=subdir,
            extensions=extensions,
            glob_pat=glob_pat,
            exclude_globs=exclude_globs,
            max_file_bytes=self._max_file_bytes,
        )
        skipped_large_files = 0
        if fast_hits is not None:
            files, skipped_large_files = fast_hits
        else:
            files = [
                (fp, rel)
                for fp, rel in _iter_confined_files(self._roots, subdir=subdir, extensions=extensions)
                if (not glob_pat or _matches_glob_pattern(rel, glob_pat))
                and (not exclude_globs or not _matches_any_glob(rel, exclude_globs))
            ]
        files.sort(key=lambda item: (0 if _is_config_priority_file(item[0]) else 1, item[1]))

        matches: list[dict[str, Any]] = []
        evidences: list[dict[str, str]] = []

        for fpath, rel in files:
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
            file_matched = False
            for idx, line in enumerate(lines, start=1):
                haystack = line if case_sensitive else line.lower()
                if needle not in haystack:
                    continue
                file_matched = True
                snippet = _clip_line(
                    self._redactor.redact_text(line.strip()),
                    _MAX_SEARCH_LINE_CHARS,
                )
                entry: dict[str, Any] = {"path": rel, "line": idx, "snippet": snippet}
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
                if len(evidences) < 25:
                    evidences.append(
                        {
                            "source": "workspace-config-ref",
                            "location": f"{rel}:{idx}",
                            "summary": snippet[:160],
                        }
                    )
                if len(matches) >= max_results:
                    if self._session is not None:
                        self._session.mark_inspected(fpath)
                    return {
                        "identifier": identifier,
                        "count": len(matches),
                        "skipped_large_files": skipped_large_files,
                        "matches": matches,
                        "evidences": evidences,
                    }
            if file_matched and self._session is not None:
                self._session.mark_inspected(fpath)

        return {
            "identifier": identifier,
            "count": len(matches),
            "skipped_large_files": skipped_large_files,
            "matches": matches,
            "evidences": evidences,
        }



__all__ = [
    "FindConfigReferencesTool",
    "InspectConfigSectionTool",
]
