"""Controlled configuration reconnaissance and cross-layer alignment tools."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from wallfacer.agentcore import (
    AgentTool,
    Redactor,
    RegexRedactor,
    ToolInputError,
)
from wallfacer.agentcore.code_tools import (
    _MAX_SEARCH_LINE_CHARS,
    _clip_line,
    _matches_any_glob,
    _matches_glob_pattern,
    _split_glob_list,
    fast_candidate_files,
)
from wallfacer.agentcore.confinement import SharedWorkLedger, is_workspace_control_file
from wallfacer.agentcore.exploration_tools import (
    ExplorationTraceProvider,
    build_exploration_tools,
)
from wallfacer.agentcore.scratchpad import AgentScratchpad, UpdatePlanTool
from wallfacer.agentcore.tools import (
    DEFAULT_MAX_FILE_BYTES,
    CodeAuditSessionState,
    GetBlastRadiusTool,
    InspectWafRulesTool,
    ListWorkspaceFilesTool,
    QueryGraphTool,
    ReadCodeContextTool,
    SearchCodeTool,
    _display_path,
    _iter_confined_files,
    _merge_preserving_authoritative_edge,
    _normalize_extensions,
    _normalize_roots,
    _paths_match,
    _read_confined_text,
    _resolve_confined_path,
)
from wallfacer.models import (
    ControlLayer,
    EdgeOrigin,
    Evidence,
    GraphProvenance,
    NodeType,
    RelationType,
    ReviewStatus,
    SecurityEdge,
    SecurityNode,
)

if TYPE_CHECKING:
    from wallfacer.graph import GraphStore

_CONFIG_PRIORITY_EXTS = frozenset(
    {
        ".yaml",
        ".yml",
        ".json",
        ".tf",
        ".tfvars",
        ".hcl",
        ".conf",
        ".nginx",
        ".rules",
        ".toml",
        ".ini",
        ".dockerfile",
    }
)

_ALLOWED_ALIGNMENT_RELATIONS: frozenset[str] = frozenset(
    rel.value
    for rel in RelationType
    if rel not in (RelationType.CALLS, RelationType.HAS_VULNERABILITY)
)
_SORTED_ALIGNMENT_RELATIONS: tuple[str, ...] = tuple(sorted(_ALLOWED_ALIGNMENT_RELATIONS))

_NODE_TYPE_ALLOWED_LAYERS: dict[NodeType, frozenset[ControlLayer]] = {
    NodeType.INGRESS_ROUTE: frozenset({ControlLayer.CLOUD, ControlLayer.WAF}),
    NodeType.NETWORK_ENTRY: frozenset({ControlLayer.CLOUD}),
    NodeType.HOST: frozenset({ControlLayer.HOST, ControlLayer.CLOUD}),
    NodeType.CONTAINER: frozenset({ControlLayer.HOST, ControlLayer.CLOUD}),
    NodeType.BASELINE_CONTROL: frozenset({ControlLayer.HOST, ControlLayer.CLOUD}),
    NodeType.EDR_AGENT: frozenset({ControlLayer.EDR, ControlLayer.HOST}),
    NodeType.EDR_POLICY: frozenset({ControlLayer.EDR}),
    NodeType.CLOUD_RESOURCE: frozenset({ControlLayer.CLOUD}),
    NodeType.IAM_ROLE: frozenset({ControlLayer.IDENTITY, ControlLayer.CLOUD}),
    NodeType.WAF_POLICY: frozenset({ControlLayer.WAF}),
    NodeType.WAF_RULE: frozenset({ControlLayer.WAF}),
    NodeType.CROWN_JEWEL: frozenset({ControlLayer.CLOUD, ControlLayer.HOST, ControlLayer.IDENTITY}),
    NodeType.AUTH_MIDDLEWARE: frozenset({ControlLayer.CLOUD, ControlLayer.WAF, ControlLayer.IDENTITY}),
}

_ALLOWED_CONFIG_NODE_TYPES: frozenset[NodeType] = frozenset(_NODE_TYPE_ALLOWED_LAYERS)
_SORTED_CONFIG_NODE_TYPES: tuple[str, ...] = tuple(
    sorted(nt.value for nt in _ALLOWED_CONFIG_NODE_TYPES)
)
_SORTED_CONFIG_LAYERS: tuple[str, ...] = tuple(
    sorted(lv.value for lv in ControlLayer if lv != ControlLayer.CODE)
)

_PROTECTED_CONTROL_ATTRIBUTES: frozenset[str] = frozenset(
    {
        "mode",
        "policy_mode",
        "agent_status",
        "privileged",
        "readonly_rootfs",
        "egress_open",
        "waf_enabled",
        "public",
        "action",
    }
)

_HCL_BLOCK_RE = re.compile(
    r"^\s*(resource|data|module|variable|locals|output|provider)\b([^{]*)\{"
)
_NGINX_BLOCK_RE = re.compile(
    r"^\s*(http|server|location|upstream|events)\b([^{]*)\{"
)
_SECRULE_RE = re.compile(r"^\s*(SecRule|SecRuleEngine|SecAction|SecDefaultAction)\b")
_DOCKERFILE_DIR_RE = re.compile(
    r"^\s*(FROM|EXPOSE|ENV|USER|ENTRYPOINT|CMD)\b(.*)$",
    re.IGNORECASE,
)
_JSON_KEY_RE = re.compile(r'^\s*"([^"]+)"\s*:')
_YAML_KEY_RE = re.compile(r"^([ ]*)([A-Za-z0-9_.\-/\"']+):\s*(.*)$")
_YAML_BLOCK_INDICATOR_RE = re.compile(r"^[|>][+\-]?\d*$")
_YAML_LIST_BLOCK_RE = re.compile(r"^\s*-\s*[|>][+\-]?\d*(?:\s+#.*)?$")


def _is_config_priority_file(path: Path) -> bool:
    name_lower = path.name.lower()
    return path.suffix.lower() in _CONFIG_PRIORITY_EXTS or name_lower.startswith("dockerfile")


def _strip_quotes(raw: str) -> str:
    text = raw.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in ("'", '"'):
        return text[1:-1]
    return text


def _strip_strings_and_comments(
    line: str,
    *,
    hash_comments: bool = True,
    slash_comments: bool = False,
) -> str:
    """Strip single/double quoted literals and line comments so braces inside them are ignored."""
    out: list[str] = []
    in_quote: str | None = None
    idx = 0
    length = len(line)
    while idx < length:
        ch = line[idx]
        if in_quote is not None:
            if ch == "\\":
                idx += 2
                continue
            if ch == in_quote:
                in_quote = None
            idx += 1
            continue
        if ch in ('"', "'"):
            in_quote = ch
            idx += 1
            continue
        if hash_comments and ch == "#":
            break
        if slash_comments and ch == "/" and idx + 1 < length and line[idx + 1] == "/":
            break
        out.append(ch)
        idx += 1
    return "".join(out)


def _scan_brace_end(lines: list[str], start_idx: int) -> int:
    balance = 0
    seen_open = False
    for idx in range(start_idx, len(lines)):
        cleaned = _strip_strings_and_comments(lines[idx], hash_comments=True, slash_comments=True)
        balance += cleaned.count("{") - cleaned.count("}")
        if "{" in cleaned:
            seen_open = True
        if seen_open and balance <= 0:
            return idx + 1
    return len(lines)


def _yaml_block_scalar_header_indent(raw: str) -> int | None:
    if _YAML_LIST_BLOCK_RE.match(raw):
        return len(raw) - len(raw.lstrip(" \t"))
    match = _YAML_KEY_RE.match(raw)
    if match:
        rest = match.group(3).split("#", 1)[0].strip()
        if _YAML_BLOCK_INDICATOR_RE.fullmatch(rest):
            return len(match.group(1))
    return None


def _parse_yaml_sections(lines: list[str]) -> list[dict[str, Any]]:
    sections: list[dict[str, Any]] = []
    doc_ranges: list[tuple[int, int]] = []
    doc_start = 1
    in_block_scalar = False
    block_header_indent = -1

    for idx, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if in_block_scalar:
            if not stripped:
                continue
            indent = len(raw) - len(raw.lstrip(" \t"))
            if indent > block_header_indent:
                continue
            in_block_scalar = False

        if idx > doc_start and (stripped == "---" or stripped.startswith("--- ")):
            doc_ranges.append((doc_start, idx - 1))
            doc_start = idx + 1
            continue

        header_indent = _yaml_block_scalar_header_indent(raw)
        if header_indent is not None:
            in_block_scalar = True
            block_header_indent = header_indent

    if doc_start <= len(lines):
        doc_ranges.append((doc_start, len(lines)))

    for d_idx, (d_start, d_end) in enumerate(doc_ranges, start=1):
        doc_kind = ""
        doc_name = ""
        in_metadata = False
        top_keys: list[tuple[int, str]] = []
        sub_keys: list[tuple[int, int, str]] = []
        current_top = ""
        current_top_indent = 0
        child_indent: int | None = None
        doc_in_block = False
        doc_block_indent = -1

        for line_no in range(d_start, d_end + 1):
            raw = lines[line_no - 1]
            stripped = raw.strip()
            if doc_in_block:
                if not stripped:
                    continue
                line_indent = len(raw) - len(raw.lstrip(" \t"))
                if line_indent > doc_block_indent:
                    continue
                doc_in_block = False

            if not stripped or stripped.startswith("#") or stripped in ("---", "..."):
                continue

            if _YAML_LIST_BLOCK_RE.match(raw):
                doc_in_block = True
                doc_block_indent = len(raw) - len(raw.lstrip(" \t"))
                continue

            match = _YAML_KEY_RE.match(raw)
            if not match:
                continue
            indent = len(match.group(1))
            key = _strip_quotes(match.group(2))
            rest_raw = match.group(3).split("#", 1)[0].strip()
            rest = _strip_quotes(rest_raw)

            if not top_keys or indent <= current_top_indent:
                current_top = key
                current_top_indent = indent
                child_indent = None
                top_keys.append((line_no, key))
                in_metadata = key == "metadata"
                if key == "kind" and rest:
                    doc_kind = rest
            else:
                if in_metadata and key == "name" and rest and not doc_name:
                    doc_name = rest
                if child_indent is None or indent <= child_indent:
                    child_indent = indent
                    sub_keys.append((line_no, indent, f"{current_top}.{key}"))

            if _YAML_BLOCK_INDICATOR_RE.fullmatch(rest_raw):
                doc_in_block = True
                doc_block_indent = indent

        if len(doc_ranges) > 1 or doc_kind or doc_name:
            label = f"{doc_kind}/{doc_name}" if doc_kind and doc_name else (doc_kind or doc_name or f"doc-{d_idx}")
            sections.append(
                {
                    "kind": "yaml_document",
                    "name": label,
                    "start_line": d_start,
                    "end_line": d_end,
                }
            )

        for pos, (start_ln, key_name) in enumerate(top_keys):
            end_ln = top_keys[pos + 1][0] - 1 if pos + 1 < len(top_keys) else d_end
            sections.append(
                {
                    "kind": "yaml_key",
                    "name": key_name,
                    "start_line": start_ln,
                    "end_line": max(start_ln, end_ln),
                }
            )

        for pos, (start_ln, sub_indent, sub_name) in enumerate(sub_keys):
            end_ln = d_end
            for next_ln, next_indent, _ in sub_keys[pos + 1 :]:
                if next_indent <= sub_indent:
                    end_ln = next_ln - 1
                    break
            for top_ln, _ in top_keys:
                if top_ln > start_ln and top_ln - 1 < end_ln:
                    end_ln = top_ln - 1
                    break
            sections.append(
                {
                    "kind": "yaml_section",
                    "name": sub_name,
                    "start_line": start_ln,
                    "end_line": max(start_ln, end_ln),
                }
            )

    sections.sort(key=lambda item: (int(item["start_line"]), -int(item["end_line"])))
    return sections


def _parse_json_sections(lines: list[str]) -> list[dict[str, Any]]:
    sections: list[dict[str, Any]] = []
    depth = 0
    for idx, raw in enumerate(lines, start=1):
        cleaned = _strip_strings_and_comments(raw, hash_comments=False, slash_comments=False)
        if depth == 1:
            match = _JSON_KEY_RE.match(raw)
            if match:
                key = match.group(1)
                if "{" in cleaned or "[" in cleaned:
                    end_ln = _scan_brace_or_bracket_end(lines, idx - 1)
                else:
                    end_ln = idx
                sections.append(
                    {
                        "kind": "json_key",
                        "name": key,
                        "start_line": idx,
                        "end_line": max(idx, end_ln),
                    }
                )
        depth += cleaned.count("{") - cleaned.count("}")

    if not sections and lines:
        try:
            parsed = json.loads("\n".join(lines))
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            for key, val in parsed.items():
                sections.append(
                    {
                        "kind": "json_key",
                        "name": str(key),
                        "start_line": 1,
                        "end_line": len(lines),
                        "preview_content": json.dumps({key: val}, indent=2, ensure_ascii=False),
                    }
                )
        elif isinstance(parsed, list):
            sections.append(
                {
                    "kind": "json_array",
                    "name": "root",
                    "start_line": 1,
                    "end_line": len(lines),
                    "preview_content": json.dumps(parsed[:20], indent=2, ensure_ascii=False),
                }
            )
    return sections


def _scan_brace_or_bracket_end(lines: list[str], start_idx: int) -> int:
    balance = 0
    seen_open = False
    for idx in range(start_idx, len(lines)):
        cleaned = _strip_strings_and_comments(
            lines[idx], hash_comments=False, slash_comments=False
        )
        balance += (cleaned.count("{") + cleaned.count("[")) - (
            cleaned.count("}") + cleaned.count("]")
        )
        if "{" in cleaned or "[" in cleaned:
            seen_open = True
        if seen_open and balance <= 0:
            return idx + 1
    return len(lines)


def _parse_hcl_sections(lines: list[str]) -> list[dict[str, Any]]:
    sections: list[dict[str, Any]] = []
    for idx, raw in enumerate(lines, start=1):
        match = _HCL_BLOCK_RE.match(raw)
        if not match:
            continue
        kind = match.group(1).lower()
        labels = [_strip_quotes(tok) for tok in re.findall(r'"[^"]+"|[A-Za-z0-9_.\-]+', match.group(2))]
        name = f"{kind} {'.'.join(labels)}".strip() if labels else kind
        end_ln = _scan_brace_end(lines, idx - 1)
        sections.append(
            {
                "kind": f"hcl_{kind}",
                "name": name,
                "start_line": idx,
                "end_line": max(idx, end_ln),
            }
        )
    return sections


def _parse_conf_sections(lines: list[str]) -> list[dict[str, Any]]:
    sections: list[dict[str, Any]] = []
    idx = 0
    while idx < len(lines):
        raw = lines[idx]
        line_no = idx + 1
        block_match = _NGINX_BLOCK_RE.match(raw)
        if block_match:
            kind = block_match.group(1).lower()
            arg = block_match.group(2).strip()
            name = f"{kind} {arg}".strip()
            end_ln = _scan_brace_end(lines, idx)
            sections.append(
                {
                    "kind": f"conf_{kind}",
                    "name": name,
                    "start_line": line_no,
                    "end_line": max(line_no, end_ln),
                }
            )
            idx += 1
            continue

        sec_match = _SECRULE_RE.match(raw)
        if sec_match:
            start_ln = line_no
            end_idx = idx
            while end_idx + 1 < len(lines) and lines[end_idx].rstrip().endswith("\\"):
                end_idx += 1
            block_text = " ".join(lines[j].strip() for j in range(idx, end_idx + 1))
            id_match = re.search(r"id\s*:\s*'?(\d+)'?", block_text)
            rule_name = (
                f"{sec_match.group(1)} id:{id_match.group(1)}"
                if id_match
                else sec_match.group(1)
            )
            sections.append(
                {
                    "kind": "waf_directive",
                    "name": rule_name,
                    "start_line": start_ln,
                    "end_line": end_idx + 1,
                }
            )
            idx = end_idx + 1
            continue

        idx += 1
    return sections


def _parse_dockerfile_sections(lines: list[str]) -> list[dict[str, Any]]:
    sections: list[dict[str, Any]] = []
    idx = 0
    while idx < len(lines):
        raw = lines[idx]
        match = _DOCKERFILE_DIR_RE.match(raw)
        if not match:
            idx += 1
            continue
        start_ln = idx + 1
        end_idx = idx
        while end_idx + 1 < len(lines) and lines[end_idx].rstrip().endswith("\\"):
            end_idx += 1
        directive = match.group(1).upper()
        arg_preview = match.group(2).strip()[:60]
        sections.append(
            {
                "kind": "dockerfile_directive",
                "name": f"{directive} {arg_preview}".strip(),
                "start_line": start_ln,
                "end_line": end_idx + 1,
            }
        )
        idx = end_idx + 1
    return sections


def _parse_generic_sections(lines: list[str]) -> list[dict[str, Any]]:
    sections: list[dict[str, Any]] = []
    header_re = re.compile(r"^(?:\[([^\]]+)\]|([A-Za-z0-9_.\-]+)\s*[:=])")
    for idx, raw in enumerate(lines, start=1):
        match = header_re.match(raw)
        if not match:
            continue
        name = (match.group(1) or match.group(2) or "").strip()
        if not name:
            continue
        kind = "ini_section" if match.group(1) else "config_key"
        sections.append(
            {
                "kind": kind,
                "name": name,
                "start_line": idx,
                "end_line": idx,
            }
        )
    return sections


def _extract_config_sections(path: Path, lines: list[str]) -> list[dict[str, Any]]:
    suffix = path.suffix.lower()
    name_lower = path.name.lower()
    if suffix in (".yaml", ".yml"):
        return _parse_yaml_sections(lines)
    if suffix == ".json":
        return _parse_json_sections(lines)
    if suffix in (".tf", ".tfvars", ".hcl"):
        return _parse_hcl_sections(lines)
    if suffix in (".conf", ".nginx", ".rules"):
        return _parse_conf_sections(lines)
    if suffix == ".dockerfile" or name_lower.startswith("dockerfile"):
        return _parse_dockerfile_sections(lines)
    return _parse_generic_sections(lines)


def _merge_node_attributes(
    existing: dict[str, Any],
    updates: dict[str, Any],
    *,
    protect_deterministic: bool = False,
    ev_location: str = "",
    summary: str = "",
) -> tuple[dict[str, Any], list[str]]:
    merged = dict(existing)
    protected_keys: list[str] = []
    overrides = list(existing.get("recon_overrides") or [])
    for key, val in updates.items():
        if key in ("node_id", "project_id", "recon_overrides"):
            continue
        if (
            protect_deterministic
            and key in _PROTECTED_CONTROL_ATTRIBUTES
            and key in existing
            and existing[key] != val
        ):
            overrides.append(
                {
                    "attribute": key,
                    "deterministic_value": existing[key],
                    "proposed_value": val,
                    "evidence_location": ev_location,
                    "summary": summary,
                    "requires_manual_review": True,
                }
            )
            protected_keys.append(key)
            continue
        merged[key] = val
    if overrides:
        merged["recon_overrides"] = overrides
    return merged, protected_keys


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
        self._roots = _normalize_roots(workspace_root, allowed_roots)
        self._redactor = redactor
        self._session = session
        self._max_file_bytes = max(1, max_file_bytes)

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_path = str(args["path"])
        candidate, matched_root = _resolve_confined_path(self._roots, raw_path)
        if not candidate.is_file():
            raise ToolInputError(f"Config file not found inside workspace: {raw_path!r}.")

        text = _read_confined_text(candidate, raw_path, self._max_file_bytes)
        lines = text.splitlines()
        rel_display = _display_path(candidate, matched_root)
        max_sections = min(200, max(1, int(args.get("max_sections", 60))))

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
        self._roots = _normalize_roots(workspace_root, allowed_roots)
        self._redactor = redactor
        self._session = session
        self._max_file_bytes = max(1, max_file_bytes)

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        identifier = str(args["identifier"]).strip()
        if not identifier:
            raise ToolInputError("identifier for find_config_references must be non-empty.")

        subdir = str(args["subdir"]) if args.get("subdir") is not None else None
        glob_pat = str(args.get("glob") or "").strip()
        exclude_globs = _split_glob_list(str(args.get("exclude_glob") or ""))
        extensions = _normalize_extensions(args.get("extensions"))
        case_sensitive = bool(args.get("case_sensitive", False))
        raw_ctx = args.get("context_lines", 0)
        try:
            context_lines = min(5, max(0, int(0 if raw_ctx is None else raw_ctx)))
        except (TypeError, ValueError) as exc:
            raise ToolInputError(f"context_lines must be an integer: {exc}") from exc
        max_results = min(200, max(1, int(args.get("max_results", 50))))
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


class RecordAlignmentEdgeTool:
    """Persist an evidence-backed cross-layer alignment edge without downgrading authoritative edges."""

    name = "record_alignment_edge"
    description = (
        "Persist an evidence-backed cross-layer SecurityEdge between two existing nodes after "
        "verifying disk file inspection, line range, and allowed alignment RelationType."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "source_id": {"type": "string"},
            "target_id": {"type": "string"},
            "relation": {
                "type": "string",
                "enum": list(_SORTED_ALIGNMENT_RELATIONS),
                "description": "Allowed cross-layer alignment RelationType.",
            },
            "file_path": {"type": "string"},
            "start_line": {"type": "integer"},
            "end_line": {"type": "integer"},
            "summary": {"type": "string"},
            "confidence": {"type": "number", "default": 0.85},
        },
        "required": ["source_id", "target_id", "relation", "file_path", "start_line", "summary"],
    }

    def __init__(
        self,
        store: GraphStore,
        project_id: str,
        workspace_root: str | Path,
        redactor: Redactor,
        allowed_roots: Sequence[str | Path] | None = None,
        session: CodeAuditSessionState | None = None,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        work_ledger: SharedWorkLedger | None = None,
        worker_id: str = "",
    ) -> None:
        self._store = store
        self._project_id = project_id
        self._roots = _normalize_roots(workspace_root, allowed_roots)
        self._redactor = redactor
        self._session = session
        self._max_file_bytes = max(1, max_file_bytes)
        self._work_ledger = work_ledger
        self._worker_id = worker_id

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        source_id = str(args["source_id"]).strip()
        target_id = str(args["target_id"]).strip()
        if not source_id or not target_id:
            raise ToolInputError("source_id and target_id must be non-empty.")
        if source_id == target_id:
            raise ToolInputError(f"Self-loop alignment edge is not allowed for '{source_id}'.")

        if self._store.get_node(source_id, project_id=self._project_id) is None:
            raise ToolInputError(
                f"source_id '{source_id}' not found in project '{self._project_id}'."
            )
        if self._store.get_node(target_id, project_id=self._project_id) is None:
            raise ToolInputError(
                f"target_id '{target_id}' not found in project '{self._project_id}'."
            )

        raw_rel = str(args["relation"]).strip()
        try:
            relation = RelationType(raw_rel)
        except ValueError as exc:
            raise ToolInputError(
                f"Invalid RelationType {raw_rel!r}; allowed alignment relations: "
                f"{list(_SORTED_ALIGNMENT_RELATIONS)}."
            ) from exc
        if relation.value not in _ALLOWED_ALIGNMENT_RELATIONS:
            raise ToolInputError(
                f"Relation '{relation.value}' is reserved for code-audit/vulnerability linking; "
                f"allowed alignment relations: {list(_SORTED_ALIGNMENT_RELATIONS)}."
            )

        raw_path = str(args["file_path"])
        candidate, matched_root = _resolve_confined_path(self._roots, raw_path)
        if not candidate.is_file():
            raise ToolInputError(f"Evidence file does not exist inside workspace: {raw_path!r}.")
        if is_workspace_control_file(candidate, matched_root):
            raise ToolInputError(
                f"Refusing to record alignment edge from Wallfacer control/run artifact {raw_path!r}. "
                "Cite actual target infrastructure, proxy, WAF, IAM, or application config files instead."
            )
        if self._session is not None and not self._session.has_inspected(candidate):
            raise ToolInputError(
                f"File {raw_path!r} must be inspected via inspect_config_section, "
                "find_config_references, or read_code_context before calling "
                "record_alignment_edge."
            )

        lines = _read_confined_text(candidate, raw_path, self._max_file_bytes).splitlines()
        start_line = int(args["start_line"])
        if start_line < 1 or start_line > len(lines):
            raise ToolInputError(
                f"start_line {start_line} out of range (1..{len(lines)}) for {raw_path!r}."
            )
        end_line = int(args.get("end_line", start_line))
        if end_line < start_line or end_line > len(lines):
            raise ToolInputError(
                f"end_line {end_line} out of range ({start_line}..{len(lines)}) for {raw_path!r}."
            )

        summary = self._redactor.redact_text(str(args["summary"]).strip())
        if not summary:
            raise ToolInputError("summary must be non-empty.")

        confidence = float(args.get("confidence", 0.85))
        if not (0.0 <= confidence <= 1.0):
            raise ToolInputError(f"confidence must be between 0.0 and 1.0, got {confidence!r}.")

        rel_path = _display_path(candidate, matched_root)
        ev = Evidence(
            source="config-recon-agent",
            location=f"{rel_path}:{start_line}-{end_line}",
            summary=summary,
        )
        persisted = _merge_preserving_authoritative_edge(
            self._store,
            self._project_id,
            SecurityEdge(
                source_id=source_id,
                target_id=target_id,
                relation=relation,
                evidence=(ev,),
                origin=EdgeOrigin.LLM_INFERRED,
                confidence=confidence,
                project_id=self._project_id,
                provenance=GraphProvenance.AGENT_ANCHORED,
                review_status=ReviewStatus.CONFIRMED,
            ),
        )
        result: dict[str, Any] = {
            "source_id": persisted.source_id,
            "target_id": persisted.target_id,
            "relation": relation.value,
            "origin": persisted.origin.value,
            "confidence": persisted.confidence,
            "evidences": [
                {
                    "source": ev.source,
                    "location": ev.location,
                    "summary": ev.summary,
                }
            ],
        }
        if self._work_ledger is not None:
            edge_key = f"{persisted.source_id}->{persisted.target_id}:{relation.value}"
            peer = self._work_ledger.claim("alignment_edge", edge_key, self._worker_id)
            if peer is not None:
                result["peer_duplicate"] = True
                result["recorded_by"] = peer
                result["coordination_hint"] = (
                    f"Already recorded by peer worker {peer}; skip duplicates and focus on remaining targets."
                )
        return result


class RecordConfigFindingTool:
    """Persist or enrich a verified infrastructure/WAF/EDR/IAM config node with optional linking."""

    name = "record_config_finding"
    description = (
        "Persist or enrich an environment/config node (INGRESS_ROUTE, IAM_ROLE, WAF_POLICY, "
        "EDR_POLICY, CONTAINER, HOST, CLOUD_RESOURCE, or gateway/IAM AUTH_MIDDLEWARE under "
        "cloud/waf/identity layers — never ControlLayer.CODE) backed by inspected config lines."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "node_type": {
                "type": "string",
                "enum": list(_SORTED_CONFIG_NODE_TYPES),
                "description": "Allowed infrastructure/config NodeType.",
            },
            "layer": {
                "type": "string",
                "enum": list(_SORTED_CONFIG_LAYERS),
                "description": "Allowed ControlLayer (never 'code').",
            },
            "name": {"type": "string"},
            "file_path": {"type": "string"},
            "start_line": {"type": "integer"},
            "end_line": {"type": "integer"},
            "summary": {"type": "string"},
            "node_id": {"type": "string"},
            "attributes": {"type": "object"},
            "link_to_node_id": {"type": "string"},
            "link_relation": {
                "type": "string",
                "enum": list(_SORTED_ALIGNMENT_RELATIONS),
                "description": "Allowed alignment RelationType when link_to_node_id is provided.",
            },
            "link_direction": {"type": "string", "enum": ["outgoing", "incoming"], "default": "outgoing"},
            "confidence": {"type": "number", "default": 0.85},
        },
        "required": ["node_type", "layer", "name", "file_path", "start_line", "summary"],
    }

    def __init__(
        self,
        store: GraphStore,
        project_id: str,
        workspace_root: str | Path,
        redactor: Redactor,
        allowed_roots: Sequence[str | Path] | None = None,
        session: CodeAuditSessionState | None = None,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        work_ledger: SharedWorkLedger | None = None,
        worker_id: str = "",
    ) -> None:
        self._store = store
        self._project_id = project_id
        self._roots = _normalize_roots(workspace_root, allowed_roots)
        self._redactor = redactor
        self._session = session
        self._max_file_bytes = max(1, max_file_bytes)
        self._work_ledger = work_ledger
        self._worker_id = worker_id

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_node_type = str(args["node_type"]).strip()
        try:
            node_type = NodeType(raw_node_type)
        except ValueError as exc:
            raise ToolInputError(
                f"Invalid NodeType {raw_node_type!r}; allowed: {list(_SORTED_CONFIG_NODE_TYPES)}."
            ) from exc
        if node_type not in _ALLOWED_CONFIG_NODE_TYPES:
            raise ToolInputError(
                f"NodeType '{node_type.value}' is outside ConfigRecon scope; allowed: "
                f"{list(_SORTED_CONFIG_NODE_TYPES)}."
            )

        raw_layer = str(args["layer"]).strip()
        try:
            layer = ControlLayer(raw_layer)
        except ValueError as exc:
            raise ToolInputError(
                f"Invalid ControlLayer {raw_layer!r}; allowed: {list(_SORTED_CONFIG_LAYERS)}."
            ) from exc
        if layer == ControlLayer.CODE:
            raise ToolInputError(
                "ConfigReconTool cannot write ControlLayer.CODE nodes; use record_code_finding instead."
            )
        allowed_layers = _NODE_TYPE_ALLOWED_LAYERS[node_type]
        if layer not in allowed_layers:
            raise ToolInputError(
                f"Layer '{layer.value}' is incompatible with NodeType '{node_type.value}'; "
                f"allowed layers: {sorted(lv.value for lv in allowed_layers)}."
            )

        node_name = self._redactor.redact_text(str(args["name"]).strip())
        summary = self._redactor.redact_text(str(args["summary"]).strip())
        if not node_name or not summary:
            raise ToolInputError("name and summary must be non-empty.")

        raw_path = str(args["file_path"])
        candidate, matched_root = _resolve_confined_path(self._roots, raw_path)
        if not candidate.is_file():
            raise ToolInputError(f"Config file does not exist inside workspace: {raw_path!r}.")
        if is_workspace_control_file(candidate, matched_root):
            raise ToolInputError(
                f"Refusing to record target config node from Wallfacer control/run artifact {raw_path!r}. "
                "Cite actual target infrastructure, proxy, WAF, IAM, or application config files instead."
            )
        if self._session is not None and not self._session.has_inspected(candidate):
            raise ToolInputError(
                f"File {raw_path!r} must be inspected via inspect_config_section, "
                "find_config_references, or read_code_context before calling "
                "record_config_finding."
            )

        lines = _read_confined_text(candidate, raw_path, self._max_file_bytes).splitlines()
        start_line = int(args["start_line"])
        if start_line < 1 or start_line > len(lines):
            raise ToolInputError(
                f"start_line {start_line} out of range (1..{len(lines)}) for {raw_path!r}."
            )
        end_line = int(args.get("end_line", start_line))
        if end_line < start_line or end_line > len(lines):
            raise ToolInputError(
                f"end_line {end_line} out of range ({start_line}..{len(lines)}) for {raw_path!r}."
            )

        confidence = float(args.get("confidence", 0.85))
        if not (0.0 <= confidence <= 1.0):
            raise ToolInputError(f"confidence must be between 0.0 and 1.0, got {confidence!r}.")

        raw_attrs = args.get("attributes")
        if raw_attrs is not None and not isinstance(raw_attrs, dict):
            raise ToolInputError("'attributes' must be an object when provided.")
        sanitized_attrs = self._redactor.redact_mapping(raw_attrs or {})

        # Validate optional link arguments BEFORE mutating store so failures are atomic
        link_to_node_id = str(args.get("link_to_node_id") or "").strip() or None
        link_relation: RelationType | None = None
        link_direction = str(args.get("link_direction") or "outgoing").strip().lower()
        if link_to_node_id is not None:
            if self._store.get_node(link_to_node_id, project_id=self._project_id) is None:
                raise ToolInputError(
                    f"link_to_node_id '{link_to_node_id}' not found in project '{self._project_id}'."
                )
            raw_link_rel = str(args.get("link_relation") or "").strip()
            if not raw_link_rel:
                raise ToolInputError("link_relation is required when link_to_node_id is provided.")
            try:
                link_relation = RelationType(raw_link_rel)
            except ValueError as exc:
                raise ToolInputError(
                    f"Invalid link_relation {raw_link_rel!r}; allowed alignment relations: "
                    f"{list(_SORTED_ALIGNMENT_RELATIONS)}."
                ) from exc
            if link_relation.value not in _ALLOWED_ALIGNMENT_RELATIONS:
                raise ToolInputError(
                    f"link_relation '{link_relation.value}' is not permitted for config alignment; "
                    f"allowed alignment relations: {list(_SORTED_ALIGNMENT_RELATIONS)}."
                )
            if link_direction not in ("outgoing", "incoming"):
                raise ToolInputError(
                    f"link_direction must be 'outgoing' or 'incoming', got {link_direction!r}."
                )

        rel_path = _display_path(candidate, matched_root)
        requested_node_id = str(args.get("node_id") or "").strip() or None

        existing_node: SecurityNode | None = None
        deduplicated = False
        enriched = False

        if requested_node_id is not None:
            existing_node = self._store.get_node(requested_node_id, project_id=self._project_id)
            if existing_node is not None and existing_node.node_type != node_type:
                raise ToolInputError(
                    f"Existing node '{requested_node_id}' has type '{existing_node.node_type.value}', "
                    f"cannot overwrite as '{node_type.value}'."
                )
            node_id = requested_node_id
            enriched = existing_node is not None
        else:
            existing_same_loc = next(
                (
                    n
                    for n in self._store.list_nodes(project_id=self._project_id)
                    if n.node_type == node_type
                    and _paths_match(str(n.attributes.get("file", "")), rel_path)
                    and int(n.attributes.get("line") or 0) == start_line
                ),
                None,
            )
            if existing_same_loc is not None:
                existing_node = existing_same_loc
                node_id = existing_same_loc.node_id
                deduplicated = True
                enriched = True
            else:
                node_id = f"cfg:{node_type.value}:{rel_path}:{start_line}"
                existing_by_id = self._store.get_node(node_id, project_id=self._project_id)
                if existing_by_id is not None:
                    existing_node = existing_by_id
                    enriched = True

        if link_to_node_id is not None and link_to_node_id == node_id:
            raise ToolInputError(f"Self-loop link_to_node_id is not allowed for '{node_id}'.")

        snippet = self._redactor.redact_text("\n".join(lines[start_line - 1 : end_line]))
        ev_location = f"{rel_path}:{start_line}-{end_line}"
        ev = Evidence(
            source="config-recon-agent",
            location=ev_location,
            summary=summary,
        )

        base_attrs = dict(existing_node.attributes) if existing_node is not None else {}
        existing_evidences = list(base_attrs.get("config_evidences") or [])
        if ev_location not in existing_evidences:
            existing_evidences.append(ev_location)

        protect_deterministic = (
            existing_node is not None
            and str(base_attrs.get("detector") or "") != "config-recon-agent"
        )
        merged_attrs, protected_keys = _merge_node_attributes(
            base_attrs,
            sanitized_attrs,
            protect_deterministic=protect_deterministic,
            ev_location=ev_location,
            summary=summary,
        )
        merged_attrs.setdefault("file", rel_path)
        merged_attrs.setdefault("line", start_line)
        merged_attrs["end_line"] = end_line
        merged_attrs["snippet"] = snippet
        merged_attrs["summary"] = summary
        if protect_deterministic:
            merged_attrs["detector"] = str(base_attrs.get("detector") or "deterministic-collector")
        else:
            merged_attrs["detector"] = str(base_attrs.get("detector") or "config-recon-agent")
        merged_attrs["agent_reviewed"] = True
        merged_attrs["config_evidences"] = existing_evidences

        persisted_node = SecurityNode(
            node_id=node_id,
            node_type=existing_node.node_type if existing_node is not None else node_type,
            layer=existing_node.layer if existing_node is not None else layer,
            name=existing_node.name if existing_node is not None else node_name,
            attributes=merged_attrs,
            evidence=(ev,),
            project_id=self._project_id,
            provenance=GraphProvenance.AGENT_ANCHORED,
            review_status=ReviewStatus.CONFIRMED,
        )
        self._store.upsert_node(persisted_node)

        linked_edge: SecurityEdge | None = None
        if link_to_node_id is not None and link_relation is not None:
            src_id = node_id if link_direction == "outgoing" else link_to_node_id
            dst_id = link_to_node_id if link_direction == "outgoing" else node_id
            linked_edge = _merge_preserving_authoritative_edge(
                self._store,
                self._project_id,
                SecurityEdge(
                    source_id=src_id,
                    target_id=dst_id,
                    relation=link_relation,
                    evidence=(ev,),
                    origin=EdgeOrigin.LLM_INFERRED,
                    confidence=confidence,
                    project_id=self._project_id,
                    provenance=GraphProvenance.AGENT_ANCHORED,
                    review_status=ReviewStatus.CONFIRMED,
                ),
            )

        result: dict[str, Any] = {
            "node_id": node_id,
            "node_type": persisted_node.node_type.value,
            "layer": persisted_node.layer.value,
            "deduplicated": deduplicated,
            "enriched": enriched,
            "protected_overrides": protected_keys,
            "linked_edge": (
                {
                    "source_id": linked_edge.source_id,
                    "target_id": linked_edge.target_id,
                    "relation": linked_edge.relation.value
                    if isinstance(linked_edge.relation, RelationType)
                    else str(linked_edge.relation),
                    "origin": linked_edge.origin.value,
                    "confidence": linked_edge.confidence,
                }
                if linked_edge is not None
                else None
            ),
            "evidences": [
                {
                    "source": ev.source,
                    "location": ev.location,
                    "summary": ev.summary,
                }
            ],
        }
        if self._work_ledger is not None:
            peer = self._work_ledger.claim("config_finding", node_id, self._worker_id)
            if peer is not None:
                result["peer_duplicate"] = True
                result["recorded_by"] = peer
                result["coordination_hint"] = (
                    f"Already recorded by peer worker {peer}; avoid re-auditing this config finding."
                )
        return result


class RequestCodeAuditTool(AgentTool):
    """Delegate an application source-code audit request from ConfigReconAgent to CodeAuditAgent."""

    name = "request_code_audit"
    description = (
        "Delegate an application source-code audit request to CodeAuditAgent whenever "
        "configuration, proxy, WAF, IaC, or host-posture analysis uncovers an exposed route, "
        "missing auth/proxy guard, or risky runtime setting (e.g. open_basedir/disable_functions "
        "disabled) that requires white-box source code inspection. Records a structured handoff "
        "hint in the shared ExplorationGraph so ConfigReconAgent does not waste turns auditing "
        "application business code itself."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "target_area": {
                "type": "string",
                "description": "Concise title of the application code area or handler to audit.",
            },
            "reason": {
                "type": "string",
                "description": (
                    "Why configuration or host-posture findings make this code area high-risk."
                ),
            },
            "route_or_path": {
                "type": "string",
                "description": (
                    "Optional exposed HTTP route prefix or relative source path/directory hint "
                    "(e.g. '/admin', '/dav/fileserver.php', 'htdocs/admin')."
                ),
            },
            "suspected_vuln_types": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Optional suspected vulnerability classes (e.g. ['AUTH_BYPASS', 'IDOR']).",
            },
            "config_evidence_ref": {
                "type": "string",
                "description": "Optional config file and line range reference (e.g. 'Caddyfile:12-28').",
            },
            "asset_node_id": {
                "type": "string",
                "description": "Optional SecurityGraph node_id to anchor this handoff hint.",
            },
            "priority": {
                "type": "string",
                "enum": ["high", "medium", "low"],
                "default": "high",
            },
        },
        "required": ["target_area", "reason"],
    }

    def __init__(
        self,
        exploration: Any,
        *,
        project_id: str = "default",
        redactor: Redactor | None = None,
        work_ledger: SharedWorkLedger | None = None,
        worker_id: str = "",
    ) -> None:
        self._exploration = exploration
        self._project_id = project_id
        self._redactor: Redactor = redactor if redactor is not None else RegexRedactor()
        self._work_ledger = work_ledger
        self._worker_id = worker_id

    def execute(self, args: dict[str, Any]) -> dict[str, Any]:
        target_area = self._redactor.redact_text(str(args.get("target_area") or "").strip())
        reason = self._redactor.redact_text(str(args.get("reason") or "").strip())
        if not target_area or not reason:
            raise ToolInputError("'target_area' and 'reason' must both be non-empty strings.")

        route_or_path = self._redactor.redact_text(str(args.get("route_or_path") or "").strip())
        config_ref = self._redactor.redact_text(str(args.get("config_evidence_ref") or "").strip())
        asset_node_id = str(args.get("asset_node_id") or "").strip()
        raw_prio = str(args.get("priority") or "high").strip().lower()
        priority = raw_prio if raw_prio in ("high", "medium", "low") else "high"
        raw_vulns = args.get("suspected_vuln_types")
        suspected: list[str] = []
        if isinstance(raw_vulns, (list, tuple)):
            for item in raw_vulns:
                cleaned = self._redactor.redact_text(str(item or "").strip())
                if cleaned and cleaned not in suspected:
                    suspected.append(cleaned)

        digest_src = f"{self._project_id}|{target_area}|{route_or_path}|{reason}".encode()
        digest = hashlib.sha256(digest_src).hexdigest()[:12]
        hint_id = f"hint:{self._project_id}:code-audit-req:{digest}"

        attrs: dict[str, Any] = {
            "origin": "config-recon",
            "handoff_target": "code_audit",
            "target_area": target_area,
            "priority": priority,
        }
        if route_or_path:
            attrs["route_or_path"] = route_or_path
        if suspected:
            attrs["suspected_vuln_types"] = suspected
        if config_ref:
            attrs["config_evidence_ref"] = config_ref
        if asset_node_id:
            attrs["asset_node_id"] = asset_node_id

        record_hint = getattr(self._exploration, "record_hint", None)
        if not callable(record_hint):
            raise ToolInputError("Exploration lineage does not support recording code-audit hints.")
        record_hint(
            f"Code audit requested for {target_area}",
            node_id=hint_id,
            summary=reason,
            attributes=attrs,
        )
        record_anchor = getattr(self._exploration, "record_anchor", None)
        if asset_node_id and callable(record_anchor):
            record_anchor(hint_id, asset_node_id)

        result: dict[str, Any] = {
            "recorded": True,
            "hint_id": hint_id,
            "handoff_target": "code_audit",
            "priority": priority,
            "target_area": target_area,
            "route_or_path": route_or_path,
            "suspected_vuln_types": suspected,
        }
        if self._work_ledger is not None:
            handoff_key = f"{target_area.lower()}|{route_or_path.lower()}"
            peer = self._work_ledger.claim("code_audit_handoff", handoff_key, self._worker_id)
            if peer is not None:
                result["peer_duplicate"] = True
                result["recorded_by"] = peer
                result["coordination_hint"] = (
                    f"Similar code-audit handoff already filed by peer worker {peer}."
                )
        return result


def build_config_recon_tools(
    store: GraphStore,
    project_id: str,
    workspace_root: str | Path,
    redactor: Redactor | None = None,
    allowed_roots: Sequence[str | Path] | None = None,
    session: CodeAuditSessionState | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    exploration: ExplorationTraceProvider | None = None,
    work_ledger: SharedWorkLedger | None = None,
    worker_id: str = "",
    scratchpad: AgentScratchpad | None = None,
) -> list[AgentTool]:
    """Build the 10 controlled configuration reconnaissance tools for a workspace.

    When an exploration lineage is supplied, the two worker-trace lookup tools
    are appended so the recon agent can reuse what another worker already tried.
    """
    active_redactor = redactor if redactor is not None else RegexRedactor()
    active_session = (
        session if session is not None else CodeAuditSessionState(max_file_bytes=max_file_bytes)
    )
    tools: list[AgentTool] = [
        ListWorkspaceFilesTool(workspace_root, allowed_roots=allowed_roots),
        InspectConfigSectionTool(
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
        ),
        FindConfigReferencesTool(
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
        ),
        SearchCodeTool(
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
        ),
        ReadCodeContextTool(
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
        ),
        QueryGraphTool(store, project_id, active_redactor),
        GetBlastRadiusTool(store, project_id, active_redactor),
        InspectWafRulesTool(store, project_id, active_redactor),
        RecordAlignmentEdgeTool(
            store,
            project_id,
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
            work_ledger=work_ledger,
            worker_id=worker_id,
        ),
        RecordConfigFindingTool(
            store,
            project_id,
            workspace_root,
            active_redactor,
            allowed_roots=allowed_roots,
            session=active_session,
            max_file_bytes=max_file_bytes,
            work_ledger=work_ledger,
            worker_id=worker_id,
        ),
    ]
    if exploration is not None:
        tools.extend(build_exploration_tools(exploration, active_redactor))
        if callable(getattr(exploration, "record_hint", None)):
            tools.append(
                RequestCodeAuditTool(
                    exploration,
                    project_id=project_id,
                    redactor=active_redactor,
                    work_ledger=work_ledger,
                    worker_id=worker_id,
                )
            )
    if scratchpad is not None:
        tools.append(UpdatePlanTool(scratchpad, active_redactor))
    return tools


__all__ = [
    "FindConfigReferencesTool",
    "InspectConfigSectionTool",
    "RecordAlignmentEdgeTool",
    "RecordConfigFindingTool",
    "RequestCodeAuditTool",
    "build_config_recon_tools",
]
