"""Structural configuration section parsers (YAML/JSON/HCL/Nginx/Dockerfile/generic)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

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



__all__ = [
    "_CONFIG_PRIORITY_EXTS",
    "_extract_config_sections",
    "_is_config_priority_file",
    "_parse_conf_sections",
    "_parse_dockerfile_sections",
    "_parse_generic_sections",
    "_parse_hcl_sections",
    "_parse_json_sections",
    "_parse_yaml_sections",
    "_scan_brace_or_bracket_end",
    "_strip_quotes",
    "_strip_strings_and_comments",
]
