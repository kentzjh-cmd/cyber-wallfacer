"""Zero-dependency YAML subset parser used when PyYAML is not installed."""

from __future__ import annotations

import json
import re
from typing import Any

_INT_RE = re.compile(r"^-?\d+$")
_FLOAT_RE = re.compile(r"^-?\d+\.\d+$")


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _split_kv(text: str) -> tuple[str, str] | None:
    in_single = False
    in_double = False
    for idx, ch in enumerate(text):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(text) or text[idx + 1].isspace():
                key = text[:idx].strip().strip("'").strip('"')
                val = text[idx + 1 :].strip()
                return key, val
    return None


def _parse_scalar(raw: str) -> Any:
    text = raw.strip()
    if text == "{}":
        return {}
    if text == "[]":
        return []
    if text in ("null", "Null", "NULL", "~", ""):
        return None
    if text in ("true", "True", "TRUE"):
        return True
    if text in ("false", "False", "FALSE"):
        return False
    if (text.startswith('"') and text.endswith('"')) or (
        text.startswith("'") and text.endswith("'")
    ):
        return text[1:-1]
    if _INT_RE.match(text):
        return int(text)
    if _FLOAT_RE.match(text):
        return float(text)
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in inner.split(",")]
    return text


def _preprocess_lines(text: str) -> list[tuple[int, str]]:
    parsed: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        cleaned = _strip_comment(raw_line).rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        parsed.append((indent, cleaned.lstrip(" ")))
    return parsed


def _parse_mapping(
    lines: list[tuple[int, str]],
    index: int,
    base_indent: int,
) -> tuple[dict[str, Any], int]:
    result: dict[str, Any] = {}
    while index < len(lines):
        indent, content = lines[index]
        if indent < base_indent:
            break
        if indent > base_indent or content.startswith("- ") or content == "-":
            break
        kv = _split_kv(content)
        if kv is None:
            break
        key, val_str = kv
        if val_str:
            result[key] = _parse_scalar(val_str)
            index += 1
        else:
            index += 1
            if index < len(lines):
                next_indent, next_content = lines[index]
                if next_indent > indent or (
                    next_indent == indent and (next_content.startswith("- ") or next_content == "-")
                ):
                    child, index = _parse_block(lines, index, next_indent)
                    result[key] = child
                    continue
            result[key] = None
    return result, index


def _parse_sequence(
    lines: list[tuple[int, str]],
    index: int,
    base_indent: int,
) -> tuple[list[Any], int]:
    items: list[Any] = []
    while index < len(lines):
        indent, content = lines[index]
        if indent < base_indent or indent != base_indent:
            break
        if not (content.startswith("- ") or content == "-"):
            break

        after_dash = content[1:]
        leading_spaces = len(after_dash) - len(after_dash.lstrip(" "))
        item_str = after_dash.strip()
        key_col = indent + 1 + max(1, leading_spaces)

        if not item_str:
            index += 1
            if index < len(lines) and lines[index][0] > indent:
                child, index = _parse_block(lines, index, lines[index][0])
                items.append(child)
            else:
                items.append(None)
            continue

        kv = _split_kv(item_str)
        if kv is None:
            items.append(_parse_scalar(item_str))
            index += 1
            continue

        key, val_str = kv
        item_dict: dict[str, Any] = {}
        index += 1
        if val_str:
            item_dict[key] = _parse_scalar(val_str)
        elif index < len(lines) and lines[index][0] > key_col:
            child, index = _parse_block(lines, index, lines[index][0])
            item_dict[key] = child
        elif index < len(lines) and lines[index][0] == key_col and (
            lines[index][1].startswith("- ") or lines[index][1] == "-"
        ):
            child, index = _parse_block(lines, index, lines[index][0])
            item_dict[key] = child
        else:
            item_dict[key] = None

        if index < len(lines) and lines[index][0] == key_col and not (
            lines[index][1].startswith("- ") or lines[index][1] == "-"
        ):
            rest, index = _parse_mapping(lines, index, key_col)
            item_dict.update(rest)
        items.append(item_dict)
    return items, index


def _parse_block(
    lines: list[tuple[int, str]],
    index: int,
    base_indent: int,
) -> tuple[Any, int]:
    _, content = lines[index]
    if content.startswith("- ") or content == "-":
        return _parse_sequence(lines, index, base_indent)
    return _parse_mapping(lines, index, base_indent)


def load_yaml_or_json(text: str) -> Any:
    """Parse a single JSON or simple YAML document without third-party packages."""
    stripped = text.strip()
    if not stripped:
        return {}
    if stripped[0] in ("{", "["):
        return json.loads(stripped)
    lines = _preprocess_lines(stripped)
    if lines and lines[0][1] == "---":
        lines = lines[1:]
    if not lines:
        return {}
    parsed, _ = _parse_block(lines, 0, lines[0][0])
    return parsed


def load_all_yaml_or_json(text: str) -> list[Any]:
    """Parse one or more ``---``-separated YAML or JSON documents without third-party packages."""
    stripped = text.strip()
    if not stripped:
        return []
    if stripped[0] in ("{", "["):
        loaded = json.loads(stripped)
        return loaded if isinstance(loaded, list) else [loaded]
    chunks = re.split(r"(?m)^---\s*$", text)
    docs: list[Any] = []
    for chunk in chunks:
        if not chunk.strip():
            continue
        doc = load_yaml_or_json(chunk)
        if doc is not None and doc != {}:
            docs.append(doc)
    return docs


__all__ = ["load_all_yaml_or_json", "load_yaml_or_json"]
