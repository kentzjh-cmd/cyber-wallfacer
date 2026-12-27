"""Zero-dependency YAML subset parser used when PyYAML is not installed."""

from __future__ import annotations

import json
import re
from typing import Any

_INT_RE = re.compile(r"^-?\d+$")
_FLOAT_RE = re.compile(r"^-?\d+\.\d+$")

#: A mapping key (or sequence item key) whose value is a literal (``|``) or folded (``>``) block scalar.
_BLOCK_SCALAR_RE = re.compile(
    r"^(?P<indent>[ ]*)(?P<seq>-\s+)?(?P<key>\"[^\"]*\"|'[^']*'|[^:#\s][^:#]*?):[ ]*(?P<style>[|>])(?P<chomp>[-+]?)(?:[ ]+#.*)?[ ]*$"
)

_DOUBLE_ESCAPES = {
    "n": "\n",
    "t": "\t",
    "r": "\r",
    "b": "\b",
    "f": "\f",
    "0": "\0",
    "\\": "\\",
    '"': '"',
    "/": "/",
}


def _unescape_double_quoted(text: str) -> str:
    """Resolve the escape sequences of a double quoted YAML scalar."""
    out: list[str] = []
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char == "\\" and index + 1 < length:
            nxt = text[index + 1]
            if nxt in _DOUBLE_ESCAPES:
                out.append(_DOUBLE_ESCAPES[nxt])
                index += 2
                continue
            if nxt == "u" and index + 6 <= length:
                try:
                    code_unit = int(text[index + 2 : index + 6], 16)
                except ValueError:
                    out.append(char)
                    index += 1
                    continue
                if (
                    0xD800 <= code_unit <= 0xDBFF
                    and index + 12 <= length
                    and text[index + 6 : index + 8] == "\\u"
                ):
                    try:
                        low_unit = int(text[index + 8 : index + 12], 16)
                    except ValueError:
                        low_unit = 0
                    if 0xDC00 <= low_unit <= 0xDFFF:
                        code_point = (
                            0x10000 + ((code_unit - 0xD800) << 10) + (low_unit - 0xDC00)
                        )
                        out.append(chr(code_point))
                        index += 12
                        continue
                out.append(chr(code_unit))
                index += 6
                continue
        out.append(char)
        index += 1
    return "".join(out)


def _fold_lines(lines: list[str]) -> str:
    """Fold a block scalar body the way the YAML ``>`` style does."""
    folded: list[str] = []
    for entry in lines:
        if not entry.strip():
            folded.append("\n")
            continue
        if folded and folded[-1] not in ("\n", ""):
            folded.append(" ")
        folded.append(entry.strip())
    text = "".join(folded)
    return text.replace("\n ", "\n")


def _expand_block_scalars(text: str) -> str:
    """Rewrite literal and folded block scalars into quoted single line values.

    The line based parser below has no notion of indentation-only content, so
    block scalars are folded into a quoted scalar before parsing. This keeps
    multi-line descriptions and embedded scripts available without a
    third-party YAML implementation.
    """
    lines = text.splitlines()
    out: list[str] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        match = _BLOCK_SCALAR_RE.match(line)
        if match is None:
            out.append(line)
            index += 1
            continue

        prefix_len = len(match.group("indent")) + len(match.group("seq") or "")
        body: list[str] = []
        index += 1
        while index < len(lines):
            candidate = lines[index]
            if not candidate.strip():
                body.append("")
                index += 1
                continue
            candidate_indent = len(candidate) - len(candidate.lstrip(" "))
            if candidate_indent <= prefix_len:
                break
            body.append(candidate)
            index += 1
        trailing_blanks = 0
        while body and not body[-1].strip():
            body.pop()
            trailing_blanks += 1

        if not body:
            value = ("\n" * trailing_blanks) if match.group("chomp") == "+" else ""
        else:
            block_indent = min(
                len(entry) - len(entry.lstrip(" ")) for entry in body if entry.strip()
            )
            stripped = [entry[block_indent:] if entry.strip() else "" for entry in body]

            if match.group("style") == ">":
                value = _fold_lines(stripped)
            else:
                value = "\n".join(stripped)
            chomp = match.group("chomp")
            if chomp == "+":
                value += "\n" * (1 + trailing_blanks)
            elif chomp != "-":
                value += "\n"
        seq_prefix = match.group("seq") or ""
        out.append(
            f"{match.group('indent')}{seq_prefix}{match.group('key')}: "
            f"{json.dumps(value, ensure_ascii=False)}"
        )
    return "\n".join(out)


def _strip_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_double and ch == "\\":
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _unquote_key(raw: str) -> str:
    """Return the key of a mapping entry without its optional quotes."""
    key = raw.strip()
    if len(key) >= 2 and key[0] == key[-1] and key[0] == '"':
        return _unescape_double_quoted(key[1:-1])
    if len(key) >= 2 and key[0] == key[-1] and key[0] == "'":
        return key[1:-1].replace("''", "'")
    return key


def _split_kv(text: str) -> tuple[str, str] | None:
    in_single = False
    in_double = False
    escaped = False
    bracket_depth = 0
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if in_double and ch == "\\":
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif not in_single and not in_double:
            if ch in ("[", "{"):
                bracket_depth += 1
            elif ch in ("]", "}") and bracket_depth > 0:
                bracket_depth -= 1
            elif ch == ":" and bracket_depth == 0:
                if idx + 1 == len(text) or text[idx + 1].isspace():
                    key = _unquote_key(text[:idx])
                    val = text[idx + 1 :].strip()
                    return key, val
    return None


def _split_flow_items(inner: str) -> list[str]:
    """Split a comma-separated YAML flow list/mapping at bracket/quote depth 0."""
    items: list[str] = []
    cur: list[str] = []
    bracket_depth = 0
    in_single = False
    in_double = False
    escaped = False
    for ch in inner:
        if escaped:
            cur.append(ch)
            escaped = False
            continue
        if in_double and ch == "\\":
            cur.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            cur.append(ch)
        elif ch == '"' and not in_single:
            in_double = not in_double
            cur.append(ch)
        elif not in_single and not in_double:
            if ch in ("[", "{"):
                bracket_depth += 1
                cur.append(ch)
            elif ch in ("]", "}") and bracket_depth > 0:
                bracket_depth -= 1
                cur.append(ch)
            elif ch == "," and bracket_depth == 0:
                part = "".join(cur).strip()
                if part:
                    items.append(part)
                cur = []
            else:
                cur.append(ch)
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        items.append(tail)
    return items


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
    if text.startswith('"') and text.endswith('"') and len(text) >= 2:
        inner = text[1:-1]
        esc = False
        valid = True
        for ch in inner:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                valid = False
                break
        if valid and not esc:
            return _unescape_double_quoted(inner)
    if text.startswith("'") and text.endswith("'") and len(text) >= 2:
        inner = text[1:-1]
        idx = 0
        valid = True
        while idx < len(inner):
            if inner[idx] == "'":
                if idx + 1 < len(inner) and inner[idx + 1] == "'":
                    idx += 2
                    continue
                valid = False
                break
            idx += 1
        if valid:
            return inner.replace("''", "'")
    if _INT_RE.match(text):
        return int(text)
    if _FLOAT_RE.match(text):
        return float(text)
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in _split_flow_items(inner)]
    if text.startswith("{") and text.endswith("}"):
        inner = text[1:-1].strip()
        if not inner:
            return {}
        mapping: dict[str, Any] = {}
        for part in _split_flow_items(inner):
            kv = _split_kv(part)
            if kv is None:
                return text
            k, v = kv
            mapping[k] = _parse_scalar(v)
        return mapping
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


def _consume_plain_continuations(
    lines: list[tuple[int, str]],
    index: int,
    min_indent: int,
    val_str: str,
) -> tuple[str, int]:
    """Fold YAML plain-scalar continuation lines indented deeper than ``min_indent``."""
    if not val_str or val_str[0] in ("'", '"', "[", "{"):
        return val_str, index
    parts = [val_str]
    while index < len(lines):
        next_indent, next_content = lines[index]
        if (
            next_indent <= min_indent
            or next_content.startswith("- ")
            or next_content == "-"
            or _split_kv(next_content) is not None
        ):
            break
        parts.append(next_content)
        index += 1
    return " ".join(parts), index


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
            val_str, index = _consume_plain_continuations(lines, index + 1, indent, val_str)
            result[key] = _parse_scalar(val_str)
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
            val_str, index = _consume_plain_continuations(lines, index, key_col, val_str)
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
        try:
            return json.loads(stripped)
        except json.JSONDecodeError:
            pass
    body = text.strip("\r\n")
    expanded = _expand_block_scalars(body)
    lines = _preprocess_lines(expanded)
    if lines and lines[0][1] == "---":
        lines = lines[1:]
    if lines and lines[-1][1] == "...":
        lines = lines[:-1]
    if not lines:
        return {}
    if len(lines) == 1 and (
        (lines[0][1].startswith("{") and lines[0][1].endswith("}"))
        or (lines[0][1].startswith("[") and lines[0][1].endswith("]"))
    ):
        flow_val = _parse_scalar(lines[0][1])
        if isinstance(flow_val, (dict, list)):
            return flow_val
    parsed, next_index = _parse_block(lines, 0, lines[0][0])
    if next_index < len(lines):
        bad_indent, bad_content = lines[next_index]
        raise ValueError(
            f"Unexpected trailing YAML content at indent {bad_indent}: {bad_content!r}"
        )
    return parsed


def load_all_yaml_or_json(text: str) -> list[Any]:
    """Parse one or more ``---``-separated YAML or JSON documents without third-party packages."""
    stripped = text.strip()
    if not stripped:
        return []
    if stripped[0] in ("{", "["):
        try:
            loaded = json.loads(stripped)
            return loaded if isinstance(loaded, list) else [loaded]
        except json.JSONDecodeError:
            pass
    expanded = _expand_block_scalars(text.strip("\r\n"))
    chunks: list[list[str]] = [[]]
    for raw_line in expanded.splitlines():
        if raw_line.strip() == "---":
            chunks.append([])
            continue
        if raw_line.strip() == "...":
            continue
        chunks[-1].append(raw_line)
    docs: list[Any] = []
    for chunk_lines in chunks:
        chunk = "\n".join(chunk_lines)
        if not chunk.strip():
            continue
        doc = load_yaml_or_json(chunk)
        if doc is not None and doc != {}:
            docs.append(doc)
    return docs


__all__ = ["load_all_yaml_or_json", "load_yaml_or_json"]
