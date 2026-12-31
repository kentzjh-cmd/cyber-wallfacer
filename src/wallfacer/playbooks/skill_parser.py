"""Zero-dependency Markdown skill frontmatter parser, data models, and offline validator."""

from __future__ import annotations

import ast
import json
import re
from collections.abc import Collection
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from wallfacer.playbooks.contracts import (
    CANONICAL_MCP_TOOLS,
    PlaybookContract,
    parse_skill_contracts,
    validate_pluggable_skill,
)

_ROLE_TO_STAGE: dict[str, str] = {"code_audit": "code_audit", "strategist": "stage3_verify"}
_STAGE_TO_ROLE: dict[str, str] = {"code_audit": "code_audit", "stage3_verify": "strategist"}
_FRONTMATTER_RE = re.compile(r"\A---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)", re.DOTALL)
_CONTRACT_STRIP_RE = re.compile(r"<!--\s*wallfacer-contract:\s*\{.*?\}\s*-->", re.DOTALL)


@dataclass(frozen=True)
class AgentPlaybook:
    """Declarative defensive skill/playbook injected on demand into an agent stage."""

    contract: PlaybookContract
    role: str
    languages: tuple[str, ...]
    description: str
    guidance: tuple[str, ...]
    stage: str = ""
    tier: str = "contextual"
    triggers: tuple[str, ...] = ()
    source: str = "builtin"
    source_path: str = ""
    max_tokens_hint: int = 0
    body: str = ""


@dataclass(frozen=True)
class SkillLoadError:
    """Structured rejection record for an invalid pluggable skill file."""

    path: str
    name: str
    source: str
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "name": self.name,
            "source": self.source,
            "errors": list(self.errors),
        }


@dataclass(frozen=True)
class ActiveSkillRecord:
    """Observability record persisted for each activated skill in a run."""

    name: str
    stage: str
    tier: str
    source: str
    matched_triggers: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "stage": self.stage,
            "tier": self.tier,
            "source": self.source,
            "matched_triggers": list(self.matched_triggers),
        }


@dataclass(frozen=True)
class SkillRegistryResult:
    """Result of 3-tier Operator-First skill discovery and contract gating."""

    skills: tuple[AgentPlaybook, ...]
    rejected: tuple[SkillLoadError, ...] = ()
    shadowed: tuple[dict[str, str], ...] = ()


def _strip_inline_comment(value: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(value):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or value[idx - 1].isspace():
                return value[:idx].rstrip()
    return value.strip()


def _parse_yaml_scalar(raw: str) -> Any:
    val = _strip_inline_comment(raw).strip()
    if not val:
        return ""
    if val.startswith("[") and val.endswith("]"):
        try:
            parsed = json.loads(val)
            if isinstance(parsed, list):
                return [str(item).strip() for item in parsed if str(item).strip()]
        except json.JSONDecodeError:
            try:
                parsed = ast.literal_eval(val)
                if isinstance(parsed, list):
                    return [str(item).strip() for item in parsed if str(item).strip()]
            except (ValueError, SyntaxError):
                pass
        inner = val[1:-1].strip()
        return [p.strip().strip("\"'") for p in inner.split(",") if p.strip().strip("\"'")] if inner else []
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    return val


def _parse_simple_frontmatter(block: str) -> dict[str, Any]:
    data: dict[str, Any] = {}
    current_list_key: str | None = None
    for raw_line in block.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("- ") and current_list_key is not None:
            existing = data.get(current_list_key)
            if isinstance(existing, list):
                existing.append(str(_parse_yaml_scalar(stripped[2:])).strip())
            continue
        current_list_key = None
        if ":" not in raw_line:
            continue
        key, rest = raw_line.split(":", 1)
        clean_key = key.strip()
        if not clean_key:
            continue
        clean_rest = _strip_inline_comment(rest).strip()
        if not clean_rest:
            data[clean_key] = []
            current_list_key = clean_key
        else:
            data[clean_key] = _parse_yaml_scalar(clean_rest)
    return data


def _extract_guidance_lines(body: str) -> tuple[str, ...]:
    lines: list[str] = []
    for raw_line in body.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        if stripped.startswith(("- ", "* ")):
            item = stripped[2:].strip()
            if item:
                lines.append(item)
        else:
            lines.append(stripped)
    return tuple(lines)


def _as_str_tuple(value: Any, *, default: tuple[str, ...] = (), lower: bool = False) -> tuple[str, ...]:
    if value is None or value == "":
        return default
    items = [value] if isinstance(value, str) else list(value) if isinstance(value, (list, tuple)) else []
    cleaned = [str(item).strip() for item in items if str(item).strip()]
    if lower:
        cleaned = [item.lower() for item in cleaned]
    return tuple(cleaned) if cleaned else default


def _has_symlink_ancestor(root: Path, path: Path) -> bool:
    cur = path
    while cur != root:
        if cur.is_symlink():
            return True
        if cur.parent == cur:
            return True
        cur = cur.parent
    return False


def _iter_skill_md_files(root: Path) -> list[Path]:
    """Enumerate ``*.md`` skill files strictly confined inside *root* (no symlink escapes)."""
    if not root.is_dir() or root.is_symlink():
        return []
    root_resolved = root.resolve()
    files: list[Path] = []
    for candidate in sorted(root.rglob("*.md")):
        if candidate.is_symlink() or _has_symlink_ancestor(root, candidate):
            continue
        if not candidate.is_file():
            continue
        try:
            if not candidate.resolve().is_relative_to(root_resolved):
                continue
        except OSError:
            continue
        files.append(candidate)
    return files


def parse_skill_markdown(
    text: str,
    *,
    source: str = "builtin",
    source_path: str = "",
    max_sandbox_tier: str = "live",
    available_mcp_tools: Collection[str] | None = CANONICAL_MCP_TOOLS,
) -> tuple[AgentPlaybook | None, list[str]]:
    """Parse and mechanically validate a pluggable Markdown skill document."""
    fm_match = _FRONTMATTER_RE.match(text)
    if not fm_match:
        return None, ["missing YAML frontmatter block delimited by ---"]
    meta = _parse_simple_frontmatter(fm_match.group(1))
    after_fm = text[fm_match.end():]
    body = _CONTRACT_STRIP_RE.sub("", after_fm).strip()

    try:
        contracts = parse_skill_contracts(text)
    except (ValueError, KeyError, json.JSONDecodeError) as exc:
        return None, [f"invalid wallfacer-contract block: {exc}"]

    if len(contracts) != 1:
        return None, [f"expected exactly 1 wallfacer-contract block, found {len(contracts)}"]
    contract = contracts[0]

    fm_name = str(meta.get("name") or "").strip()
    errors: list[str] = []
    if fm_name and fm_name != contract.name:
        errors.append(
            f"frontmatter name {fm_name!r} does not match contract name {contract.name!r}"
        )

    stage = str(meta.get("stage") or "").strip()
    tier = str(meta.get("tier") or "contextual").strip()
    languages = _as_str_tuple(meta.get("languages"), default=("*",), lower=True)
    triggers = _as_str_tuple(meta.get("triggers"), default=())
    description = str(meta.get("description") or "").strip()
    raw_hint = meta.get("max_tokens_hint", 0)
    max_tokens_hint = int(raw_hint) if isinstance(raw_hint, int) and not isinstance(raw_hint, bool) else 0

    errors.extend(
        validate_pluggable_skill(
            contract,
            stage=stage,
            tier=tier,
            body=body,
            available_mcp_tools=available_mcp_tools,
            max_sandbox_tier=max_sandbox_tier,
        )
    )
    if errors:
        return None, errors

    guidance = _extract_guidance_lines(body)
    if not guidance:
        return None, [f"{contract.name}: skill body must not be empty"]

    role = _STAGE_TO_ROLE.get(stage, stage)
    return (
        AgentPlaybook(
            contract=contract,
            role=role,
            languages=languages,
            description=description,
            guidance=guidance,
            stage=stage,
            tier=tier,
            triggers=triggers,
            source=source,
            source_path=source_path,
            max_tokens_hint=max_tokens_hint,
            body=body,
        ),
        [],
    )


def validate_skill_path(
    path: str | Path,
    *,
    max_sandbox_tier: str = "live",
) -> list[dict[str, Any]]:
    """Offline-validate a single Markdown skill file or directory of skill files."""
    target = Path(path).expanduser()
    files: list[Path]
    if target.is_file():
        files = [target]
    elif target.is_dir():
        files = _iter_skill_md_files(target)
    else:
        return [
            {
                "path": str(target),
                "name": target.stem,
                "stage": "",
                "tier": "",
                "valid": False,
                "errors": [f"path does not exist: {target}"],
            }
        ]

    results: list[dict[str, Any]] = []
    for file_path in files:
        try:
            text = file_path.read_text(encoding="utf-8")
        except OSError as exc:
            results.append(
                {
                    "path": str(file_path),
                    "name": file_path.stem,
                    "stage": "",
                    "tier": "",
                    "valid": False,
                    "errors": [f"failed to read file: {exc}"],
                }
            )
            continue
        pb, errs = parse_skill_markdown(
            text,
            source="local",
            source_path=str(file_path),
            max_sandbox_tier=max_sandbox_tier,
        )
        results.append(
            {
                "path": str(file_path),
                "name": pb.contract.name if pb is not None else file_path.stem,
                "stage": pb.stage if pb is not None else "",
                "tier": pb.tier if pb is not None else "",
                "valid": pb is not None and not errs,
                "errors": errs,
            }
        )
    return results


__all__ = [
    "ActiveSkillRecord",
    "AgentPlaybook",
    "SkillLoadError",
    "SkillRegistryResult",
    "_ROLE_TO_STAGE",
    "_STAGE_TO_ROLE",
    "_iter_skill_md_files",
    "parse_skill_markdown",
    "validate_skill_path",
]
