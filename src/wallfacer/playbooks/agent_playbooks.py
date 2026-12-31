"""Pluggable, contract-checked Markdown skills and legacy JSON playbooks."""

from __future__ import annotations

import ast
import importlib.resources
import json
import os
import re
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path, PurePosixPath
from typing import Any

from wallfacer.playbooks.contracts import (
    CANONICAL_MCP_TOOLS,
    PlaybookContract,
    parse_skill_contracts,
    validate_pluggable_skill,
)

PLAYBOOK_ENV_VAR = "WALLFACER_PLAYBOOKS"
SKILLS_DIR_ENV_VAR = "WALLFACER_SKILLS_DIR"
MAX_CONTEXTUAL_SKILLS_PER_STAGE = 3

_SOURCE_PRIORITY: dict[str, int] = {"workspace": 0, "user": 1, "builtin": 2}
_ROLE_TO_STAGE: dict[str, str] = {"code_audit": "code_audit", "strategist": "stage3_verify"}
_STAGE_TO_ROLE: dict[str, str] = {"code_audit": "code_audit", "stage3_verify": "strategist"}
_FRONTMATTER_RE = re.compile(r"\A---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)", re.DOTALL)
_CONTRACT_STRIP_RE = re.compile(r"<!--\s*wallfacer-contract:\s*\{.*?\}\s*-->", re.DOTALL)

_EXT_TO_LANGUAGE: dict[str, str] = {
    ".go": "go",
    ".java": "java",
    ".kt": "java",
    ".py": "python",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".php": "php",
    ".rb": "ruby",
    ".cs": "csharp",
}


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
        if not inner:
            return []
        return [p.strip().strip("\"'") for p in inner.split(",") if p.strip().strip("\"'")]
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
            item = _parse_yaml_scalar(stripped[2:])
            existing = data.get(current_list_key)
            if isinstance(existing, list):
                existing.append(str(item).strip())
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


def _load_builtin_markdown_skills(*, max_sandbox_tier: str = "live") -> tuple[list[AgentPlaybook], list[SkillLoadError]]:
    skills: list[AgentPlaybook] = []
    rejected: list[SkillLoadError] = []
    pkg_skills = importlib.resources.files("wallfacer.playbooks").joinpath("skills")
    if not pkg_skills.is_dir():
        return skills, rejected
    for stage_dir in sorted(pkg_skills.iterdir(), key=lambda p: p.name):
        if not stage_dir.is_dir():
            continue
        for entry in sorted(stage_dir.iterdir(), key=lambda p: p.name):
            if not entry.name.endswith(".md"):
                continue
            rel = f"skills/{stage_dir.name}/{entry.name}"
            pb, errs = parse_skill_markdown(
                entry.read_text(encoding="utf-8"),
                source="builtin",
                source_path=rel,
                max_sandbox_tier=max_sandbox_tier,
            )
            if pb is not None:
                skills.append(pb)
            else:
                rejected.append(
                    SkillLoadError(
                        path=rel,
                        name=PurePosixPath(entry.name).stem,
                        source="builtin",
                        errors=tuple(errs),
                    )
                )
    return skills, rejected


def _load_legacy_json_playbooks() -> list[AgentPlaybook]:
    playbooks: list[AgentPlaybook] = []
    pkg = importlib.resources.files("wallfacer.playbooks")
    for entry in sorted(pkg.iterdir(), key=lambda p: p.name):
        if not entry.name.endswith(".json"):
            continue
        raw = json.loads(entry.read_text(encoding="utf-8"))
        role = str(raw.get("role") or "").strip()
        guidance_raw = raw.get("guidance")
        if not role or not isinstance(guidance_raw, list) or not guidance_raw:
            continue
        c = raw["contract"]
        contract = PlaybookContract(
            name=str(c["name"]),
            covers_vuln_types=tuple(str(v) for v in c.get("covers_vuln_types", [])),
            touches_gates=tuple(str(g) for g in c.get("touches_gates", [])),
            verification_ceiling=str(c["verification_ceiling"]),
            mcp_tools=tuple(str(t) for t in c.get("mcp_tools", [])),
            non_destructive_only=bool(c.get("non_destructive_only", True)),
        )
        guidance = tuple(str(line).strip() for line in guidance_raw if str(line).strip())
        playbooks.append(
            AgentPlaybook(
                contract=contract,
                role=role,
                languages=tuple(str(lang).lower() for lang in raw.get("languages", ["*"])),
                description=str(raw.get("description", "")),
                guidance=guidance,
                stage=_ROLE_TO_STAGE.get(role, role),
                tier="contextual",
                triggers=(),
                source="builtin",
                source_path=entry.name,
                body="\n".join(f"- {line}" for line in guidance),
            )
        )
    return playbooks


def _iter_skill_md_files(root: Path) -> list[Path]:
    if not root.is_dir():
        return []
    return sorted(p for p in root.rglob("*.md") if p.is_file())


def discover_skills(
    *,
    workspace_root: str | Path | None = None,
    skills_dirs: Sequence[str | Path] = (),
    user_skills_dir: str | Path | None = None,
    max_sandbox_tier: str = "live",
    include_user_home: bool = True,
) -> SkillRegistryResult:
    """Discover skills in Operator-First order: workspace > user/plugin > builtin."""
    registered: dict[str, AgentPlaybook] = {}
    rejected: list[SkillLoadError] = []
    shadowed: list[dict[str, str]] = []

    def _register(pb: AgentPlaybook) -> None:
        name = pb.contract.name
        if name in registered:
            winner = registered[name]
            shadowed.append(
                {
                    "name": name,
                    "winner_source": winner.source,
                    "winner_path": winner.source_path,
                    "shadowed_source": pb.source,
                    "shadowed_path": pb.source_path,
                }
            )
            return
        registered[name] = pb

    def _scan_dir(directory: Path, source: str) -> None:
        for path in _iter_skill_md_files(directory):
            try:
                text = path.read_text(encoding="utf-8")
            except OSError as exc:
                rejected.append(
                    SkillLoadError(
                        path=str(path),
                        name=path.stem,
                        source=source,
                        errors=(f"failed to read skill file: {exc}",),
                    )
                )
                continue
            pb, errs = parse_skill_markdown(
                text,
                source=source,
                source_path=str(path),
                max_sandbox_tier=max_sandbox_tier,
            )
            if pb is not None:
                _register(pb)
            else:
                rejected.append(
                    SkillLoadError(
                        path=str(path),
                        name=path.stem,
                        source=source,
                        errors=tuple(errs),
                    )
                )

    # 1. Workspace tier (highest priority)
    if workspace_root is not None:
        ws_dir = Path(workspace_root) / ".wallfacer" / "skills"
        _scan_dir(ws_dir, "workspace")

    # 2. User / plugin tier
    user_dirs: list[Path] = [Path(d).expanduser() for d in skills_dirs if str(d).strip()]
    env_dirs = os.environ.get(SKILLS_DIR_ENV_VAR, "")
    if env_dirs:
        user_dirs.extend(
            Path(part.strip()).expanduser()
            for part in env_dirs.split(os.pathsep)
            if part.strip()
        )
    if user_skills_dir is not None:
        user_dirs.append(Path(user_skills_dir).expanduser())
    elif include_user_home:
        user_dirs.append(Path.home() / ".wallfacer" / "skills")
    seen_dirs: set[Path] = set()
    for directory in user_dirs:
        resolved = directory.resolve() if directory.exists() else directory
        if resolved in seen_dirs:
            continue
        seen_dirs.add(resolved)
        _scan_dir(directory, "user")

    # 3. Built-in tier (Markdown first, then backward-compatible legacy JSON)
    builtin_md, builtin_rejected = _load_builtin_markdown_skills(max_sandbox_tier=max_sandbox_tier)
    rejected.extend(builtin_rejected)
    for pb in builtin_md:
        _register(pb)
    for pb in _load_legacy_json_playbooks():
        _register(pb)

    ordered = sorted(
        registered.values(),
        key=lambda pb: (_SOURCE_PRIORITY.get(pb.source, 9), pb.stage, pb.contract.name),
    )
    return SkillRegistryResult(
        skills=tuple(ordered),
        rejected=tuple(rejected),
        shadowed=tuple(shadowed),
    )


@lru_cache(maxsize=1)
def load_agent_playbooks() -> tuple[AgentPlaybook, ...]:
    """Load packaged built-in Markdown skills and backward-compatible legacy JSON playbooks."""
    builtin_md, _ = _load_builtin_markdown_skills(max_sandbox_tier="live")
    registered: dict[str, AgentPlaybook] = {pb.contract.name: pb for pb in builtin_md}
    for pb in _load_legacy_json_playbooks():
        registered.setdefault(pb.contract.name, pb)
    return tuple(sorted(registered.values(), key=lambda pb: (pb.stage, pb.contract.name)))


def resolve_playbook_selector(env_value: str | None = None) -> frozenset[str] | None:
    """Resolve ``WALLFACER_PLAYBOOKS`` into a filter set (``None`` means all enabled)."""
    raw = os.environ.get(PLAYBOOK_ENV_VAR, "all") if env_value is None else env_value
    normalized = raw.strip().lower()
    if not normalized or normalized == "all":
        return None
    if normalized in {"none", "off", "0", "false"}:
        return frozenset()
    return frozenset(part.strip() for part in raw.split(",") if part.strip())


def detect_target_languages(targets: Sequence[Mapping[str, Any]]) -> frozenset[str]:
    """Detect source languages present in a batch of audit targets from file extensions."""
    languages: set[str] = set()
    for target in targets:
        candidates: list[str] = []
        for key in ("file", "path"):
            val = target.get(key)
            if isinstance(val, str) and val.strip():
                candidates.append(val.strip())
        uninstrumented = target.get("uninstrumented_files")
        if isinstance(uninstrumented, (list, tuple)):
            for item in uninstrumented:
                if isinstance(item, str) and item.strip():
                    candidates.append(item.strip())
        for path_str in candidates:
            suffix = PurePosixPath(path_str.replace("\\", "/")).suffix.lower()
            lang = _EXT_TO_LANGUAGE.get(suffix)
            if lang:
                languages.add(lang)
    return frozenset(languages)


def select_stage_skills(
    stage: str,
    *,
    languages: Collection[str] = (),
    triggers: Collection[str] = (),
    workspace_root: str | Path | None = None,
    skills_dirs: Sequence[str | Path] = (),
    max_sandbox_tier: str = "live",
    use_playbooks: bool = True,
    enabled_names: frozenset[str] | None = None,
    max_contextual: int = MAX_CONTEXTUAL_SKILLS_PER_STAGE,
    include_user_home: bool = True,
) -> tuple[tuple[AgentPlaybook, ...], tuple[ActiveSkillRecord, ...]]:
    """Select contract-gated skills for *stage* with Top-N capping on contextual skills."""
    if not use_playbooks:
        return (), ()
    selector = resolve_playbook_selector() if enabled_names is None else enabled_names
    if selector is not None and not selector:
        return (), ()

    if workspace_root is None and not skills_dirs and not os.environ.get(SKILLS_DIR_ENV_VAR, "").strip() and not include_user_home:
        candidates: Sequence[AgentPlaybook] = load_agent_playbooks()
    else:
        candidates = discover_skills(
            workspace_root=workspace_root,
            skills_dirs=skills_dirs,
            max_sandbox_tier=max_sandbox_tier,
            include_user_home=include_user_home,
        ).skills

    lang_set = {str(lang).strip().lower() for lang in languages if str(lang).strip()}
    trigger_set = {str(tr).strip() for tr in triggers if str(tr).strip()}

    core_matches: list[tuple[AgentPlaybook, tuple[str, ...]]] = []
    ctx_matches: list[tuple[AgentPlaybook, tuple[str, ...]]] = []

    for pb in candidates:
        pb_stage = pb.stage or _ROLE_TO_STAGE.get(pb.role, pb.role)
        if pb_stage != stage:
            continue
        if selector is not None and pb.contract.name not in selector:
            continue
        if "*" not in pb.languages and not lang_set.intersection(pb.languages):
            continue
        if pb.triggers:
            matched = tuple(sorted(trigger_set.intersection(pb.triggers)))
            if not matched:
                continue
        else:
            matched = ()
        if pb.tier == "core":
            core_matches.append((pb, matched))
        else:
            ctx_matches.append((pb, matched))

    core_matches.sort(key=lambda item: (_SOURCE_PRIORITY.get(item[0].source, 9), item[0].contract.name))
    ctx_matches.sort(
        key=lambda item: (
            _SOURCE_PRIORITY.get(item[0].source, 9),
            -len(item[1]),
            item[0].contract.name,
        )
    )
    if max_contextual >= 0:
        ctx_matches = ctx_matches[:max_contextual]

    combined = core_matches + ctx_matches
    selected = tuple(pb for pb, _ in combined)
    records = tuple(
        ActiveSkillRecord(
            name=pb.contract.name,
            stage=stage,
            tier=pb.tier,
            source=pb.source,
            matched_triggers=matched,
        )
        for pb, matched in combined
    )
    return selected, records


def select_code_audit_playbooks(
    targets: Sequence[Mapping[str, Any]],
    *,
    use_playbooks: bool = True,
    enabled_names: frozenset[str] | None = None,
    triggers: Collection[str] = (),
    workspace_root: str | Path | None = None,
    skills_dirs: Sequence[str | Path] = (),
    max_sandbox_tier: str = "live",
) -> tuple[AgentPlaybook, ...]:
    """Select core + language/trigger-matched skills for a ``CodeAuditAgent`` batch."""
    selected, _ = select_stage_skills(
        "code_audit",
        languages=detect_target_languages(targets),
        triggers=triggers,
        workspace_root=workspace_root,
        skills_dirs=skills_dirs,
        max_sandbox_tier=max_sandbox_tier,
        use_playbooks=use_playbooks,
        enabled_names=enabled_names,
    )
    return selected


def select_strategist_playbooks(
    *,
    has_waf_context: bool = True,
    use_playbooks: bool = True,
    enabled_names: frozenset[str] | None = None,
    triggers: Collection[str] = (),
    workspace_root: str | Path | None = None,
    skills_dirs: Sequence[str | Path] = (),
    max_sandbox_tier: str = "live",
) -> tuple[AgentPlaybook, ...]:
    """Select defensive verification skills/playbooks for Stage 3 verification."""
    if not use_playbooks or not has_waf_context:
        return ()
    eff_triggers = set(triggers)
    eff_triggers.add("has_waf")
    selected, _ = select_stage_skills(
        "stage3_verify",
        triggers=eff_triggers,
        workspace_root=workspace_root,
        skills_dirs=skills_dirs,
        max_sandbox_tier=max_sandbox_tier,
        use_playbooks=use_playbooks,
        enabled_names=enabled_names,
    )
    return selected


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


def render_playbook_guidance(playbooks: Sequence[AgentPlaybook]) -> str:
    """Render selected playbooks as a concise system-prompt guidance block."""
    if not playbooks:
        return ""
    sections: list[str] = ["\n\nActive Defensive Playbooks:"]
    for pb in playbooks:
        sections.append(f"\n[{pb.contract.name}]")
        for bullet in pb.guidance:
            sections.append(f"- {bullet}")
    return "\n".join(sections)


__all__ = [
    "MAX_CONTEXTUAL_SKILLS_PER_STAGE",
    "PLAYBOOK_ENV_VAR",
    "SKILLS_DIR_ENV_VAR",
    "ActiveSkillRecord",
    "AgentPlaybook",
    "SkillLoadError",
    "SkillRegistryResult",
    "detect_target_languages",
    "discover_skills",
    "load_agent_playbooks",
    "parse_skill_markdown",
    "render_playbook_guidance",
    "resolve_playbook_selector",
    "select_code_audit_playbooks",
    "select_stage_skills",
    "select_strategist_playbooks",
    "validate_skill_path",
]