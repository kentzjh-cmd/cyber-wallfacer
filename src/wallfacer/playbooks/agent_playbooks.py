"""On-demand, language-aware defensive playbooks for inner Wallfacer agents."""

from __future__ import annotations

import importlib.resources
import json
import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import PurePosixPath
from typing import Any

from wallfacer.playbooks.contracts import PlaybookContract

PLAYBOOK_ENV_VAR = "WALLFACER_PLAYBOOKS"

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
}


@dataclass(frozen=True)
class AgentPlaybook:
    """Declarative defensive playbook injected on demand into an inner agent."""

    contract: PlaybookContract
    role: str
    languages: tuple[str, ...]
    description: str
    guidance: tuple[str, ...]


@lru_cache(maxsize=1)
def load_agent_playbooks() -> tuple[AgentPlaybook, ...]:
    """Load all role-tagged agent playbooks packaged under ``wallfacer.playbooks``."""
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
        playbooks.append(
            AgentPlaybook(
                contract=contract,
                role=role,
                languages=tuple(str(lang).lower() for lang in raw.get("languages", ["*"])),
                description=str(raw.get("description", "")),
                guidance=tuple(str(line).strip() for line in guidance_raw if str(line).strip()),
            )
        )
    return tuple(playbooks)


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


def select_code_audit_playbooks(
    targets: Sequence[Mapping[str, Any]],
    *,
    use_playbooks: bool = True,
    enabled_names: frozenset[str] | None = None,
) -> tuple[AgentPlaybook, ...]:
    """Select core + language-matched playbooks for a ``CodeAuditAgent`` batch."""
    if not use_playbooks:
        return ()
    selector = resolve_playbook_selector() if enabled_names is None else enabled_names
    if selector is not None and not selector:
        return ()
    detected_langs = detect_target_languages(targets)
    selected: list[AgentPlaybook] = []
    for pb in load_agent_playbooks():
        if pb.role != "code_audit":
            continue
        if selector is not None and pb.contract.name not in selector:
            continue
        if "*" in pb.languages or bool(detected_langs.intersection(pb.languages)):
            selected.append(pb)
    return tuple(selected)


def select_strategist_playbooks(
    *,
    has_waf_context: bool = True,
    use_playbooks: bool = True,
    enabled_names: frozenset[str] | None = None,
) -> tuple[AgentPlaybook, ...]:
    """Select defensive verification playbooks for ``ThreatStrategistAgent``."""
    if not use_playbooks or not has_waf_context:
        return ()
    selector = resolve_playbook_selector() if enabled_names is None else enabled_names
    if selector is not None and not selector:
        return ()
    selected: list[AgentPlaybook] = []
    for pb in load_agent_playbooks():
        if pb.role != "strategist":
            continue
        if selector is not None and pb.contract.name not in selector:
            continue
        selected.append(pb)
    return tuple(selected)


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
    "PLAYBOOK_ENV_VAR",
    "AgentPlaybook",
    "detect_target_languages",
    "load_agent_playbooks",
    "render_playbook_guidance",
    "resolve_playbook_selector",
    "select_code_audit_playbooks",
    "select_strategist_playbooks",
]
