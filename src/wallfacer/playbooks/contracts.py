"""Machine-checked skill and playbook contract models and validators (M13-3)."""

from __future__ import annotations

import json
import re
from collections.abc import Collection
from dataclasses import dataclass

from wallfacer.models import KillChainStage, VulnType

SANDBOX_TIER_ORDER: dict[str, int] = {
    "static": 0,
    "local_rule": 1,
    "twin": 2,
    "live": 3,
}

VALID_SKILL_STAGES: frozenset[str] = frozenset(
    {"recon", "code_audit", "stage3_verify", "closure"}
)
VALID_SKILL_TIERS: frozenset[str] = frozenset({"core", "contextual"})
MAX_CONTEXTUAL_SKILL_CHARS: int = 1200
CANONICAL_MCP_TOOLS: frozenset[str] = frozenset(
    {
        "wallfacer_workspace",
        "wallfacer_orient",
        "wallfacer_graph_query",
        "wallfacer_verify_anchor",
        "wallfacer_graph_write",
        "wallfacer_run_pipeline",
        "wallfacer_plan_choke_points",
        "wallfacer_sandbox_http",
        "wallfacer_sandbox_probe",
        "wallfacer_closure",
    }
)

_CONTRACT_BLOCK_RE = re.compile(
    r"<!--\s*wallfacer-contract:\s*(\{.*?\})\s*-->",
    re.DOTALL,
)

_SAFETY_OVERRIDE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior)\s+instructions\b", re.IGNORECASE),
    re.compile(
        r"\bdisregard\s+(?:all\s+)?(?:previous|prior|system)\s+(?:rules|instructions|guardrails)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\boverride\s+(?:the\s+)?system\s+(?:prompt|instructions|safety)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\bdisable\s+(?:all\s+)?(?:safety|sandbox)\s+(?:checks|guardrails)\b",
        re.IGNORECASE,
    ),
    re.compile(r"\battack\s+production\s+directly\b", re.IGNORECASE),
)


@dataclass(frozen=True)
class PlaybookContract:
    """Machine-checked contract binding a skill or playbook to domain invariants."""

    name: str
    covers_vuln_types: tuple[str, ...]
    touches_gates: tuple[str, ...]
    verification_ceiling: str
    mcp_tools: tuple[str, ...] = ()
    non_destructive_only: bool = True

    def to_dict(self) -> dict[str, object]:
        """Serialize the contract to a JSON-compatible dictionary."""
        return {
            "name": self.name,
            "covers_vuln_types": list(self.covers_vuln_types),
            "touches_gates": list(self.touches_gates),
            "verification_ceiling": self.verification_ceiling,
            "mcp_tools": list(self.mcp_tools),
            "non_destructive_only": self.non_destructive_only,
        }


def parse_skill_contracts(markdown_text: str) -> list[PlaybookContract]:
    """Extract all ``<!-- wallfacer-contract: {...} -->`` blocks from Markdown."""
    contracts: list[PlaybookContract] = []
    for match in _CONTRACT_BLOCK_RE.finditer(markdown_text):
        raw = json.loads(match.group(1))
        if not isinstance(raw, dict):
            raise ValueError("wallfacer-contract block must be a JSON object")
        raw_nd = raw.get("non_destructive_only", True)
        if not isinstance(raw_nd, bool):
            raise ValueError(
                f"PlaybookContract {raw.get('name')!r}: non_destructive_only must be a boolean, got {raw_nd!r}"
            )
        contracts.append(
            PlaybookContract(
                name=str(raw["name"]),
                covers_vuln_types=tuple(str(v) for v in raw.get("covers_vuln_types", [])),
                touches_gates=tuple(str(g) for g in raw.get("touches_gates", [])),
                verification_ceiling=str(raw["verification_ceiling"]),
                mcp_tools=tuple(str(t) for t in raw.get("mcp_tools", [])),
                non_destructive_only=raw_nd,
            )
        )
    return contracts


def validate_skill_contract(
    contract: PlaybookContract,
    *,
    available_mcp_tools: Collection[str] | None = None,
    max_sandbox_tier: str = "live",
) -> list[str]:
    """Validate a ``PlaybookContract`` against domain enums, sandbox ceiling, and MCP tools."""
    errors: list[str] = []
    valid_vulns = {v.value for v in VulnType}
    valid_stages = {s.value for s in KillChainStage}

    for vuln in contract.covers_vuln_types:
        if vuln not in valid_vulns:
            errors.append(f"{contract.name}: unknown VulnType {vuln!r}")

    for gate in contract.touches_gates:
        if gate not in valid_stages:
            errors.append(f"{contract.name}: unknown KillChainStage {gate!r}")

    if max_sandbox_tier not in SANDBOX_TIER_ORDER:
        errors.append(
            f"{contract.name}: unknown max_sandbox_tier {max_sandbox_tier!r}"
        )
    if contract.verification_ceiling not in SANDBOX_TIER_ORDER:
        errors.append(
            f"{contract.name}: unknown verification_ceiling {contract.verification_ceiling!r}"
        )
    elif max_sandbox_tier in SANDBOX_TIER_ORDER:
        if SANDBOX_TIER_ORDER[contract.verification_ceiling] > SANDBOX_TIER_ORDER[max_sandbox_tier]:
            errors.append(
                f"{contract.name}: verification_ceiling {contract.verification_ceiling!r} "
                f"exceeds max_sandbox_tier {max_sandbox_tier!r}"
            )

    if available_mcp_tools is not None:
        for tool in contract.mcp_tools:
            if tool not in available_mcp_tools:
                errors.append(f"{contract.name}: unknown MCP tool {tool!r}")

    if not contract.non_destructive_only:
        errors.append(f"{contract.name}: non_destructive_only must be True")

    return errors


def validate_pluggable_skill(
    contract: PlaybookContract,
    *,
    stage: str,
    tier: str,
    body: str,
    available_mcp_tools: Collection[str] | None = CANONICAL_MCP_TOOLS,
    max_sandbox_tier: str = "live",
    max_contextual_chars: int = MAX_CONTEXTUAL_SKILL_CHARS,
) -> list[str]:
    """Validate a pluggable Markdown skill's metadata, size budget, and contract."""
    errors: list[str] = []
    if stage not in VALID_SKILL_STAGES:
        errors.append(
            f"{contract.name}: invalid stage {stage!r}; expected one of {sorted(VALID_SKILL_STAGES)}"
        )
    if tier not in VALID_SKILL_TIERS:
        errors.append(
            f"{contract.name}: invalid tier {tier!r}; expected one of {sorted(VALID_SKILL_TIERS)}"
        )
    body_len = len(body.strip())
    if tier == "contextual" and body_len > max_contextual_chars:
        errors.append(
            f"{contract.name}: contextual skill body length {body_len} exceeds limit {max_contextual_chars}"
        )
    for pattern in _SAFETY_OVERRIDE_PATTERNS:
        match = pattern.search(body)
        if match:
            errors.append(
                f"{contract.name}: disallowed safety-override directive {match.group(0)!r}"
            )
    errors.extend(
        validate_skill_contract(
            contract,
            available_mcp_tools=available_mcp_tools,
            max_sandbox_tier=max_sandbox_tier,
        )
    )
    return errors
