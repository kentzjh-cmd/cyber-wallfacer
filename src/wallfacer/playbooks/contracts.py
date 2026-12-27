"""Machine-checked skill and playbook contract models and validators (M13-3)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from wallfacer.models import KillChainStage, VulnType

SANDBOX_TIER_ORDER: dict[str, int] = {
    "static": 0,
    "local_rule": 1,
    "twin": 2,
    "live": 3,
}

_CONTRACT_BLOCK_RE = re.compile(
    r"<!--\s*wallfacer-contract:\s*(\{.*?\})\s*-->",
    re.DOTALL,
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


def parse_playbook_contract(
    raw: object,
    *,
    source: str = "playbook",
    validate: bool = True,
) -> PlaybookContract:
    """Parse (and optionally validate) a single JSON object into a :class:`PlaybookContract`."""
    if not isinstance(raw, dict):
        raise ValueError(f"{source}: contract block must be a JSON object")
    raw_nd = raw.get("non_destructive_only", True)
    if not isinstance(raw_nd, bool):
        raise ValueError(
            f"PlaybookContract {raw.get('name')!r}: non_destructive_only must be a boolean, got {raw_nd!r}"
        )
    contract = PlaybookContract(
        name=str(raw["name"]),
        covers_vuln_types=tuple(str(v) for v in raw.get("covers_vuln_types", [])),
        touches_gates=tuple(str(g) for g in raw.get("touches_gates", [])),
        verification_ceiling=str(raw["verification_ceiling"]),
        mcp_tools=tuple(str(t) for t in raw.get("mcp_tools", [])),
        non_destructive_only=raw_nd,
    )
    if validate:
        errors = validate_skill_contract(contract)
        if errors:
            raise ValueError(f"{source}: invalid PlaybookContract: {'; '.join(errors)}")
    return contract


def parse_skill_contracts(markdown_text: str) -> list[PlaybookContract]:
    """Extract all ``<!-- wallfacer-contract: {...} -->`` blocks from Markdown."""
    contracts: list[PlaybookContract] = []
    for match in _CONTRACT_BLOCK_RE.finditer(markdown_text):
        raw = json.loads(match.group(1))
        contracts.append(
            parse_playbook_contract(raw, source="wallfacer-contract", validate=False)
        )
    return contracts


def validate_skill_contract(
    contract: PlaybookContract,
    *,
    available_mcp_tools: set[str] | None = None,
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
