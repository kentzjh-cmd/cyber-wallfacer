"""Internal defensive playbooks for non-exploitative CVE & mitigation planning."""

from __future__ import annotations

import importlib.resources
import json
from dataclasses import dataclass, field
from typing import Any

from wallfacer.models import AuditIntent, KillChainStage
from wallfacer.playbooks.contracts import PlaybookContract


@dataclass(slots=True)
class CveVerificationIntent(AuditIntent):
    """Non-exploitative CVE verification intent (call-chain or mitigation)."""

    intent_kind: str = ""
    target_ref: str = ""
    priority: int = 1
    parameters: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class DefensivePlaybook:
    """Internal planner playbook paired with a machine-checked contract."""

    contract: PlaybookContract
    description: str


def load_packaged_playbooks() -> tuple[DefensivePlaybook, ...]:
    """Load all declarative JSON playbooks packaged inside ``wallfacer.playbooks``."""
    playbooks: list[DefensivePlaybook] = []
    pkg = importlib.resources.files("wallfacer.playbooks")
    for entry in sorted(pkg.iterdir(), key=lambda p: p.name):
        if not entry.name.endswith(".json"):
            continue
        raw = json.loads(entry.read_text(encoding="utf-8"))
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
            DefensivePlaybook(
                contract=contract,
                description=str(raw.get("description", "")),
            )
        )
    return tuple(playbooks)


CVE_DEFENSIVE_PLAYBOOK = next(
    pb for pb in load_packaged_playbooks() if pb.contract.name == "cve_defensive_verification"
)


def build_cve_call_chain_intent(
    *,
    intent_id: str,
    chain_id: str,
    package_name: str,
    cve_id: str,
    priority: int = 1,
) -> CveVerificationIntent:
    """Create a non-exploitative ``CveVerificationIntent`` to verify CVE call-chain reachability."""
    return CveVerificationIntent(
        intent_id=intent_id,
        chain_id=chain_id,
        gate_id=KillChainStage.INITIAL_ACCESS.value,
        intent_kind="cve_call_chain",
        priority=priority,
        target_ref=package_name,
        parameters={
            "cve_id": cve_id,
            "package_name": package_name,
            "non_destructive": True,
        },
    )


def build_cve_mitigation_intent(
    *,
    intent_id: str,
    chain_id: str,
    package_name: str,
    cve_id: str,
    gate: KillChainStage = KillChainStage.PRIVILEGE_ESCALATION,
    priority: int = 2,
) -> CveVerificationIntent:
    """Create a non-exploitative ``CveVerificationIntent`` to verify CVE runtime/config mitigations."""
    return CveVerificationIntent(
        intent_id=intent_id,
        chain_id=chain_id,
        gate_id=gate.value,
        intent_kind="cve_mitigation",
        priority=priority,
        target_ref=package_name,
        parameters={
            "cve_id": cve_id,
            "package_name": package_name,
            "non_destructive": True,
        },
    )


def default_playbooks() -> tuple[DefensivePlaybook, ...]:
    """Return all built-in internal defensive playbooks."""
    return load_packaged_playbooks()
