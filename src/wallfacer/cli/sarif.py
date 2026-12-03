"""SARIF 2.1.0 serializer for deduced Cyber Wallfacer attack chains."""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

from wallfacer import __version__
from wallfacer.models import AttackChain, ChainStatus

if TYPE_CHECKING:
    from wallfacer.workspace import WorkspaceStatus

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

_STATUS_TO_LEVEL: dict[ChainStatus, str] = {
    ChainStatus.EXPLOITABLE: "error",
    ChainStatus.NEEDS_SANDBOX_CHECK: "warning",
    ChainStatus.MITIGATED: "note",
    ChainStatus.CLOSED: "note",
}


def chains_to_sarif(
    status: WorkspaceStatus,
    chains: Sequence[AttackChain],
) -> dict[str, Any]:
    """Convert ``AttackChain`` objects into a valid SARIF 2.1.0 report mapping."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for chain in chains:
        vuln_type = chain.exploit_hypothesis.vuln_type if chain.exploit_hypothesis else "KillChainRisk"
        rule_id = f"wallfacer/{vuln_type.lower().replace(' ', '-')}"
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": vuln_type,
                "shortDescription": {
                    "text": f"Cyber Kill Chain reachability assessment for {vuln_type}",
                },
                "properties": {"tags": ["security", "blue-team", "kill-chain"]},
            }

        entry_point = (
            chain.exploit_hypothesis.entry_point
            if chain.exploit_hypothesis
            else chain.target_node_id
        )
        broken = chain.broken_stage.value if chain.broken_stage else "none"
        level = _STATUS_TO_LEVEL.get(chain.status, "warning")

        gate_evidences = [
            {
                "gate_id": gate.gate_id,
                "stage": gate.stage.value,
                "verdict": gate.verdict.value,
                "source": ev.source,
                "location": ev.location,
                "summary": ev.summary,
            }
            for gate in chain.ordered_gates()
            for ev in gate.evidences
        ]
        closure_evidences = [
            {
                "source": ev.source,
                "location": ev.location,
                "summary": ev.summary,
            }
            for ev in chain.closure_evidences
        ]

        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {
                    "text": (
                        f"Chain '{chain.chain_id}' status={chain.status.value} "
                        f"(impact={chain.impact_level.value}, broken_stage={broken}, "
                        f"path={' -> '.join(chain.path_node_ids)}, "
                        f"blast_radius={chain.blast_radius_node_ids})."
                    )
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": entry_point},
                        }
                    }
                ],
                "properties": {
                    "project_id": status.project_id,
                    "chain_id": chain.chain_id,
                    "target_node_id": chain.target_node_id,
                    "status": chain.status.value,
                    "broken_stage": chain.broken_stage.value if chain.broken_stage else None,
                    "verification_level": chain.verification_level.value,
                    "path_node_ids": list(chain.path_node_ids),
                    "blast_radius_node_ids": list(chain.blast_radius_node_ids),
                    "impact_level": chain.impact_level.value,
                    "crown_jewel_ids": list(chain.crown_jewel_ids),
                    "evidences": gate_evidences,
                    "closure_evidences": closure_evidences,
                },
            }
        )

    return {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Cyber Wallfacer",
                        "semanticVersion": __version__,
                        "informationUri": "https://github.com/kentzjh-cmd/cyber-wallfacer",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }


__all__ = ["chains_to_sarif"]
