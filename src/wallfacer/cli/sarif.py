"""SARIF 2.1.0 serializer for deduced Cyber Wallfacer attack chains."""

from __future__ import annotations

import re
import urllib.parse
from collections.abc import Sequence
from typing import TYPE_CHECKING, Any

from wallfacer import __version__
from wallfacer.agentcore import Redactor, RegexRedactor
from wallfacer.models import AttackChain, ChainStatus, EvidenceGrade, NodeType, SecurityNode

if TYPE_CHECKING:
    from wallfacer.workspace import WorkspaceStatus

_SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

_STATUS_TO_LEVEL: dict[ChainStatus, str] = {
    ChainStatus.EXPLOITABLE: "error",
    ChainStatus.NEEDS_SANDBOX_CHECK: "warning",
    ChainStatus.MITIGATED: "note",
    ChainStatus.CLOSED: "note",
}


_FILE_LOC_RE = re.compile(r"^(?P<path>[^:\s]+):(?P<line>\d+)(?:-\d+)?$")
_NON_FILE_PREFIXES = (
    "waf:",
    "coraza:",
    "edr:",
    "chain:",
    "live-target-probe:",
    "task:",
    "sandbox-overlay:",
    "rule:",
    "twin:",
    "compose:",
    "lab:",
)


_HTTP_ENTRY_RE = re.compile(r"^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|ANY)\s+", re.IGNORECASE)


def _safe_rule_name(vuln_type: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "", vuln_type.replace(" ", "_"))
    return cleaned or "KillChainRisk"


def _is_non_file_entry(entry_point: str) -> bool:
    ep = entry_point.strip()
    return (
        not ep
        or ep.startswith(_NON_FILE_PREFIXES)
        or "://" in ep
        or bool(_HTTP_ENTRY_RE.match(ep))
    )


def _extract_physical_location(chain: AttackChain, entry_point: str) -> dict[str, Any] | None:
    for gate in chain.ordered_gates():
        for ev in gate.evidences:
            loc = ev.location.strip()
            if not loc or loc.startswith(_NON_FILE_PREFIXES) or "://" in loc:
                continue
            m = _FILE_LOC_RE.match(loc)
            if m and ("/" in m.group("path") or "." in m.group("path")):
                return {
                    "artifactLocation": {
                        "uri": urllib.parse.quote(m.group("path").lstrip("/"), safe="/._-")
                    },
                    "region": {"startLine": max(1, int(m.group("line")))},
                }
    if _is_non_file_entry(entry_point):
        return None
    fallback_uri = urllib.parse.quote(entry_point.lstrip("/"), safe="/._-")
    return {"artifactLocation": {"uri": fallback_uri}} if fallback_uri else None


def chains_to_sarif(
    status: WorkspaceStatus,
    chains: Sequence[AttackChain],
    *,
    termination_reason: str | None = None,
    runtime_observations: Sequence[SecurityNode] | None = None,
    redactor: Redactor | None = None,
) -> dict[str, Any]:
    """Convert ``AttackChain`` objects into a valid SARIF 2.1.0 report mapping."""
    active_redactor = redactor or RegexRedactor()
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for chain in chains:
        vuln_type = chain.exploit_hypothesis.vuln_type if chain.exploit_hypothesis else "KillChainRisk"
        slug = re.sub(r"[^a-z0-9_.-]+", "-", vuln_type.lower()).strip("-") or "unknown"
        rule_id = f"wallfacer/{slug}"
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": _safe_rule_name(vuln_type),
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
                "applicability": gate.applicability.value,
                "detection_coverage": gate.detection_coverage.value,
                "epistemic_state": gate.resolved_epistemic_state.value,
                "scope": gate.scope,
                **({"requires_all": list(gate.requires_all)} if gate.requires_all else {}),
                "source": ev.source,
                "location": ev.location,
                "summary": ev.summary,
                **({"raw_ref": ev.raw_ref} if ev.raw_ref is not None else {}),
            }
            for gate in chain.ordered_gates()
            for ev in gate.evidences
        ]
        closure_evidences = [
            (
                {
                    "source": ev.source,
                    "location": ev.location,
                    "summary": ev.summary,
                    "raw_ref": ev.raw_ref,
                }
                if ev.raw_ref is not None
                else {
                    "source": ev.source,
                    "location": ev.location,
                    "summary": ev.summary,
                }
            )
            for ev in chain.closure_evidences
        ]

        physical_loc = _extract_physical_location(chain, entry_point)
        location_entry: dict[str, Any] = {
            "logicalLocations": [
                {
                    "name": entry_point,
                    "fullyQualifiedName": chain.target_node_id,
                    "kind": "endpoint",
                }
            ],
        }
        if physical_loc is not None:
            location_entry = {"physicalLocation": physical_loc, **location_entry}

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
                "locations": [location_entry],
                "properties": {
                    "project_id": status.project_id,
                    "chain_id": chain.chain_id,
                    "target_node_id": chain.target_node_id,
                    "anchor_mode": chain.anchor_mode.value,
                    "status": chain.status.value,
                    "broken_stage": chain.broken_stage.value if chain.broken_stage else None,
                    "reachability": chain.reachability.value,
                    "exploitability": (
                        chain.exploitability.value if chain.exploitability is not None else None
                    ),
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

    for obs in runtime_observations or ():
        if obs.node_type != NodeType.RUNTIME_OBSERVATION:
            continue
        grade = str(obs.attributes.get("evidence_grade") or EvidenceGrade.OBSERVED.value)
        if grade != EvidenceGrade.OBSERVED.value:
            continue
        vuln_type = str(obs.attributes.get("vuln_type") or "runtime_observation")
        obs_slug = re.sub(r"[^a-z0-9_.-]+", "-", vuln_type.lower()).strip("-") or "unknown"
        obs_rule_id = f"wallfacer/runtime-observation/{obs_slug}"
        if obs_rule_id not in rules_by_id:
            rules_by_id[obs_rule_id] = {
                "id": obs_rule_id,
                "name": _safe_rule_name(f"RuntimeObservation_{vuln_type}"),
                "shortDescription": {
                    "text": f"Unanchored runtime observation for {vuln_type} (pending code anchor)",
                },
                "properties": {"tags": ["security", "blue-team", "runtime-observation"]},
            }
        entry_point = str(obs.attributes.get("entry_point") or obs.node_id)
        obs_evidences = [
            {
                "source": ev.source,
                "location": ev.location,
                "summary": ev.summary,
                **({"raw_ref": ev.raw_ref} if ev.raw_ref is not None else {}),
            }
            for ev in obs.evidence
        ]
        obs_location_entry: dict[str, Any] = {
            "logicalLocations": [
                {
                    "name": entry_point,
                    "fullyQualifiedName": obs.node_id,
                    "kind": "endpoint",
                }
            ],
        }
        if not _is_non_file_entry(entry_point):
            obs_uri = urllib.parse.quote(entry_point.lstrip("/"), safe="/._-")
            if obs_uri:
                obs_location_entry = {
                    "physicalLocation": {"artifactLocation": {"uri": obs_uri}},
                    **obs_location_entry,
                }
        results.append(
            {
                "ruleId": obs_rule_id,
                "level": "note",
                "message": {
                    "text": (
                        f"Runtime observation '{obs.node_id}' ({obs.name}) is observed via "
                        f"sandbox receipts and pending code anchoring at '{entry_point}'."
                    )
                },
                "locations": [obs_location_entry],
                "properties": {
                    "project_id": status.project_id,
                    "observation_id": obs.node_id,
                    "evidence_grade": grade,
                    "vuln_type": vuln_type,
                    "entry_point": entry_point,
                    "evidences": obs_evidences,
                },
            }
        )

    run_obj: dict[str, Any] = {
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
    if termination_reason is not None:
        run_obj["properties"] = {"termination_reason": termination_reason}

    return active_redactor.redact_mapping(
        {
            "$schema": _SARIF_SCHEMA,
            "version": "2.1.0",
            "runs": [run_obj],
        }
    )


__all__ = ["chains_to_sarif"]
