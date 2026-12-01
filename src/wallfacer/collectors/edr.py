"""EDR coverage, runtime policy mode (block vs detect_only), and alert collector."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from wallfacer.collectors import CollectorHealth
from wallfacer.models import (
    ControlLayer,
    DataSourceConfig,
    EdgeOrigin,
    Evidence,
    NodeType,
    RelationType,
    SecurityEdge,
    SecurityNode,
)


class EdrCollector:
    """Read-only collector for EDR agent coverage and policy enforcement snapshots."""

    layer: ControlLayer = ControlLayer.EDR

    def health_check(self, config: DataSourceConfig) -> CollectorHealth:
        """Verify EDR snapshot file or directory exists."""
        loc = Path(config.location) if config.location else None
        if loc is not None and loc.exists():
            return CollectorHealth(
                source_id=config.source_id,
                ok=True,
                message=f"EDR snapshot readable at {loc}",
                mode=config.mode,
            )
        return CollectorHealth(
            source_id=config.source_id,
            ok=False,
            message=f"EDR snapshot not found: {config.location!r}",
            mode=config.mode,
        )

    def collect(
        self,
        config: DataSourceConfig,
        project_id: str = "default",
    ) -> tuple[list[SecurityNode], list[SecurityEdge]]:
        """Normalize EDR agents and policies into ``EDR_AGENT`` and ``EDR_POLICY`` nodes."""
        loc = Path(config.location)
        files = [loc] if loc.is_file() else sorted(loc.rglob("*.json"))
        nodes: list[SecurityNode] = []
        edges: list[SecurityEdge] = []

        for file_path in files:
            data: dict[str, Any] = json.loads(file_path.read_text(encoding="utf-8"))
            provider = str(data.get("provider", config.provider))

            policies_by_id: dict[str, SecurityNode] = {}
            for pol in data.get("policies", []):
                pol_id = str(pol["policy_id"])
                pol_node = SecurityNode(
                    node_id=pol_id,
                    node_type=NodeType.EDR_POLICY,
                    layer=ControlLayer.EDR,
                    name=str(pol.get("name") or pol_id),
                    attributes={
                        "policy_id": pol_id,
                        "policy_mode": str(pol.get("policy_mode", "detect_only")),
                        "covered_tactics": list(pol.get("covered_tactics", [])),
                        "provider": provider,
                    },
                    project_id=project_id,
                )
                policies_by_id[pol_id] = pol_node
                nodes.append(pol_node)

            for agent in data.get("agents", []):
                agent_id = str(agent["agent_id"])
                agent_node = SecurityNode(
                    node_id=agent_id,
                    node_type=NodeType.EDR_AGENT,
                    layer=ControlLayer.EDR,
                    name=str(agent.get("name") or agent_id),
                    attributes={
                        "agent_id": agent_id,
                        "agent_status": str(agent.get("agent_status", "online")),
                        "host": str(agent.get("host", "")),
                        "service": str(agent.get("service", "")),
                        "cluster": str(agent.get("cluster", "")),
                        "version": str(agent.get("version", "")),
                        "provider": provider,
                    },
                    project_id=project_id,
                )
                nodes.append(agent_node)

                pol_id = str(agent.get("policy_id") or "")
                if pol_id:
                    if pol_id not in policies_by_id and "policy_mode" in agent:
                        pol_node = SecurityNode(
                            node_id=pol_id,
                            node_type=NodeType.EDR_POLICY,
                            layer=ControlLayer.EDR,
                            name=pol_id,
                            attributes={
                                "policy_id": pol_id,
                                "policy_mode": str(agent["policy_mode"]),
                                "provider": provider,
                            },
                            project_id=project_id,
                        )
                        policies_by_id[pol_id] = pol_node
                        nodes.append(pol_node)

                    mode = (
                        policies_by_id[pol_id].attributes.get("policy_mode", "unknown")
                        if pol_id in policies_by_id
                        else "unknown"
                    )
                    edges.append(
                        SecurityEdge(
                            source_id=agent_id,
                            target_id=pol_id,
                            relation=RelationType.DETECTED_BY,
                            evidence=(
                                Evidence(
                                    source=f"edr:{provider}",
                                    location=f"{file_path.name}:{agent_id}",
                                    summary=f"Agent {agent_id} ({agent.get('agent_status', 'online')}) -> policy {pol_id} ({mode})",
                                ),
                            ),
                            origin=EdgeOrigin.DETERMINISTIC,
                            confidence=1.0,
                            project_id=project_id,
                        )
                    )
        return nodes, edges


__all__ = ["EdrCollector"]
